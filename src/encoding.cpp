#include "encoding.hpp"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <cctype>
#include <climits>
#include <limits>

namespace bloom::seal::detail {
std::string b64(View b, bool pad) {
    if (b.empty()) return {};
    check(b.size() <= static_cast<std::size_t>(INT_MAX), "base64 input too large");
    std::string s(4 * ((b.size() + 2) / 3) + 1, '\0');
    int n = EVP_EncodeBlock(reinterpret_cast<Byte*>(s.data()), b.data(), static_cast<int>(b.size()));
    check(n >= 0, "base64 encoding failed");
    s.resize(static_cast<std::size_t>(n));
    if (!pad) {
        while (!s.empty() && s.back() == '=') s.pop_back();
    }
    return s;
}

namespace {
struct WipeString {
    std::string& s;
    ~WipeString() { if (!s.empty()) OPENSSL_cleanse(s.data(), s.size()); }
};
struct WipeBytesUnlessKept {
    Bytes& v;
    bool& keep;
    ~WipeBytesUnlessKept() { if (!keep && !v.empty()) OPENSSL_cleanse(v.data(), v.size()); }
};

// Validates and preallocates the padded Base64 input without reallocating.
std::string padded_b64_input(std::string_view s, bool pad) {
    if (s.empty()) return {};
    check(s.size() <= static_cast<std::size_t>(INT_MAX), "base64 input too large");
    check(s.size() % 4 != 1, "invalid base64 length");
    if (pad) check(s.size() % 4 == 0, "invalid armored base64 length");
    else check(s.find('=') == s.npos, "unexpected base64 padding");
    const std::size_t padded = s.size() + ((4 - (s.size() % 4)) % 4);
    std::string tmp;
    tmp.reserve(padded);
    tmp.append(s.data(), s.size());
    tmp.append(padded - s.size(), '=');
    return tmp;
}
std::size_t b64_padding_count(const std::string& padded) {
    std::size_t p = 0;
    for (auto i = padded.rbegin(); i != padded.rend() && *i == '='; ++i) ++p;
    return p;
}
} // namespace

Bytes unb64(std::string_view s, bool pad) {
    if (s.empty()) return {};
    std::string tmp = padded_b64_input(s, pad);
    WipeString wipe_tmp{tmp};
    Bytes v(tmp.size() / 4 * 3);
    bool keep = false;
    WipeBytesUnlessKept wipe_v{v, keep};
    int n = EVP_DecodeBlock(v.data(), reinterpret_cast<const Byte*>(tmp.data()), static_cast<int>(tmp.size()));
    check(n >= 0, "invalid base64");
    const std::size_t p = b64_padding_count(tmp);
    check(p <= 2 && static_cast<std::size_t>(n) >= p, "invalid base64 padding");
    const std::size_t decoded = static_cast<std::size_t>(n) - p;
    check(b64(View(v).first(decoded), pad) == s, "noncanonical base64");
    if (decoded < v.size()) {
        OPENSSL_cleanse(v.data() + decoded, v.size() - decoded);
        v.resize(decoded);
    }
    keep = true;
    return v;
}

Secret unb64_secret(std::string_view s, bool pad) {
    if (s.empty()) return Secret(0);
    std::string tmp = padded_b64_input(s, pad);
    WipeString wipe_tmp{tmp};
    Secret v(tmp.size() / 4 * 3); // preallocated zeroed secret buffer
    int n = EVP_DecodeBlock(v.data(), reinterpret_cast<const Byte*>(tmp.data()), static_cast<int>(tmp.size()));
    check(n >= 0, "invalid base64");
    const std::size_t p = b64_padding_count(tmp);
    check(p <= 2 && static_cast<std::size_t>(n) >= p, "invalid base64 padding");
    const std::size_t decoded = static_cast<std::size_t>(n) - p;
    check(b64(View(v).first(decoded), pad) == s, "noncanonical base64");
    v.resize(decoded); // cleanses the unused decoded padding tail
    return v;
}

constexpr std::string_view alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

std::uint32_t poly(std::uint32_t c, Byte b) {
    constexpr std::array<std::uint32_t, 5> g{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    auto top = c >> 25;
    c = ((c & 0x1ffffff) << 5) ^ b;
    for (unsigned i = 0; i < 5; i++) {
        if ((top >> i) & 1) c ^= g[i];
    }
    return c;
}

std::uint32_t hrp_poly(std::string_view h) {
    std::uint32_t c = 1;
    for (auto x : h) c = poly(c, static_cast<Byte>(x >> 5));
    c = poly(c, 0);
    for (auto x : h) c = poly(c, static_cast<Byte>(x & 31));
    return c;
}

// Converts between 5-bit and 8-bit groups. The result is a Secret so partial
// output is cleansed if a canonical-padding check throws.
Secret convert(View data, unsigned from, unsigned to, bool pad) {
    unsigned acc = 0, bits = 0;
    const unsigned mask = (1u << to) - 1;
    // Preallocate the maximum output size in a Secret so partial key encoding
    // material is cleansed on every exception path and never reallocates.
    check(data.size() <= (std::numeric_limits<std::size_t>::max() - 2) / from, "Bech32 input too large");
    Secret result;
    result.reserve((data.size() * from + to - 1) / to + 1);
    for (auto x : data) {
        check((x >> from) == 0, "invalid Bech32 data");
        acc = (acc << from) | x;
        bits += from;
        while (bits >= to) {
            bits -= to;
            result.push_back(static_cast<Byte>((acc >> bits) & mask));
        }
    }
    if (pad && bits) result.push_back(static_cast<Byte>((acc << (to - bits)) & mask));
    if (!pad) check(bits < from && ((acc << (to - bits)) & mask) == 0, "noncanonical Bech32 padding");
    return result;
}

std::string bech32(std::string_view h, View b, bool upper) {
    Secret data = convert(b, 8, 5, true);
    std::string result;
    result.reserve(h.size() + 1 + data.size() + 6);
    bool committed = false;
    struct Guard {
        std::string& s;
        bool& committed;
        ~Guard() {
            if (!committed && !s.empty()) OPENSSL_cleanse(s.data(), s.size());
        }
    } guard{result, committed};
    result.append(h);
    result.push_back('1');
    auto c = hrp_poly(h);
    for (Byte v : data.view()) {
        c = poly(c, v);
        result.push_back(alphabet[v]);
    }
    for (int i = 0; i < 6; i++) c = poly(c, 0);
    c ^= 1;
    for (int i = 5; i >= 0; i--) result.push_back(alphabet[(c >> (5 * i)) & 31]);
    if (upper) {
        for (auto& x : result) x = static_cast<char>(std::toupper(static_cast<unsigned char>(x)));
    }
    committed = true;
    return result;
}

Decoded unbech32(std::string_view s) {
    check(s.size() <= 4096, "Bech32 input too long");
    bool lower = false, upper = false;
    std::string normalized;
    normalized.reserve(s.size());
    struct Wipe {
        std::string& s;
        ~Wipe() {
            if (!s.empty()) OPENSSL_cleanse(s.data(), s.size());
        }
    } wipe{normalized};
    for (auto c : s) {
        auto v = static_cast<unsigned char>(c);
        check(v >= 33 && v <= 126, "invalid Bech32 character");
        lower |= (v >= 'a' && v <= 'z');
        upper |= (v >= 'A' && v <= 'Z');
        normalized.push_back(static_cast<char>(std::tolower(v)));
    }
    check(!(lower && upper), "mixed-case Bech32");
    auto pos = normalized.rfind('1');
    check(pos != s.npos && pos > 0 && normalized.size() - pos >= 7, "invalid Bech32 length");
    std::string h = normalized.substr(0, pos);
    auto c = hrp_poly(h);
    Secret data;
    const std::string_view payload = std::string_view(normalized).substr(pos + 1);
    data.reserve(payload.size()); // preallocated; avoids secret-bearing reallocations
    for (auto x : payload) {
        auto v = alphabet.find(x);
        check(v != alphabet.npos, "invalid Bech32 symbol");
        c = poly(c, static_cast<Byte>(v));
        data.push_back(static_cast<Byte>(v));
    }
    check(c == 1, "invalid Bech32 checksum");
    data.resize(data.size() - 6);
    Secret bytes8 = convert(data, 5, 8, false);
    return Decoded{std::move(h), std::move(bytes8)};
}
}
