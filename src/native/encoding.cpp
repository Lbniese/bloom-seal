// Native v1 textual recipient/identity encodings (spec §14.5, revision 2):
// Bech32m (BIP-350 checksum 0x2bc830a3, BIP-173 conversion) with distinct
// bloom-seal HRPs. Shares no HRP, checksum constant or prefix with the age
// module's Bech32 strings.
#include "native.hpp"
#include <openssl/crypto.h>
#include <cctype>
#include <limits>

namespace bloom::seal::native {

namespace {

constexpr std::string_view alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
constexpr std::uint32_t bech32m_const = 0x2bc830a3;
constexpr std::size_t max_text_length = 4096;

struct HrpSpec {
    std::string_view hrp;
    NativeSuite suite;
    bool identity;
    std::size_t data_len;
};
constexpr HrpSpec hrp_table[] = {
    {"bloomseal-xw", NativeSuite::xwing_chacha20poly1305, false, 1216},
    {"bloomseal-p256", NativeSuite::mlkem768_p256_chacha20poly1305, false, 1249},
    {"bloomseal-sk-xw", NativeSuite::xwing_chacha20poly1305, true, 32},
    {"bloomseal-sk-p256", NativeSuite::mlkem768_p256_chacha20poly1305, true, 32},
};

std::uint32_t polymod_step(std::uint32_t c, Byte b) {
    constexpr std::uint32_t g[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    const std::uint32_t top = c >> 25;
    c = ((c & 0x1ffffffu) << 5) ^ b;
    for (unsigned i = 0; i < 5; ++i) {
        if ((top >> i) & 1u) c ^= g[i];
    }
    return c;
}

std::uint32_t hrp_polymod(std::string_view h) {
    std::uint32_t c = 1;
    for (char ch : h) c = polymod_step(c, static_cast<Byte>(static_cast<unsigned char>(ch) >> 5));
    c = polymod_step(c, 0);
    for (char ch : h) c = polymod_step(c, static_cast<Byte>(static_cast<unsigned char>(ch) & 31));
    return c;
}

[[noreturn]] void bad(std::string_view why) { throw Error("invalid native key string: " + std::string(why)); }

Bytes convert_bits(View data, unsigned from, unsigned to, bool pad) {
    if (data.size() > (std::numeric_limits<std::size_t>::max() - 2) / from) bad("input too large");
    Bytes out;
    out.reserve((data.size() * from + to - 1) / to + 1);
    unsigned acc = 0, bits = 0;
    const unsigned mask = (1u << to) - 1u;
    for (Byte x : data) {
        if ((x >> from) != 0) bad("data value out of range");
        acc = (acc << from) | x;
        bits += from;
        while (bits >= to) {
            bits -= to;
            out.push_back(static_cast<Byte>((acc >> bits) & mask));
        }
    }
    if (pad) {
        if (bits != 0) out.push_back(static_cast<Byte>((acc << (to - bits)) & mask));
    } else if (bits >= from || ((acc << (to - bits)) & mask) != 0) {
        bad("non-canonical padding");
    }
    return out;
}

std::string encode_bech32m(std::string_view hrp, View data, bool upper) {
    Bytes five = convert_bits(data, 8, 5, true);
    std::string out;
    out.reserve(hrp.size() + 1 + five.size() + 6);
    out.append(hrp);
    out.push_back('1');
    std::uint32_t chk = hrp_polymod(hrp);
    for (Byte v : five) {
        chk = polymod_step(chk, v);
        out.push_back(alphabet[v]);
    }
    for (int i = 0; i < 6; ++i) chk = polymod_step(chk, 0);
    chk ^= bech32m_const;
    for (int i = 5; i >= 0; --i) out.push_back(alphabet[(chk >> (5 * i)) & 31]);
    if (upper) {
        for (char& ch : out) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    }
    return out;
}

const HrpSpec& spec_for(NativeSuite suite, bool identity) {
    for (const auto& s : hrp_table) {
        if (s.suite == suite && s.identity == identity) return s;
    }
    throw Error("unsupported native suite for textual encoding");
}

} // namespace

DecodedText decode_native_string(std::string_view text) {
    if (text.empty() || text.size() > max_text_length) bad("length");
    std::string norm;
    norm.reserve(text.size());
    // Cleanses the folded copy (it encodes key material) on every exit path.
    struct WipeNorm {
        std::string& s;
        ~WipeNorm() {
            if (!s.empty()) OPENSSL_cleanse(s.data(), s.size());
        }
    } wipe{norm};
    bool has_lower = false, has_upper = false;
    for (char ch : text) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 33 || c > 126) bad("invalid character");
        if (c >= 'a' && c <= 'z') has_lower = true;
        if (c >= 'A' && c <= 'Z') has_upper = true;
        norm.push_back(static_cast<char>(std::tolower(c)));
    }
    if (has_lower && has_upper) bad("mixed case");
    const auto sep = norm.rfind('1');
    if (sep == std::string::npos || sep == 0 || norm.size() - sep < 7) bad("malformed string");
    const std::string_view hrp(norm.data(), sep);
    const HrpSpec* spec = nullptr;
    for (const auto& s : hrp_table) {
        if (s.hrp == hrp) {
            spec = &s;
            break;
        }
    }
    if (spec == nullptr) bad("unknown or non-native prefix");
    const std::string_view payload = std::string_view(norm).substr(sep + 1);
    std::uint32_t chk = hrp_polymod(hrp);
    std::vector<Byte> values;
    values.reserve(payload.size());
    for (char ch : payload) {
        const auto idx = alphabet.find(ch);
        if (idx == std::string_view::npos) bad("invalid symbol");
        const auto v = static_cast<Byte>(idx);
        chk = polymod_step(chk, v);
        values.push_back(v);
    }
    if (chk != bech32m_const) bad("bad Bech32m checksum or Bech32 (non-m) encoding");
    values.resize(values.size() - 6);
    Bytes decoded = convert_bits(View(values), 5, 8, false);
    if (decoded.size() != spec->data_len) bad("wrong payload length for prefix");
    return DecodedText{spec->suite, spec->identity, std::move(decoded)};
}

std::string encode_recipient(NativeSuite suite, View public_key) {
    const HrpSpec& spec = spec_for(suite, false);
    if (public_key.size() != spec.data_len) throw Error("invalid native public key length");
    return encode_bech32m(spec.hrp, public_key, false);
}

std::string encode_identity(NativeSuite suite, View seed) {
    const HrpSpec& spec = spec_for(suite, true);
    if (seed.size() != spec.data_len) throw Error("invalid native private seed length");
    return encode_bech32m(spec.hrp, seed, true);
}

std::string key_fingerprint(NativeSuite suite, View public_key) {
    const SuiteDesc* s = suite_by_enum(suite);
    if (s == nullptr || public_key.size() != s->public_key_size) throw Error("invalid native public key");
    Bytes input;
    input.reserve(label_key_fingerprint.size() + 1 + 2 + public_key.size());
    input.insert(input.end(), label_key_fingerprint.begin(), label_key_fingerprint.end());
    input.push_back(0x00);
    input.push_back(static_cast<Byte>(s->id >> 8));
    input.push_back(static_cast<Byte>(s->id & 0xff));
    input.insert(input.end(), public_key.begin(), public_key.end());
    Bytes digest = crypto::sha256(input);
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(32);
    for (std::size_t i = 0; i < 16; ++i) {
        out.push_back(hex[digest[i] >> 4]);
        out.push_back(hex[digest[i] & 0x0f]);
    }
    return out;
}

bool looks_like_native_identity(std::string_view text) noexcept {
    static constexpr std::string_view prefix = "bloomseal-sk";
    if (text.size() < prefix.size()) return false;
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        if (std::tolower(c) != static_cast<unsigned char>(prefix[i])) return false;
    }
    return true;
}

} // namespace bloom::seal::native
