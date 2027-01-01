// Detached signature textual encodings (bloom-seal/signature/v1):
// Bech32m (BIP-350 checksum 0x2bc830a3, BIP-173 8<->5 conversion) with distinct
// bloom-seal signature HRPs. Shares no HRP, checksum constant or prefix with the
// age module or the native format module.
#include "sig.hpp"
#include <cctype>
#include <limits>

namespace bloom::seal::sig {

namespace {

constexpr std::string_view alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
constexpr std::uint32_t bech32m_const = 0x2bc830a3;

struct HrpSpec {
    std::string_view hrp;
    SignatureAlgorithm alg;
    bool identity;
    std::size_t data_len;
};

const HrpSpec hrp_table[] = {
    {"bloomseal-sig-ed25519", SignatureAlgorithm::ed25519, false, 32},
    {"bloomseal-sig-mldsa65", SignatureAlgorithm::ml_dsa_65, false, 1952},
    {"bloomseal-sig-mldsa87", SignatureAlgorithm::ml_dsa_87, false, 2592},
    {"bloomseal-sig-ed25519-sk", SignatureAlgorithm::ed25519, true, 32},
    {"bloomseal-sig-mldsa65-sk", SignatureAlgorithm::ml_dsa_65, true, 32},
    {"bloomseal-sig-mldsa87-sk", SignatureAlgorithm::ml_dsa_87, true, 32},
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

[[noreturn]] void bad(std::string_view why) { throw Error("invalid signing key string: " + std::string(why)); }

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

const HrpSpec& spec_for(const AlgDesc& alg, bool identity) {
    for (const auto& s : hrp_table) {
        if (s.alg == alg.alg && s.identity == identity) return s;
    }
    throw Error("unsupported signature algorithm for textual encoding");
}

} // namespace

std::string encode_public_key(const AlgDesc& alg, View raw_public) {
    const HrpSpec& spec = spec_for(alg, false);
    if (raw_public.size() != spec.data_len) throw Error("invalid signing public key length");
    return encode_bech32m(spec.hrp, raw_public, false);
}

std::string encode_identity(const AlgDesc& alg, View seed) {
    const HrpSpec& spec = spec_for(alg, true);
    if (seed.size() != spec.data_len) throw Error("invalid signing identity length");
    return encode_bech32m(spec.hrp, seed, true);
}

DecodedKey decode_key(std::string_view text) {
    if (text.empty() || text.size() > max_key_text_length) bad("length");
    std::string norm;
    norm.reserve(text.size());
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
    if (spec == nullptr) bad("unknown or non-signature prefix");
    const std::string_view payload = std::string_view(norm).substr(sep + 1);
    std::uint32_t chk = hrp_polymod(hrp);
    std::vector<Byte> values;
    // The 5-bit form of a signing identity is secret material; wipe it on exit.
    struct WipeValues {
        std::vector<Byte>& v;
        ~WipeValues() {
            if (!v.empty()) OPENSSL_cleanse(v.data(), v.capacity());
        }
    } wipe_values{values};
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
    if (decoded.size() != spec->data_len) {
        if (!decoded.empty()) OPENSSL_cleanse(decoded.data(), decoded.size());
        bad("wrong payload length for prefix");
    }
    const AlgDesc* alg = alg_by_enum(spec->alg);
    if (!spec->identity) {
        // Reject non-canonical / off-curve / small-order Ed25519 public keys and
        // wrong-length keys for every algorithm (P9-02).
        try {
            validate_public_key(*alg, View(decoded));
        } catch (const Error& e) {
            if (!decoded.empty()) OPENSSL_cleanse(decoded.data(), decoded.size());
            throw Error(std::string("invalid signing key string: ") + e.what());
        }
    }
    return DecodedKey{alg, spec->identity, std::move(decoded)};
}

std::string key_id_hex(const AlgDesc& alg, View raw_public) {
    if (raw_public.size() != alg.public_key_size) throw Error("invalid signing public key");
    Bytes input;
    input.reserve(label_key_id.size() + 1 + 2 + raw_public.size());
    input.insert(input.end(), label_key_id.begin(), label_key_id.end());
    input.push_back(0x00);
    input.push_back(static_cast<Byte>(alg.id >> 8));
    input.push_back(static_cast<Byte>(alg.id & 0xff));
    input.insert(input.end(), raw_public.begin(), raw_public.end());
    Bytes digest = crypto::sha256(input);
    return hex_string(View(digest).first(key_id_size));
}

std::string hex_string(View bytes) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (Byte b : bytes) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0f]);
    }
    return out;
}

} // namespace bloom::seal::sig
