#pragma once
// Internal umbrella header for the bloom-seal detached signature module
// (bloom-seal/signature/v1; design: DESIGN.md outside the repo).
//
//   encoding.cpp  Bech32m textual signing public keys / identities and key ids
//   sign.cpp      OpenSSL EVP Ed25519 / ML-DSA primitives, key generation,
//                 detached sign/verify, canonical envelope, public API
//
// The module shares only low-level byte helpers with the age/native modules. It
// never uses age/native keys, labels, headers or MACs.
#include "../internal.hpp"
#include <bloom/seal/seal.hpp>
#include <cstdint>
#include <istream>
#include <ostream>
#include <span>
#include <string_view>
#include <vector>

namespace bloom::seal::sig {

using detail::Byte;
using detail::Bytes;
using detail::View;

// Normative wire labels (bloom-seal/signature/v1).
inline constexpr std::string_view envelope_magic = "bloom-seal-signature/v1\n";
inline constexpr std::size_t envelope_magic_size = 24;
inline constexpr std::string_view label_key_id = "bloom-seal/sig/v1/key-id";
inline constexpr std::string_view label_ed25519 = "bloom-seal/sig/v1/ed25519";
inline constexpr std::string_view label_ml_dsa_65 = "bloom-seal/sig/v1/ml-dsa-65";
inline constexpr std::string_view label_ml_dsa_87 = "bloom-seal/sig/v1/ml-dsa-87";

inline constexpr std::size_t key_id_size = 16;
inline constexpr std::size_t envelope_header_size = 84; // magic..sig_len
inline constexpr std::size_t max_signature_size = 4627; // ML-DSA-87
inline constexpr std::size_t max_envelope_size = envelope_header_size + max_signature_size;
inline constexpr std::size_t max_key_text_length = 8192;

struct AlgDesc {
    SignatureAlgorithm alg;
    std::uint16_t id;
    const char* name;
    const char* evp_name;
    std::size_t public_key_size;
    std::size_t seed_size;
    std::size_t signature_size;
    std::string_view label;
};

const AlgDesc* alg_by_id(std::uint16_t id) noexcept;
const AlgDesc* alg_by_enum(SignatureAlgorithm alg) noexcept;
const AlgDesc& require_alg(SignatureAlgorithm alg);

// Raw OpenSSL EVP primitives (exposed for KATs and fuzzing through the internal
// header only).
bool provider_supports(const AlgDesc& alg) noexcept;
// Validates a raw signing public key: exact length for every algorithm;
// Ed25519 additionally rejects non-canonical field encodings, off-curve points
// and small-order points ([8]P == identity; e.g. the identity key 01 00..00).
// Throws Error for an invalid key.
void validate_public_key(const AlgDesc& alg, View raw_public);
Bytes derive_public_raw(const AlgDesc& alg, View seed);
// One-shot signature over `message` with the 32-byte seed.
Bytes sign_raw(const AlgDesc& alg, View seed, View message);
// One-shot signature over `message` with a FIPS 204 expanded private key (ACVP
// sigGen known-answer vectors). Not used by the public API.
Bytes sign_raw_expanded(const AlgDesc& alg, View expanded_sk, View message);
// Returns true only for a valid signature; never throws for bad signatures.
bool verify_raw(const AlgDesc& alg, View public_key, View message, View signature) noexcept;

// Textual encodings (Bech32m).
std::string encode_public_key(const AlgDesc& alg, View raw_public);
std::string encode_identity(const AlgDesc& alg, View seed);
struct DecodedKey {
    const AlgDesc* alg = nullptr;
    bool identity = false;
    Bytes data;
};
// Throws Error for any malformed / non-canonical / wrong-HRP / wrong-length text.
DecodedKey decode_key(std::string_view text);
std::string key_id_hex(const AlgDesc& alg, View raw_public);

// Envelope helpers.
Bytes build_signed_message(const AlgDesc& alg, View key_id, std::uint64_t payload_len, View payload_sha256);
Bytes build_envelope(const AlgDesc& alg, View key_id, std::uint64_t payload_len, View payload_sha256, View signature);
struct ParsedEnvelope {
    const AlgDesc* alg = nullptr;
    Bytes key_id;
    std::uint64_t payload_len = 0;
    Bytes payload_sha256;
    Bytes signature;
};
// Strict parse of the exact envelope bytes (no trailing data, fixed lengths).
ParsedEnvelope parse_envelope(View bytes);

std::string hex_string(View bytes);

// Parses the text of one trust-store file: one textual signing public key per
// line; blank lines and lines whose first non-space character is '#' are
// ignored; every other line must be a valid public key (UTF-8 BOM and inline
// comments are not accepted). Duplicate keys are collapsed. Throws Error for an
// invalid line; returns canonical public-key strings (possibly empty when the
// text has no keys).
std::vector<std::string> parse_trust_store_text(std::string_view text);

} // namespace bloom::seal::sig
