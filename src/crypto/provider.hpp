#pragma once
#include "../secret.hpp"
// Deterministic randomness is strictly a test-only build feature. Production
// targets never define BLOOM_SEAL_TESTING; the extra private macro is defined
// only by the separate test library/targets so a stray global
// -DBLOOM_SEAL_TESTING in production flags fails compilation instead of
// silently enabling the test RNG seam. CMake and Makefile also reject it on
// production configurations.
#if defined(BLOOM_SEAL_TESTING) && !defined(BLOOM_SEAL_TEST_LIBRARY)
#error "BLOOM_SEAL_TESTING is restricted to internal test targets and cannot be enabled in production builds"
#endif
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace bloom::seal::crypto {
// Immutable cryptographic suite descriptors. Callers select a recipient or
// wire stanza type; they cannot mix primitives or override these parameters.

struct AeadSuite {
    std::string_view name;
    std::size_t key_size;
    std::size_t nonce_size;
    std::size_t tag_size;
};
inline constexpr AeadSuite chacha20_poly1305{"ChaCha20-Poly1305", 32, 12, 16};
static_assert(chacha20_poly1305.nonce_size == sizeof(detail::Nonce));

struct X25519Suite {
    std::string_view name;
    std::size_t key_size;
    std::size_t shared_size;
};
inline constexpr X25519Suite x25519_suite{"X25519", 32, 32};

// X-Wing (ML-KEM-768 + X25519) with the HPKE base-mode ciphersuite identifiers
// from RFC 9180 / draft-ietf-hpke-pq: KEM 0x647a, KDF 0x0001, AEAD 0x0003.
struct XWingSuite {
    std::string_view name;
    std::uint16_t kem_id;
    std::uint16_t kdf_id;
    std::uint16_t aead_id;
    std::array<detail::Byte, 10> hpke_suite_id; // "HPKE" || I2OSP(kem,2) || I2OSP(kdf,2) || I2OSP(aead,2)
    std::array<detail::Byte, 6> combiner_label;
    std::size_t seed_size;
    std::size_t expanded_seed_size;
    std::size_t mlkem_seed_size;
    std::size_t mlkem_public_size;
    std::size_t mlkem_ciphertext_size;
    std::size_t mlkem_encapsulation_randomness_size;
    std::size_t x25519_key_size;
    std::size_t shared_size;
    std::size_t public_key_size;
    std::size_t ciphertext_size;
};

inline constexpr std::array<detail::Byte, 10> make_hpke_suite_id(std::uint16_t kem, std::uint16_t kdf, std::uint16_t aead) {
    return {'H', 'P', 'K', 'E',
            static_cast<detail::Byte>(kem >> 8), static_cast<detail::Byte>(kem & 0xff),
            static_cast<detail::Byte>(kdf >> 8), static_cast<detail::Byte>(kdf & 0xff),
            static_cast<detail::Byte>(aead >> 8), static_cast<detail::Byte>(aead & 0xff)};
}

inline constexpr XWingSuite xwing_suite{
    .name = "MLKEM768-X25519 (X-Wing) / HPKE base mode HKDF-SHA256 ChaCha20-Poly1305",
    .kem_id = 0x647a,
    .kdf_id = 0x0001,
    .aead_id = 0x0003,
    .hpke_suite_id = make_hpke_suite_id(0x647a, 0x0001, 0x0003),
    .combiner_label = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c},
    .seed_size = 32,
    .expanded_seed_size = 96,
    .mlkem_seed_size = 64,
    .mlkem_public_size = 1184,
    .mlkem_ciphertext_size = 1088,
    .mlkem_encapsulation_randomness_size = 32,
    .x25519_key_size = 32,
    .shared_size = 32,
    .public_key_size = 1216,
    .ciphertext_size = 1120,
};
static_assert(xwing_suite.expanded_seed_size == xwing_suite.mlkem_seed_size + xwing_suite.x25519_key_size);
static_assert(xwing_suite.expanded_seed_size == xwing_suite.seed_size * 3);
static_assert(xwing_suite.public_key_size == xwing_suite.mlkem_public_size + xwing_suite.x25519_key_size);
static_assert(xwing_suite.ciphertext_size == xwing_suite.mlkem_ciphertext_size + xwing_suite.x25519_key_size);
static_assert(xwing_suite.shared_size == chacha20_poly1305.key_size);
static_assert(xwing_suite.aead_id == 0x0003);

// HPKE ciphersuite identifiers for tagged recipients (RFC 9180 / draft-ietf-hpke-pq-03).
// Each descriptor fixes KEM=0x0010 or 0x0050, KDF=0x0001 (HKDF-SHA256) and AEAD=0x0003.
struct HpkeSuite {
    std::string_view name;
    std::uint16_t kem_id;
    std::uint16_t kdf_id;
    std::uint16_t aead_id;
    std::array<detail::Byte, 10> suite_id;
};
inline constexpr HpkeSuite hpke_p256_suite{
    .name = "DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305",
    .kem_id = 0x0010,
    .kdf_id = 0x0001,
    .aead_id = 0x0003,
    .suite_id = make_hpke_suite_id(0x0010, 0x0001, 0x0003),
};
inline constexpr HpkeSuite hpke_mlkem768_p256_suite{
    .name = "MLKEM768-P256 / HKDF-SHA256 / ChaCha20-Poly1305",
    .kem_id = 0x0050,
    .kdf_id = 0x0001,
    .aead_id = 0x0003,
    .suite_id = make_hpke_suite_id(0x0050, 0x0001, 0x0003),
};
inline constexpr HpkeSuite hpke_xwing_suite{
    .name = "MLKEM768-X25519 / HKDF-SHA256 / ChaCha20-Poly1305",
    .kem_id = 0x647a,
    .kdf_id = 0x0001,
    .aead_id = 0x0003,
    .suite_id = make_hpke_suite_id(0x647a, 0x0001, 0x0003),
};
static_assert(hpke_p256_suite.kem_id == 0x0010 && hpke_mlkem768_p256_suite.kem_id == 0x0050);
static_assert(hpke_xwing_suite.suite_id == xwing_suite.hpke_suite_id);

// CSPRNG. random_secret uses RAND_priv_bytes; random_bytes uses RAND_bytes.
detail::Bytes random_bytes(std::size_t n);
detail::Secret random_secret(std::size_t n);

// SHA-256, SHA-512, SHA3-256 and SHAKE256 helpers (OpenSSL EVP digests).
detail::Bytes sha256(detail::View data);
detail::Bytes sha512(detail::View data);
detail::Bytes sha3_256(detail::View data);
detail::Secret shake256(detail::View data, std::size_t out_len);

// HMAC-SHA-256 (32-byte output) and HKDF-SHA-256 (RFC 5869, 1..8160 bytes).
detail::Bytes hmac(detail::View key, detail::View data);
detail::Secret hkdf(detail::View key, detail::View salt, std::string_view info, std::size_t out_len = 32);

// scrypt with fixed r=8, p=1 and work factor bounded by the caller's policy and
// the hard limit of 2^20; the caller supplies the domain-separated salt.
detail::Secret scrypt(std::string_view password, detail::View salt, unsigned log_n, unsigned max_log_n);

// ChaCha20-Poly1305 AEAD. seal never returns unauthenticated ciphertext; open
// returns nullopt only for authentication failure and throws for bad input.
detail::Bytes seal(detail::View key, const detail::Nonce& nonce, detail::View plain, detail::View aad = {});
std::optional<detail::Secret> open(detail::View key, const detail::Nonce& nonce, detail::View ct, detail::View aad = {});

// X25519 with all-zero (low-order) shared secrets rejected.
detail::Bytes x_public(detail::View key);
detail::Secret x_shared(detail::View key, detail::View peer);

// Ed25519 to Curve25519 conversions used by the age SSH recipient type.
// Public keys are validated (canonical y, on-curve, not the identity point).
detail::Bytes ed25519_public_to_x25519(detail::View ed25519_public);
detail::Secret ed25519_seed_to_x25519(detail::View seed);

// P-256 ECDH helpers for the tagged recipients (SEC1 compressed/uncompressed
// encodings, 32-byte big-endian scalars) and the HPKE KEMs built on them.
// Shared secrets returned by *_hpke_encap/_decap are KEM outputs ready for
// hpke_context(); p256_hpke_* implements DHKEM(P-256, HKDF-SHA256), and
// mlkem768_p256_* implements MLKEM768-P256 from draft-ietf-hpke-pq-03.
struct KemEncapsulation {
    KemEncapsulation() : shared(0) {}
    KemEncapsulation(detail::Bytes e, detail::Secret s) : enc(std::move(e)), shared(std::move(s)) {}
    detail::Bytes enc;
    detail::Secret shared;
};
detail::Bytes p256_public_key(detail::View scalar);
detail::Bytes p256_compress(detail::View uncompressed);
detail::Bytes p256_decompress(detail::View compressed);
KemEncapsulation p256_hpke_encap(detail::View recipient_uncompressed);
detail::Secret p256_hpke_decap(detail::View recipient_scalar, detail::View enc);
KemEncapsulation mlkem768_p256_hpke_encap(detail::View recipient);
detail::Secret mlkem768_p256_hpke_decap(detail::View seed, detail::View enc);
// MLKEM768-P256 private key pieces: 64-byte ML-KEM seed and 32-byte P-256
// scalar. Seed expansion follows the HPKE hybrid KEM DeriveKeyPair/NewPrivateKey
// convention (SHAKE256 stream, retrying invalid P-256 candidates).
struct HybridPrivateKey {
    detail::Secret mlkem_seed;
    detail::Secret p256_scalar;
};
HybridPrivateKey mlkem768_p256_expand_private_key(detail::View seed);
detail::Secret mlkem768_p256_decap_components(detail::View mlkem_seed, detail::View p256_scalar, detail::View enc);
detail::Bytes mlkem768_public(detail::View seed64);
bool mlkem768_public_valid(detail::View pk) noexcept;

// RSA-OAEP-SHA256 with the caller-supplied label, for the age ssh-rsa
// recipient type. Keys are raw big-endian components; public-only keys have
// empty private fields. rsa_oaep_sha256_open returns nullopt on failure.
struct RsaKey {
    RsaKey() : d(0), p(0), q(0), iqmp(0) {}
    detail::Bytes n;
    detail::Bytes e;
    detail::Secret d;
    detail::Secret p;
    detail::Secret q;
    detail::Secret iqmp;
    bool has_private() const noexcept { return !d.empty(); }
};
detail::Bytes rsa_oaep_sha256_seal(const RsaKey& key, detail::View label, detail::View plaintext);
std::optional<detail::Secret> rsa_oaep_sha256_open(const RsaKey& key, detail::View label, detail::View ciphertext);

// X-Wing and HPKE base-mode schedule used by the age hybrid recipient and the
// native format module.
detail::Secret shake(detail::View seed);
detail::Bytes pq_public(detail::View seed);
struct Encapsulation {
    detail::Bytes enc;
    detail::Secret shared;
};
Encapsulation pq_encap(detail::View recipient);
detail::Secret pq_decap(detail::View seed, detail::View enc);
struct HpkeContext {
    detail::Secret key;
    detail::Nonce nonce;
};
HpkeContext hpke_context(detail::View shared, std::string_view info);
HpkeContext hpke_context(const HpkeSuite& suite, detail::View shared, std::string_view info);

// RFC 9180 section 5.1 base-mode key schedule including the exporter secret.
// The single-shot templates use sequence number 0, so the AEAD nonce is
// base_nonce. hpke_labeled_expand is the RFC 9180 labeled HKDF-Expand (one
// HMAC block, 1..32 bytes) used for exports and known-answer checks.
struct HpkeBaseSchedule {
    detail::Secret key;
    detail::Nonce base_nonce;
    detail::Secret exporter_secret;
};
HpkeBaseSchedule hpke_base_schedule(const HpkeSuite& suite, detail::View shared_secret, detail::View info);
detail::Secret hpke_labeled_expand(const HpkeSuite& suite, detail::View prk, std::string_view label,
                                   detail::View info, std::size_t length);

// MLKEM768-P256 KEM as pinned for native format v1 (draft-irtf-cfrg-concrete-
// hybrid-kems-04 section 4.1 / draft-ietf-hpke-pq-05 section 4). These differ
// from the age tagged-recipient helper above only in enforcing the draft's
// exact private-key expansion: SHAKE256(seed, 192) -> 64-byte ML-KEM seed ||
// 128-byte P-256 scalar seed, with RandomScalar trying at most four 32-byte
// big-endian candidates and failing closed if all four are rejected.
HybridPrivateKey mlkem768_p256_expand_private_key_native(detail::View seed);
detail::Bytes mlkem768_p256_public_native(detail::View seed);
KemEncapsulation mlkem768_p256_encap_native(detail::View recipient);
detail::Secret mlkem768_p256_decap_native(detail::View seed, detail::View enc);
detail::Secret p256_random_scalar_from_seed(detail::View seed128);
detail::Secret p256_ecdh(detail::View scalar, detail::View peer_uncompressed);
bool p256_public_valid(detail::View uncompressed) noexcept;
}

#ifdef BLOOM_SEAL_TESTING
// Test-only deterministic RNG seam. Implemented in tests/test_rng.cpp, which is
// compiled only into the test library and test executables; production targets
// contain no test symbols or switches.
namespace bloom::seal::detail {
void set_test_rng(View bytes);
void clear_test_rng();
bool test_rng_active();
Bytes test_rng_take(std::size_t n);
}
#endif
