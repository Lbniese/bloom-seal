#include "provider.hpp"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <algorithm>
#include <climits>
#include <cstring>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace bloom::seal::detail {
void check(bool ok, std::string_view what) {
    if (!ok) {
        ERR_clear_error();
        throw Error(std::string(what));
    }
}
}

namespace bloom::seal::crypto {
using detail::Byte;
using detail::Bytes;
using detail::Nonce;
using detail::Ptr;
using detail::Secret;
using detail::View;

namespace {
using PKey = Ptr<EVP_PKEY, EVP_PKEY_free>;
using PkeyCtx = Ptr<EVP_PKEY_CTX, EVP_PKEY_CTX_free>;
using CipherCtx = Ptr<EVP_CIPHER_CTX, EVP_CIPHER_CTX_free>;
using MdCtx = Ptr<EVP_MD_CTX, EVP_MD_CTX_free>;

// Algorithm names matching the immutable descriptors above. They are fixed
// constants; no caller can substitute another algorithm.
constexpr const char* x25519_algorithm = "X25519";
constexpr const char* mlkem_algorithm = "ML-KEM-768";

PKey raw_key(const char* type, View v, bool private_key) {
    EVP_PKEY* raw = private_key
        ? EVP_PKEY_new_raw_private_key_ex(nullptr, type, nullptr, v.data(), v.size())
        : EVP_PKEY_new_raw_public_key_ex(nullptr, type, nullptr, v.data(), v.size());
    PKey key(raw, EVP_PKEY_free);
    detail::check(key != nullptr, "invalid cryptographic key");
    return key;
}

PKey ml_seed(View seed) {
    detail::check(seed.size() == xwing_suite.mlkem_seed_size, "invalid ML-KEM seed");
    PkeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, mlkem_algorithm, nullptr), EVP_PKEY_CTX_free);
    detail::check(ctx != nullptr && EVP_PKEY_keygen_init(ctx.get()) == 1, "ML-KEM keygen setup failed");
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, const_cast<Byte*>(seed.data()), seed.size()),
        OSSL_PARAM_construct_end()
    };
    detail::check(EVP_PKEY_CTX_set_params(ctx.get(), params) == 1, "ML-KEM seed rejected");
    EVP_PKEY* raw = nullptr;
    const int generated = EVP_PKEY_generate(ctx.get(), &raw);
    PKey key(raw, EVP_PKEY_free);
    detail::check(generated == 1 && key != nullptr, "ML-KEM keygen failed");
    return key;
}

Bytes public_bytes(EVP_PKEY* key, std::size_t n) {
    Bytes r(n);
    std::size_t len = n;
    detail::check(EVP_PKEY_get_raw_public_key(key, r.data(), &len) == 1 && len == n, "public key export failed");
    return r;
}

Secret combine(View a, View b, View ct, View pk) {
    // X-Wing combiner; do not substitute the TLS hybrid construction.
    detail::check(a.size() == xwing_suite.shared_size && b.size() == xwing_suite.shared_size &&
                  ct.size() == xwing_suite.x25519_key_size && pk.size() == xwing_suite.x25519_key_size,
                  "invalid X-Wing combiner input");
    Secret input(detail::concat({a, b, ct, pk, View(xwing_suite.combiner_label)}));
    Secret out(xwing_suite.shared_size);
    unsigned n = 0;
    detail::check(EVP_Digest(input.data(), input.size(), out.data(), &n, EVP_sha3_256(), nullptr) == 1 &&
                  n == out.size(), "SHA3 failed");
    return out;
}
}

Bytes random_bytes(std::size_t n) {
    detail::check(n <= static_cast<std::size_t>(INT_MAX), "RNG length exceeds limit");
#ifdef BLOOM_SEAL_TESTING
    if (detail::test_rng_active()) return detail::test_rng_take(n);
#endif
    Bytes b(n);
    if (n != 0) detail::check(RAND_bytes(b.data(), static_cast<int>(n)) == 1, "secure RNG failed");
    return b;
}

Secret random_secret(std::size_t n) {
    detail::check(n <= static_cast<std::size_t>(INT_MAX), "RNG length exceeds limit");
#ifdef BLOOM_SEAL_TESTING
    if (detail::test_rng_active()) return Secret(detail::test_rng_take(n));
#endif
    Secret b(n);
    if (n != 0) detail::check(RAND_priv_bytes(b.data(), static_cast<int>(n)) == 1, "secure RNG failed");
    return b;
}

Bytes sha256(View data) {
    Bytes out(32);
    unsigned n = 0;
    static constexpr Byte zero = 0;
    const Byte* ptr = data.empty() ? &zero : data.data();
    detail::check(EVP_Digest(ptr, data.size(), out.data(), &n, EVP_sha256(), nullptr) == 1 && n == out.size(), "SHA-256 failed");
    return out;
}

Bytes sha512(View data) {
    Bytes out(64);
    unsigned n = 0;
    static constexpr Byte zero = 0;
    const Byte* ptr = data.empty() ? &zero : data.data();
    detail::check(EVP_Digest(ptr, data.size(), out.data(), &n, EVP_sha512(), nullptr) == 1 && n == out.size(), "SHA-512 failed");
    return out;
}

Bytes sha3_256(View data) {
    Bytes out(32);
    unsigned n = 0;
    static constexpr Byte zero = 0;
    const Byte* ptr = data.empty() ? &zero : data.data();
    detail::check(EVP_Digest(ptr, data.size(), out.data(), &n, EVP_sha3_256(), nullptr) == 1 && n == out.size(), "SHA3-256 failed");
    return out;
}

Secret shake256(View data, std::size_t out_len) {
    detail::check(out_len > 0 && out_len <= (std::size_t{1} << 20), "invalid SHAKE256 output length");
    MdCtx c(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    static constexpr Byte zero = 0;
    const Byte* ptr = data.empty() ? &zero : data.data();
    detail::check(c != nullptr && EVP_DigestInit_ex(c.get(), EVP_shake256(), nullptr) == 1 &&
                  EVP_DigestUpdate(c.get(), ptr, data.size()) == 1, "SHAKE256 setup failed");
    Secret out(out_len);
    detail::check(EVP_DigestFinalXOF(c.get(), out.data(), out_len) == 1, "SHAKE256 failed");
    return out;
}

Bytes hmac(View key, View data) {
    Bytes r(32);
    std::size_t n = 0;
    static constexpr Byte zero = 0;
    const Byte* key_ptr = key.empty() ? &zero : key.data();
    const Byte* data_ptr = data.empty() ? &zero : data.data();
    const bool ok = EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr,
                              key_ptr, key.size(), data_ptr, data.size(),
                              r.data(), r.size(), &n) != nullptr && n == r.size();
    if (!ok) OPENSSL_cleanse(r.data(), r.size());
    detail::check(ok, "HMAC failed");
    return r;
}

Secret hkdf(View key, View salt, std::string_view info, std::size_t out_len) {
    detail::check(out_len >= 1 && out_len <= 255 * 32, "invalid HKDF output length");
    detail::check(key.size() <= static_cast<std::size_t>(INT_MAX) &&
                  salt.size() <= static_cast<std::size_t>(INT_MAX) &&
                  info.size() <= static_cast<std::size_t>(INT_MAX), "HKDF input too large");
    PkeyCtx ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    detail::check(ctx != nullptr && EVP_PKEY_derive_init(ctx.get()) == 1, "HKDF setup failed");
    detail::check(EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) == 1, "HKDF setup failed");
    static constexpr Byte zero = 0;
    const Byte* salt_ptr = salt.empty() ? &zero : salt.data();
    const Byte* key_ptr = key.empty() ? &zero : key.data();
    detail::check(EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), salt_ptr, static_cast<int>(salt.size())) == 1, "HKDF salt failed");
    detail::check(EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), key_ptr, static_cast<int>(key.size())) == 1, "HKDF key failed");
    if (!info.empty()) {
        detail::check(EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), reinterpret_cast<const Byte*>(info.data()),
                                                  static_cast<int>(info.size())) == 1, "HKDF info failed");
    }
    Secret out(out_len);
    std::size_t n = out_len;
    detail::check(EVP_PKEY_derive(ctx.get(), out.data(), &n) == 1 && n == out_len, "HKDF derive failed");
    return out;
}

Secret scrypt(std::string_view password, View salt, unsigned log_n, unsigned max_log_n) {
    detail::check(log_n >= 1 && log_n <= max_log_n && log_n <= 20, "scrypt work factor exceeds policy");
    const std::uint64_t n = std::uint64_t{1} << log_n;
    Secret out(32);
    const std::uint64_t maxmem = n * 1024 + 4 * 1024 * 1024;
    static constexpr Byte zero = 0;
    const char* pw = password.empty() ? reinterpret_cast<const char*>(&zero) : password.data();
    const Byte* salt_ptr = salt.empty() ? &zero : salt.data();
    detail::check(EVP_PBE_scrypt(pw, password.size(), salt_ptr, salt.size(), n, 8, 1, maxmem,
                                 out.data(), out.size()) == 1, "scrypt failed");
    return out;
}

Bytes seal(View key, const Nonce& nonce, View plain, View aad) {
    detail::check(key.size() == chacha20_poly1305.key_size &&
                  plain.size() <= static_cast<std::size_t>(INT_MAX) - chacha20_poly1305.tag_size &&
                  aad.size() <= static_cast<std::size_t>(INT_MAX), "invalid AEAD input");
    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    detail::check(ctx != nullptr, "cipher allocation failed");
    detail::check(EVP_EncryptInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr, key.data(), nonce.data()) == 1, "AEAD init failed");
    int aad_len = 0, n = 0, k = 0;
    if (!aad.empty()) {
        detail::check(EVP_EncryptUpdate(ctx.get(), nullptr, &aad_len, aad.data(), static_cast<int>(aad.size())) == 1, "AEAD aad failed");
    }
    Bytes out(plain.size() + chacha20_poly1305.tag_size);
    if (!plain.empty()) {
        detail::check(EVP_EncryptUpdate(ctx.get(), out.data(), &n, plain.data(), static_cast<int>(plain.size())) == 1, "AEAD encrypt failed");
    }
    // Final writes at the end of the ciphertext actually produced. For empty
    // plaintext n stays 0 even when associated data was supplied (OpenSSL may
    // report the AAD length through the AAD update's output-length variable).
    detail::check(EVP_EncryptFinal_ex(ctx.get(), out.data() + static_cast<std::size_t>(n), &k) == 1 &&
                  static_cast<std::size_t>(n) + static_cast<std::size_t>(k) == plain.size(), "AEAD final failed");
    detail::check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG,
                                      static_cast<int>(chacha20_poly1305.tag_size),
                                      out.data() + plain.size()) == 1, "AEAD tag failed");
    return out;
}

std::optional<Secret> open(View key, const Nonce& nonce, View ct, View aad) {
    detail::check(key.size() == chacha20_poly1305.key_size &&
                  ct.size() >= chacha20_poly1305.tag_size &&
                  ct.size() <= static_cast<std::size_t>(INT_MAX) &&
                  aad.size() <= static_cast<std::size_t>(INT_MAX), "invalid AEAD input");
    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    detail::check(ctx != nullptr, "cipher allocation failed");
    detail::check(EVP_DecryptInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr, key.data(), nonce.data()) == 1, "AEAD init failed");
    int aad_len = 0, n = 0, k = 0;
    if (!aad.empty()) {
        detail::check(EVP_DecryptUpdate(ctx.get(), nullptr, &aad_len, aad.data(), static_cast<int>(aad.size())) == 1, "AEAD aad failed");
    }
    const std::size_t size = ct.size() - chacha20_poly1305.tag_size;
    // One extra tag-sized block of scratch space: OpenSSL may buffer one block
    // until the tag check in EVP_DecryptFinal_ex.
    Secret out(size + chacha20_poly1305.tag_size);
    if (size != 0) {
        detail::check(EVP_DecryptUpdate(ctx.get(), out.data(), &n, ct.data(), static_cast<int>(size)) == 1, "AEAD decrypt failed");
    }
    detail::check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG,
                                      static_cast<int>(chacha20_poly1305.tag_size),
                                      const_cast<Byte*>(ct.data() + size)) == 1, "AEAD tag setup failed");
    // n is 0 for empty plaintext regardless of AAD length; write at the end of
    // the decrypted plaintext. The tag-sized scratch tail is cleansed by
    // Secret::resize() below.
    if (EVP_DecryptFinal_ex(ctx.get(), out.data() + static_cast<std::size_t>(n), &k) != 1) {
        ERR_clear_error();
        return std::nullopt; // out is a Secret and is cleansed on return
    }
    detail::check(static_cast<std::size_t>(n) + static_cast<std::size_t>(k) == size, "AEAD length error");
    out.resize(size);
    return std::make_optional<Secret>(std::move(out));
}

Bytes x_public(View key) {
    detail::check(key.size() == x25519_suite.key_size, "invalid X25519 key");
    return public_bytes(raw_key(x25519_algorithm, key, true).get(), x25519_suite.key_size);
}

Secret x_shared(View key, View peer) {
    detail::check(key.size() == x25519_suite.key_size && peer.size() == x25519_suite.key_size, "invalid X25519 key");
    auto sk = raw_key(x25519_algorithm, key, true);
    auto pk = raw_key(x25519_algorithm, peer, false);
    PkeyCtx ctx(EVP_PKEY_CTX_new(sk.get(), nullptr), EVP_PKEY_CTX_free);
    detail::check(ctx != nullptr && EVP_PKEY_derive_init(ctx.get()) == 1 &&
                  EVP_PKEY_derive_set_peer(ctx.get(), pk.get()) == 1, "X25519 setup failed");
    Secret r(x25519_suite.shared_size);
    std::size_t n = r.size();
    detail::check(EVP_PKEY_derive(ctx.get(), r.data(), &n) == 1 && n == r.size(), "X25519 low-order or invalid peer");
    detail::check(std::any_of(r.data(), r.data() + r.size(), [](Byte b) { return b != 0; }), "X25519 zero shared secret");
    return r;
}

Secret shake(View seed) {
    return shake256(seed, xwing_suite.expanded_seed_size);
}

Bytes pq_public(View seed) {
    detail::check(seed.size() == xwing_suite.seed_size, "invalid hybrid seed");
    Secret expanded = shake(seed);
    View e = expanded;
    auto ml = ml_seed(e.first(xwing_suite.mlkem_seed_size));
    return detail::concat({public_bytes(ml.get(), xwing_suite.mlkem_public_size),
                           x_public(e.subspan(xwing_suite.mlkem_seed_size, xwing_suite.x25519_key_size))});
}

Encapsulation pq_encap(View recipient) {
    detail::check(recipient.size() == xwing_suite.public_key_size, "invalid hybrid public key");
    // OpenSSL rejects non-canonical ML-KEM-768 public keys (coefficients >= q).
    auto ml = raw_key(mlkem_algorithm, recipient.first(xwing_suite.mlkem_public_size), false);
    PkeyCtx ctx(EVP_PKEY_CTX_new(ml.get(), nullptr), EVP_PKEY_CTX_free);
    Secret esk(xwing_suite.x25519_key_size);
    Secret ikme(0); // supplied only by the test-only deterministic RNG seam
#ifdef BLOOM_SEAL_TESTING
    if (detail::test_rng_active()) {
        const std::size_t randomness = xwing_suite.mlkem_encapsulation_randomness_size;
        Secret r = random_secret(randomness + xwing_suite.x25519_key_size); // FIPS 203 m || X25519 ephemeral secret
        ikme = Secret(Bytes(View(r).begin(), View(r).begin() + static_cast<std::ptrdiff_t>(randomness)));
        std::copy(View(r).begin() + static_cast<std::ptrdiff_t>(randomness), View(r).end(), esk.data());
    } else
#endif
    {
        esk = random_secret(xwing_suite.x25519_key_size);
    }
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, ikme.data(), ikme.size()),
        OSSL_PARAM_construct_end()
    };
    detail::check(ctx != nullptr && EVP_PKEY_encapsulate_init(ctx.get(), ikme.empty() ? nullptr : params) == 1, "ML-KEM setup failed");
    Bytes ct(xwing_suite.mlkem_ciphertext_size);
    Secret ss(xwing_suite.shared_size);
    std::size_t nc = ct.size(), ns = ss.size();
    detail::check(EVP_PKEY_encapsulate(ctx.get(), ct.data(), &nc, ss.data(), &ns) == 1 &&
                  nc == ct.size() && ns == ss.size(), "ML-KEM encapsulation failed");
    Bytes ex = x_public(esk);
    View xp = recipient.subspan(xwing_suite.mlkem_public_size, xwing_suite.x25519_key_size);
    Secret xs = x_shared(esk, xp);
    return {detail::concat({ct, ex}), combine(ss, xs, ex, xp)};
}

Secret pq_decap(View seed, View enc) {
    detail::check(seed.size() == xwing_suite.seed_size && enc.size() == xwing_suite.ciphertext_size, "invalid hybrid encapsulation");
    Secret expanded = shake(seed);
    View e = expanded;
    auto ml = ml_seed(e.first(xwing_suite.mlkem_seed_size));
    PkeyCtx ctx(EVP_PKEY_CTX_new(ml.get(), nullptr), EVP_PKEY_CTX_free);
    detail::check(ctx != nullptr && EVP_PKEY_decapsulate_init(ctx.get(), nullptr) == 1, "ML-KEM setup failed");
    Secret ss(xwing_suite.shared_size);
    std::size_t n = ss.size();
    // Malformed ML-KEM ciphertexts are handled by FIPS 203 implicit rejection:
    // OpenSSL returns a pseudorandom secret rather than failing, so the AEAD
    // unwrap fails later. Never fall back to another key.
    detail::check(EVP_PKEY_decapsulate(ctx.get(), ss.data(), &n, enc.data(), xwing_suite.mlkem_ciphertext_size) == 1 &&
                  n == ss.size(), "ML-KEM decapsulation failed");
    View sk = e.subspan(xwing_suite.mlkem_seed_size, xwing_suite.x25519_key_size);
    View ct = enc.subspan(xwing_suite.mlkem_ciphertext_size, xwing_suite.x25519_key_size);
    Bytes pk = x_public(sk);
    Secret xs = x_shared(sk, ct);
    return combine(ss, xs, ct, pk);
}

namespace {
using Bignum = Ptr<BIGNUM, BN_clear_free>;
using EcGroup = Ptr<EC_GROUP, EC_GROUP_free>;
using EcPoint = Ptr<EC_POINT, EC_POINT_free>;
using BnCtx = Ptr<BN_CTX, BN_CTX_free>;
using ParamBld = Ptr<OSSL_PARAM_BLD, OSSL_PARAM_BLD_free>;
using Param = Ptr<OSSL_PARAM, OSSL_PARAM_free>;
using PkeyCtx = Ptr<EVP_PKEY_CTX, EVP_PKEY_CTX_free>;

Bignum bn_from_be(View v) {
    detail::check(!v.empty() && v.size() <= 4096, "invalid integer");
    BIGNUM* b = BN_bin2bn(v.data(), static_cast<int>(v.size()), nullptr);
    detail::check(b != nullptr, "integer conversion failed");
    return Bignum(b, BN_clear_free);
}

Bytes bn_to_be(const BIGNUM* b, std::size_t len) {
    Bytes out(len);
    detail::check(BN_bn2binpad(b, out.data(), static_cast<int>(len)) == static_cast<int>(len), "integer encoding failed");
    return out;
}

EcGroup p256_group() {
    EcGroup g(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1), EC_GROUP_free);
    detail::check(g != nullptr, "P-256 setup failed");
    return g;
}

Bignum p256_scalar(const EC_GROUP* g, View scalar) {
    detail::check(scalar.size() == 32, "invalid P-256 scalar");
    Bignum d = bn_from_be(scalar);
    detail::check(!BN_is_zero(d.get()) && BN_cmp(d.get(), EC_GROUP_get0_order(g)) < 0, "invalid P-256 scalar");
    return d;
}

EcPoint p256_point_from_uncompressed(const EC_GROUP* g, View pt) {
    detail::check(pt.size() == 65 && pt[0] == 0x04, "invalid P-256 public key");
    EcPoint p(EC_POINT_new(g), EC_POINT_free);
    detail::check(p != nullptr && EC_POINT_oct2point(g, p.get(), pt.data(), pt.size(), nullptr) == 1 &&
                  !EC_POINT_is_at_infinity(g, p.get()), "invalid P-256 public key");
    return p;
}

Secret p256_random_scalar() {
    EcGroup g = p256_group();
    for (int attempt = 0; attempt < 256; ++attempt) {
        Secret candidate = random_secret(32);
        Bignum d = bn_from_be(candidate);
        if (!BN_is_zero(d.get()) && BN_cmp(d.get(), EC_GROUP_get0_order(g.get())) < 0) return candidate;
    }
    detail::check(false, "P-256 ephemeral key generation failed");
    return Secret(0);
}

Secret p256_ecdh(const EC_GROUP* g, View scalar, View peer_uncompressed) {
    Bignum d = p256_scalar(g, scalar);
    EcPoint peer = p256_point_from_uncompressed(g, peer_uncompressed);
    EcPoint r(EC_POINT_new(g), EC_POINT_free);
    BnCtx ctx(BN_CTX_new(), BN_CTX_free);
    Bignum x(BN_new(), BN_clear_free);
    detail::check(r != nullptr && ctx != nullptr && x != nullptr, "P-256 allocation failed");
    detail::check(EC_POINT_mul(g, r.get(), nullptr, peer.get(), d.get(), ctx.get()) == 1 &&
                  !EC_POINT_is_at_infinity(g, r.get()) &&
                  EC_POINT_get_affine_coordinates(g, r.get(), x.get(), nullptr, ctx.get()) == 1,
                  "P-256 ECDH failed");
    return Secret(bn_to_be(x.get(), 32));
}

Secret dhkem_p256_shared(View dh, View enc, View pkR) {
    static constexpr std::array<Byte, 5> suite_id{'K', 'E', 'M', 0x00, 0x10};
    Secret eae_input(detail::concat({detail::bytes("HPKE-v1"), View(suite_id), detail::bytes("eae_prk"), dh}));
    Secret prk(hmac(View{}, eae_input));
    Secret context(detail::concat({enc, pkR}));
    static constexpr std::array<Byte, 2> length{0, 32};
    static constexpr Byte one = 1;
    Secret expand_input(detail::concat({View(length), detail::bytes("HPKE-v1"), View(suite_id),
                                        detail::bytes("shared_secret"), context, View(&one, 1)}));
    return Secret(hmac(prk, expand_input));
}

struct RawMlkemEncap {
    Bytes ct;
    Secret shared;
};

RawMlkemEncap mlkem768_encap_with_ikme(View pk, View ikme) {
    detail::check(pk.size() == xwing_suite.mlkem_public_size, "invalid ML-KEM public key");
    detail::check(ikme.empty() || ikme.size() == xwing_suite.mlkem_encapsulation_randomness_size, "invalid ML-KEM encapsulation randomness");
    auto ml = raw_key(mlkem_algorithm, pk, false);
    PkeyCtx ctx(EVP_PKEY_CTX_new(ml.get(), nullptr), EVP_PKEY_CTX_free);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, const_cast<Byte*>(ikme.data()), ikme.size()),
        OSSL_PARAM_construct_end()
    };
    detail::check(ctx != nullptr && EVP_PKEY_encapsulate_init(ctx.get(), ikme.empty() ? nullptr : params) == 1, "ML-KEM setup failed");
    Bytes ct(xwing_suite.mlkem_ciphertext_size);
    Secret ss(32);
    std::size_t nc = ct.size(), ns = ss.size();
    detail::check(EVP_PKEY_encapsulate(ctx.get(), ct.data(), &nc, ss.data(), &ns) == 1 &&
                  nc == ct.size() && ns == ss.size(), "ML-KEM encapsulation failed");
    return {std::move(ct), std::move(ss)};
}

RawMlkemEncap mlkem768_encap(View pk) {
    Secret ikme(0); // supplied only by the test-only deterministic RNG seam
#ifdef BLOOM_SEAL_TESTING
    if (detail::test_rng_active()) ikme = random_secret(xwing_suite.mlkem_encapsulation_randomness_size);
#endif
    return mlkem768_encap_with_ikme(pk, ikme);
}

Secret mlkem768_decap_seed(View seed64, View ct) {
    detail::check(seed64.size() == xwing_suite.mlkem_seed_size && ct.size() == xwing_suite.mlkem_ciphertext_size,
                  "invalid ML-KEM seed or ciphertext");
    auto ml = ml_seed(seed64);
    PkeyCtx ctx(EVP_PKEY_CTX_new(ml.get(), nullptr), EVP_PKEY_CTX_free);
    detail::check(ctx != nullptr && EVP_PKEY_decapsulate_init(ctx.get(), nullptr) == 1, "ML-KEM setup failed");
    Secret ss(32);
    std::size_t n = ss.size();
    // Malformed ciphertexts are handled by FIPS 203 implicit rejection.
    detail::check(EVP_PKEY_decapsulate(ctx.get(), ss.data(), &n, ct.data(), ct.size()) == 1 && n == ss.size(),
                  "ML-KEM decapsulation failed");
    return ss;
}

Secret mlkem768_p256_combine(View ssPQ, View ssT, View ctT, View ekT) {
    Secret input(detail::concat({ssPQ, ssT, ctT, ekT, detail::bytes("MLKEM768-P256")}));
    Secret out(32);
    unsigned n = 0;
    detail::check(EVP_Digest(input.data(), input.size(), out.data(), &n, EVP_sha3_256(), nullptr) == 1 && n == out.size(),
                  "SHA3 failed");
    return out;
}

PKey rsa_key(const RsaKey& key) {
    detail::check(!key.n.empty() && key.n.size() <= 2048 && !key.e.empty() && key.e.size() <= 16, "invalid RSA key");
    ParamBld bld(OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
    detail::check(bld != nullptr, "RSA parameter allocation failed");
    std::vector<Bignum> keep; // OSSL_PARAM_BLD stores BIGNUM pointers until to_param
    auto push_bn = [&](const char* name, View v) {
        Bignum b = bn_from_be(v);
        detail::check(OSSL_PARAM_BLD_push_BN(bld.get(), name, b.get()) != 0, "RSA parameter setup failed");
        keep.push_back(std::move(b));
    };
    auto push_bn_owned = [&](const char* name, Bignum b) {
        detail::check(OSSL_PARAM_BLD_push_BN(bld.get(), name, b.get()) != 0, "RSA parameter setup failed");
        keep.push_back(std::move(b));
    };
    push_bn(OSSL_PKEY_PARAM_RSA_N, key.n);
    push_bn(OSSL_PKEY_PARAM_RSA_E, key.e);
    const bool priv = key.has_private();
    if (priv) {
        detail::check(!key.p.empty() && !key.q.empty() && !key.iqmp.empty(), "invalid RSA private key");
        push_bn(OSSL_PKEY_PARAM_RSA_D, key.d);
        push_bn(OSSL_PKEY_PARAM_RSA_FACTOR1, key.p);
        push_bn(OSSL_PKEY_PARAM_RSA_FACTOR2, key.q);
        push_bn(OSSL_PKEY_PARAM_RSA_COEFFICIENT1, key.iqmp);
        BnCtx ctx(BN_CTX_new(), BN_CTX_free);
        Bignum d = bn_from_be(key.d), p = bn_from_be(key.p), q = bn_from_be(key.q);
        Bignum pm1(BN_dup(p.get()), BN_clear_free), qm1(BN_dup(q.get()), BN_clear_free);
        Bignum dmp1(BN_new(), BN_clear_free), dmq1(BN_new(), BN_clear_free);
        detail::check(ctx != nullptr && pm1 != nullptr && qm1 != nullptr && dmp1 != nullptr && dmq1 != nullptr &&
                      BN_sub_word(pm1.get(), 1) == 1 && BN_sub_word(qm1.get(), 1) == 1 &&
                      BN_mod(dmp1.get(), d.get(), pm1.get(), ctx.get()) == 1 &&
                      BN_mod(dmq1.get(), d.get(), qm1.get(), ctx.get()) == 1, "RSA CRT parameter setup failed");
        push_bn_owned(OSSL_PKEY_PARAM_RSA_EXPONENT1, std::move(dmp1));
        push_bn_owned(OSSL_PKEY_PARAM_RSA_EXPONENT2, std::move(dmq1));
    }
    Param params(OSSL_PARAM_BLD_to_param(bld.get()), OSSL_PARAM_free);
    detail::check(params != nullptr, "RSA parameter build failed");
    PkeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), EVP_PKEY_CTX_free);
    detail::check(ctx != nullptr && EVP_PKEY_fromdata_init(ctx.get()) == 1, "RSA key setup failed");
    EVP_PKEY* raw = nullptr;
    detail::check(EVP_PKEY_fromdata(ctx.get(), &raw, priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params.get()) == 1 &&
                  raw != nullptr, "invalid RSA key");
    PKey pkey(raw, EVP_PKEY_free);
    // Validate the imported parameters (modulus/exponent sanity and, for
    // private keys, CRT consistency p*q == n and d*e == 1 mod lcm(p-1,q-1))
    // through OpenSSL's RSA validation checks before any operation uses them.
    PkeyCtx check_ctx(EVP_PKEY_CTX_new(pkey.get(), nullptr), EVP_PKEY_CTX_free);
    detail::check(check_ctx != nullptr && EVP_PKEY_public_check(check_ctx.get()) == 1,
                  "RSA public key validation failed");
    if (priv) {
        detail::check(EVP_PKEY_private_check(check_ctx.get()) == 1 && EVP_PKEY_pairwise_check(check_ctx.get()) == 1,
                      "RSA private key validation failed");
    }
    return pkey;
}

} // namespace

Bytes ed25519_public_to_x25519(View pk) {
    detail::check(pk.size() == 32, "invalid Ed25519 public key");
    BnCtx ctx(BN_CTX_new(), BN_CTX_free);
    detail::check(ctx != nullptr, "BIGNUM context allocation failed");
    Bignum p(BN_new(), BN_clear_free), y(BN_new(), BN_clear_free);
    detail::check(p != nullptr && y != nullptr, "BIGNUM allocation failed");
    detail::check(BN_one(p.get()) == 1 && BN_lshift(p.get(), p.get(), 255) == 1 && BN_sub_word(p.get(), 19) == 1,
                  "field setup failed");
    Bytes le(pk.begin(), pk.end());
    le[31] &= 0x7f;
    std::reverse(le.begin(), le.end());
    detail::check(BN_bin2bn(le.data(), static_cast<int>(le.size()), y.get()) != nullptr &&
                  BN_cmp(y.get(), p.get()) < 0 && !BN_is_one(y.get()), "invalid Ed25519 public key");
    // Curve equation: -x^2 + y^2 = 1 + d*x^2*y^2 with d = -121665/121666 mod p.
    Bignum y2(BN_new(), BN_clear_free), d(BN_new(), BN_clear_free), num(BN_new(), BN_clear_free),
           den(BN_new(), BN_clear_free), x2(BN_new(), BN_clear_free), tmp(BN_new(), BN_clear_free);
    Bignum one(BN_new(), BN_clear_free), exp(BN_new(), BN_clear_free), pow(BN_new(), BN_clear_free);
    Bignum u(BN_new(), BN_clear_free), om(BN_new(), BN_clear_free), op(BN_new(), BN_clear_free);
    detail::check(y2 && d && num && den && x2 && tmp && one && exp && pow && u && om && op, "BIGNUM allocation failed");
    detail::check(BN_one(one.get()) == 1 && BN_mod_sqr(y2.get(), y.get(), p.get(), ctx.get()) == 1, "Ed25519 validation failed");
    detail::check(BN_set_word(tmp.get(), 121666) == 1 &&
                  BN_mod_inverse(tmp.get(), tmp.get(), p.get(), ctx.get()) != nullptr &&
                  BN_set_word(d.get(), 121665) == 1 &&
                  BN_mod_mul(d.get(), d.get(), tmp.get(), p.get(), ctx.get()) == 1 &&
                  BN_sub(d.get(), p.get(), d.get()) == 1, "Ed25519 validation failed");
    detail::check(BN_mod_sub(num.get(), y2.get(), one.get(), p.get(), ctx.get()) == 1 &&
                  BN_mod_mul(den.get(), d.get(), y2.get(), p.get(), ctx.get()) == 1 &&
                  BN_mod_add(den.get(), den.get(), one.get(), p.get(), ctx.get()) == 1 &&
                  !BN_is_zero(den.get()), "invalid Ed25519 public key");
    Bignum inv(BN_mod_inverse(nullptr, den.get(), p.get(), ctx.get()), BN_clear_free);
    detail::check(inv != nullptr && BN_mod_mul(x2.get(), num.get(), inv.get(), p.get(), ctx.get()) == 1,
                  "Ed25519 validation failed");
    if (!BN_is_zero(x2.get())) {
        detail::check(BN_copy(exp.get(), p.get()) != nullptr && BN_sub_word(exp.get(), 1) == 1 &&
                      BN_rshift1(exp.get(), exp.get()) == 1 &&
                      BN_mod_exp(pow.get(), x2.get(), exp.get(), p.get(), ctx.get()) == 1 &&
                      BN_is_one(pow.get()) == 1, "invalid Ed25519 public key (not on curve)");
    }
    // Montgomery u = (1 + y) / (1 - y) mod p.
    detail::check(BN_mod_sub(om.get(), one.get(), y.get(), p.get(), ctx.get()) == 1 && !BN_is_zero(om.get()) &&
                  BN_mod_add(op.get(), one.get(), y.get(), p.get(), ctx.get()) == 1, "invalid Ed25519 public key");
    Bignum inv2(BN_mod_inverse(nullptr, om.get(), p.get(), ctx.get()), BN_clear_free);
    detail::check(inv2 != nullptr && BN_mod_mul(u.get(), op.get(), inv2.get(), p.get(), ctx.get()) == 1,
                  "Ed25519 conversion failed");
    Bytes out = bn_to_be(u.get(), 32);
    std::reverse(out.begin(), out.end());
    return out;
}

Secret ed25519_seed_to_x25519(View seed) {
    detail::check(seed.size() == 32, "invalid Ed25519 seed");
    Bytes hash = sha512(seed);
    Secret out(Bytes(hash.begin(), hash.begin() + 32));
    OPENSSL_cleanse(hash.data(), hash.size());
    return out;
}

Bytes p256_public_key(View scalar) {
    EcGroup g = p256_group();
    Bignum d = p256_scalar(g.get(), scalar);
    EcPoint p(EC_POINT_new(g.get()), EC_POINT_free);
    BnCtx ctx(BN_CTX_new(), BN_CTX_free);
    detail::check(p != nullptr && ctx != nullptr &&
                  EC_POINT_mul(g.get(), p.get(), d.get(), nullptr, nullptr, ctx.get()) == 1, "P-256 key derivation failed");
    Bytes out(65);
    std::size_t n = EC_POINT_point2oct(g.get(), p.get(), POINT_CONVERSION_UNCOMPRESSED, out.data(), out.size(), ctx.get());
    detail::check(n == out.size(), "P-256 public key encoding failed");
    return out;
}

Bytes p256_compress(View uncompressed) {
    EcGroup g = p256_group();
    EcPoint p = p256_point_from_uncompressed(g.get(), uncompressed);
    Bytes out(33);
    std::size_t n = EC_POINT_point2oct(g.get(), p.get(), POINT_CONVERSION_COMPRESSED, out.data(), out.size(), nullptr);
    detail::check(n == out.size(), "P-256 compression failed");
    return out;
}

Bytes p256_decompress(View compressed) {
    detail::check(compressed.size() == 33 && (compressed[0] == 0x02 || compressed[0] == 0x03),
                  "invalid compressed P-256 public key");
    EcGroup g = p256_group();
    EcPoint p(EC_POINT_new(g.get()), EC_POINT_free);
    detail::check(p != nullptr && EC_POINT_oct2point(g.get(), p.get(), compressed.data(), compressed.size(), nullptr) == 1 &&
                  !EC_POINT_is_at_infinity(g.get(), p.get()), "invalid compressed P-256 public key");
    Bytes out(65);
    std::size_t n = EC_POINT_point2oct(g.get(), p.get(), POINT_CONVERSION_UNCOMPRESSED, out.data(), out.size(), nullptr);
    detail::check(n == out.size(), "P-256 decompression failed");
    return out;
}

KemEncapsulation p256_hpke_encap(View recipient_uncompressed) {
    EcGroup g = p256_group();
    EcPoint pkR = p256_point_from_uncompressed(g.get(), recipient_uncompressed);
    (void)pkR;
    Secret ephemeral = p256_random_scalar();
    Bytes enc = p256_public_key(ephemeral);
    Secret dh = p256_ecdh(g.get(), ephemeral, recipient_uncompressed);
    Secret shared = dhkem_p256_shared(dh, enc, recipient_uncompressed);
    return {std::move(enc), std::move(shared)};
}

Secret p256_hpke_decap(View recipient_scalar, View enc) {
    detail::check(enc.size() == 65, "invalid P-256 encapsulation");
    EcGroup g = p256_group();
    EcPoint pkE = p256_point_from_uncompressed(g.get(), enc);
    (void)pkE;
    Bytes pkR = p256_public_key(recipient_scalar);
    Secret dh = p256_ecdh(g.get(), recipient_scalar, enc);
    return dhkem_p256_shared(dh, enc, pkR);
}

KemEncapsulation mlkem768_p256_hpke_encap(View recipient) {
    detail::check(recipient.size() == xwing_suite.mlkem_public_size + 65, "invalid MLKEM768-P256 public key");
    View mlkem_pk = recipient.first(xwing_suite.mlkem_public_size);
    View p256_pk = recipient.subspan(xwing_suite.mlkem_public_size, 65);
    EcGroup g = p256_group();
    EcPoint point = p256_point_from_uncompressed(g.get(), p256_pk);
    (void)point;
    RawMlkemEncap pq = mlkem768_encap(mlkem_pk);
    Secret ephemeral = p256_random_scalar();
    Bytes ctT = p256_public_key(ephemeral);
    Secret ssT = p256_ecdh(g.get(), ephemeral, p256_pk);
    Secret shared = mlkem768_p256_combine(pq.shared, ssT, ctT, p256_pk);
    Bytes enc = detail::concat({pq.ct, ctT});
    return {std::move(enc), std::move(shared)};
}

HybridPrivateKey mlkem768_p256_expand_private_key(View seed) {
    detail::check(seed.size() == 32, "invalid MLKEM768-P256 private key seed");
    EcGroup g = p256_group();
    // SHAKE256(seed) yields the 64-byte ML-KEM seed followed by P-256 scalar
    // candidates (32 bytes each); invalid candidates consume another 32 bytes.
    Secret expanded(0);
    Bytes scalar;
    for (std::size_t extra = 0; extra <= 32; ++extra) {
        expanded = shake256(seed, 96 + 32 * extra);
        View e = expanded;
        scalar.assign(e.end() - 32, e.end());
        Bignum d = bn_from_be(scalar);
        if (!BN_is_zero(d.get()) && BN_cmp(d.get(), EC_GROUP_get0_order(g.get())) < 0) break;
        scalar.clear();
        if (extra == 32) detail::check(false, "invalid MLKEM768-P256 private key");
    }
    View e = expanded;
    Secret mlkem_seed(Bytes(e.begin(), e.begin() + static_cast<std::ptrdiff_t>(xwing_suite.mlkem_seed_size)));
    return {std::move(mlkem_seed), Secret(std::move(scalar))};
}

Secret mlkem768_p256_decap_components(View mlkem_seed, View scalar, View enc) {
    detail::check(enc.size() == xwing_suite.mlkem_ciphertext_size + 65,
                  "invalid MLKEM768-P256 encapsulation");
    View ctPQ = enc.first(xwing_suite.mlkem_ciphertext_size);
    View ctT = enc.subspan(xwing_suite.mlkem_ciphertext_size, 65);
    EcGroup g = p256_group();
    EcPoint pkE = p256_point_from_uncompressed(g.get(), ctT);
    (void)pkE;
    (void)p256_scalar(g.get(), scalar);
    Secret ssPQ = mlkem768_decap_seed(mlkem_seed, ctPQ);
    Bytes own_pk = p256_public_key(scalar);
    Secret ssT = p256_ecdh(g.get(), scalar, ctT);
    return mlkem768_p256_combine(ssPQ, ssT, ctT, own_pk);
}

Secret mlkem768_p256_hpke_decap(View seed, View enc) {
    HybridPrivateKey key = mlkem768_p256_expand_private_key(seed);
    return mlkem768_p256_decap_components(key.mlkem_seed, key.p256_scalar, enc);
}

bool p256_public_valid(View uncompressed) noexcept {
    try {
        if (uncompressed.size() != 65 || uncompressed[0] != 0x04) return false;
        EcGroup g = p256_group();
        EcPoint p = p256_point_from_uncompressed(g.get(), uncompressed);
        (void)p;
        return true;
    } catch (...) {
        ERR_clear_error();
        return false;
    }
}

Secret p256_ecdh(View scalar, View peer_uncompressed) {
    EcGroup g = p256_group();
    return p256_ecdh(g.get(), scalar, peer_uncompressed);
}

Secret p256_random_scalar_from_seed(View seed128) {
    // draft-irtf-cfrg-concrete-hybrid-kems-04 section 3.1.1 RandomScalar:
    // at most four 32-byte big-endian candidates; fail closed, never request
    // additional SHAKE256 output.
    detail::check(seed128.size() == 128, "invalid P-256 scalar seed length");
    EcGroup g = p256_group();
    for (std::size_t i = 0; i < 4; ++i) {
        View candidate = seed128.subspan(i * 32, 32);
        Bignum d = bn_from_be(candidate);
        if (!BN_is_zero(d.get()) && BN_cmp(d.get(), EC_GROUP_get0_order(g.get())) < 0) {
            Bytes copy(candidate.begin(), candidate.end());
            return Secret(std::move(copy));
        }
    }
    detail::check(false, "P-256 scalar rejection sampling failed");
    return Secret(0);
}

HybridPrivateKey mlkem768_p256_expand_private_key_native(View seed) {
    detail::check(seed.size() == 32, "invalid MLKEM768-P256 private key seed");
    Secret expanded = shake256(seed, 192); // seed_PQ (64) || seed_T (128)
    View e = expanded;
    Secret mlkem_seed(Bytes(e.begin(), e.begin() + static_cast<std::ptrdiff_t>(xwing_suite.mlkem_seed_size)));
    Secret scalar = p256_random_scalar_from_seed(e.subspan(xwing_suite.mlkem_seed_size, 128));
    return {std::move(mlkem_seed), std::move(scalar)};
}

Bytes mlkem768_p256_public_native(View seed) {
    HybridPrivateKey key = mlkem768_p256_expand_private_key_native(seed);
    return detail::concat({mlkem768_public(key.mlkem_seed), p256_public_key(key.p256_scalar)});
}

KemEncapsulation mlkem768_p256_encap_native(View recipient) {
    detail::check(recipient.size() == xwing_suite.mlkem_public_size + 65, "invalid MLKEM768-P256 public key");
    View mlkem_pk = recipient.first(xwing_suite.mlkem_public_size);
    View p256_pk = recipient.subspan(xwing_suite.mlkem_public_size, 65);
    EcGroup g = p256_group();
    EcPoint point = p256_point_from_uncompressed(g.get(), p256_pk);
    (void)point;
    Secret scalar(0);
    Secret ikme(0);
#ifdef BLOOM_SEAL_TESTING
    if (detail::test_rng_active()) {
        // Vector convention: ML-KEM coins m (32) || 128-byte P-256 scalar seed.
        Secret r = random_secret(32 + 128);
        View rv = r;
        ikme = Secret(Bytes(rv.begin(), rv.begin() + 32));
        scalar = p256_random_scalar_from_seed(rv.subspan(32, 128));
    } else
#endif
    {
        scalar = p256_random_scalar();
    }
    RawMlkemEncap pq = mlkem768_encap_with_ikme(mlkem_pk, ikme);
    Bytes ctT = p256_public_key(scalar);
    Secret ssT = p256_ecdh(g.get(), scalar, p256_pk);
    Secret shared = mlkem768_p256_combine(pq.shared, ssT, ctT, p256_pk);
    Bytes enc = detail::concat({pq.ct, ctT});
    return {std::move(enc), std::move(shared)};
}

Secret mlkem768_p256_decap_native(View seed, View enc) {
    detail::check(enc.size() == xwing_suite.mlkem_ciphertext_size + 65, "invalid MLKEM768-P256 encapsulation");
    HybridPrivateKey key = mlkem768_p256_expand_private_key_native(seed);
    View ctPQ = enc.first(xwing_suite.mlkem_ciphertext_size);
    View ctT = enc.subspan(xwing_suite.mlkem_ciphertext_size, 65);
    EcGroup g = p256_group();
    EcPoint pkE = p256_point_from_uncompressed(g.get(), ctT);
    (void)pkE;
    (void)p256_scalar(g.get(), key.p256_scalar);
    Secret ssPQ = mlkem768_decap_seed(key.mlkem_seed, ctPQ);
    Bytes own_pk = p256_public_key(key.p256_scalar);
    Secret ssT = p256_ecdh(g.get(), key.p256_scalar, ctT);
    return mlkem768_p256_combine(ssPQ, ssT, ctT, own_pk);
}

Bytes mlkem768_public(View seed64) {
    detail::check(seed64.size() == xwing_suite.mlkem_seed_size, "invalid ML-KEM seed");
    auto ml = ml_seed(seed64);
    return public_bytes(ml.get(), xwing_suite.mlkem_public_size);
}

bool mlkem768_public_valid(View pk) noexcept {
    if (pk.size() != xwing_suite.mlkem_public_size) return false;
    EVP_PKEY* raw = EVP_PKEY_new_raw_public_key_ex(nullptr, mlkem_algorithm, nullptr, pk.data(), pk.size());
    if (raw == nullptr) {
        ERR_clear_error();
        return false;
    }
    EVP_PKEY_free(raw);
    return true;
}

Bytes rsa_oaep_sha256_seal(const RsaKey& key, View label, View plaintext) {
    PKey pk = rsa_key(key);
    PkeyCtx ctx(EVP_PKEY_CTX_new(pk.get(), nullptr), EVP_PKEY_CTX_free);
    detail::check(ctx != nullptr && EVP_PKEY_encrypt_init(ctx.get()) == 1, "RSA-OAEP setup failed");
    detail::check(EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) == 1 &&
                  EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), EVP_sha256()) == 1 &&
                  EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), EVP_sha256()) == 1, "RSA-OAEP setup failed");
    if (!label.empty()) {
        unsigned char* copy = static_cast<unsigned char*>(OPENSSL_malloc(label.size()));
        detail::check(copy != nullptr, "RSA-OAEP label allocation failed");
        std::memcpy(copy, label.data(), label.size());
        detail::check(EVP_PKEY_CTX_set0_rsa_oaep_label(ctx.get(), copy, static_cast<int>(label.size())) == 1,
                      "RSA-OAEP label setup failed");
    }
    std::size_t len = 0;
    detail::check(EVP_PKEY_encrypt(ctx.get(), nullptr, &len, plaintext.data(), plaintext.size()) == 1,
                  "RSA-OAEP encryption failed");
    Bytes out(len);
    detail::check(EVP_PKEY_encrypt(ctx.get(), out.data(), &len, plaintext.data(), plaintext.size()) == 1 && len == out.size(),
                  "RSA-OAEP encryption failed");
    return out;
}

std::optional<Secret> rsa_oaep_sha256_open(const RsaKey& key, View label, View ciphertext) {
    detail::check(key.has_private(), "RSA private key required");
    if (ciphertext.size() != key.n.size()) return std::nullopt;
    PKey pk = rsa_key(key);
    PkeyCtx ctx(EVP_PKEY_CTX_new(pk.get(), nullptr), EVP_PKEY_CTX_free);
    detail::check(ctx != nullptr && EVP_PKEY_decrypt_init(ctx.get()) == 1, "RSA-OAEP setup failed");
    detail::check(EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) == 1 &&
                  EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), EVP_sha256()) == 1 &&
                  EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), EVP_sha256()) == 1, "RSA-OAEP setup failed");
    if (!label.empty()) {
        unsigned char* copy = static_cast<unsigned char*>(OPENSSL_malloc(label.size()));
        detail::check(copy != nullptr, "RSA-OAEP label allocation failed");
        std::memcpy(copy, label.data(), label.size());
        detail::check(EVP_PKEY_CTX_set0_rsa_oaep_label(ctx.get(), copy, static_cast<int>(label.size())) == 1,
                      "RSA-OAEP label setup failed");
    }
    Secret out(key.n.size());
    std::size_t len = out.size();
    if (EVP_PKEY_decrypt(ctx.get(), out.data(), &len, ciphertext.data(), ciphertext.size()) != 1) {
        ERR_clear_error();
        return std::nullopt;
    }
    out.resize(len);
    return out;
}

namespace {
Secret hpke_labeled_expand_impl(const HpkeSuite& suite, View prk, std::string_view label, View context, std::size_t length) {
    detail::check(length >= 1 && length <= 32, "invalid HPKE expand length");
    const View suite_id(suite.suite_id);
    const std::array<Byte, 2> len{0, static_cast<Byte>(length)};
    static constexpr Byte one = 1;
    Secret input(detail::concat({View(len), detail::bytes("HPKE-v1"), suite_id, detail::bytes(label), context, View(&one, 1)}));
    Secret out(hmac(prk, input));
    if (length < out.size()) {
        OPENSSL_cleanse(out.data() + length, out.size() - length);
        out.resize(length);
    }
    return out;
}
} // namespace

Secret hpke_labeled_expand(const HpkeSuite& suite, View prk, std::string_view label, View info, std::size_t length) {
    return hpke_labeled_expand_impl(suite, prk, label, info, length);
}

HpkeBaseSchedule hpke_base_schedule(const HpkeSuite& suite, View shared, View info) {
    // RFC 9180 base mode key schedule for an immutable HPKE suite descriptor.
    detail::check(shared.size() == 32, "invalid HPKE shared secret");
    const View suite_id(suite.suite_id);
    auto extract = [&](View salt, std::string_view label, View ikm) -> Secret {
        Secret input(detail::concat({detail::bytes("HPKE-v1"), suite_id, detail::bytes(label), ikm}));
        return Secret(hmac(salt, input));
    };
    Secret psk_id_hash = extract({}, "psk_id_hash", {});
    Secret info_hash = extract({}, "info_hash", info);
    static constexpr Byte mode = 0;
    Secret context(detail::concat({View(&mode, 1), psk_id_hash, info_hash}));
    Secret secret = extract(shared, "secret", {});
    Secret key = hpke_labeled_expand_impl(suite, secret, "key", context, chacha20_poly1305.key_size);
    Secret nonce = hpke_labeled_expand_impl(suite, secret, "base_nonce", context, chacha20_poly1305.nonce_size);
    Secret exporter = hpke_labeled_expand_impl(suite, secret, "exp", context, 32);
    detail::check(nonce.size() == sizeof(Nonce), "invalid HPKE nonce size");
    Nonce n{};
    std::copy(nonce.data(), nonce.data() + nonce.size(), n.begin());
    return {std::move(key), n, std::move(exporter)};
}

HpkeContext hpke_context(const HpkeSuite& suite, View shared, std::string_view info) {
    HpkeBaseSchedule schedule = hpke_base_schedule(suite, shared, detail::bytes(info));
    return {std::move(schedule.key), schedule.base_nonce};
}

HpkeContext hpke_context(View shared, std::string_view info) {
    return hpke_context(hpke_xwing_suite, shared, info);
}
}
