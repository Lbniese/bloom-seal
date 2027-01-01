// Detached signatures (bloom-seal/signature/v1): OpenSSL EVP Ed25519 / ML-DSA
// primitives, key generation, canonical signature envelope, public API.
#include "sig.hpp"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <array>
#include <cstring>
#include <memory>
#include <set>

namespace bloom::seal::sig {

namespace {

const AlgDesc kAlgs[] = {
    {SignatureAlgorithm::ed25519, 0x0001, "ed25519", "ED25519", 32, 32, 64, label_ed25519},
    {SignatureAlgorithm::ml_dsa_65, 0x0002, "ml-dsa-65", "ML-DSA-65", 1952, 32, 3309, label_ml_dsa_65},
    {SignatureAlgorithm::ml_dsa_87, 0x0003, "ml-dsa-87", "ML-DSA-87", 2592, 32, 4627, label_ml_dsa_87},
};

struct PkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct PkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};
struct MdCtxDeleter {
    void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDeleter>;
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>;

std::string drain_errors() {
    std::string out;
    for (int i = 0; i < 8; ++i) {
        const unsigned long e = ERR_get_error();
        if (e == 0) break;
        char buf[256];
        ERR_error_string_n(e, buf, sizeof(buf));
        if (!out.empty()) out += "; ";
        out += buf;
    }
    return out;
}

[[noreturn]] void openssl_fail(const char* what) {
    std::string detail = drain_errors();
    throw Error(std::string("signature provider failure (") + what + ")" + (detail.empty() ? "" : ": " + detail));
}

void wipe(Bytes& b) noexcept {
    if (!b.empty()) OPENSSL_cleanse(b.data(), b.size());
}

struct WipeBytes {
    Bytes& b;
    ~WipeBytes() { wipe(b); }
};

// Wipes a std::string copy that may hold secret key text. Best effort: compiler
// or library copies made before this object existed cannot be reached.
struct WipeString {
    std::string& s;
    ~WipeString() {
        if (!s.empty()) OPENSSL_cleanse(s.data(), s.size());
    }
};

struct BnDeleter {
    void operator()(BIGNUM* b) const noexcept { BN_free(b); }
};
struct BnCtxDeleter {
    void operator()(BN_CTX* c) const noexcept { BN_CTX_free(c); }
};
using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;
using BnCtxPtr = std::unique_ptr<BN_CTX, BnCtxDeleter>;

bool is_ed25519(const AlgDesc& alg) { return alg.alg == SignatureAlgorithm::ed25519; }

// Hardened Ed25519 public-key validation (RFC 8032 section 5.1.3 plus
// small-order rejection): canonical y < p encoding (no y >= p, no x = 0 with
// the sign bit set), point on the curve, and [8]P != identity. OpenSSL 4.1.1
// EVP_PKEY_public_check does not validate Ed25519 keys, so this is done here
// with libcrypto BIGNUM arithmetic. Any allocation or arithmetic failure
// returns false (fail closed).
bool ed25519_public_key_valid_impl(View pk) noexcept {
    if (pk.size() != 32) return false;
    Byte enc[32];
    std::memcpy(enc, pk.data(), 32);
    const unsigned x0 = static_cast<unsigned>(enc[31] >> 7);
    enc[31] = static_cast<Byte>(enc[31] & 0x7f);
    // Canonical y < p = 2^255 - 19 (little-endian bytes: ed ff .. ff 7f).
    if (enc[31] == 0x7f) {
        bool low_ff = true;
        for (int i = 1; i < 31; ++i) {
            if (enc[i] != 0xff) {
                low_ff = false;
                break;
            }
        }
        if (low_ff && enc[0] >= 0xed) return false;
    }
    try {
        enum BnId { P, Y, ONE, ZERO, D, TMP, U, V, V2, V3, V4, V7, UV7, E, T, X, X2, VX2, NEG_U, SQRTM1, DEN, INV, MUL, Y2, TWO, T1, BN_COUNT };
        std::array<BnPtr, BN_COUNT> b;
        for (auto& x : b) {
            x.reset(BN_new());
            if (!x) return false;
        }
        BnCtxPtr ctx(BN_CTX_new());
        if (!ctx) return false;
        BN_CTX* c = ctx.get();
#define BLOOM_BN_CHECK(expr) \
    do {                     \
        if ((expr) != 1) return false; \
    } while (0)
        BLOOM_BN_CHECK(BN_set_word(b[ZERO].get(), 0));
        BLOOM_BN_CHECK(BN_set_word(b[ONE].get(), 1));
        BLOOM_BN_CHECK(BN_set_word(b[TWO].get(), 2));
        BLOOM_BN_CHECK(BN_set_word(b[P].get(), 0));
        BLOOM_BN_CHECK(BN_set_bit(b[P].get(), 255));
        BLOOM_BN_CHECK(BN_sub_word(b[P].get(), 19));
        if (BN_lebin2bn(enc, 32, b[Y].get()) == nullptr) return false;
        // d = -121665 / 121666 mod p
        BLOOM_BN_CHECK(BN_set_word(b[DEN].get(), 121666));
        if (BN_mod_inverse(b[INV].get(), b[DEN].get(), b[P].get(), c) == nullptr) return false;
        BLOOM_BN_CHECK(BN_set_word(b[MUL].get(), 121665));
        BLOOM_BN_CHECK(BN_mod_mul(b[MUL].get(), b[MUL].get(), b[INV].get(), b[P].get(), c));
        BLOOM_BN_CHECK(BN_mod_sub(b[D].get(), b[ZERO].get(), b[MUL].get(), b[P].get(), c));
        // u = y^2 - 1, v = d*y^2 + 1
        BLOOM_BN_CHECK(BN_mod_sqr(b[Y2].get(), b[Y].get(), b[P].get(), c));
        BLOOM_BN_CHECK(BN_mod_sub(b[U].get(), b[Y2].get(), b[ONE].get(), b[P].get(), c));
        BLOOM_BN_CHECK(BN_mod_mul(b[TMP].get(), b[D].get(), b[Y2].get(), b[P].get(), c));
        BLOOM_BN_CHECK(BN_mod_add(b[V].get(), b[TMP].get(), b[ONE].get(), b[P].get(), c));
        // x = u * v^3 * (u * v^7)^((p-5)/8)
        BLOOM_BN_CHECK(BN_mod_sqr(b[V2].get(), b[V].get(), b[P].get(), c));
        BLOOM_BN_CHECK(BN_mod_mul(b[V3].get(), b[V2].get(), b[V].get(), b[P].get(), c));
        BLOOM_BN_CHECK(BN_mod_sqr(b[V4].get(), b[V2].get(), b[P].get(), c));
        BLOOM_BN_CHECK(BN_mod_mul(b[V7].get(), b[V3].get(), b[V4].get(), b[P].get(), c));
        BLOOM_BN_CHECK(BN_mod_mul(b[UV7].get(), b[U].get(), b[V7].get(), b[P].get(), c));
        BLOOM_BN_CHECK(BN_set_word(b[E].get(), 0));
        BLOOM_BN_CHECK(BN_set_bit(b[E].get(), 252));
        BLOOM_BN_CHECK(BN_sub_word(b[E].get(), 3));
        BLOOM_BN_CHECK(BN_mod_exp(b[T].get(), b[UV7].get(), b[E].get(), b[P].get(), c));
        BLOOM_BN_CHECK(BN_mod_mul(b[T1].get(), b[U].get(), b[V3].get(), b[P].get(), c));
        BLOOM_BN_CHECK(BN_mod_mul(b[X].get(), b[T1].get(), b[T].get(), b[P].get(), c));
        BLOOM_BN_CHECK(BN_mod_sqr(b[X2].get(), b[X].get(), b[P].get(), c));
        BLOOM_BN_CHECK(BN_mod_mul(b[VX2].get(), b[V].get(), b[X2].get(), b[P].get(), c));
        if (BN_cmp(b[VX2].get(), b[U].get()) != 0) {
            // v*x^2 == -u: multiply by sqrt(-1) = 2^((p-1)/4) mod p.
            BLOOM_BN_CHECK(BN_mod_sub(b[NEG_U].get(), b[ZERO].get(), b[U].get(), b[P].get(), c));
            if (BN_cmp(b[VX2].get(), b[NEG_U].get()) != 0) return false;
            BLOOM_BN_CHECK(BN_set_word(b[E].get(), 0));
            BLOOM_BN_CHECK(BN_set_bit(b[E].get(), 253));
            BLOOM_BN_CHECK(BN_sub_word(b[E].get(), 5));
            BLOOM_BN_CHECK(BN_mod_exp(b[SQRTM1].get(), b[TWO].get(), b[E].get(), b[P].get(), c));
            BLOOM_BN_CHECK(BN_mod_mul(b[T].get(), b[X].get(), b[SQRTM1].get(), b[P].get(), c));
            BN_copy(b[X].get(), b[T].get());
            BLOOM_BN_CHECK(BN_mod_sqr(b[X2].get(), b[X].get(), b[P].get(), c));
            BLOOM_BN_CHECK(BN_mod_mul(b[VX2].get(), b[V].get(), b[X2].get(), b[P].get(), c));
            if (BN_cmp(b[VX2].get(), b[U].get()) != 0) return false;
        }
        if (BN_is_zero(b[X].get()) && x0 == 1) return false; // non-canonical x = 0 with sign bit
        // [8]P in extended twisted-Edwards coordinates (a = -1): three doublings.
        enum { AX, AY, AZ, AA, AB, AC, AD, AE, AF, AG, AH, BX, BY, BZ, EX_COUNT };
        std::array<BnPtr, EX_COUNT> ex;
        for (auto& x : ex) {
            x.reset(BN_new());
            if (!x) return false;
        }
        BN_copy(ex[AX].get(), b[X].get());
        BN_copy(ex[AY].get(), b[Y].get());
        BLOOM_BN_CHECK(BN_set_word(ex[AZ].get(), 1));
        for (int i = 0; i < 3; ++i) {
            BLOOM_BN_CHECK(BN_mod_sqr(ex[AA].get(), ex[AX].get(), b[P].get(), c));                // A = X^2
            BLOOM_BN_CHECK(BN_mod_sqr(ex[AB].get(), ex[AY].get(), b[P].get(), c));                // B = Y^2
            BLOOM_BN_CHECK(BN_mod_sqr(ex[AC].get(), ex[AZ].get(), b[P].get(), c));
            BLOOM_BN_CHECK(BN_mod_add(ex[AC].get(), ex[AC].get(), ex[AC].get(), b[P].get(), c));   // C = 2 Z^2
            BLOOM_BN_CHECK(BN_mod_sub(ex[AD].get(), b[ZERO].get(), ex[AA].get(), b[P].get(), c));  // D = -A
            BLOOM_BN_CHECK(BN_mod_add(ex[AE].get(), ex[AX].get(), ex[AY].get(), b[P].get(), c));
            BLOOM_BN_CHECK(BN_mod_sqr(ex[AE].get(), ex[AE].get(), b[P].get(), c));
            BLOOM_BN_CHECK(BN_mod_sub(ex[AE].get(), ex[AE].get(), ex[AA].get(), b[P].get(), c));
            BLOOM_BN_CHECK(BN_mod_sub(ex[AE].get(), ex[AE].get(), ex[AB].get(), b[P].get(), c));   // E = (X+Y)^2 - A - B
            BLOOM_BN_CHECK(BN_mod_add(ex[AG].get(), ex[AD].get(), ex[AB].get(), b[P].get(), c));   // G = D + B
            BLOOM_BN_CHECK(BN_mod_sub(ex[AF].get(), ex[AG].get(), ex[AC].get(), b[P].get(), c));   // F = G - C
            BLOOM_BN_CHECK(BN_mod_sub(ex[AH].get(), ex[AD].get(), ex[AB].get(), b[P].get(), c));   // H = D - B
            BLOOM_BN_CHECK(BN_mod_mul(ex[BX].get(), ex[AE].get(), ex[AF].get(), b[P].get(), c));
            BLOOM_BN_CHECK(BN_mod_mul(ex[BY].get(), ex[AG].get(), ex[AH].get(), b[P].get(), c));
            BLOOM_BN_CHECK(BN_mod_mul(ex[BZ].get(), ex[AF].get(), ex[AG].get(), b[P].get(), c));
            BN_copy(ex[AX].get(), ex[BX].get());
            BN_copy(ex[AY].get(), ex[BY].get());
            BN_copy(ex[AZ].get(), ex[BZ].get());
        }
        // [8]P == (0, 1) iff P has order 1, 2, 4 or 8 (small-order point).
        if (BN_is_zero(ex[AX].get()) && BN_cmp(ex[AY].get(), ex[AZ].get()) == 0) return false;
#undef BLOOM_BN_CHECK
        return true;
    } catch (...) {
        return false;
    }
}

std::string_view trim_ascii_view(std::string_view s) {
    auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; };
    while (!s.empty() && space(s.front())) s.remove_prefix(1);
    while (!s.empty() && space(s.back())) s.remove_suffix(1);
    return s;
}

// Builds an EVP private key from the 32-byte seed. Ed25519 uses raw private key
// import; ML-DSA uses EVP_PKEY_fromdata with the FIPS 204 seed parameter.
PkeyPtr private_pkey_from_seed(const AlgDesc& alg, View seed) {
    if (seed.size() != alg.seed_size) throw Error("invalid signing seed length");
    if (is_ed25519(alg)) {
        PkeyPtr p(EVP_PKEY_new_raw_private_key_ex(nullptr, alg.evp_name, nullptr, seed.data(), seed.size()));
        if (!p) openssl_fail("import Ed25519 private key");
        return p;
    }
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, alg.evp_name, nullptr));
    if (!ctx) openssl_fail("fetch ML-DSA keymgmt");
    if (EVP_PKEY_fromdata_init(ctx.get()) != 1) openssl_fail("ML-DSA fromdata init");
    // OSSL_PARAM_construct_octet_string takes a non-const pointer but only reads.
    std::array<Byte, 32> seed_copy{};
    if (seed.size() > seed_copy.size()) throw Error("invalid signing seed length");
    std::memcpy(seed_copy.data(), seed.data(), seed.size());
    struct WipeSeed {
        std::array<Byte, 32>& s;
        ~WipeSeed() { OPENSSL_cleanse(s.data(), s.size()); }
    } wipe_seed{seed_copy};
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seed_copy.data(), seed_copy.size());
    params[1] = OSSL_PARAM_construct_end();
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_KEYPAIR, params) != 1 || raw == nullptr) {
        openssl_fail("import ML-DSA seed");
    }
    return PkeyPtr(raw);
}

PkeyPtr public_pkey_from_raw(const AlgDesc& alg, View public_key) {
    if (public_key.size() != alg.public_key_size) throw Error("invalid signing public key length");
    PkeyPtr p(EVP_PKEY_new_raw_public_key_ex(nullptr, alg.evp_name, nullptr, public_key.data(), public_key.size()));
    if (!p) openssl_fail("import signing public key");
    return p;
}

Bytes sign_with_pkey(const AlgDesc& alg, EVP_PKEY* pkey, View message) {
    MdCtxPtr md(EVP_MD_CTX_new());
    if (!md) openssl_fail("allocate digest context");
    if (EVP_DigestSignInit(md.get(), nullptr, nullptr, nullptr, pkey) != 1) openssl_fail("sign init");
    Bytes sig(alg.signature_size, 0);
    std::size_t siglen = sig.size();
    const unsigned char dummy = 0;
    const unsigned char* msg = message.empty() ? &dummy : message.data();
    if (EVP_DigestSign(md.get(), sig.data(), &siglen, msg, message.size()) != 1) openssl_fail("sign");
    if (siglen != alg.signature_size) {
        wipe(sig);
        throw Error("signature provider returned an unexpected signature length");
    }
    return sig;
}

std::string trim_ascii(std::string_view s) {
    auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; };
    while (!s.empty() && space(s.front())) s.remove_prefix(1);
    while (!s.empty() && space(s.back())) s.remove_suffix(1);
    return std::string(s);
}

void put_u16(Bytes& out, std::uint16_t v) {
    out.push_back(static_cast<Byte>(v >> 8));
    out.push_back(static_cast<Byte>(v & 0xff));
}
void put_u64(Bytes& out, std::uint64_t v) {
    for (int i = 7; i >= 0; --i) out.push_back(static_cast<Byte>((v >> (8 * i)) & 0xff));
}
std::uint16_t get_u16(const Byte* p) { return static_cast<std::uint16_t>((p[0] << 8) | p[1]); }
std::uint64_t get_u64(const Byte* p) {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

struct PayloadDigest {
    std::uint64_t size = 0;
    Bytes sha256; // 32 bytes
};

// Streams `in` in 64 KiB chunks and returns length + SHA-256 (bounded memory).
PayloadDigest digest_payload(std::istream& in) {
    MdCtxPtr md(EVP_MD_CTX_new());
    if (!md) openssl_fail("allocate digest context");
    if (EVP_DigestInit_ex(md.get(), EVP_sha256(), nullptr) != 1) openssl_fail("digest init");
    std::array<char, 65536> buf{};
    std::uint64_t total = 0;
    for (;;) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize n = in.gcount();
        if (n > 0) {
            if (EVP_DigestUpdate(md.get(), buf.data(), static_cast<std::size_t>(n)) != 1) openssl_fail("digest update");
            total += static_cast<std::uint64_t>(n);
        }
        if (n == 0) break;
    }
    OPENSSL_cleanse(buf.data(), buf.size());
    // Only a clean EOF terminates hashing. Any other state (badbit, failbit
    // without eofbit, or a zero-length read that is not EOF) is an input error,
    // never an empty/short payload. Note: on some C++ libraries reading a
    // directory through std::ifstream reports eofbit|failbit exactly like a clean
    // EOF, so callers opening files must reject non-regular files first (the CLI
    // does; P9-01).
    if (in.bad() || (in.fail() && !in.eof()) || (!in.eof() && !in.good())) throw Error("payload read failed");
    PayloadDigest out;
    out.size = total;
    out.sha256.resize(32);
    unsigned int len = 0;
    if (EVP_DigestFinal_ex(md.get(), out.sha256.data(), &len) != 1 || len != 32) openssl_fail("digest final");
    return out;
}

} // namespace

const AlgDesc* alg_by_id(std::uint16_t id) noexcept {
    for (const auto& a : kAlgs) {
        if (a.id == id) return &a;
    }
    return nullptr;
}

const AlgDesc* alg_by_enum(SignatureAlgorithm alg) noexcept { return alg_by_id(static_cast<std::uint16_t>(alg)); }

const AlgDesc& require_alg(SignatureAlgorithm alg) {
    const AlgDesc* d = alg_by_enum(alg);
    if (d == nullptr) throw Error("unsupported signature algorithm");
    return *d;
}

bool provider_supports(const AlgDesc& alg) noexcept {
    EVP_PKEY_CTX* ctx = is_ed25519(alg) ? EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr)
                                         : EVP_PKEY_CTX_new_from_name(nullptr, alg.evp_name, nullptr);
    const bool ok = ctx != nullptr;
    if (ctx != nullptr) EVP_PKEY_CTX_free(ctx);
    if (!ok) ERR_clear_error();
    return ok;
}

void validate_public_key(const AlgDesc& alg, View raw_public) {
    if (raw_public.size() != alg.public_key_size) throw Error("invalid signing public key length");
    if (is_ed25519(alg) && !ed25519_public_key_valid_impl(raw_public)) {
        throw Error("invalid Ed25519 signing public key (non-canonical encoding, not on curve, or small-order point)");
    }
    // ML-DSA public keys are fixed-length bit strings (rho || packed t1); the
    // length is enforced above and per algorithm by the HRP tables. FIPS 204 has
    // no small-order or non-canonical public-key analogue.
}

Bytes derive_public_raw(const AlgDesc& alg, View seed) {
    PkeyPtr pkey = private_pkey_from_seed(alg, seed);
    std::size_t len = 0;
    if (EVP_PKEY_get_raw_public_key(pkey.get(), nullptr, &len) != 1) openssl_fail("query public key length");
    if (len != alg.public_key_size) throw Error("signature provider returned an unexpected public key length");
    Bytes pub(len, 0);
    if (EVP_PKEY_get_raw_public_key(pkey.get(), pub.data(), &len) != 1 || len != alg.public_key_size) {
        openssl_fail("derive public key");
    }
    try {
        validate_public_key(alg, View(pub));
    } catch (const Error& e) {
        throw Error(std::string("derived public key failed validation: ") + e.what());
    }
    return pub;
}

Bytes sign_raw(const AlgDesc& alg, View seed, View message) {
    if (seed.size() != alg.seed_size) throw Error("invalid signing seed length");
    PkeyPtr pkey = private_pkey_from_seed(alg, seed);
    return sign_with_pkey(alg, pkey.get(), message);
}

Bytes sign_raw_expanded(const AlgDesc& alg, View expanded_sk, View message) {
    if (is_ed25519(alg)) throw Error("expanded-key signing is defined only for ML-DSA");
    PkeyPtr pkey(EVP_PKEY_new_raw_private_key_ex(nullptr, alg.evp_name, nullptr, expanded_sk.data(), expanded_sk.size()));
    if (!pkey) openssl_fail("import expanded ML-DSA private key");
    return sign_with_pkey(alg, pkey.get(), message);
}

bool verify_raw(const AlgDesc& alg, View public_key, View message, View signature) noexcept {
    if (public_key.size() != alg.public_key_size || signature.size() != alg.signature_size) return false;
    // Never verify under a non-canonical or small-order Ed25519 public key, even
    // if a caller bypassed textual key validation (P9-02).
    if (is_ed25519(alg) && !ed25519_public_key_valid_impl(public_key)) return false;
    try {
        PkeyPtr pkey = public_pkey_from_raw(alg, public_key);
        MdCtxPtr md(EVP_MD_CTX_new());
        if (!md) {
            ERR_clear_error();
            return false;
        }
        if (EVP_DigestVerifyInit(md.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
            ERR_clear_error();
            return false;
        }
        const unsigned char dummy = 0;
        const unsigned char* msg = message.empty() ? &dummy : message.data();
        const int r = EVP_DigestVerify(md.get(), signature.data(), signature.size(), msg, message.size());
        if (r != 1) ERR_clear_error();
        return r == 1;
    } catch (...) {
        ERR_clear_error();
        return false;
    }
}

Bytes build_signed_message(const AlgDesc& alg, View key_id, std::uint64_t payload_len, View payload_sha256) {
    if (key_id.size() != key_id_size || payload_sha256.size() != 32) throw Error("invalid signed-message inputs");
    Bytes m;
    m.reserve(alg.label.size() + 1 + 2 + key_id_size + 8 + 32);
    m.insert(m.end(), alg.label.begin(), alg.label.end());
    m.push_back(0x00);
    put_u16(m, alg.id);
    m.insert(m.end(), key_id.begin(), key_id.end());
    put_u64(m, payload_len);
    m.insert(m.end(), payload_sha256.begin(), payload_sha256.end());
    return m;
}

Bytes build_envelope(const AlgDesc& alg, View key_id, std::uint64_t payload_len, View payload_sha256, View signature) {
    if (key_id.size() != key_id_size || payload_sha256.size() != 32 || signature.size() != alg.signature_size) {
        throw Error("invalid signature envelope inputs");
    }
    Bytes out;
    out.reserve(envelope_header_size + signature.size());
    out.insert(out.end(), envelope_magic.begin(), envelope_magic.end());
    put_u16(out, alg.id);
    out.insert(out.end(), key_id.begin(), key_id.end());
    put_u64(out, payload_len);
    out.insert(out.end(), payload_sha256.begin(), payload_sha256.end());
    put_u16(out, static_cast<std::uint16_t>(signature.size()));
    out.insert(out.end(), signature.begin(), signature.end());
    return out;
}

ParsedEnvelope parse_envelope(View bytes) {
    if (bytes.size() < envelope_header_size) throw SignatureError("malformed detached signature: truncated header");
    if (std::memcmp(bytes.data(), envelope_magic.data(), envelope_magic_size) != 0)
        throw SignatureError("malformed detached signature: bad magic");
    const Byte* p = bytes.data() + envelope_magic_size;
    const std::uint16_t alg_id = get_u16(p);
    const AlgDesc* alg = alg_by_id(alg_id);
    if (alg == nullptr) throw SignatureError("unsupported signature algorithm id in signature file");
    ParsedEnvelope env;
    env.alg = alg;
    env.key_id.assign(p + 2, p + 2 + key_id_size);
    env.payload_len = get_u64(p + 18);
    env.payload_sha256.assign(p + 26, p + 26 + 32);
    const std::uint16_t sig_len = get_u16(p + 58);
    if (sig_len != alg->signature_size)
        throw SignatureError("malformed detached signature: signature length does not match algorithm");
    const std::size_t expected = envelope_header_size + alg->signature_size;
    if (bytes.size() < expected) throw SignatureError("malformed detached signature: truncated signature");
    if (bytes.size() > expected) throw SignatureError("malformed detached signature: trailing data");
    env.signature.assign(bytes.begin() + static_cast<std::ptrdiff_t>(envelope_header_size), bytes.end());
    return env;
}

std::vector<std::string> parse_trust_store_text(std::string_view text) {
    std::vector<std::string> keys;
    std::set<std::string> seen;
    std::size_t start = 0;
    while (start <= text.size()) {
        const auto nl = text.find('\n', start);
        const std::size_t end = nl == std::string_view::npos ? text.size() : nl;
        std::string_view line = text.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        const std::string_view trimmed = trim_ascii_view(line);
        if (!trimmed.empty() && trimmed.front() != '#') {
            // describe_signing_public_key() validates the encoding, length,
            // canonicality and (for Ed25519) on-curve / small-order conditions.
            SigningKeyInfo info = describe_signing_public_key(trimmed);
            if (seen.insert(info.public_key).second) keys.push_back(std::move(info.public_key));
        }
        if (nl == std::string_view::npos) break;
        start = nl + 1;
    }
    return keys;
}

} // namespace bloom::seal::sig

// ---------------------------------------------------------------------------
// Public API (namespace bloom::seal)
// ---------------------------------------------------------------------------
namespace bloom::seal {
using namespace sig;

std::string_view signature_algorithm_name(SignatureAlgorithm algorithm) noexcept {
    const AlgDesc* d = alg_by_enum(algorithm);
    return d == nullptr ? std::string_view{} : std::string_view(d->name);
}

bool signature_algorithm_available(SignatureAlgorithm algorithm) noexcept {
    const AlgDesc* d = alg_by_enum(algorithm);
    return d != nullptr && provider_supports(*d);
}

SigningKeyPair::SigningKeyPair(SigningKeyPair&& other) noexcept
    : algorithm(other.algorithm), identity(std::move(other.identity)), public_key(std::move(other.public_key)),
      fingerprint(std::move(other.fingerprint)) {
    if (!other.identity.empty()) {
        OPENSSL_cleanse(other.identity.data(), other.identity.size());
        other.identity.clear();
    }
}
SigningKeyPair& SigningKeyPair::operator=(SigningKeyPair&& other) noexcept {
    if (this != &other) {
        if (!identity.empty()) OPENSSL_cleanse(identity.data(), identity.size());
        algorithm = other.algorithm;
        identity = std::move(other.identity);
        public_key = std::move(other.public_key);
        fingerprint = std::move(other.fingerprint);
        if (!other.identity.empty()) {
            OPENSSL_cleanse(other.identity.data(), other.identity.size());
            other.identity.clear();
        }
    }
    return *this;
}
SigningKeyPair::~SigningKeyPair() {
    if (!identity.empty()) OPENSSL_cleanse(identity.data(), identity.size());
}

SigningKeyPair generate_signing_key(SignatureAlgorithm algorithm) {
    const AlgDesc& alg = require_alg(algorithm);
    if (!provider_supports(alg)) {
        throw Error(std::string("signature algorithm '") + alg.name + "' is not available in the OpenSSL provider");
    }
    Bytes seed;
    if (is_ed25519(alg)) {
        PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
        if (!ctx) openssl_fail("fetch Ed25519 keygen");
        if (EVP_PKEY_keygen_init(ctx.get()) != 1) openssl_fail("Ed25519 keygen init");
        EVP_PKEY* raw = nullptr;
        if (EVP_PKEY_keygen(ctx.get(), &raw) != 1 || raw == nullptr) openssl_fail("Ed25519 keygen");
        PkeyPtr pkey(raw);
        std::size_t len = 0;
        if (EVP_PKEY_get_raw_private_key(pkey.get(), nullptr, &len) != 1 || len != alg.seed_size)
            openssl_fail("query Ed25519 private key");
        seed.resize(len);
        if (EVP_PKEY_get_raw_private_key(pkey.get(), seed.data(), &len) != 1 || len != alg.seed_size)
            openssl_fail("export Ed25519 private key");
    } else {
        PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, alg.evp_name, nullptr));
        if (!ctx) openssl_fail("fetch ML-DSA keygen");
        if (EVP_PKEY_keygen_init(ctx.get()) != 1) openssl_fail("ML-DSA keygen init");
        EVP_PKEY* raw = nullptr;
        if (EVP_PKEY_keygen(ctx.get(), &raw) != 1 || raw == nullptr) openssl_fail("ML-DSA keygen");
        PkeyPtr pkey(raw);
        seed.resize(alg.seed_size);
        std::size_t len = 0;
        if (EVP_PKEY_get_octet_string_param(pkey.get(), OSSL_PKEY_PARAM_ML_DSA_SEED, seed.data(), seed.size(), &len) != 1 ||
            len != alg.seed_size) {
            openssl_fail("export ML-DSA seed");
        }
    }
    WipeBytes wipe_seed{seed};
    Bytes pub = derive_public_raw(alg, View(seed));
    SigningKeyPair out;
    out.algorithm = algorithm;
    out.identity = encode_identity(alg, View(seed));
    out.public_key = encode_public_key(alg, View(pub));
    out.fingerprint = key_id_hex(alg, View(pub));
    return out;
}

SigningKeyInfo describe_signing_public_key(std::string_view public_key) {
    const std::string trimmed = trim_ascii(public_key);
    DecodedKey decoded = decode_key(trimmed);
    if (decoded.identity) throw Error("expected a signing public key, got a signing identity");
    SigningKeyInfo info;
    info.algorithm = decoded.alg->alg;
    info.public_key_bytes = decoded.data.size();
    info.public_key = encode_public_key(*decoded.alg, View(decoded.data));
    info.fingerprint = key_id_hex(*decoded.alg, View(decoded.data));
    return info;
}

std::string derive_signing_public_key(std::string_view identity) {
    std::string trimmed = trim_ascii(identity);
    WipeString wipe_trimmed{trimmed};
    DecodedKey decoded = decode_key(trimmed);
    if (!decoded.identity) throw Error("expected a signing identity, got a signing public key");
    WipeBytes wipe_seed{decoded.data};
    Bytes pub = derive_public_raw(*decoded.alg, View(decoded.data));
    return encode_public_key(*decoded.alg, View(pub));
}

bool is_signing_public_key(std::string_view text) noexcept {
    try {
        std::string trimmed = trim_ascii(text);
        WipeString wipe_trimmed{trimmed};
        DecodedKey decoded = decode_key(trimmed);
        return !decoded.identity;
    } catch (...) {
        return false;
    }
}

bool is_signing_identity(std::string_view text) noexcept {
    try {
        std::string trimmed = trim_ascii(text);
        WipeString wipe_trimmed{trimmed};
        DecodedKey decoded = decode_key(trimmed);
        if (decoded.identity && !decoded.data.empty()) OPENSSL_cleanse(decoded.data.data(), decoded.data.size());
        return decoded.identity;
    } catch (...) {
        return false;
    }
}

void sign_detached(std::istream& payload, std::ostream& signature_out, std::string_view identity) {
    std::string trimmed = trim_ascii(identity);
    WipeString wipe_trimmed{trimmed};
    DecodedKey decoded = decode_key(trimmed);
    if (!decoded.identity) throw Error("signing requires a signing identity, not a public key");
    const AlgDesc& alg = *decoded.alg;
    if (!provider_supports(alg)) {
        throw Error(std::string("signature algorithm '") + alg.name + "' is not available in the OpenSSL provider");
    }
    {
        Bytes& seed = decoded.data;
        struct WipeDecoded {
            Bytes& b;
            ~WipeDecoded() {
                if (!b.empty()) OPENSSL_cleanse(b.data(), b.size());
            }
        } wipe_seed{seed};
        Bytes pub = derive_public_raw(alg, View(seed));
        const std::string key_id = key_id_hex(alg, View(pub));
        Bytes key_id_raw(key_id.size() / 2);
        for (std::size_t i = 0; i < key_id_raw.size(); ++i) {
            auto hexval = [](char c) -> Byte {
                return static_cast<Byte>(c >= 'a' ? c - 'a' + 10 : c - '0');
            };
            key_id_raw[i] = static_cast<Byte>((hexval(key_id[2 * i]) << 4) | hexval(key_id[2 * i + 1]));
        }
        PayloadDigest digest = digest_payload(payload);
        Bytes message = build_signed_message(alg, View(key_id_raw), digest.size, View(digest.sha256));
        Bytes signature = sign_raw(alg, View(seed), View(message));
        Bytes envelope = build_envelope(alg, View(key_id_raw), digest.size, View(digest.sha256), View(signature));
        signature_out.write(reinterpret_cast<const char*>(envelope.data()), static_cast<std::streamsize>(envelope.size()));
        signature_out.flush();
        if (!signature_out.good()) throw Error("signature output write failed");
    }
}

SignatureFileInfo parse_detached_signature(std::istream& signature_in) {
    Bytes bytes;
    bytes.resize(max_envelope_size + 1);
    signature_in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    const std::streamsize n = signature_in.gcount();
    if (n < 0) throw Error("signature read failed");
    if (signature_in.bad()) throw Error("signature read failed");
    bytes.resize(static_cast<std::size_t>(n));
    if (bytes.size() > max_envelope_size) throw SignatureError("malformed detached signature: file is too large");
    ParsedEnvelope env = parse_envelope(View(bytes));
    SignatureFileInfo info;
    info.algorithm = env.alg->alg;
    info.key_id = hex_string(View(env.key_id));
    info.payload_size = env.payload_len;
    info.payload_sha256 = hex_string(View(env.payload_sha256));
    info.signature_bytes = env.signature.size();
    return info;
}

SignatureVerification verify_detached(std::istream& payload, std::istream& signature_in,
                                      std::span<const std::string> trusted_public_keys) {
    if (trusted_public_keys.empty()) throw SignatureError("no trusted signing keys configured");
    // Read the bounded envelope (at most one byte beyond the maximum to detect trailing data).
    Bytes bytes(max_envelope_size + 1, 0);
    signature_in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    const std::streamsize n = signature_in.gcount();
    if (n < 0 || signature_in.bad()) throw Error("signature read failed");
    bytes.resize(static_cast<std::size_t>(n));
    if (bytes.size() > max_envelope_size) throw SignatureError("malformed detached signature: file is too large");
    ParsedEnvelope env = parse_envelope(View(bytes));

    struct Trusted {
        const AlgDesc* alg;
        Bytes raw;
        std::string key_id;
        std::string text;
    };
    std::vector<Trusted> trusted;
    for (const auto& key_text : trusted_public_keys) {
        const std::string trimmed = trim_ascii(key_text);
        DecodedKey decoded;
        try {
            decoded = decode_key(trimmed);
        } catch (const Error& e) {
            throw Error(std::string("invalid trusted signing public key: ") + e.what());
        }
        if (decoded.identity) throw Error("invalid trusted signing public key: got a signing identity");
        Trusted t;
        t.alg = decoded.alg;
        t.key_id = key_id_hex(*decoded.alg, View(decoded.data));
        t.text = encode_public_key(*decoded.alg, View(decoded.data));
        t.raw = std::move(decoded.data);
        trusted.push_back(std::move(t));
    }
    const Trusted* signer = nullptr;
    const std::string envelope_key_id = hex_string(View(env.key_id));
    for (const auto& t : trusted) {
        if (t.alg->id == env.alg->id && t.key_id == envelope_key_id) {
            signer = &t;
            break;
        }
    }
    if (signer == nullptr) {
        throw SignatureError("signature was made by an untrusted signer (algorithm " + std::string(env.alg->name) +
                             ", key id " + envelope_key_id + ")");
    }
    if (!provider_supports(*env.alg)) {
        throw Error(std::string("signature algorithm '") + env.alg->name + "' is not available in the OpenSSL provider");
    }
    Bytes message = build_signed_message(*env.alg, View(env.key_id), env.payload_len, View(env.payload_sha256));
    if (!verify_raw(*env.alg, View(signer->raw), View(message), View(env.signature))) {
        throw SignatureError("signature verification failed: signature is invalid for the trusted signer key " +
                             signer->key_id);
    }
    PayloadDigest digest = digest_payload(payload);
    if (digest.size != env.payload_len ||
        !detail::constant_time_equal(View(digest.sha256), View(env.payload_sha256))) {
        throw SignatureError("payload does not match the signed digest (size or SHA-256 mismatch)");
    }
    SignatureVerification out;
    out.verified = true;
    out.algorithm = env.alg->alg;
    out.key_id = signer->key_id;
    out.trusted_public_key = signer->text;
    out.payload_size = env.payload_len;
    out.payload_sha256 = hex_string(View(env.payload_sha256));
    return out;
}

} // namespace bloom::seal
