// Focused unit tests for the crypto provider, immutable suite descriptors,
// recipient dispatch, secret lifecycle and malformed/low-order inputs.
// Built only with -DBLOOM_SEAL_TESTING (test library + test RNG seam).
#include "internal.hpp"
#include "keychain.hpp"
#include "keyring.hpp"
#include "plugin.hpp"
#include "recipient.hpp"
#include "ssh.hpp"
#include "tag.hpp"
#include "wipe_stream.hpp"
#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <iostream>
#include <limits>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <type_traits>
#include <vector>
#include <filesystem>
#ifndef _WIN32
#include <cstdlib>
#include <unistd.h>
#endif
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

using namespace bloom::seal;
using namespace bloom::seal::detail;
using namespace bloom::seal::crypto;
namespace rcpt = bloom::seal::recipient;

namespace {
int passed = 0;
void expect(bool ok, const std::string& name) {
    if (!ok) throw std::runtime_error("FAILED: " + name);
    ++passed;
    std::cout << "PASS " << name << "\n";
}

Byte hexval(char c) {
    if (c >= '0' && c <= '9') return static_cast<Byte>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<Byte>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<Byte>(c - 'A' + 10);
    throw std::runtime_error("bad hex digit");
}
Bytes hex(std::string_view s) {
    if (s.size() % 2) throw std::runtime_error("odd hex length");
    Bytes out;
    out.reserve(s.size() / 2);
    for (std::size_t i = 0; i < s.size(); i += 2) {
        out.push_back(static_cast<Byte>((hexval(s[i]) << 4) | hexval(s[i + 1])));
    }
    return out;
}
bool eq(View a, View b) { return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin()); }
bool eq(View a, const Bytes& b) { return eq(a, View(b)); }
bool eq(const Secret& a, const Bytes& b) { return eq(View(a), View(b)); }
std::string text(View v) { return std::string(reinterpret_cast<const char*>(v.data()), v.size()); }
Bytes from_text(std::string_view s) { return Bytes(s.begin(), s.end()); }
Bytes fixed_seed(Byte base = 0x11, std::size_t n = 32) {
    Bytes b(n);
    for (std::size_t i = 0; i < b.size(); ++i) b[i] = static_cast<Byte>(base + i);
    return b;
}

struct TestRng {
    explicit TestRng(const Bytes& b) { set_test_rng(b); }
    TestRng(const TestRng&) = delete;
    TestRng& operator=(const TestRng&) = delete;
    ~TestRng() { clear_test_rng(); }
};

// Compile-time invariants: sensitive containers are non-copyable, movable, and
// every suite descriptor is an immutable constant.
static_assert(!std::is_copy_constructible_v<Secret>);
static_assert(!std::is_copy_assignable_v<Secret>);
static_assert(std::is_nothrow_move_constructible_v<Secret>);
static_assert(std::is_nothrow_move_assignable_v<Secret>);
static_assert(!std::is_copy_constructible_v<Decoded>);
static_assert(!std::is_copy_assignable_v<Decoded>);
static_assert(std::is_nothrow_move_constructible_v<Decoded>);
static_assert(!std::is_copy_constructible_v<KeyPair>);
static_assert(!std::is_copy_assignable_v<KeyPair>);
static_assert(std::is_nothrow_move_constructible_v<KeyPair>);
static_assert(!std::is_move_assignable_v<KeyPair>);
static_assert(std::is_copy_constructible_v<rcpt::Stanza>); // stanza bodies are ciphertext/public data
static_assert(std::is_const_v<decltype(chacha20_poly1305)>);
static_assert(std::is_const_v<decltype(x25519_suite)>);
static_assert(std::is_const_v<decltype(xwing_suite)>);
static_assert(std::is_const_v<decltype(rcpt::hybrid_xwing_wrap)>);
static_assert(std::is_const_v<decltype(rcpt::legacy_x25519_wrap)>);
static_assert(std::is_const_v<decltype(rcpt::scrypt_suite)>);
static_assert(chacha20_poly1305.key_size == 32 && chacha20_poly1305.nonce_size == 12 && chacha20_poly1305.tag_size == 16);
static_assert(x25519_suite.key_size == 32 && x25519_suite.shared_size == 32);
static_assert(xwing_suite.kem_id == 0x647a && xwing_suite.kdf_id == 0x0001 && xwing_suite.aead_id == 0x0003);
static_assert(xwing_suite.hpke_suite_id == std::array<Byte, 10>{'H', 'P', 'K', 'E', 0x64, 0x7a, 0, 1, 0, 3});
static_assert(xwing_suite.combiner_label == std::array<Byte, 6>{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c});
static_assert(xwing_suite.public_key_size == 1216 && xwing_suite.ciphertext_size == 1120);
static_assert(rcpt::hybrid_xwing_wrap.share_size == xwing_suite.ciphertext_size);
static_assert(rcpt::hybrid_xwing_wrap.hpke_info == "age-encryption.org/mlkem768x25519");
static_assert(rcpt::legacy_x25519_wrap.hkdf_info == "age-encryption.org/v1/X25519");
static_assert(rcpt::scrypt_suite.label == "age-encryption.org/v1/scrypt");
static_assert(rcpt::scrypt_suite.salt_size == 16 && rcpt::scrypt_suite.default_log_n == 18 &&
              rcpt::scrypt_suite.hard_max_log_n == 20);
static_assert(rcpt::wrap_suite_for_stanza("mlkem768x25519") == &rcpt::hybrid_xwing_wrap);
static_assert(rcpt::wrap_suite_for_stanza("X25519") == &rcpt::legacy_x25519_wrap);
static_assert(rcpt::wrap_suite_for_stanza("unknown") == nullptr);
static_assert(rcpt::wrap_suite_for_recipient_hrp("bloomseal-pq") == &rcpt::hybrid_xwing_wrap);
static_assert(rcpt::wrap_suite_for_recipient_hrp("bloomseal-legacy") == &rcpt::legacy_x25519_wrap);
static_assert(rcpt::wrap_suite_for_identity_hrp("bloomseal-secret-key-pq-") == &rcpt::hybrid_xwing_wrap);
static_assert(rcpt::wrap_suite_for_identity_hrp("bloomseal-secret-key-") == &rcpt::legacy_x25519_wrap);
// Silent legacy input aliases stay accepted.
static_assert(rcpt::wrap_suite_for_recipient_hrp("age1pq") == &rcpt::hybrid_xwing_wrap);
static_assert(rcpt::wrap_suite_for_recipient_hrp("age") == &rcpt::legacy_x25519_wrap);
static_assert(rcpt::wrap_suite_for_identity_hrp("age-secret-key-pq-") == &rcpt::hybrid_xwing_wrap);
static_assert(rcpt::wrap_suite_for_identity_hrp("age-secret-key-") == &rcpt::legacy_x25519_wrap);
static_assert(rcpt::wrap_suite_for_kind(RecipientKind::hybrid_pq) == &rcpt::hybrid_xwing_wrap);

void test_rfc_hkdf() {
    // RFC 5869 Appendix A.1 (SHA-256, L=42).
    {
        Bytes ikm(22, 0x0b), salt = hex("000102030405060708090a0b0c"), info = hex("f0f1f2f3f4f5f6f7f8f9");
        auto okm = hkdf(ikm, salt, text(info), 42);
        expect(eq(okm, hex("3cb25f25faacd57a90434f64d0362f2a"
                           "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                           "34007208d5b887185865")), "RFC 5869 HKDF-SHA256 test case 1 (42 bytes)");
        auto okm32 = hkdf(ikm, salt, text(info));
        expect(okm32.size() == 32 && eq(okm32, View(okm).first(32)), "HKDF default 32 bytes equals RFC 5869 case 1 prefix");
        auto okm32b = hkdf(ikm, salt, text(info), 32);
        expect(eq(okm32b, View(okm).first(32)), "HKDF explicit 32 bytes equals default");
    }
    // RFC 5869 Appendix A.2 (SHA-256, L=82, multi-block).
    {
        Bytes ikm = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
                        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
                        "404142434445464748494a4b4c4d4e4f");
        Bytes salt = hex("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
                         "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
                         "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
        Bytes info = hex("b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
                         "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
                         "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        auto okm = hkdf(ikm, salt, text(info), 82);
        expect(eq(okm, hex("b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                           "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                           "cc30c58179ec3e87c14c01d5c1f3434f1d87")), "RFC 5869 HKDF-SHA256 test case 2 (82 bytes)");
    }
    // RFC 5869 Appendix A.3 (SHA-256, zero-length salt and info).
    {
        Bytes ikm(22, 0x0b);
        auto okm = hkdf(ikm, View{}, "", 42);
        expect(eq(okm, hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
                           "9d201395faa4b61a96c8")), "RFC 5869 HKDF-SHA256 test case 3 (empty salt/info)");
    }
    // EVP HKDF must be byte-identical to the manual RFC 5869 extract/expand
    // construction used previously by the age code.
    {
        auto manual = [](View key, View salt, std::string_view info) {
            auto prk = hmac(salt, key);
            const Byte one = 1;
            Bytes input = from_text(info);
            input.push_back(one);
            return hmac(prk, input);
        };
        Bytes key = fixed_seed(0x10), salt = fixed_seed(0x40, 16);
        expect(eq(hkdf(key, salt, "age-encryption.org/v1/X25519"), manual(key, salt, "age-encryption.org/v1/X25519")),
               "EVP HKDF equals manual extract/expand (age label)");
        expect(eq(hkdf(key, salt, "header"), manual(key, salt, "header")), "EVP HKDF equals manual extract/expand (header)");
        expect(eq(hkdf(View{}, View{}, ""), manual(View{}, View{}, "")), "EVP HKDF accepts empty key/salt/info");
    }
    {
        bool threw = false;
        try { (void)hkdf(fixed_seed(), View{}, "x", 0); } catch (const Error&) { threw = true; }
        expect(threw, "HKDF rejects zero output length");
        threw = false;
        try { (void)hkdf(fixed_seed(), View{}, "x", 255 * 32 + 1); } catch (const Error&) { threw = true; }
        expect(threw, "HKDF rejects output length above 255*HashLen");
    }
}

void test_rfc_hmac() {
    expect(eq(hmac(Bytes(20, 0x0b), from_text("Hi There")),
              hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")),
           "RFC 4231 HMAC-SHA-256 test case 1");
    expect(eq(hmac(Bytes(20, 0xaa), Bytes(50, 0xdd)),
              hex("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe")),
           "RFC 4231 HMAC-SHA-256 test case 3");
    expect(eq(hmac(Bytes(131, 0xaa), from_text("Test Using Larger Than Block-Size Key - Hash Key First")),
              hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")),
           "RFC 4231 HMAC-SHA-256 test case 6 (oversized key)");
}

void test_scrypt() {
    // RFC 7914 Section 12 vector 3 (P="pleaseletmein", S="SodiumChloride",
    // N=16384, r=8, p=1); the age provider emits the first 32 of 64 bytes.
    {
        auto dk = scrypt("pleaseletmein", bytes("SodiumChloride"), 14, 20);
        expect(eq(dk, hex("7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2")),
               "RFC 7914 scrypt vector 3 (first 32 bytes)");
    }
    // Known answer for the age profile (r=8, p=1, N=1024, P="password", S="NaCl").
    {
        auto dk = scrypt("password", bytes("NaCl"), 10, 20);
        expect(eq(dk, hex("27b418c674c769d12501fbb1f53bac32df6514c0f28d043872b148b348961a79")),
               "scrypt r=8 p=1 N=1024 known answer");
    }
    expect(scrypt("pw", bytes("salt"), 1, 20).size() == 32, "scrypt minimum work factor accepted");
    auto rejects = [&](unsigned log_n, unsigned max_log_n, const std::string& name) {
        bool threw = false;
        try { (void)scrypt("pw", bytes("salt"), log_n, max_log_n); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    rejects(0, 20, "scrypt rejects work factor zero");
    rejects(11, 10, "scrypt enforces caller policy maximum");
    rejects(21, 25, "scrypt enforces hard 2^20 work-factor cap");
}

void test_aead_failures() {
    Bytes key = fixed_seed(0x30), plain = from_text("authenticated payload"), aad = from_text("aad");
    Nonce nonce{};
    nonce[0] = 7;
    auto ct = seal(key, nonce, plain, aad);
    expect(ct.size() == plain.size() + 16, "AEAD ciphertext length includes 16-byte tag");
    // Empty plaintext still authenticates with a tag.
    auto empty_ct = seal(key, nonce, View{});
    expect(empty_ct.size() == 16, "AEAD empty plaintext produces tag only");
    auto empty_open = open(key, nonce, empty_ct);
    expect(empty_open && empty_open->empty(), "AEAD opens empty plaintext");
    // Authentication failures are reported as nullopt, never plaintext.
    auto bad_tag = ct; bad_tag.back() ^= 1;
    expect(!open(key, nonce, bad_tag, aad).has_value(), "AEAD rejects modified tag");
    auto bad_ct = ct; bad_ct[0] ^= 1;
    expect(!open(key, nonce, bad_ct, aad).has_value(), "AEAD rejects modified ciphertext");
    auto bad_aad = aad; bad_aad[0] ^= 1;
    expect(!open(key, nonce, ct, bad_aad).has_value(), "AEAD rejects modified AAD");
    Nonce other_nonce = nonce; other_nonce[1] ^= 1;
    expect(!open(key, other_nonce, ct, aad).has_value(), "AEAD rejects wrong nonce");
    Bytes other_key = key; other_key[0] ^= 1;
    expect(!open(other_key, nonce, ct, aad).has_value(), "AEAD rejects wrong key");
    expect(open(key, nonce, ct).has_value() == false, "AEAD rejects missing AAD");
    // Input validation failures throw rather than silently truncating.
    auto rejects = [&](auto&& fn, const std::string& name) {
        bool threw = false;
        try { fn(); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    rejects([&] { (void)seal(Bytes(31), nonce, plain); }, "AEAD seal rejects short key");
    rejects([&] { (void)seal(Bytes(33), nonce, plain); }, "AEAD seal rejects long key");
    rejects([&] { (void)open(Bytes(31), nonce, ct); }, "AEAD open rejects short key");
    rejects([&] { (void)open(key, nonce, Bytes(15)); }, "AEAD open rejects ciphertext shorter than tag");
    rejects([&] { (void)open(key, nonce, Bytes{}); }, "AEAD open rejects empty ciphertext");
}

void test_descriptors_and_secret_lifecycle() {
    expect(xwing_suite.hpke_suite_id == std::array<Byte, 10>{'H', 'P', 'K', 'E', 0x64, 0x7a, 0, 1, 0, 3},
           "X-Wing HPKE suite ID is HPKE || 647a || 0001 || 0003");
    expect(rcpt::wrap_suite_for_stanza("mlkem768x25519") == &rcpt::hybrid_xwing_wrap, "stanza dispatch hybrid descriptor");
    expect(rcpt::wrap_suite_for_stanza("X25519") == &rcpt::legacy_x25519_wrap, "stanza dispatch legacy descriptor");
    expect(rcpt::wrap_suite_for_stanza("scrypt") == nullptr, "scrypt is not an asymmetric wrap suite");
    expect(rcpt::wrap_suite_for_stanza("unknown") == nullptr, "unknown stanza has no wrap suite");
    expect(rcpt::wrap_suite_for_recipient_hrp("bloomseal-pq") == &rcpt::hybrid_xwing_wrap, "recipient HRP hybrid descriptor");
    expect(rcpt::wrap_suite_for_recipient_hrp("bloomseal-legacy") == &rcpt::legacy_x25519_wrap, "recipient HRP legacy descriptor");
    expect(rcpt::wrap_suite_for_recipient_hrp("age1pq") == &rcpt::hybrid_xwing_wrap, "legacy recipient HRP hybrid alias");
    expect(rcpt::wrap_suite_for_recipient_hrp("age") == &rcpt::legacy_x25519_wrap, "legacy recipient HRP legacy alias");
    expect(rcpt::wrap_suite_for_recipient_hrp("age1") == nullptr, "unknown recipient HRP rejected");
    expect(rcpt::wrap_suite_for_recipient_hrp("bloomseal-xw") == nullptr, "native recipient HRP is not a wire wrap suite");
    expect(rcpt::wrap_suite_for_identity_hrp("bloomseal-secret-key-pq-") == &rcpt::hybrid_xwing_wrap, "identity HRP hybrid descriptor");
    expect(rcpt::wrap_suite_for_identity_hrp("bloomseal-secret-key-") == &rcpt::legacy_x25519_wrap, "identity HRP legacy descriptor");
    expect(rcpt::wrap_suite_for_identity_hrp("age-secret-key-pq-") == &rcpt::hybrid_xwing_wrap, "legacy identity HRP hybrid alias");
    expect(rcpt::wrap_suite_for_identity_hrp("age-secret-key-") == &rcpt::legacy_x25519_wrap, "legacy identity HRP legacy alias");
    expect(rcpt::wrap_suite_for_identity_hrp("age-secret-key-x-") == nullptr, "unknown identity HRP rejected");
    expect(rcpt::wrap_suite_for_identity_hrp("bloomseal-secret-key-x-") == nullptr, "unknown new identity HRP rejected");
    expect(rcpt::wrap_suite_for_kind(static_cast<RecipientKind>(99)) == nullptr, "unknown recipient kind rejected");
    expect(rcpt::hybrid_xwing_wrap.body_size == chacha20_poly1305.tag_size + 16 &&
           rcpt::legacy_x25519_wrap.body_size == chacha20_poly1305.tag_size + 16,
           "wrap body size matches 16-byte file key plus AEAD tag");
    expect(rcpt::wrap_suites.size() == 2, "exactly two asymmetric wrap suites are registered");

    // Secret move constructor/assignment and self-move.
    {
        Secret a(4);
        Bytes seed4 = fixed_seed(1, 4);
        std::copy(seed4.begin(), seed4.end(), a.data());
        Secret b(std::move(a));
        expect(a.empty() && b.size() == 4 && b[0] == 1, "Secret move constructor transfers and empties source");
        Secret c(2);
        c = std::move(b);
        expect(c.size() == 4 && c[3] == 4 && b.empty(), "Secret move assignment transfers and cleanses old value");
        Secret& self = c;
        c = std::move(self);
        expect(c.size() == 4 && c[0] == 1, "Secret self-move assignment preserves value");
        std::optional<Secret> opt;
        opt.emplace(std::move(c));
        expect(opt && opt->size() == 4 && c.empty(), "Secret moves into optional");
    }
    expect(constant_time_equal(bytes("same"), bytes("same")), "constant-time equality accepts equal views");
    expect(!constant_time_equal(bytes("same"), bytes("diff")), "constant-time equality rejects different bytes");
    expect(!constant_time_equal(bytes("same"), bytes("same!")), "constant-time equality rejects different lengths");
    expect(constant_time_equal(View{}, View{}), "constant-time equality accepts empty views");

    // Decoded key material is move-only and survives a move.
    {
        Bytes seed = fixed_seed(0x22);
        Decoded d = unbech32(bech32("bloomseal-secret-key-", seed));
        expect(d.hrp == "bloomseal-secret-key-" && eq(d.data, seed), "Bech32 Decoded holds HRP and secret key bytes");
        Decoded moved(std::move(d));
        expect(moved.hrp == "bloomseal-secret-key-" && eq(moved.data, seed) && d.data.empty(), "Decoded move cleanses source");
    }

    // KeyPair stays move-only and both kinds derive the expected recipient.
    for (auto kind : {RecipientKind::hybrid_pq, RecipientKind::legacy_x25519}) {
        KeyPair original = generate_identity(kind);
        const std::string recipient = original.recipient;
        const std::string identity = original.identity;
        expect(recipient == derive_recipient(identity), "derive_recipient matches generated recipient");
        expect(identity.starts_with(kind == RecipientKind::hybrid_pq ? "BLOOMSEAL-SECRET-KEY-PQ-1" : "BLOOMSEAL-SECRET-KEY-1"),
               "generated identity has uppercase Bech32 HRP");
        expect(recipient.starts_with(kind == RecipientKind::hybrid_pq ? "bloomseal-pq1" : "bloomseal-legacy1"),
               "generated recipient uses canonical bloomseal-* HRP");
        KeyPair moved(std::move(original));
        expect(moved.identity == identity && moved.recipient == recipient, "moved KeyPair retains identity and recipient");
    }
    {
        bool threw = false;
        try { (void)generate_identity(static_cast<RecipientKind>(42)); } catch (const Error&) { threw = true; }
        expect(threw, "unknown RecipientKind rejected by generate_identity");
    }
}

void test_encoding() {
    for (std::size_t n = 0; n <= 8; ++n) {
        Bytes b = fixed_seed(0x50, n);
        auto unpadded = b64(b, false);
        auto padded = b64(b, true);
        expect(unpadded.find('=') == std::string::npos, "unpadded base64 has no padding (n=" + std::to_string(n) + ")");
        expect(unb64(unpadded, false) == b, "base64 unpadded round trip (n=" + std::to_string(n) + ")");
        expect(unb64(padded, true) == b, "base64 padded round trip (n=" + std::to_string(n) + ")");
    }
    auto rejects = [&](auto&& fn, const std::string& name) {
        bool threw = false;
        try { fn(); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    rejects([] { (void)unb64("AQ==", false); }, "base64 rejects padding when unpadded expected");
    rejects([] { (void)unb64("AQ", true); }, "base64 rejects missing padding in padded mode");
    rejects([] { (void)unb64("AB"); }, "base64 rejects noncanonical trailing bits");
    rejects([] { (void)unb64("A"); }, "base64 rejects length 1 modulo 4");
    rejects([] { (void)unb64("!!!!"); }, "base64 rejects invalid alphabet");
    Bytes seed = fixed_seed(0x77);
    auto encoded = bech32("bloomseal-legacy", seed);
    auto decoded = unbech32(encoded);
    expect(decoded.hrp == "bloomseal-legacy" && eq(decoded.data, seed), "Bech32 round trip");
    expect(encoded.starts_with("bloomseal-legacy1"), "Bech32 appends the separator and payload to long HRPs");
    auto upper = bech32("bloomseal-secret-key-", seed, true);
    auto upper_decoded = unbech32(upper);
    expect(upper_decoded.hrp == "bloomseal-secret-key-" && eq(upper_decoded.data, seed), "uppercase Bech32 round trip");
    expect(upper.starts_with("BLOOMSEAL-SECRET-KEY-1"), "uppercase Bech32 identity prefix");
    rejects([&] { auto bad = encoded; bad.back() = bad.back() == 'q' ? 'p' : 'q'; (void)unbech32(bad); }, "Bech32 rejects bad checksum");
    rejects([&] { auto mixed = encoded; mixed[0] = 'A'; (void)unbech32(mixed); }, "Bech32 rejects mixed case");
    rejects([&] { (void)unbech32(std::string(4097, 'a') + "1qqqqqq"); }, "Bech32 rejects oversized input");
    rejects([] { (void)unbech32("bloomseal-pq1!!!!"); }, "Bech32 rejects invalid symbols");
}

void test_malformed_mlkem() {
    Bytes seed = fixed_seed(0x21), pk = pq_public(seed);
    expect(pk.size() == xwing_suite.public_key_size, "pq_public emits 1216-byte hybrid public key");
    auto good = pq_encap(pk);
    expect(good.enc.size() == xwing_suite.ciphertext_size, "pq_encap emits 1120-byte hybrid ciphertext");
    expect(eq(pq_decap(seed, good.enc), good.shared), "pq_decap recovers encapsulated shared secret");

    // Malformed ML-KEM-768 public keys: non-canonical coefficient >= q or wrong length.
    auto rejects_encap = [&](const Bytes& bad_pk, const std::string& name) {
        bool threw = false;
        try { (void)pq_encap(bad_pk); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    rejects_encap(Bytes(1216, 0xff), "pq_encap rejects all-0xff ML-KEM public key");
    Bytes noncanonical = pk;
    noncanonical[0] = 0x01;
    noncanonical[1] = static_cast<Byte>((noncanonical[1] & 0xf0) | 0x0d); // coefficient 0 = 3329 = q
    rejects_encap(noncanonical, "pq_encap rejects ML-KEM coefficient equal to q");
    rejects_encap(Bytes(1215, 0), "pq_encap rejects short hybrid public key");
    rejects_encap(Bytes(1217, 0), "pq_encap rejects long hybrid public key");

    // Malformed ML-KEM-768 ciphertext: FIPS 203 implicit rejection yields a
    // different secret (no exception, no fallback to the real one).
    Bytes corrupted = good.enc;
    corrupted[0] ^= 0x01;
    Secret bad_secret = pq_decap(seed, corrupted);
    expect(!eq(bad_secret, good.shared), "corrupted ML-KEM ciphertext yields implicit-rejection secret");
    Bytes all_ff = good.enc;
    std::fill(all_ff.begin(), all_ff.begin() + static_cast<std::ptrdiff_t>(xwing_suite.mlkem_ciphertext_size), 0xff);
    Secret bad_ff = pq_decap(seed, all_ff);
    expect(!eq(bad_ff, good.shared), "all-0xff ML-KEM ciphertext yields implicit-rejection secret");

    // Low-order X25519 component of the hybrid ciphertext must abort, not fall back.
    Bytes low_order = good.enc;
    std::fill(low_order.begin() + static_cast<std::ptrdiff_t>(xwing_suite.mlkem_ciphertext_size), low_order.end(), 0);
    bool threw = false;
    try { (void)pq_decap(seed, low_order); } catch (const Error&) { threw = true; }
    expect(threw, "pq_decap rejects low-order X25519 component");

    auto rejects_decap = [&](View s, View enc, const std::string& name) {
        bool threw = false;
        try { (void)pq_decap(s, enc); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    rejects_decap(Bytes(31), good.enc, "pq_decap rejects wrong seed size");
    rejects_decap(seed, Bytes(1119), "pq_decap rejects short encapsulation");
    rejects_decap(seed, Bytes(1121), "pq_decap rejects long encapsulation");
    bool pub_threw = false;
    try { (void)pq_public(Bytes(31)); } catch (const Error&) { pub_threw = true; }
    expect(pub_threw, "pq_public rejects wrong seed size");

    // Full age decrypt: corrupting the ML-KEM ciphertext part fails the AEAD
    // unwrap (authentication error, no output); a low-order X25519 share aborts.
    KeyPair keys = generate_identity(RecipientKind::hybrid_pq);
    std::string ciphertext;
    {
        std::istringstream in("malformed ml-kem ciphertext regression payload");
        std::ostringstream out;
        std::vector<std::string> recs{keys.recipient};
        encrypt(in, out, recs);
        ciphertext = out.str();
    }
    const std::string prefix = "-> mlkem768x25519 ";
    const auto pos = ciphertext.find(prefix);
    const auto eol = ciphertext.find('\n', pos);
    expect(pos != std::string::npos && eol != std::string::npos, "hybrid ciphertext contains mlkem768x25519 stanza");
    Bytes share = unb64(ciphertext.substr(pos + prefix.size(), eol - (pos + prefix.size())));
    expect(share.size() == xwing_suite.ciphertext_size, "hybrid stanza share has expected size");
    auto rebuild = [&](const Bytes& s) {
        return ciphertext.substr(0, pos + prefix.size()) + b64(s) + ciphertext.substr(eol);
    };
    std::vector<std::string> ids{keys.identity};
    auto decrypt_result = [&](const std::string& blob) {
        std::istringstream in(blob);
        std::ostringstream out;
        bool accepted = false, auth_error = false, other_error = false;
        try { decrypt(in, out, ids); accepted = true; }
        catch (const AuthenticationError&) { auth_error = true; }
        catch (const Error&) { other_error = true; }
        return std::tuple{accepted, auth_error, other_error, out.str()};
    };
    Bytes bad_ml = share;
    bad_ml[0] ^= 1;
    auto [accepted_ml, auth_ml, other_ml, out_ml] = decrypt_result(rebuild(bad_ml));
    expect(!accepted_ml && auth_ml && !other_ml && out_ml.empty(),
           "corrupted ML-KEM ciphertext in age file fails unwrap authentication with no output");
    Bytes bad_x = share;
    std::fill(bad_x.begin() + static_cast<std::ptrdiff_t>(xwing_suite.mlkem_ciphertext_size), bad_x.end(), 0);
    auto [accepted_x, auth_x, other_x, out_x] = decrypt_result(rebuild(bad_x));
    expect(!accepted_x && !auth_x && other_x && out_x.empty(),
           "low-order X25519 share in age file aborts decryption with no output");
}

void test_provider_failures() {
    Secret zero(0);
    expect(zero.empty(), "zero-length Secret is empty");
    expect(random_bytes(0).empty(), "random_bytes(0) returns empty");
    expect(random_secret(0).empty(), "random_secret(0) returns empty");
    auto rejects = [&](auto&& fn, const std::string& name) {
        bool threw = false;
        try { fn(); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    rejects([] { (void)random_bytes(static_cast<std::size_t>(INT_MAX) + 1); }, "random_bytes rejects length above INT_MAX");
    rejects([&] { (void)random_secret(std::numeric_limits<std::size_t>::max()); }, "random_secret rejects length above INT_MAX");
    rejects([] { (void)x_public(Bytes(31)); }, "x_public rejects wrong key size");
    rejects([] { (void)x_shared(Bytes(31), Bytes(32)); }, "x_shared rejects short private key");
    rejects([] { (void)x_shared(Bytes(32), Bytes(33)); }, "x_shared rejects wrong peer key size");
    {
        TestRng rng(Bytes{1, 2, 3, 4});
        expect(test_rng_active(), "test RNG seam active while installed");
        expect(random_bytes(2) == Bytes({1, 2}), "test RNG drives random_bytes");
        Secret s = random_secret(1);
        expect(eq(s, Bytes{3}), "test RNG drives random_secret");
        bool exhausted = false;
        try { (void)random_bytes(2); } catch (const Error&) { exhausted = true; }
        expect(exhausted, "test RNG exhaustion is a provider error");
    }
    expect(!test_rng_active(), "test RNG seam cleared on scope exit");
    {
        TestRng rng(Bytes{42});
        Secret s = random_secret(1);
        expect(eq(s, Bytes{42}), "random_secret uses the test-only seam");
    }
    expect(shake(fixed_seed()).size() == xwing_suite.expanded_seed_size, "SHAKE256 expands X-Wing seed to 96 bytes");
}

void test_recipient_and_policy_failures() {
    auto rejects = [&](auto&& fn, const std::string& name) {
        bool threw = false;
        try { fn(); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    rejects([] { (void)derive_recipient("not-a-bech32-key"); }, "derive_recipient rejects invalid Bech32");
    rejects([] { (void)derive_recipient(bech32("bloomseal-secret-key-x-", fixed_seed(), true)); },
            "derive_recipient rejects unsupported identity HRP");
    rejects([] { (void)derive_recipient(bech32("bloomseal-secret-key-", Bytes(31), true)); },
            "derive_recipient rejects wrong identity length");
    rejects([] { (void)derive_recipient(bech32("bloomseal-secret-key-pq-", Bytes(33), true)); },
            "derive_recipient rejects wrong hybrid identity length");
    {
        // Legacy identity and recipient strings are accepted silently and
        // canonicalize to the new bloomseal-* forms.
        const std::string legacy_pq_identity = bech32("age-secret-key-pq-", fixed_seed(0x41), true);
        const std::string canonical_identity = bech32("bloomseal-secret-key-pq-", fixed_seed(0x41), true);
        const std::string legacy_pq_recipient = bech32("age1pq", pq_public(fixed_seed(0x41)));
        const std::string canonical_recipient = bech32("bloomseal-pq", pq_public(fixed_seed(0x41)));
        expect(derive_recipient(legacy_pq_identity) == canonical_recipient, "legacy hybrid identity derives canonical bloomseal-pq recipient");
        expect(derive_recipient(canonical_identity) == canonical_recipient, "canonical hybrid identity derives canonical recipient");
        expect(describe_recipient(legacy_pq_recipient).recipient == canonical_recipient, "legacy hybrid recipient canonicalizes");
        const std::string legacy_x_identity = bech32("age-secret-key-", fixed_seed(0x42), true);
        const std::string legacy_x_recipient = bech32("age", x_public(fixed_seed(0x42)));
        const std::string canonical_x_recipient = bech32("bloomseal-legacy", x_public(fixed_seed(0x42)));
        expect(derive_recipient(legacy_x_identity) == canonical_x_recipient, "legacy X25519 identity derives canonical bloomseal-legacy recipient");
        expect(describe_recipient(legacy_x_recipient).recipient == canonical_x_recipient, "legacy X25519 recipient canonicalizes");
        expect(describe_recipient(canonical_x_recipient).kind == "legacy-x25519" && describe_recipient(canonical_x_recipient).deprecated,
               "canonical bloomseal-legacy recipient is classified as deprecated classical X25519");
    }

    auto encrypt_rejected = [&](const std::vector<std::string>& recs, const Policy& policy,
                                const std::string& name) {
        std::istringstream in("recipient policy failure payload");
        std::ostringstream out;
        bool threw = false;
        try { encrypt(in, out, recs, policy); } catch (const Error&) { threw = true; }
        expect(threw && out.str().empty(), name);
    };
    const std::string unknown_recipient = bech32("agex", fixed_seed());
    encrypt_rejected({unknown_recipient}, {}, "encrypt rejects unsupported recipient HRP with no output");
    encrypt_rejected({}, {}, "encrypt rejects empty recipient list with no output");
    const std::string low_order = bech32("bloomseal-legacy", Bytes(32, 0));
    Policy legacy; legacy.allow_legacy_encryption = true;
    encrypt_rejected({low_order}, legacy, "legacy encrypt to low-order recipient rejected with no output");

    auto pass_rejected = [&](std::string_view password, const Policy& policy, const std::string& name) {
        std::istringstream in("passphrase policy failure payload");
        std::ostringstream out;
        bool threw = false;
        try { encrypt_passphrase(in, out, password, policy); } catch (const Error&) { threw = true; }
        expect(threw && out.str().empty(), name);
    };
    pass_rejected("", {}, "encrypt_passphrase rejects empty passphrase with no output");
    Policy low_scrypt; low_scrypt.scrypt_max_log_n = 17;
    pass_rejected("correct horse", low_scrypt, "encrypt_passphrase enforces scrypt policy maximum with no output");
    Policy pq_only; pq_only.require_pq = true;
    pass_rejected("correct horse", pq_only, "encrypt_passphrase rejects hybrid-only policy with no output");
}

Bytes ssh_u32(std::uint32_t v) {
    return {static_cast<Byte>(v >> 24), static_cast<Byte>(v >> 16), static_cast<Byte>(v >> 8), static_cast<Byte>(v)};
}
Bytes ssh_string(View v) {
    Bytes out = ssh_u32(static_cast<std::uint32_t>(v.size()));
    out.insert(out.end(), v.begin(), v.end());
    return out;
}
Bytes ssh_string(std::string_view s) { return ssh_string(bytes(s)); }
Bytes cat(std::initializer_list<Bytes> parts) {
    Bytes out;
    for (const auto& p : parts) out.insert(out.end(), p.begin(), p.end());
    return out;
}
std::string pem_wrap(std::string_view label, const Bytes& der) {
    std::string b = b64(der, true);
    std::string out = "-----BEGIN " + std::string(label) + "-----\n";
    for (std::size_t i = 0; i < b.size(); i += 70) out += b.substr(i, 70) + "\n";
    out += "-----END " + std::string(label) + "-----\n";
    return out;
}

void test_ssh() {
    namespace sshns = bloom::seal::ssh;
    // Public key from filippo.io/age v1.4.0 agessh/agessh_test.go (public test vector).
    const std::string ed_line =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9pO5pz22JZEasoS2LEWWvJiUYI9D6l1uZc31FGYMXa user@example";
    const Bytes ed_x25519 = hex("a01ac614425f0663c8cc8063390b255fab8e06c5e69a5c038936ce0b6fca6155");
    sshns::PublicKey ed = sshns::parse_public_line(ed_line);
    expect(ed.type == "ssh-ed25519" && ed.fingerprint == "dGJ0WQ" && ed.x25519_pub == ed_x25519,
           "SSH Ed25519 public key parses with age fingerprint and X25519 conversion");
    expect(sshns::format_public(ed) ==
               "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9pO5pz22JZEasoS2LEWWvJiUYI9D6l1uZc31FGYMXa",
           "SSH Ed25519 format_public drops the comment");
    expect(sshns::format_public(sshns::parse_public_line("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9pO5pz22JZEasoS2LEWWvJiUYI9D6l1uZc31FGYMXa")) ==
               "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9pO5pz22JZEasoS2LEWWvJiUYI9D6l1uZc31FGYMXa",
           "SSH public key without comment parses");
    // 3072-bit RSA public key from filippo.io/age v1.4.0 cmd/age/testdata/rsa.txt (public test vector).
    const std::string rsa_line =
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDULTit0KUehbigbhsQaZo2oXLgMug8nTfnzDhcf5cEzdOJZyF6i5aRQbqbXIOYeTS3Shpp/iE6d60qi93JBBfveAZqr76tK7lVK8fstvAAGgbo9L9Ru5nhWX0HTlZUOodUT2E0rgAeoFzfvcZTaajzPmikrESmuaJLcdJ3crbCIyovkTxc85KbSn+Ky5grntdVR7GXve0HuIgwuSXGNyO0/hEQyhCEco4w53LZDXl3Dlxgb52u0QCsFFiQJmZ3RWnbCz2mNjM9Vo5KRt2pJ4u74lVsfXCvAqG4GsDd5WXCNRNaQ7gUdw1eSnvvcy3hxeEqLNN9tHaFCjEuyPfXfTVd3t0SlXreyoNbV75rYvZ2F6aLxyMMys+5bpnX0tu2LSq4Bvj5xIsBokjgEd3UXyj1eErsQdUJ0gghAMpXOjVbISwPAGMvUsH2unGbjvfaxnK57S7KAXOYznjhBf5ayIleAc+4LVD/KeMtGbpkyXXozC9jwH9cZBbGU4BtElAbzh8= rsa@example";
    sshns::PublicKey rsa = sshns::parse_public_line(rsa_line);
    expect(rsa.type == "ssh-rsa" && rsa.fingerprint == "jw/33g" && rsa.rsa.n.size() == 384 && rsa.rsa.e == hex("010001"),
           "SSH RSA public key parses with age fingerprint and components");
    expect(!rsa.is_rsa() == false && ed.is_rsa() == false, "SSH key type predicates");

    // Ed25519 seed (public test-only 000102..1f) -> reference public key from Go crypto/ed25519.
    Bytes seed = fixed_seed(0x00);
    Bytes seed_pub = hex("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8");
    Bytes seed_x = ed25519_public_to_x25519(seed_pub);
    {
        Secret xk = ed25519_seed_to_x25519(seed);
        expect(x_public(xk) == seed_x, "Ed25519 seed and public key convert consistently to X25519");
    }
    Bytes bad_ed_pub = seed_pub;
    bad_ed_pub[31] |= 0x80; // non-canonical y with the sign bit set is still canonical y; flip y to p instead
    bad_ed_pub = Bytes(32, 0xff);
    auto rejects = [&](auto&& fn, const std::string& name) {
        bool threw = false;
        try { fn(); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    rejects([&] { (void)ed25519_public_to_x25519(bad_ed_pub); }, "Ed25519 conversion rejects non-canonical y >= p");
    Bytes identity_ed(32, 0);
    identity_ed[0] = 1;
    rejects([&] { (void)ed25519_public_to_x25519(identity_ed); }, "Ed25519 conversion rejects identity point");
    Bytes off_curve_ed(32, 0);
    off_curve_ed[0] = 2; // y=2 is not on the Ed25519 curve (no valid x)
    rejects([&] { (void)ed25519_public_to_x25519(off_curve_ed); }, "Ed25519 conversion rejects off-curve y");
    rejects([] { (void)ed25519_public_to_x25519(Bytes(31)); }, "Ed25519 conversion rejects short public key");
    rejects([] { (void)ed25519_seed_to_x25519(Bytes(31)); }, "Ed25519 seed conversion rejects short seed");

    // Malformed authorized_keys lines.
    rejects([] { (void)sshns::parse_public_line("ssh-ed25519"); }, "SSH parser rejects missing base64");
    rejects([] { (void)sshns::parse_public_line("ssh-ed25519 !!!!"); }, "SSH parser rejects invalid base64");
    rejects([] { (void)sshns::parse_public_line("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIH9pO5pz22JZEasoS2LEWWvJiUYI9D6l1uZc31FGYMXa"); },
            "SSH parser rejects outer/inner type mismatch with RSA outer");
    // Synthetic 2047-bit RSA key must be refused (age requires >= 2048 bits).
    Bytes small_n(256, 0xff);
    small_n[0] = 0x7f; // 2047 bits
    Bytes small_blob = cat({ssh_string("ssh-rsa"), ssh_string(hex("010001")), ssh_string(small_n)});
    std::string small_line = "ssh-rsa " + b64(small_blob, true);
    std::string unsupported_type;
    expect(sshns::is_unsupported_public_line(small_line, &unsupported_type) && unsupported_type == "ssh-rsa",
           "SSH recipient-file classifier flags undersized RSA keys");
    rejects([&] { (void)sshns::parse_public_line(small_line); }, "SSH parser rejects RSA keys below 2048 bits");
    expect(!sshns::is_unsupported_public_line(ed_line) && !sshns::is_unsupported_public_line(rsa_line),
           "SSH recipient-file classifier accepts supported keys");
    // Synthetic ECDSA key type is classified unsupported (skipped in recipient files).
    Bytes ec_blob = cat({ssh_string("ecdsa-sha2-nistp256"), ssh_string("nistp256"), ssh_string(Bytes(65, 4))});
    std::string ec_line = "ecdsa-sha2-nistp256 " + b64(ec_blob, true);
    expect(sshns::is_unsupported_public_line(ec_line, &unsupported_type) && unsupported_type == "ecdsa-sha2-nistp256",
           "SSH recipient-file classifier flags unsupported key types");
    rejects([&] { (void)sshns::parse_public_line(ec_line); }, "SSH parser rejects unsupported key types (ECDSA)");

    // Synthetic unencrypted OpenSSH private key generated in-test from the public test seed.
    Bytes outer_blob = cat({ssh_string("ssh-ed25519"), ssh_string(seed_pub)});
    Bytes priv_block = cat({ssh_u32(0x11223344), ssh_u32(0x11223344), ssh_string("ssh-ed25519"),
                            ssh_string(seed_pub), ssh_string(cat({seed, seed_pub})), ssh_string("test comment")});
    const std::size_t pad_len = 8 - (priv_block.size() % 8);
    for (std::size_t i = 1; i <= pad_len; ++i) priv_block.push_back(static_cast<Byte>(i));
    Bytes openssh = cat({Bytes{'o','p','e','n','s','s','h','-','k','e','y','-','v','1',0},
                         ssh_string("none"), ssh_string("none"), ssh_string(""), ssh_u32(1),
                         ssh_string(outer_blob), ssh_string(priv_block)});
    std::string pem = pem_wrap("OPENSSH PRIVATE KEY", openssh);
    sshns::Identity id = sshns::parse_private_key(pem);
    expect(id.pub.type == "ssh-ed25519" && id.pub.blob == outer_blob, "OpenSSH Ed25519 private key parses");
    expect(x_public(id.x_secret) == seed_x, "OpenSSH Ed25519 identity derives the X25519 secret");
    expect(derive_recipient(pem) == sshns::format_public(id.pub), "derive_recipient supports OpenSSH private keys");

    // Wrap/unwrap round trip (deterministic ephemeral) and tampering/collision behavior.
    Bytes fk = fixed_seed(0x55, 16);
    auto make_openssh_pem = [&](const Bytes& seed_bytes, const Bytes& pub_bytes) {
        Bytes outer2 = cat({ssh_string("ssh-ed25519"), ssh_string(pub_bytes)});
        Bytes base = cat({ssh_u32(7), ssh_u32(7), ssh_string("ssh-ed25519"), ssh_string(pub_bytes),
                          ssh_string(cat({seed_bytes, pub_bytes})), ssh_string("")});
        std::size_t pad = 8 - (base.size() % 8);
        if (pad == 0) pad = 8;
        for (std::size_t i = 1; i <= pad; ++i) base.push_back(static_cast<Byte>(i));
        Bytes blob = cat({Bytes{'o','p','e','n','s','s','h','-','k','e','y','-','v','1',0}, ssh_string("none"),
                          ssh_string("none"), ssh_string(""), ssh_u32(1), ssh_string(outer2), ssh_string(base)});
        return pem_wrap("OPENSSH PRIVATE KEY", blob);
    };
    Bytes other_pub = hex("79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664");
    sshns::Identity other = sshns::parse_private_key(make_openssh_pem(fixed_seed(0x01), other_pub));
    recipient::Stanza es;
    {
        TestRng rng(fixed_seed(0x60));
        es = sshns::wrap_ed25519(id.pub, fk);
    }
    expect(es.type == "ssh-ed25519" && es.args.size() == 2 && es.args[0] == id.pub.fingerprint &&
           unb64(es.args[1]).size() == 32 && es.body.size() == 32, "ssh-ed25519 stanza shape");
    auto opened = sshns::unwrap_ed25519(id, es);
    expect(opened && eq(*opened, fk), "ssh-ed25519 wrap/unwrap round trip");
    expect(!sshns::unwrap_ed25519(other, es).has_value(), "ssh-ed25519 wrong identity does not unwrap");
    recipient::Stanza collide = es;
    collide.args[0] = id.pub.fingerprint; // matching fingerprint, corrupted body
    collide.body[0] ^= 1;
    expect(!sshns::unwrap_ed25519(id, collide).has_value(), "ssh-ed25519 tampered body is a no-match");
    recipient::Stanza low_order = es;
    low_order.args[1] = b64(Bytes(32, 0));
    rejects([&] { (void)sshns::unwrap_ed25519(id, low_order); }, "ssh-ed25519 low-order share aborts");
    sshns::validate_stanza_shape(es);
    recipient::Stanza bad_shape{"ssh-ed25519", {es.args[0]}, es.body};
    rejects([&] { sshns::validate_stanza_shape(bad_shape); }, "ssh-ed25519 shape rejects missing argument");
    recipient::Stanza bad_rsa{"ssh-rsa", {"AAAA"}, Bytes(16, 0)};
    rejects([&] { sshns::validate_stanza_shape(bad_rsa); }, "ssh-rsa shape rejects short body");

    // Encrypted OpenSSH private key headers are rejected with a clear message.
    Bytes enc_openssh = cat({Bytes{'o','p','e','n','s','s','h','-','k','e','y','-','v','1',0},
                             ssh_string("aes256-ctr"), ssh_string("bcrypt"), ssh_string(Bytes(16, 1)), ssh_u32(1),
                             ssh_string(outer_blob), ssh_string(Bytes(64, 0))});
    std::string enc_pem = pem_wrap("OPENSSH PRIVATE KEY", enc_openssh);
    rejects([&] { (void)sshns::parse_private_key(enc_pem); }, "encrypted OpenSSH private keys are rejected");
    rejects([] { (void)sshns::parse_private_key("not a key"); }, "non-PEM SSH identity is rejected");
    // Corrupted checkint is rejected.
    Bytes bad_check = openssh;
    // bytes after magic + 3 empty strings + u32 + outer_blob + u32(len) are the checkint; flip via rebuilding.
    Bytes blocked = cat({ssh_u32(0x11223344), ssh_u32(0x55667788), ssh_string("ssh-ed25519"),
                         ssh_string(seed_pub), ssh_string(cat({seed, seed_pub})), ssh_string("")});
    while (blocked.size() % 8 != 0) blocked.push_back(1);
    Bytes bad_blob = cat({Bytes{'o','p','e','n','s','s','h','-','k','e','y','-','v','1',0}, ssh_string("none"),
                          ssh_string("none"), ssh_string(""), ssh_u32(1), ssh_string(outer_blob), ssh_string(blocked)});
    rejects([&] { (void)sshns::parse_private_key(pem_wrap("OPENSSH PRIVATE KEY", bad_blob)); },
            "OpenSSH private key with mismatched checkint is rejected");
    (void)bad_check;
}

void test_plugin_parsing_and_policy() {
    namespace pl = bloom::seal::plugin;
    expect(pl::valid_name("batchpass") && pl::valid_name("A-b_c.d+e9"), "plugin names allow alphanumerics and -_.+");
    expect(!pl::valid_name("") && !pl::valid_name("a/b") && !pl::valid_name("a b") && !pl::valid_name("a\\b"),
           "plugin names reject empty strings and path separators");
    // Public legacy example strings (accepted as silent input aliases) and
    // their canonical bloomseal-plugin-* re-encodings.
    pl::Parsed pr = pl::parse_recipient("age1test10qdmzv9q");
    expect(pr.name == "test" && pr.data.size() == 1, "legacy plugin recipient alias parses");
    const std::string canonical_plugin_recipient = pl::encode_recipient("test", pr.data);
    expect(canonical_plugin_recipient == bech32("bloomseal-plugin-test", pr.data) &&
               canonical_plugin_recipient.starts_with("bloomseal-plugin-test1"),
           "plugin recipient encoding uses canonical bloomseal-plugin- HRP");
    pr = pl::parse_identity("AGE-PLUGIN-TEST-10Q32NLXM");
    expect(pr.name == "test" && pr.data.size() == 1, "legacy plugin identity alias parses");
    const std::string canonical_plugin_identity = pl::encode_identity("test", pr.data);
    expect(canonical_plugin_identity == bech32("bloomseal-plugin-test-", pr.data, true) &&
               canonical_plugin_identity.starts_with("BLOOMSEAL-PLUGIN-TEST-1"),
           "plugin identity encoding uses canonical uppercase BLOOMSEAL-PLUGIN- HRP");
    expect(pl::parse_recipient(canonical_plugin_recipient).name == "test" &&
               pl::parse_recipient(canonical_plugin_recipient).data == pr.data,
           "canonical plugin recipient round trip");
    expect(pl::parse_identity(canonical_plugin_identity).name == "test" &&
               pl::parse_identity(canonical_plugin_identity).data == pr.data,
           "canonical plugin identity round trip");
    expect(pl::is_identity_hrp("bloomseal-plugin-test-") && !pl::is_identity_hrp("bloomseal-plugin-test") &&
               pl::is_identity_hrp("age-plugin-test-") && !pl::is_identity_hrp("age1test"),
           "plugin identity HRP classification");
    expect(pl::encode_identity("Test", Bytes{}) == pl::encode_identity("test", Bytes{}), "plugin identity HRP is case-insensitive");
    expect(pl::parse_recipient(pl::encode_recipient("batchpass", Bytes{})).name == "batchpass" &&
           pl::parse_identity(pl::encode_identity("batchpass", Bytes{})).name == "batchpass",
           "plugin recipient/identity round trip with empty payload");
    // Long recipient/identity strings (several KiB, analogous to age's long plugin test).
    Bytes long_data = fixed_seed(0x11, 1400);
    std::string long_r_str = pl::encode_recipient("test", long_data);
    std::string long_i_str = pl::encode_identity("test", long_data);
    expect(long_r_str.size() > 2000 && pl::parse_recipient(long_r_str).data == long_data,
           "long plugin recipient round trip");
    expect(pl::parse_identity(long_i_str).data == long_data, "long plugin identity round trip");
    auto rejects = [&](auto&& fn, const std::string& name) {
        bool threw = false;
        try { fn(); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    rejects([] { (void)pl::parse_recipient("age1test10qdmzv9r"); }, "plugin recipient rejects bad checksum");
    rejects([] { (void)pl::parse_identity("AGE-PLUGIN-TEST-10Q32NLXN"); }, "plugin identity rejects bad checksum");
    rejects([] { (void)pl::parse_recipient(bech32("bloomseal-plugin-test", Bytes{1}, false) + "x"); }, "canonical plugin recipient rejects bad checksum");
    rejects([] { (void)pl::parse_identity(bech32("bloomseal-plugin-test-", Bytes{1}, true) + "X"); }, "canonical plugin identity rejects bad checksum");
    rejects([] { (void)pl::parse_recipient(bech32("bloomseal-plugin-pwn/pwn", Bytes{1, 2, 3})); }, "canonical plugin recipient rejects path separators in name");
    rejects([] { (void)pl::parse_recipient(bech32("age1pwn/pwn", Bytes{1, 2, 3})); }, "plugin recipient rejects path separators in name");
    rejects([] { (void)pl::parse_identity(bech32("BLOOMSEAL-PLUGIN-PWN/PWN-", Bytes{1, 2, 3}, true)); },
            "canonical plugin identity rejects path separators in name");
    rejects([] { (void)pl::parse_identity(bech32("AGE-PLUGIN-PWN/PWN-", Bytes{1, 2, 3}, true)); },
            "plugin identity rejects path separators in name");
    rejects([] { (void)pl::parse_identity("age1test10qdmzv9q"); }, "plugin identity parser rejects recipient encodings");
    rejects([] { (void)pl::parse_recipient("AGE-PLUGIN-TEST-10Q32NLXM"); }, "plugin recipient parser rejects identity encodings");
    rejects([] { (void)pl::encode_recipient("bad/name", Bytes{}); }, "plugin recipient encoder rejects invalid names");

    // Plugin use is disabled by default and never spawns; missing binaries report not found.
    std::string plugin_recipient = pl::encode_recipient("mock", Bytes{1, 2, 3});
    std::string plugin_identity = pl::encode_identity("nonexistentplugin", Bytes{});
    auto encrypt_fail = [&](const std::vector<std::string>& recs, const Policy& policy, const std::string& name) {
        std::istringstream in("plugin policy payload");
        std::ostringstream out;
        bool threw = false;
        try { encrypt(in, out, recs, policy); } catch (const Error&) { threw = true; }
        expect(threw && out.str().empty(), name);
    };
    encrypt_fail({plugin_recipient}, {}, "plugin recipient refused without explicit policy before spawning");
    encrypt_fail({plugin_identity}, {}, "plugin identity-as-recipient refused without explicit policy");
    Policy allow; allow.allow_plugins = true; allow.allow_legacy_encryption = true;
    encrypt_fail({plugin_recipient}, allow, "missing plugin binary is a clean encrypt failure with no output");
    rejects([&] { (void)derive_recipient(plugin_identity); }, "derive_recipient rejects plugin identities");
    // decrypt with a plugin identity but no policy: fail before spawning (header has scrypt stanza).
    std::vector<std::string> ids{plugin_identity};
    std::string dummy_header = "age-encryption.org/v1\n-> scrypt " + b64(Bytes(16, 7)) + " 5\n" + b64(Bytes(32, 9)) + "\n--- " + b64(Bytes(32, 0)) + "\n" + std::string(16, '\0');
    std::istringstream din(dummy_header);
    std::ostringstream dout;
    bool threw = false;
    try { decrypt(din, dout, ids, {}, Policy{}); } catch (const Error&) { threw = true; }
    expect(threw && dout.str().empty(), "plugin identity refused without explicit policy before spawning");
}

void test_tag_policy_and_grease() {
    namespace tg = bloom::seal::tag;
    // Public recipients from the C2SP age specification.
    const std::string classic = "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e";
    const std::string hybrid = "age1tagpq1m3e4wvp6hzcrn9exhy0ae3xfx2sjymp594k3tg7j4dpmj922we65vtnmrt2pyallax8669zqkr2pmfchptr4n38kug2xmcmp3adk2lnjqu00x5kxz5pvhmrltvfh9wuq973pcx35cnq8syn9qd3tzpehgztl4xpzr3tpd67g8af9trnjpc05gh7wu536aq4qt2y8zhsm4tvrfpsfl36qs5fpzysnk3sp9w77qzeg49357xex40v4s2lvt620swyys7u8yxdcnu4rkkwxdmt55gsuc3h5c5swahnegjgqwc60hn085ec3sjztwm45l44y3j2at9t6v9zra4ek3kek6waecqm98yaxl37w0d2zra626nz63jdm5sg59w7lyptw83zm6fntd8d0x03a9z6h9prfgpygzar6zrxjcrt4cdctk2mhf95s4a6v4zklfd49xhpsaeujm57thx2x3e3hwzc86ftfhmq5mkxxz3d6r8ws24xj4qfn73eyezg2wy094e3why592pghz27ruq3vkyegrv80eftnw9wqzwgvnwyseaus0yt84fylzrpzp6x2fguxuqjmgudr8xd33qm30evdpxd3jvjg8qh4q60kyq80jgff369k7nrepdc38grd2dava520excqp0ey0x39khx8ry03yffcatgv84fsx5j49djpapedsy693zute5xv5g2ewzrlj5se7akvkc4g4vmzhputpq8eyj9wz5dz6qtn7g3cfpd95nahw4ytspan0feyye04dcylv24ege7zkaj004gjwcxqxfqu2quawa83sx452jqjn8t48czp0xspwgnmvjyhttzzy6nhq8xzkdwnvsfefkwva6asrqc93zjn4rly5gnlv93xy3uzmr39szvjnf63426qzyeyvguc4vdcquwgsxgq236afcpqz866ny4tn7ckc0umefj242rt5vtvwqzzrvfev2mpvqcufp9pqvefyv4ftyuhgausfzuaadsczeykmft5wv3frzgrcp9ztr93h478ke4t86spp2uhyjkj73mp9g92ddk2fpv7v3njzsqgwhq3789sqrgkskehn0zjscckhwftyq4vet7vrlx2hs5kd9cwnq6t0djffhh3zquh4j3p0yaj9z2rc9wykg0usqw7983rrgur9jg8rnnqypwcz2lyclnnc705fc5g3an93ps60q6mxqp85u0ewtxdjlqcks84yduft0a0g6e7naew3v9u2d08knarvajn8q3gq9pgxde3s7nx94lus48wwvw2xjm7k82tvylec2393jdsuvch2xpe77w8hpv9nvsxfsrs270njpmfvpmgyk2cffl9tjp3qqcc4dfkf5rme2dg0x7ew8g39www5smm705q5da4eqvnqwrkavtq6xje9ss38hnkglz4eddz8f5qruvqmq2ff9l22gwkv8h432rdkysy0grkul8e2fedvkyyapfxt760udcgu92m54wl9yavmj4ga3ph9r5n99cjrq6wj5v33x33fe5vkjvfwnnt40wuv2hyexc9f4ylyqv9ldqq9epd4yuv8vrsfx2qy2kqz08kqhnzspy6s0x8fa5c2xkg5y2q0rvz4vnk7rp0acg6eksc3t7cxnn8y7glkjsqja3p56uz6vvhcw55d3ysad0hvsqxpjnc7svenf2gc5xn5kyr0et2vvyruxlnpqcdpqh9pzplumy5yzjxftyzh9ujfw0jq7ee60zx2x23p0jzyh9dvmly8p9h9ysptlqu7kwnejd65dnr75a0np2fvke8xen38r57w6z3wz3mycjmmn267wwxndfh9jdps7uxtct2wwfgamkpa5ap8s96lhfjztpwcm6fguhphu38yunu2v4vz3syzrvgwtqpemkewzp766nyu6texxvjlaemnhyyqutkcy6a42vqfsz49rw5wr4gt70r4vdaasehqjg46fnyts4sthrxadfllha3avu49wsj2c4jx";
    const std::string ed_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9pO5pz22JZEasoS2LEWWvJiUYI9D6l1uZc31FGYMXa";
    const std::string x_identity = bech32("bloomseal-secret-key-", fixed_seed(0x30), true);
    const std::string x_recipient = bech32("bloomseal-legacy", x_public(fixed_seed(0x30)));
    const std::string pq_identity = bech32("bloomseal-secret-key-pq-", fixed_seed(0x40), true);
    const std::string pq_recipient = bech32("bloomseal-pq", pq_public(fixed_seed(0x40)));
    auto run_encrypt = [](const std::vector<std::string>& recs, const Policy& policy, std::string& out) {
        std::istringstream in("tag policy payload");
        std::ostringstream os;
        bool threw = false;
        try { encrypt(in, os, recs, policy); } catch (const Error&) { threw = true; }
        out = os.str();
        return threw;
    };
    std::string ct;
    expect(run_encrypt({classic}, {}, ct) && ct.empty(), "classic P-256 tag requires explicit opt-in");
    expect(run_encrypt({classic}, Policy{.allow_legacy_encryption = true, .require_pq = true}, ct) && ct.empty(),
           "classic P-256 tag rejected by require-pq");
    Policy legacy; legacy.allow_legacy_encryption = true;
    expect(!run_encrypt({classic}, legacy, ct) && ct.find("-> p256tagv2 ") != std::string::npos,
           "classic P-256 tag encrypts as p256tagv2 with opt-in");
    ct.clear();
    expect(!run_encrypt({classic, x_recipient}, legacy, ct) && ct.find("-> p256tagv2 ") != std::string::npos &&
               ct.find("-> X25519 ") != std::string::npos,
           "classic P-256 tag and X25519 may be combined (both classical)");
    ct.clear();
    expect(run_encrypt({classic, pq_recipient}, legacy, ct) && ct.empty(),
           "classic P-256 tag cannot be mixed with hybrid recipients");
    ct.clear();
    expect(!run_encrypt({hybrid}, {}, ct) && ct.find("-> mlkem768p256tagv2 ") != std::string::npos,
           "hybrid tagpq recipient encrypts as mlkem768p256tagv2 without opt-in");
    ct.clear();
    expect(!run_encrypt({hybrid, pq_recipient}, Policy{}, ct) && ct.find("-> mlkem768p256tagv2 ") != std::string::npos &&
               ct.find("-> mlkem768x25519 ") != std::string::npos,
           "hybrid tagpq and hybrid X-Wing may be combined");
    ct.clear();
    expect(run_encrypt({hybrid, x_recipient}, legacy, ct) && ct.empty(),
           "hybrid tagpq cannot be mixed with X25519");
    ct.clear();
    expect(run_encrypt({ed_pub}, {}, ct) && ct.empty(), "SSH recipient requires explicit opt-in");
    ct.clear();
    expect(!run_encrypt({ed_pub}, legacy, ct) && ct.find("-> ssh-ed25519 ") != std::string::npos,
           "SSH recipient encrypts with opt-in");
    ct.clear();
    expect(run_encrypt({ed_pub, pq_recipient}, legacy, ct) && ct.empty(), "SSH recipient cannot be mixed with hybrid recipients");

    // Deterministic ciphertext with a known file key, then inject a grease stanza
    // and recompute the header MAC (the file key is the first 16 RNG bytes).
    Bytes rng_stream = cat({fixed_seed(0x70, 16), fixed_seed(0x10, 64), fixed_seed(0x90, 16), Bytes(128, 0xaa)});
    std::string base_ct;
    {
        TestRng rng(rng_stream);
        std::istringstream in("grease test payload");
        std::ostringstream out;
        encrypt(in, out, std::vector<std::string>{pq_recipient});
        base_ct = out.str();
    }
    const std::string magic_line = "age-encryption.org/v1\n";
    auto mac_pos = base_ct.find("\n--- ");
    expect(base_ct.starts_with(magic_line) && mac_pos != std::string::npos, "deterministic hybrid ciphertext has header");
    std::string before_mac = base_ct.substr(0, static_cast<std::size_t>(mac_pos) + 1); // up to "\n" before "---"
    std::string payload = base_ct.substr(base_ct.find('\n', mac_pos + 1) + 1);
    Bytes fk = fixed_seed(0x70, 16);
    auto compute_mac = [&](const std::string& header_without_mac) {
        Secret mk = hkdf(fk, View{}, "header");
        return b64(hmac(mk, bytes(header_without_mac + "---")));
    };
    // Sanity: recomputed MAC matches the deterministic file's MAC.
    expect(before_mac + "--- " + compute_mac(before_mac) + "\n" +
               base_ct.substr(base_ct.find('\n', mac_pos + 1) + 1) == base_ct,
           "header MAC recomputation matches deterministic ciphertext");
    std::string grease = "-> example.com/grease-v1 arg1 arg2\n" + b64(fixed_seed(0x33, 100)) + "\n" +
                         b64(fixed_seed(0x44, 12), false) + "\n";
    // Body above is not valid padded-wrapped 64-column form; construct canonical wrapped body.
    Bytes gbody = fixed_seed(0x33, 100);
    std::string gb64 = b64(gbody);
    grease = "-> example.com/grease-v1 arg1 arg2\n";
    for (std::size_t off = 0; off < gb64.size(); off += 64) grease += gb64.substr(off, 64) + "\n";
    if (gb64.size() % 64 == 0) grease += "\n";
    std::string grease_header = before_mac + grease;
    std::string with_grease = grease_header + "--- " + compute_mac(grease_header) + "\n" + payload;
    // Decrypt the file with the grease stanza: must ignore it and authenticate.
    {
        std::istringstream in(with_grease);
        std::ostringstream out;
        std::vector<std::string> ids{pq_identity};
        decrypt(in, out, ids);
        expect(out.str() == "grease test payload", "unknown (grease) stanza is ignored for decryption");
    }
    // Inspect reports the grease stanza syntactically and does not claim PQ-only.
    {
        std::istringstream in(with_grease);
        HeaderInfo info = inspect(in);
        expect(info.recipient_types.size() == 2 && info.recipient_types[0] == "mlkem768x25519" &&
                   info.recipient_types[1] == "example.com/grease-v1" && !info.all_hybrid_pq,
               "inspect reports grease stanza and clears all_hybrid_pq");
    }
    // require-pq rejects the file because of the unknown stanza.
    {
        std::istringstream in(with_grease);
        std::ostringstream out;
        std::vector<std::string> ids{pq_identity};
        Policy pq; pq.require_pq = true;
        bool threw = false;
        try { decrypt(in, out, ids, {}, pq); } catch (const Error&) { threw = true; }
        expect(threw && out.str().empty(), "require-pq rejects headers with unknown/grease stanzas");
    }
    // Tampering with the grease stanza without updating the MAC fails authentication.
    {
        std::string tampered = with_grease;
        auto pos = tampered.find("arg1");
        tampered[pos + 3] = '2';
        std::istringstream in(tampered);
        std::ostringstream out;
        std::vector<std::string> ids{pq_identity};
        bool auth = false;
        try { decrypt(in, out, ids); } catch (const AuthenticationError&) { auth = true; }
        expect(auth && out.str().empty(), "tampered grease stanza fails header authentication");
    }
    // A header with only a grease stanza yields no match, not a parse error.
    {
        std::string only_grease = magic_line + grease + "--- " + b64(Bytes(32, 0)) + "\n" + std::string(16, '\0');
        std::istringstream in(only_grease);
        std::ostringstream out;
        std::vector<std::string> ids{pq_identity};
        bool auth = false;
        try { decrypt(in, out, ids); } catch (const AuthenticationError&) { auth = true; }
        expect(auth && out.str().empty(), "grease-only header is a no-match, not a parse error");
    }
    // inspect recognises hybrid tagged stanzas as PQ-only metadata (unverified).
    auto make_header = [&](const std::string& stanza_lines) {
        return magic_line + stanza_lines + "--- " + b64(Bytes(32, 0)) + "\n" + std::string(16, '\0');
    };
    {
        std::string hsl = "-> mlkem768p256tagv2 " + b64(Bytes(4, 1)) + " " + b64(Bytes(1153, 2)) + "\n" + b64(Bytes(32, 3)) + "\n";
        std::istringstream in(make_header(hsl));
        HeaderInfo info = inspect(in);
        expect(info.all_hybrid_pq, "inspect treats mlkem768p256tagv2-only header as hybrid PQ metadata");
    }
    {
        std::string csl = "-> p256tagv2 " + b64(Bytes(4, 1)) + " " + b64(Bytes(65, 2)) + "\n" + b64(Bytes(32, 3)) + "\n";
        std::istringstream in(make_header(csl));
        HeaderInfo info = inspect(in);
        expect(!info.all_hybrid_pq, "inspect treats p256tagv2-only header as classical");
    }
    {
        std::string lsl = "-> mlkem768p256tag " + b64(Bytes(4, 1)) + " " + b64(Bytes(1153, 2)) + "\n" + b64(Bytes(32, 3)) + "\n";
        std::istringstream in(make_header(lsl));
        HeaderInfo info = inspect(in);
        expect(info.all_hybrid_pq, "inspect treats legacy mlkem768p256tag-only header as hybrid PQ metadata");
    }
    // Malformed known stanzas fail header parsing.
    auto inspect_rejects = [&](const std::string& stanza_lines, const std::string& name) {
        std::istringstream in(make_header(stanza_lines));
        bool threw = false;
        try { (void)inspect(in); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    inspect_rejects("-> p256tag " + b64(Bytes(4, 1)) + " " + b64(Bytes(64, 2)) + "\n" + b64(Bytes(32, 3)) + "\n",
                    "malformed p256tag encapsulation length rejected at header parse");
    inspect_rejects("-> mlkem768p256tagv2 " + b64(Bytes(4, 1)) + " " + b64(Bytes(1152, 2)) + "\n" + b64(Bytes(32, 3)) + "\n",
                    "malformed mlkem768p256tagv2 rejected at header parse");
    inspect_rejects("-> ssh-ed25519 " + b64(Bytes(4, 1)) + " " + b64(Bytes(31, 2)) + "\n" + b64(Bytes(32, 3)) + "\n",
                    "malformed ssh-ed25519 share rejected at header parse");
    inspect_rejects("-> ssh-rsa " + b64(Bytes(4, 1)) + "\n" + b64(Bytes(8, 3)) + "\n",
                    "malformed ssh-rsa body rejected at header parse");
    inspect_rejects("-> p256tagv2 " + b64(Bytes(4, 1)) + " " + b64(Bytes(65, 2)) + "\n" + b64(Bytes(31, 3)) + "\n",
                    "malformed p256tagv2 body rejected at header parse");
    (void)tg::is_tag_stanza("p256tagv2");
}

std::string upper_ascii(std::string s) {
    for (char& c : s) if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    return s;
}

void test_policy_profiles() {
    namespace kr = bloom::seal::keyring;
    (void)kr::max_bundle_entries;
    // Default Policy stays source-compatible (including positional aggregates)
    // and is the compatibility profile with the lowered scrypt default.
    Policy positional{true, false, 12, 4096, 4, false};
    expect(positional.allow_legacy_encryption && positional.scrypt_max_log_n == 12 &&
               positional.profile == Profile::compatibility && positional.unknown_stanzas == UnknownStanzaPolicy::ignore,
           "Policy positional aggregate keeps working; new fields default to compatibility/ignore");
    Policy def;
    expect(def.scrypt_max_log_n == 18 && def.profile == Profile::compatibility,
           "default Policy uses scrypt max log N 18 and compatibility profile");
    const PolicyLimits dl = resolve_policy(def);
    expect(dl.encryption_allowed && !dl.require_pq && !dl.reject_unknown_stanzas && dl.allow_legacy_encryption == false &&
               dl.scrypt_max_log_n == 18 && dl.scrypt_max_memory_bytes == (std::size_t{256} << 20) &&
               dl.max_header_bytes == 1024 * 1024 && dl.max_recipients == 256,
           "compatibility limits: 256 MiB scrypt bound, 1 MiB header, 256 recipients");

    Policy compat = make_policy(Profile::compatibility);
    compat.scrypt_max_log_n = 20;
    expect(resolve_policy(compat).scrypt_max_log_n == 20 &&
               resolve_policy(compat).scrypt_max_memory_bytes == (std::size_t{1024} << 20),
           "compatibility allows explicitly raising scrypt max log N to the hard cap 20 (1 GiB)");
    Policy custom = make_policy(Profile::compatibility);
    custom.scrypt_max_log_n = 12;
    custom.max_header_bytes = 4096;
    custom.max_recipients = 3;
    custom.unknown_stanzas = UnknownStanzaPolicy::reject;
    const PolicyLimits cl = resolve_policy(custom);
    expect(cl.scrypt_max_log_n == 12 && cl.scrypt_max_memory_bytes == (std::size_t{4} << 20) &&
               cl.max_header_bytes == 4096 && cl.max_recipients == 3 && cl.reject_unknown_stanzas,
           "compatibility honors tighter explicit scrypt/header/recipient limits and unknown-stanza rejection");

    Policy h = make_policy(Profile::hybrid_only);
    const PolicyLimits hl = resolve_policy(h);
    expect(hl.encryption_allowed && hl.require_pq && !hl.allow_legacy_encryption && hl.reject_unknown_stanzas &&
               hl.scrypt_max_log_n == 16 && hl.scrypt_max_memory_bytes == (std::size_t{64} << 20) &&
               hl.max_header_bytes == 256 * 1024 && hl.max_recipients == 64,
           "hybrid-only profile sets strict PQ, unknown-stanza and resource limits");
    Policy loose = h;
    loose.allow_legacy_encryption = true;
    loose.require_pq = false;
    loose.unknown_stanzas = UnknownStanzaPolicy::ignore;
    loose.scrypt_max_log_n = 20;
    loose.max_header_bytes = 1024 * 1024;
    loose.max_recipients = 256;
    const PolicyLimits ll = resolve_policy(loose);
    expect(ll.require_pq && !ll.allow_legacy_encryption && ll.reject_unknown_stanzas && ll.scrypt_max_log_n == 16 &&
               ll.max_header_bytes == 256 * 1024 && ll.max_recipients == 64,
           "hybrid-only profile cannot be loosened by explicit fields");
    Policy hmin = make_policy(Profile::hybrid_only);
    hmin.scrypt_max_log_n = 10;
    hmin.max_header_bytes = 1024;
    hmin.max_recipients = 2;
    const PolicyLimits hlmin = resolve_policy(hmin);
    expect(hlmin.scrypt_max_log_n == 10 && hlmin.scrypt_max_memory_bytes == (std::size_t{1} << 20) &&
               hlmin.max_header_bytes == 1024 && hlmin.max_recipients == 2,
           "hybrid-only profile still allows tightening below its caps");

    Policy legacy_only = make_policy(Profile::legacy_decrypt_only);
    const PolicyLimits lol = resolve_policy(legacy_only);
    expect(!lol.encryption_allowed && !lol.require_pq && lol.scrypt_max_log_n == 18 &&
               lol.scrypt_max_memory_bytes == (std::size_t{256} << 20),
           "legacy-decrypt-only profile refuses encryption and caps scrypt at 18");
    Policy legacy_loose = legacy_only;
    legacy_loose.scrypt_max_log_n = 20;
    legacy_loose.require_pq = true;
    expect(resolve_policy(legacy_loose).scrypt_max_log_n == 18 && !resolve_policy(legacy_loose).encryption_allowed,
           "legacy-decrypt-only caps scrypt and never permits encryption");

    // Recipient classification / explicit deprecation.
    const std::string pq_identity = bech32("bloomseal-secret-key-pq-", fixed_seed(0x40), true);
    const std::string pq_recipient = bech32("bloomseal-pq", pq_public(fixed_seed(0x40)));
    const std::string x_identity = bech32("bloomseal-secret-key-", fixed_seed(0x30), true);
    const std::string x_recipient = bech32("bloomseal-legacy", x_public(fixed_seed(0x30)));
    const std::string ed_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9pO5pz22JZEasoS2LEWWvJiUYI9D6l1uZc31FGYMXa";
    const std::string classic_tag = "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e";
    const std::string canonical_classic_tag = bech32("bloomseal-tag", unbech32(classic_tag).data);
    const std::string plugin_recipient = bech32("bloomseal-plugin-mock", Bytes{5, 6, 7, 8});
    const std::string legacy_plugin_recipient = bech32("age1mock", Bytes{5, 6, 7, 8});
    const RecipientInfo pi = describe_recipient(pq_recipient);
    expect(pi.kind == "hybrid-xwing" && pi.post_quantum && !pi.deprecated && pi.recipient == pq_recipient,
           "describe_recipient classifies hybrid X-Wing as post-quantum");
    expect(describe_recipient(upper_ascii(pq_recipient)).recipient == pq_recipient,
           "describe_recipient canonicalizes recipient case");
    const RecipientInfo xi = describe_recipient(x_recipient);
    expect(xi.kind == "legacy-x25519" && !xi.post_quantum && xi.deprecated && xi.recipient == x_recipient,
           "describe_recipient marks legacy X25519 classical and deprecated");
    const RecipientInfo si = describe_recipient(ed_pub);
    expect(si.kind == "ssh-ed25519" && !si.post_quantum && si.deprecated && si.recipient == ed_pub,
           "describe_recipient marks SSH recipients classical and deprecated");
    const RecipientInfo ti = describe_recipient(classic_tag);
    expect(ti.kind == "tag-classic" && !ti.post_quantum && ti.deprecated && ti.recipient == canonical_classic_tag &&
               ti.recipient.starts_with("bloomseal-tag1"),
           "describe_recipient marks classic P-256 tag recipients deprecated and canonicalizes the legacy HRP");
    expect(describe_recipient(canonical_classic_tag).recipient == canonical_classic_tag,
           "canonical bloomseal-tag recipient is accepted unchanged");
    const RecipientInfo pli = describe_recipient(plugin_recipient);
    expect(pli.kind == "plugin" && !pli.post_quantum && !pli.deprecated && pli.recipient == plugin_recipient,
           "describe_recipient reports plugin recipients conservatively as non-PQ, not deprecated");
    expect(describe_recipient(legacy_plugin_recipient).recipient == plugin_recipient,
           "describe_recipient canonicalizes legacy plugin recipients to bloomseal-plugin-");
    auto describe_rejects = [&](const std::string& r, const std::string& name) {
        bool threw = false;
        try { (void)describe_recipient(r); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    describe_rejects("not-a-recipient", "describe_recipient rejects unsupported recipient strings");
    describe_rejects(pq_identity, "describe_recipient rejects identity strings");
    describe_rejects("", "describe_recipient rejects empty strings");

    auto encrypt_policy_error = [&](const std::vector<std::string>& recs, const Policy& policy, const std::string& name) {
        std::istringstream in("profile policy payload");
        std::ostringstream out;
        bool threw = false;
        try { encrypt(in, out, recs, policy); } catch (const PolicyError&) { threw = true; }
        expect(threw && out.str().empty(), name);
    };
    auto passphrase_policy_error = [&](std::string_view pw, const Policy& policy, const std::string& name) {
        std::istringstream in("profile policy payload");
        std::ostringstream out;
        bool threw = false;
        try { encrypt_passphrase(in, out, pw, policy); } catch (const PolicyError&) { threw = true; }
        expect(threw && out.str().empty(), name);
    };
    auto decrypt_policy_error = [&](const std::string& ct, const std::vector<std::string>& ids, std::string_view pw,
                                    const Policy& policy, const std::string& name) {
        std::istringstream in(ct);
        std::ostringstream out;
        bool threw = false;
        try { decrypt(in, out, ids, pw, policy); } catch (const PolicyError&) { threw = true; }
        expect(threw && out.str().empty(), name);
    };

    // hybrid-only profile refusals and successes.
    Policy hybrid = make_policy(Profile::hybrid_only);
    hybrid.allow_legacy_encryption = true; // must not loosen the profile
    encrypt_policy_error({x_recipient}, hybrid, "hybrid-only profile refuses legacy X25519 encryption even with opt-in");
    encrypt_policy_error({ed_pub}, hybrid, "hybrid-only profile refuses SSH encryption even with opt-in");
    encrypt_policy_error({classic_tag}, hybrid, "hybrid-only profile refuses classic tag encryption");
    passphrase_policy_error("correct horse", hybrid, "hybrid-only profile refuses passphrase encryption");
    std::string pq_ct;
    {
        std::istringstream in("hybrid-only payload");
        std::ostringstream out;
        encrypt(in, out, std::vector<std::string>{pq_recipient}, make_policy(Profile::hybrid_only));
        pq_ct = out.str();
    }
    expect(pq_ct.find("-> mlkem768x25519 ") != std::string::npos, "hybrid-only profile encrypts to hybrid X-Wing");
    {
        std::istringstream in(pq_ct);
        std::ostringstream out;
        decrypt(in, out, std::vector<std::string>{pq_identity}, "", make_policy(Profile::hybrid_only));
        expect(out.str() == "hybrid-only payload", "hybrid-only profile decrypts hybrid X-Wing ciphertext");
    }
    Policy legacy = make_policy(Profile::compatibility);
    legacy.allow_legacy_encryption = true;
    std::string x_ct;
    {
        std::istringstream in("legacy payload");
        std::ostringstream out;
        encrypt(in, out, std::vector<std::string>{x_recipient}, legacy);
        x_ct = out.str();
    }
    decrypt_policy_error(x_ct, {x_identity}, "", make_policy(Profile::hybrid_only),
                         "hybrid-only profile refuses classical ciphertext on decryption");
    {
        std::istringstream in(x_ct);
        std::ostringstream out;
        decrypt(in, out, std::vector<std::string>{x_identity}, "", make_policy(Profile::compatibility));
        expect(out.str() == "legacy payload", "compatibility profile still decrypts legacy X25519 ciphertext");
    }

    // Unknown/grease stanzas: clear per-policy behaviour.
    const std::string grease_header = "age-encryption.org/v1\n-> example.com/grease-v1 arg\n" + b64(Bytes(8, 1)) +
                                      "\n--- " + b64(Bytes(32, 0)) + "\n" + std::string(16, '\0');
    decrypt_policy_error(grease_header, {}, "", make_policy(Profile::hybrid_only),
                         "hybrid-only profile rejects unknown/grease stanzas before unwrapping");
    Policy reject_unknown = make_policy(Profile::compatibility);
    reject_unknown.unknown_stanzas = UnknownStanzaPolicy::reject;
    decrypt_policy_error(grease_header, {}, "", reject_unknown,
                         "compatibility + UnknownStanzaPolicy::reject rejects unknown/grease stanzas");
    {
        std::istringstream in(grease_header);
        std::ostringstream out;
        std::string message;
        try { decrypt(in, out, std::vector<std::string>{pq_identity}, "", make_policy(Profile::compatibility)); }
        catch (const AuthenticationError& e) { message = e.what(); }
        expect(message == "no matching identity or incorrect passphrase",
               "compatibility profile ignores unknown/grease stanzas (reaches identity matching, MAC not verified)");
    }
    {
        std::istringstream in(grease_header);
        const HeaderInfo info = inspect(in);
        expect(info.unknown_recipient_types.size() == 1 && info.unknown_recipient_types[0] == "example.com/grease-v1" &&
                   info.deprecated_recipient_types.empty() && !info.all_hybrid_pq,
               "inspect reports unknown/grease stanza types and does not claim hybrid PQ");
    }
    {
        std::istringstream in(x_ct);
        const HeaderInfo info = inspect(in);
        expect(info.deprecated_recipient_types.size() == 1 && info.deprecated_recipient_types[0] == "X25519" &&
                   info.unknown_recipient_types.empty(),
               "inspect reports deprecated classical stanza types");
    }

    // scrypt resource limits are enforced as policy errors and lower defaults.
    std::string scrypt_ct;
    {
        std::istringstream in("scrypt policy payload");
        std::ostringstream out;
        encrypt_passphrase(in, out, "correct horse battery staple", make_policy(Profile::compatibility));
        scrypt_ct = out.str();
    }
    expect(scrypt_ct.find("-> scrypt ") != std::string::npos && scrypt_ct.find(" 18\n") != std::string::npos,
           "passphrase encryption still uses scrypt work factor 18 by default");
    Policy low_scrypt = make_policy(Profile::compatibility);
    low_scrypt.scrypt_max_log_n = 17;
    passphrase_policy_error("correct horse battery staple", low_scrypt,
                            "passphrase encryption above the scrypt policy limit is a PolicyError");
    decrypt_policy_error(scrypt_ct, {}, "correct horse battery staple", low_scrypt,
                         "scrypt decryption above the policy limit is a PolicyError");
    decrypt_policy_error(scrypt_ct, {}, "correct horse battery staple", make_policy(Profile::hybrid_only),
                         "hybrid-only profile refuses scrypt ciphertext");
    {
        std::istringstream in(scrypt_ct);
        std::ostringstream out;
        decrypt(in, out, {}, "correct horse battery staple", make_policy(Profile::compatibility));
        expect(out.str() == "scrypt policy payload", "passphrase ciphertext decrypts under compatibility defaults");
    }

    // legacy-decrypt-only: decrypts old and hybrid data, refuses every encryption.
    Policy decrypt_only = make_policy(Profile::legacy_decrypt_only);
    {
        std::istringstream in(x_ct);
        std::ostringstream out;
        decrypt(in, out, std::vector<std::string>{x_identity}, "", decrypt_only);
        expect(out.str() == "legacy payload", "legacy-decrypt-only profile decrypts legacy X25519 ciphertext");
    }
    {
        std::istringstream in(pq_ct);
        std::ostringstream out;
        decrypt(in, out, std::vector<std::string>{pq_identity}, "", decrypt_only);
        expect(out.str() == "hybrid-only payload", "legacy-decrypt-only profile still decrypts hybrid ciphertext");
    }
    encrypt_policy_error({pq_recipient}, decrypt_only, "legacy-decrypt-only profile refuses recipient encryption");
    passphrase_policy_error("correct horse", decrypt_only, "legacy-decrypt-only profile refuses passphrase encryption");
    {
        std::istringstream in("x");
        std::ostringstream out;
        bool threw = false;
        try { encrypt_passphrase(in, out, "pw", decrypt_only); } catch (const PolicyError&) { threw = true; }
        expect(threw && out.str().empty(), "legacy-decrypt-only refusal produces no output");
    }
}

void test_keyring_module() {
    namespace kr = bloom::seal::keyring;
    static_assert(!std::is_copy_constructible_v<kr::Entry>);
    static_assert(!std::is_copy_assignable_v<kr::Entry>);
    static_assert(std::is_nothrow_move_constructible_v<kr::Entry>);
    static_assert(!std::is_copy_constructible_v<kr::Bundle>);
    const std::string pq_identity = bech32("bloomseal-secret-key-pq-", fixed_seed(0x40), true);
    const std::string pq_recipient = bech32("bloomseal-pq", pq_public(fixed_seed(0x40)));
    const std::string x_identity = bech32("bloomseal-secret-key-", fixed_seed(0x30), true);
    const std::string x_recipient = bech32("bloomseal-legacy", x_public(fixed_seed(0x30)));
    const std::string plugin_id = bech32("bloomseal-plugin-mock-", Bytes{1, 2, 3, 4}, true);
    const std::string plugin_recipient = bech32("bloomseal-plugin-mock", Bytes{5, 6, 7, 8});

    kr::Entry e1 = kr::make_identity_entry(pq_identity, "work");
    expect(e1.kind == kr::EntryKind::native_hybrid && e1.has_private && e1.recipient == pq_recipient &&
               e1.protection == kr::Protection::hybrid_pq && e1.fingerprint.size() == 32 && e1.name == "work" &&
               e1.explicit_name && e1.material == pq_identity,
           "keyring entry from hybrid identity derives recipient, fingerprint and protection");
    kr::Entry e2 = kr::make_identity_entry(x_identity, "legacy");
    expect(e2.kind == kr::EntryKind::native_legacy && e2.protection == kr::Protection::classical,
           "keyring entry from legacy identity is tagged classical");
    kr::Entry e3 = kr::make_recipient_entry(x_recipient, "contact");
    expect(!e3.has_private && e3.kind == kr::EntryKind::recipient && e3.recipient == x_recipient &&
               e3.fingerprint == e2.fingerprint && e3.material.empty(),
           "recipient entry shares the derived identity's fingerprint");
    kr::Entry e4 = kr::make_identity_entry(plugin_id);
    expect(e4.kind == kr::EntryKind::plugin && e4.recipient.empty() && e4.protection == kr::Protection::plugin &&
               e4.material == plugin_id && e4.fingerprint.size() == 32 && !e4.explicit_name,
           "keyring entry from plugin identity is tagged plugin-unknown");
    kr::Entry e5 = kr::make_recipient_entry(plugin_recipient, "plug");
    expect(e5.protection == kr::Protection::plugin && e5.recipient == plugin_recipient,
           "plugin recipient entry is plugin-unknown protection");
    {
        // Legacy age-era inputs are canonicalized to bloomseal-* forms on import.
        kr::Entry li = kr::make_identity_entry(bech32("age-secret-key-pq-", fixed_seed(0x40), true), "legacy-in");
        expect(li.recipient == pq_recipient && li.material == pq_identity && li.fingerprint == e1.fingerprint,
               "legacy hybrid identity canonicalizes to new keyring form and fingerprint");
        kr::Entry lx = kr::make_identity_entry(bech32("age-secret-key-", fixed_seed(0x30), true), "legacy-x");
        expect(lx.recipient == x_recipient && lx.material == x_identity && lx.fingerprint == e2.fingerprint,
               "legacy X25519 identity canonicalizes to new keyring form and fingerprint");
        kr::Entry lp = kr::make_identity_entry(bech32("age-plugin-mock-", Bytes{1, 2, 3, 4}, true));
        expect(lp.material == plugin_id && lp.fingerprint == e4.fingerprint && lp.kind == kr::EntryKind::plugin,
               "legacy plugin identity canonicalizes to BLOOMSEAL-PLUGIN-...");
        kr::Entry lr = kr::make_recipient_entry(bech32("age1mock", Bytes{5, 6, 7, 8}), "plug");
        expect(lr.recipient == plugin_recipient && lr.fingerprint == e5.fingerprint,
               "legacy plugin recipient canonicalizes to bloomseal-plugin-*");
        kr::Entry lc = kr::make_recipient_entry(bech32("age", x_public(fixed_seed(0x30))), "contact");
        expect(lc.recipient == x_recipient && lc.fingerprint == e2.fingerprint,
               "legacy X25519 recipient canonicalizes to bloomseal-legacy");
    }
    expect(kr::fingerprint(pq_recipient) == e1.fingerprint && kr::fingerprint(pq_recipient) != kr::fingerprint(x_recipient),
           "fingerprints are stable and distinct per recipient");
    expect(!kr::valid_name("") && !kr::valid_name("-x") && !kr::valid_name("has space") &&
               kr::valid_name("a.b_c-1") && !kr::valid_name(std::string(65, 'a')),
           "keyring entry name validation");
    auto rejects = [&](auto&& fn, const std::string& name) {
        bool threw = false;
        try { fn(); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    rejects([&] { (void)kr::make_identity_entry(x_recipient); }, "recipient rejected as identity entry");
    rejects([&] { (void)kr::make_recipient_entry(pq_identity); }, "identity rejected as recipient entry");
    rejects([&] { (void)kr::make_identity_entry("not-a-key"); }, "invalid identity rejected by keyring");
    rejects([&] { (void)kr::make_recipient_entry("not-a-recipient"); }, "invalid recipient rejected by keyring");
    rejects([&] { (void)kr::make_recipient_entry(pq_recipient, "bad name"); }, "invalid entry name rejected by keyring");
    rejects([&] { (void)kr::make_identity_entry(pq_identity, std::string(100, 'a')); }, "overlong entry name rejected by keyring");

    const std::string contact_recipient = bech32("bloomseal-legacy", x_public(fixed_seed(0x31)));
    kr::Bundle bundle;
    bundle.entries.push_back(kr::make_identity_entry(pq_identity, "work"));
    bundle.entries.push_back(kr::make_identity_entry(x_identity, "legacy"));
    bundle.entries.push_back(kr::make_recipient_entry(contact_recipient));
    bundle.entries.push_back(kr::make_identity_entry(plugin_id, "mock"));
    kr::assign_missing_names(bundle);
    expect(bundle.entries[2].name == "recipient-1", "assign_missing_names generates kind-based names");
    const std::string text = kr::serialize_bundle(bundle);
    expect(text.starts_with("# bloom-seal keyring bundle v1\n") &&
               text.find("# name: work\n" + pq_identity + "\n") != std::string::npos &&
               text.find("# name: recipient-1\n" + contact_recipient + "\n") != std::string::npos,
           "bundle serialization uses # name: comments with identity/recipient lines");
    kr::Bundle parsed = kr::parse_bundle(text);
    expect(parsed.entries.size() == 4 && parsed.entries[0].name == "work" && parsed.entries[0].material == pq_identity &&
               parsed.entries[0].recipient == pq_recipient && parsed.entries[2].recipient == contact_recipient &&
               parsed.entries[3].kind == kr::EntryKind::plugin && parsed.entries[3].material == plugin_id,
           "bundle parse/serialize round-trips identities, recipients and plugin identities");
    expect(kr::serialize_bundle(parsed) == text, "bundle serialization is canonical after round-trip");
    rejects([&] { (void)kr::parse_bundle(text + "# name: dangling\n"); }, "dangling # name: comment rejected");
    rejects([&] { (void)kr::parse_bundle("# name: a\n" + pq_identity + "\n# name: a\n" + x_identity + "\n"); },
            "duplicate entry names rejected");
    rejects([&] { (void)kr::parse_bundle("# name: a\n" + pq_identity + "\n# name: b\n" + pq_identity + "\n"); },
            "duplicate identities rejected by fingerprint");
    rejects([&] { (void)kr::parse_bundle("# name: bad name\n" + pq_identity + "\n"); },
            "invalid entry name in bundle rejected");
    rejects([&] { (void)kr::parse_bundle("garbage line\n"); }, "unknown bundle line rejected");
    rejects([&] { (void)kr::parse_bundle("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n"); },
            "unterminated PEM block in bundle rejected");
    rejects([&] { (void)kr::parse_bundle(std::string(kr::max_bundle_bytes + 1, '#')); }, "oversized bundle rejected");
    {
        kr::Bundle too_many;
        for (std::size_t i = 0; i <= kr::max_bundle_entries; ++i) {
            too_many.entries.push_back(kr::make_recipient_entry(bech32("bloomseal-legacy", Bytes(32, static_cast<Byte>(i & 0xff))), "r" + std::to_string(i)));
        }
        rejects([&] { (void)kr::serialize_bundle(too_many); }, "bundle over the entry limit rejected");
    }

    const std::string pass = "correct horse battery staple";
    const std::string sealed = kr::encrypt_bundle(bundle, pass);
    expect(sealed.starts_with("age-encryption.org/v1\n-> scrypt ") && sealed.find(" 18\n") != std::string::npos,
           "keyring encryption is a standard age scrypt passphrase file (work factor 18)");
    kr::Bundle opened = kr::decrypt_bundle(sealed, pass);
    expect(kr::serialize_bundle(opened) == text, "encrypted keyring bundle round-trips");
    bool wrong = false, auth = false;
    try { (void)kr::decrypt_bundle(sealed, "wrong passphrase"); }
    catch (const AuthenticationError&) { wrong = true; auth = true; }
    catch (const Error&) { wrong = true; }
    expect(wrong && auth, "wrong keyring passphrase raises AuthenticationError");
    std::string tampered = sealed;
    tampered.back() ^= 1;
    bool corrupt = false;
    try { (void)kr::decrypt_bundle(tampered, pass); } catch (const Error&) { corrupt = true; }
    expect(corrupt, "tampered keyring ciphertext is rejected");
    rejects([&] { (void)kr::decrypt_bundle(sealed, ""); }, "empty keyring passphrase refused");
    rejects([&] { (void)kr::encrypt_bundle(bundle, ""); }, "empty keyring encryption passphrase refused");
    std::string not_bundle;
    {
        std::istringstream in("this is not a keyring bundle");
        std::ostringstream out;
        encrypt_passphrase(in, out, "pw", make_policy(Profile::compatibility));
        not_bundle = out.str();
    }
    rejects([&] { (void)kr::decrypt_bundle(not_bundle, "pw"); }, "authenticated non-bundle plaintext rejected");
    // A scrypt envelope above the keyring policy limit is refused before any
    // expensive derivation (synthetic header; MAC and payload are never reached).
    const std::string high_cost = "age-encryption.org/v1\n-> scrypt " + b64(Bytes(16, 0)) + " 21\n" + b64(Bytes(32, 0)) +
                                  "\n--- " + b64(Bytes(32, 0)) + "\n" + std::string(16, '\0');
    bool limited = false, policy_limited = false;
    try { (void)kr::decrypt_bundle(high_cost, "pw"); }
    catch (const PolicyError&) { limited = true; policy_limited = true; }
    catch (const Error&) { limited = true; }
    expect(limited && policy_limited, "keyring envelope scrypt work factor above policy is a PolicyError");
    // clone_entry deep-copies without sharing storage.
    kr::Entry cloned = kr::clone_entry(e1);
    expect(cloned.name == e1.name && cloned.material == e1.material && cloned.fingerprint == e1.fingerprint &&
               cloned.material.data() != e1.material.data(),
           "clone_entry deep-copies identity material");
}

void test_keychain_consent_seam() {
    namespace kc = bloom::seal::keychain;
    expect(!kc::backend().empty(), "keychain backend name is reported");
    (void)kc::available();
    auto policy_rejected = [&](auto&& fn, const std::string& name) {
        bool threw = false;
        try { fn(); } catch (const PolicyError&) { threw = true; } catch (...) {}
        expect(threw, name);
    };
    const kc::Config no_consent; // consented == false
    policy_rejected([&] { kc::add(no_consent, "secret"); }, "keychain add without consent is refused before OS access");
    policy_rejected([&] { (void)kc::get(no_consent); }, "keychain get without consent is refused before OS access");
    policy_rejected([&] { kc::remove(no_consent); }, "keychain remove without consent is refused before OS access");
    // With consent but an explicit nonexistent keychain path (or unsupported
    // path on non-macOS) the backend must fail without touching the user's real
    // login/default keychain.
    kc::Config missing;
    missing.consented = true;
    missing.path = "/nonexistent/bloom-seal-test-never-a-keychain";
    bool threw = false;
    try { (void)kc::get(missing); } catch (const Error&) { threw = true; } catch (...) {}
    expect(threw, "explicit missing keychain path fails without touching the default keychain");
    kc::Config bad_account;
    bad_account.consented = true;
    bad_account.account = "bad account!";
    bool invalid = false;
    try { (void)kc::get(bad_account); } catch (const Error&) { invalid = true; } catch (...) {}
    expect(invalid, "invalid keychain account is rejected before OS access");
    kc::Config bad_empty;
    bad_empty.consented = true;
    bad_empty.path = "/nonexistent/never";
    bad_empty.account = "";
    bool empty_rejected = false;
    try { kc::add(bad_empty, "secret"); } catch (const Error&) { empty_rejected = true; } catch (...) {}
    expect(empty_rejected, "empty keychain account is rejected before OS access");
    kc::Config empty_secret;
    empty_secret.consented = true;
    empty_secret.path = "/nonexistent/never";
    bool secret_rejected = false;
    try { kc::add(empty_secret, ""); } catch (const Error&) { secret_rejected = true; } catch (...) {}
    expect(secret_rejected, "empty keychain secret is rejected");
}

void test_random_access() {
    auto keys = generate_identity();
    std::array<std::string, 1> ids{keys.identity};
    std::array<std::string, 1> rcpts{keys.recipient};
    auto encrypt_bytes = [&](const std::string& plain) {
        std::istringstream in(plain);
        std::ostringstream out;
        encrypt(in, out, rcpts);
        return out.str();
    };
    auto payload_offset = [](const std::string& ct) {
        const auto mac_line = ct.find("\n--- ");
        return ct.find('\n', mac_line + 1) + 1 + 16;
    };
    const std::vector<std::size_t> sizes{0, 1, 17, 65535, 65536, 65537, 131071, 131072, 131073, 4 * 65536};
    for (std::size_t n : sizes) {
        std::string plain(n, '\0');
        for (std::size_t i = 0; i < n; ++i) plain[i] = static_cast<char>((i * 131u + 7u) & 0xff);
        const std::string ct = encrypt_bytes(plain);
        std::istringstream s(ct);
        RandomAccessReader r(s, ids);
        const auto st0 = r.status();
        const std::uint64_t expected_chunks = n == 0 ? 1 : (static_cast<std::uint64_t>(n) + 65535) / 65536;
        expect(st0.plaintext_size == n && st0.chunk_count == expected_chunks && st0.chunk_size == 65536 &&
               st0.final_chunk_authenticated, "random access size/chunk count " + std::to_string(n));
        expect(st0.authenticated_chunks == 1 && st0.whole_file_verified == (expected_chunks == 1),
               "random access open authenticates final chunk only " + std::to_string(n));
        if (n == 0) {
            expect(r.read(0, 0).empty() && r.status().whole_file_verified,
                   "random access empty payload read and whole verification");
        } else {
            const std::string full = r.read(0, n);
            expect(full == plain, "random access full read " + std::to_string(n));
            expect(r.status().whole_file_verified, "random access full read verifies every chunk " + std::to_string(n));
        }
        if (n > 10) {
            std::istringstream s2(ct);
            RandomAccessReader r2(s2, ids);
            const std::string mid = r2.read(5, 10);
            expect(mid == plain.substr(5, 10), "random access short read " + std::to_string(n));
            const auto st = r2.status();
            expect(!st.whole_file_verified || expected_chunks <= 2,
                   "partial read is not whole verification " + std::to_string(n));
        }
    }
    std::string big(3 * 65536 + 123, '\0');
    for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<char>((i * 37u + 11u) & 0xff);
    const std::string ct = encrypt_bytes(big);
    {
        std::istringstream s(ct);
        RandomAccessReader r(s, ids);
        expect(r.read(65530, 12) == big.substr(65530, 12), "random access crosses chunk boundary 65536");
        expect(r.read(65536, 1) == big.substr(65536, 1), "random access reads at chunk boundary 65536");
        expect(r.read(big.size() - 1, 1) == big.substr(big.size() - 1, 1), "random access reads final byte");
        expect(r.read(big.size(), 0).empty(), "random access zero-length read at end");
        expect(r.read(0, 1) == big.substr(0, 1), "random access reads first byte");
        const auto st = r.status();
        expect(st.authenticated_chunks == 3 && !st.whole_file_verified,
               "random access authenticated chunk accounting (chunks 0,1,3)");
        std::ostringstream copy;
        r.copy_range(65530, 65536 + 20, copy);
        expect(copy.str() == big.substr(65530, 65536 + 20),
               "copy_range across chunk boundary streams selected chunks");
        expect(r.status().authenticated_chunks == 4 && r.status().whole_file_verified,
               "copy_range authenticating the remaining chunk reaches whole verification");
        bool threw = false;
        try { (void)r.read(big.size() + 1, 0); } catch (const Error&) { threw = true; }
        expect(threw, "random access rejects offset beyond authenticated size");
        threw = false;
        try { (void)r.read(big.size() - 2, 3); } catch (const Error&) { threw = true; }
        expect(threw, "random access rejects length beyond authenticated size");
        r.verify_all();
        const auto all = r.status();
        expect(all.whole_file_verified && all.authenticated_chunks == 4, "verify_all authenticates every chunk");
    }
    {
        std::string bad = ct;
        const auto payload = payload_offset(bad);
        const std::size_t chunk1 = payload + (65536 + 16);
        bad[chunk1 + 5] ^= 0x01;
        std::istringstream s(bad);
        RandomAccessReader r(s, ids);
        expect(r.status().plaintext_size == big.size() && !r.status().whole_file_verified &&
               r.status().authenticated_chunks == 1,
               "tampered non-final chunk opens with only final chunk authenticated");
        expect(r.read(0, 100) == big.substr(0, 100), "unmodified chunk 0 still authenticates");
        bool threw = false;
        try { (void)r.read(65536, 100); } catch (const AuthenticationError&) { threw = true; }
        expect(threw, "tampered non-final chunk fails authentication on read");
        threw = false;
        try { r.verify_all(); } catch (const AuthenticationError&) { threw = true; }
        expect(threw, "verify_all rejects tampered non-final chunk");
    }
    {
        std::string bad = ct;
        bad[bad.size() - 1] ^= 0x01;
        std::istringstream s(bad);
        bool threw = false;
        try { RandomAccessReader r(s, ids); } catch (const AuthenticationError&) { threw = true; }
        expect(threw, "tampered final chunk rejected at open");
    }
    {
        std::istringstream s(ct.substr(0, ct.size() - 1));
        bool threw = false;
        try { RandomAccessReader r(s, ids); } catch (const Error&) { threw = true; }
        expect(threw, "truncated final chunk rejected at open");
    }
    {
        std::istringstream s(ct + "junk");
        bool threw = false;
        try { RandomAccessReader r(s, ids); } catch (const AuthenticationError&) { threw = true; }
        expect(threw, "trailing data after final chunk rejected at open");
    }
    {
        // Two-chunk layout with a 16-byte empty final chunk after a full chunk.
        const auto payload = payload_offset(ct);
        std::istringstream s(ct.substr(0, payload + (65536 + 16) + 16));
        bool threw = false;
        try { RandomAccessReader r(s, ids); } catch (const Error&) { threw = true; }
        expect(threw, "invalid empty final chunk after non-empty chunk is rejected");
    }
    {
        const auto payload = payload_offset(ct);
        std::istringstream s(ct.substr(0, payload + 10)); // final ciphertext shorter than a tag
        bool threw = false;
        try { RandomAccessReader r(s, ids); } catch (const Error&) { threw = true; }
        expect(threw, "truncated payload shorter than a tag is rejected");
    }
    {
        auto other = generate_identity();
        std::array<std::string, 1> wrong{other.identity};
        std::istringstream s(ct);
        bool threw = false;
        try { RandomAccessReader r(s, wrong); } catch (const AuthenticationError&) { threw = true; }
        expect(threw, "random access with wrong identity fails authentication");
    }
    {
        const auto mac_line = ct.find("\n--- ");
        std::string bad = ct;
        bad[mac_line + 5] = (bad[mac_line + 5] == 'A' ? 'B' : 'A');
        std::istringstream s(bad);
        bool threw = false;
        try { RandomAccessReader r(s, ids); } catch (const AuthenticationError&) { threw = true; }
        expect(threw, "random access with tampered header MAC fails");
    }
    {
        std::istringstream bin(ct);
        std::ostringstream armored;
        armor(bin, armored);
        std::istringstream arm_in(armored.str());
        std::ostringstream dearmored;
        dearmor(arm_in, dearmored);
        std::istringstream s(dearmored.str());
        RandomAccessReader r(s, ids);
        expect(r.read(65530, 12) == big.substr(65530, 12) && r.status().plaintext_size == big.size(),
               "random access works after dearmoring an armored file");
    }
    {
        auto legacy = generate_identity(RecipientKind::legacy_x25519);
        std::array<std::string, 1> legacy_rcpt{legacy.recipient};
        std::array<std::string, 1> legacy_ids{legacy.identity};
        Policy p;
        p.allow_legacy_encryption = true;
        std::istringstream in("legacy payload");
        std::ostringstream out;
        encrypt(in, out, legacy_rcpt, p);
        std::istringstream s(out.str());
        bool threw = false;
        try { RandomAccessReader r(s, legacy_ids, {}, make_policy(Profile::hybrid_only)); } catch (const PolicyError&) { threw = true; }
        expect(threw, "random access applies hybrid-only policy to the authenticated header classification");
        std::istringstream ok(out.str());
        RandomAccessReader r(ok, legacy_ids);
        expect(r.read(0, 14) == "legacy payload" && r.status().whole_file_verified,
               "random access reads single-chunk legacy ciphertext");
    }
    {
        // Scrypt passphrase files work with the passphrase-based reader constructor.
        std::string pw = "unit-test-passphrase";
        std::istringstream in("passphrase payload");
        std::ostringstream out;
        Policy p;
        encrypt_passphrase(in, out, pw, p);
        std::istringstream s(out.str());
        RandomAccessReader r(s, {}, pw, p);
        expect(r.read(0, 18) == "passphrase payload", "random access opens scrypt passphrase ciphertext");
        bool threw = false;
        try {
            (void)r.read(0, std::numeric_limits<std::uint64_t>::max());
        } catch (const Error&) {
            threw = true;
        }
        expect(threw, "random-access read rejects an oversized length before allocation");
    }
}

void test_secret_wipe_and_stream_helpers() {
    // Secret::swap exchanges ownership of cleansed buffers without copying.
    {
        Secret a(4), b(2);
        const Bytes pat_a{1, 2, 3, 4};
        const Bytes pat_b{9, 8};
        std::copy(pat_a.begin(), pat_a.end(), a.data());
        std::copy(pat_b.begin(), pat_b.end(), b.data());
        a.swap(b);
        expect(a.size() == 2 && eq(a, pat_b) && b.size() == 4 && eq(b, pat_a),
               "Secret::swap exchanges sizes and contents");
        expect(b.capacity() == 4, "Secret::swap exchanges backing storage");
    }
    // Non-owning seekable input buffer over caller memory.
    {
        const std::string text = "abcdef";
        detail::ConstInputBuf buf(text);
        std::istream in(&buf);
        std::string got(4, '\0');
        in.read(got.data(), 4);
        expect(in.gcount() == 4 && got == "abcd", "ConstInputBuf reads caller memory without copying");
        in.clear();
        in.seekg(2, std::ios::beg);
        in.read(got.data(), 3);
        expect(got.substr(0, 3) == "cde", "ConstInputBuf supports absolute seek");
        in.clear();
        in.seekg(0, std::ios::end);
        expect(in.tellg() == 6, "ConstInputBuf reports end offset");
        detail::ConstInputBuf empty_buf("");
        std::istream empty_in(&empty_buf);
        char c = 0;
        empty_in.get(c);
        expect(empty_in.eof(), "ConstInputBuf handles empty input");
    }
    // Wiping output buffer grows, exposes bytes and rejects over-limit writes.
    {
        detail::WipingOutputBuf out;
        std::ostream os(&out);
        std::string payload(20000, 'x');
        os.write(payload.data(), static_cast<std::streamsize>(payload.size()));
        os.flush();
        expect(os.good() && std::string(out.view()) == payload, "WipingOutputBuf grows and preserves output");
        detail::WipingOutputBuf limited(4);
        std::ostream los(&limited);
        const char five[] = "12345";
        los.write(five, 5);
        los.flush();
        expect(limited.too_large() && !los.good(), "WipingOutputBuf enforces an explicit byte limit");
        detail::DiscardBuf discard;
        std::ostream dos(&discard);
        dos << "discarded";
        dos.flush();
        expect(dos.good(), "DiscardBuf accepts and discards output");
    }
}

// ---------------------------------------------------------------------------
// Security-hardening regressions (each group is independent so a baseline
// failure in one area does not hide the others).
// ---------------------------------------------------------------------------
void test_hardening_aead_empty_plaintext_with_aad() {
    Bytes key = fixed_seed(0x40), aad = from_text("age-associated-data");
    Nonce nonce{};
    nonce[0] = 9;
    auto tag_only = seal(key, nonce, View{}, aad);
    expect(tag_only.size() == 16, "AEAD empty plaintext with nonempty AAD seals to tag only");
    auto opened = open(key, nonce, tag_only, aad);
    expect(opened && opened->empty(), "AEAD empty plaintext with nonempty AAD opens");
    Bytes wrong_aad = aad;
    wrong_aad[0] ^= 1;
    expect(!open(key, nonce, tag_only, wrong_aad).has_value(),
           "AEAD empty plaintext with nonempty AAD still authenticates AAD");
    Bytes plain = from_text("data");
    auto ct = seal(key, nonce, plain, aad);
    expect(ct.size() == plain.size() + 16 && open(key, nonce, ct, aad) && eq(*open(key, nonce, ct, aad), plain),
           "AEAD nonempty plaintext with nonempty AAD still round-trips");
}

void test_hardening_secret_shrink_cleanses_tail() {
    Bytes pattern = fixed_seed(1, 32);
    Secret s(pattern);
    s.resize(16);
    expect(s.size() == 16 && eq(s, View(pattern).first(16)), "Secret shrink preserves the retained prefix");
    View storage = s.test_capacity_view();
    expect(storage.size() >= 32 &&
           std::all_of(storage.begin() + 16, storage.begin() + 32, [](Byte b) { return b == 0; }),
           "Secret shrink cleanses removed tail bytes in backing storage");
    s.resize(32);
    bool tail_zero = std::all_of(s.data() + 16, s.data() + 32, [](Byte b) { return b == 0; });
    expect(tail_zero, "Secret tail remains zero after regrowing in place");
    // Growing past capacity preserves the prefix, and a failed huge resize
    // leaves the existing secret intact.
    s.resize(4);
    s.resize(4096);
    expect(s.size() == 4096 && std::equal(pattern.begin(), pattern.begin() + 4, s.data()),
           "Secret growth preserves existing bytes");
    bool threw = false;
    try { s.resize(std::numeric_limits<std::size_t>::max()); } catch (const std::exception&) { threw = true; }
    expect(threw && s.size() == 4096 && std::equal(pattern.begin(), pattern.begin() + 4, s.data()),
           "Secret failed reallocation preserves the previous contents");
}

void test_hardening_rsa_validation() {
    using PKey = Ptr<EVP_PKEY, EVP_PKEY_free>;
    using PkeyCtx = Ptr<EVP_PKEY_CTX, EVP_PKEY_CTX_free>;
    PkeyCtx gen_ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), EVP_PKEY_CTX_free);
    expect(gen_ctx != nullptr && EVP_PKEY_keygen_init(gen_ctx.get()) == 1 &&
           EVP_PKEY_CTX_set_rsa_keygen_bits(gen_ctx.get(), 2048) == 1, "test RSA keygen setup");
    EVP_PKEY* raw = nullptr;
    expect(EVP_PKEY_generate(gen_ctx.get(), &raw) == 1 && raw != nullptr, "test RSA keygen");
    PKey pk(raw, EVP_PKEY_free);
    auto get_bn = [&](const char* name) {
        BIGNUM* bn = nullptr;
        expect(EVP_PKEY_get_bn_param(pk.get(), name, &bn) == 1 && bn != nullptr, "test RSA component export");
        Bytes out(static_cast<std::size_t>(BN_num_bytes(bn)));
        if (!out.empty()) BN_bn2bin(bn, out.data());
        BN_clear_free(bn);
        return out;
    };
    crypto::RsaKey key;
    key.n = get_bn(OSSL_PKEY_PARAM_RSA_N);
    key.e = get_bn(OSSL_PKEY_PARAM_RSA_E);
    key.d = Secret(get_bn(OSSL_PKEY_PARAM_RSA_D));
    key.p = Secret(get_bn(OSSL_PKEY_PARAM_RSA_FACTOR1));
    key.q = Secret(get_bn(OSSL_PKEY_PARAM_RSA_FACTOR2));
    key.iqmp = Secret(get_bn(OSSL_PKEY_PARAM_RSA_COEFFICIENT1));
    Bytes label = from_text("age-encryption.org/v1/ssh-rsa");
    Bytes message = from_text("0123456789abcdef");
    Bytes ct = crypto::rsa_oaep_sha256_seal(key, label, message);
    auto opened = crypto::rsa_oaep_sha256_open(key, label, ct);
    expect(opened && eq(*opened, message), "RSA-OAEP valid key pair round-trips");

    auto expect_validation = [&](auto&& fn, const std::string& needle, const std::string& name) {
        std::string got;
        try { fn(); } catch (const Error& e) { got = e.what(); }
        expect(got.find(needle) != std::string::npos, name);
    };
    {
        crypto::RsaKey bad;
        bad.n = key.n;
        bad.e = Bytes{2}; // invalid even public exponent
        expect_validation([&] { (void)crypto::rsa_oaep_sha256_seal(bad, label, message); },
                          "RSA public key validation failed",
                          "RSA public key parameters are validated with OpenSSL");
    }
    auto load_private = [&](const crypto::RsaKey& src) {
        crypto::RsaKey out;
        out.n = src.n;
        out.e = src.e;
        out.d = Secret(Bytes(src.d.view().begin(), src.d.view().end()));
        out.p = Secret(Bytes(src.p.view().begin(), src.p.view().end()));
        out.q = Secret(Bytes(src.q.view().begin(), src.q.view().end()));
        out.iqmp = Secret(Bytes(src.iqmp.view().begin(), src.iqmp.view().end()));
        return out;
    };
    {
        crypto::RsaKey bad = load_private(key);
        bad.p[bad.p.size() - 1] ^= 0x01; // p no longer matches n = p*q
        expect_validation([&] { (void)crypto::rsa_oaep_sha256_open(bad, label, ct); },
                          "RSA private key validation failed",
                          "RSA private key parameter consistency is validated with OpenSSL");
    }
}

void test_hardening_file_key_length() {
    // Craft an age-v1 file whose ssh-rsa stanza wraps a 17-byte "file key"
    // instead of the 16 bytes required by the age v1 payload schedule. The
    // header is structurally valid, so only the post-unwrap length check (and
    // the same check in RandomAccessReader) can reject it.
    namespace sshns = bloom::seal::ssh;
    using PKey = Ptr<EVP_PKEY, EVP_PKEY_free>;
    using PkeyCtx = Ptr<EVP_PKEY_CTX, EVP_PKEY_CTX_free>;
    PkeyCtx gen_ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), EVP_PKEY_CTX_free);
    expect(gen_ctx != nullptr && EVP_PKEY_keygen_init(gen_ctx.get()) == 1 &&
           EVP_PKEY_CTX_set_rsa_keygen_bits(gen_ctx.get(), 2048) == 1, "file-key test RSA keygen setup");
    EVP_PKEY* raw = nullptr;
    expect(EVP_PKEY_generate(gen_ctx.get(), &raw) == 1 && raw != nullptr, "file-key test RSA keygen");
    PKey pkey(raw, EVP_PKEY_free);
    std::string pem;
    {
        struct BioDeleter { void operator()(BIO* b) const { BIO_free(b); } };
        std::unique_ptr<BIO, BioDeleter> bio(BIO_new(BIO_s_mem()));
        expect(bio != nullptr && PEM_write_bio_PrivateKey(bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1,
               "file-key test RSA PEM export");
        char* data = nullptr;
        const long len = BIO_get_mem_data(bio.get(), &data);
        expect(len > 0 && data != nullptr, "file-key test RSA PEM read");
        pem.assign(data, static_cast<std::size_t>(len));
    }
    auto get_bn = [&](const char* name) {
        BIGNUM* bn = nullptr;
        expect(EVP_PKEY_get_bn_param(pkey.get(), name, &bn) == 1 && bn != nullptr, "file-key test RSA component");
        Bytes out(static_cast<std::size_t>(BN_num_bytes(bn)));
        if (!out.empty()) BN_bn2bin(bn, out.data());
        BN_clear_free(bn);
        return out;
    };
    crypto::RsaKey rsa;
    rsa.n = get_bn(OSSL_PKEY_PARAM_RSA_N);
    rsa.e = get_bn(OSSL_PKEY_PARAM_RSA_E);
    sshns::Identity parsed_id = sshns::parse_private_key(pem);
    Bytes file_key(17);
    for (std::size_t i = 0; i < file_key.size(); ++i) file_key[i] = static_cast<Byte>(0x40 + i);
    Bytes rsa_label = from_text("age-encryption.org/v1/ssh-rsa");
    Bytes wrapped = crypto::rsa_oaep_sha256_seal(rsa, rsa_label, file_key);
    auto wrap_b64 = [](const std::string& b) {
        std::string out;
        for (std::size_t off = 0; off < b.size(); off += 64) out += b.substr(off, 64) + "\n";
        return out;
    };
    std::string header = "age-encryption.org/v1\n-> ssh-rsa " + parsed_id.pub.fingerprint + "\n" +
                         wrap_b64(b64(wrapped)) + "---";
    Secret header_key = crypto::hkdf(file_key, View{}, "header");
    Bytes mac = crypto::hmac(header_key, bytes(header));
    std::string file = header + " " + b64(mac) + "\n";
    Bytes payload_salt = fixed_seed(0x71, 16);
    Secret payload_key = crypto::hkdf(file_key, payload_salt, "payload");
    Bytes plaintext = from_text("hello");
    Nonce nonce{};
    nonce[11] = 1;
    Bytes chunk = crypto::seal(payload_key, nonce, plaintext);
    file.append(reinterpret_cast<const char*>(payload_salt.data()), payload_salt.size());
    file.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());

    std::vector<std::string> identities{pem};
    {
        std::istringstream in(file);
        std::ostringstream out;
        std::string got;
        try { decrypt(in, out, identities, {}, Policy{}); } catch (const Error& e) { got = e.what(); }
        expect(got.find("file key") != std::string::npos && out.str().empty(),
               "decrypt rejects an unwrapped file key that is not exactly 16 bytes");
    }
    {
        std::istringstream in(file);
        std::string got;
        try { RandomAccessReader r(in, identities, {}, Policy{}); } catch (const Error& e) { got = e.what(); }
        expect(got.find("file key") != std::string::npos,
               "random-access reader rejects an unwrapped file key that is not exactly 16 bytes");
    }
}

void test_hardening_matching_resource_limit() {
    // 65 legacy identities x 65 X25519 stanzas = 4225 candidate unwraps, above
    // the aggregate recipient-matching budget. No candidate can succeed, but
    // the limit must stop the work with a policy error instead of performing
    // every expensive operation.
    std::vector<std::string> identities;
    for (std::size_t i = 0; i < 65; ++i) {
        Bytes seed = fixed_seed(0x10, 32);
        seed[0] = static_cast<Byte>(i);
        identities.push_back(bech32("age-secret-key-", seed, true));
    }
    std::vector<rcpt::Stanza> stanzas;
    Bytes share(32, 0x22), body(32, 0x33);
    for (std::size_t i = 0; i < 65; ++i) {
        stanzas.push_back(rcpt::Stanza{"X25519", {b64(share)}, body});
    }
    std::string got;
    bool policy = false;
    try {
        (void)rcpt::unwrap_file_key(stanzas, identities, {}, Policy{});
    } catch (const PolicyError& e) {
        got = e.what();
        policy = got.find("limit") != std::string::npos;
    } catch (const Error& e) {
        got = e.what();
    }
    expect(policy, "aggregate recipient-matching resource limit enforced with PolicyError (got: " + got + ")");
}

void test_hardening_encoding_buffers() {
    Bytes seed = fixed_seed(0x5b, 48);
    const std::string encoded = b64(seed, false);
    Secret decoded = unb64_secret(encoded, false);
    expect(decoded.size() == seed.size() && eq(decoded, seed), "unb64_secret decodes canonical Base64 into Secret");
    const std::string padded = b64(seed, true);
    Secret decoded_pad = unb64_secret(padded, true);
    expect(eq(decoded_pad, seed), "unb64_secret decodes padded Base64");
    expect(unb64_secret("", false).empty(), "unb64_secret accepts empty input");
    auto rejects = [&](auto&& fn, const std::string& name) {
        bool threw = false;
        try { fn(); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    rejects([] { (void)unb64_secret("AQ==", false); }, "unb64_secret rejects disallowed padding");
    rejects([] { (void)unb64_secret("AB"); }, "unb64_secret rejects noncanonical trailing bits");
    rejects([] { (void)unb64_secret("A"); }, "unb64_secret rejects invalid length");
    rejects([] { (void)unb64_secret("!!!!"); }, "unb64_secret rejects invalid alphabet");
    Secret reserved;
    reserved.reserve(64);
    expect(reserved.empty() && reserved.size() == 0 && reserved.capacity() >= 64,
           "Secret::reserve preallocates storage without changing size");
    reserved.push_back(0x11);
    reserved.push_back(0x22);
    expect(reserved.size() == 2 && reserved[0] == 0x11 && reserved[1] == 0x22 && reserved.capacity() >= 64,
           "Secret::reserve preserves capacity for subsequent writes");
    // Long Bech32 round trip exercises preallocated decode/encode paths.
    Bytes long_seed = fixed_seed(0x33, 512);
    const std::string long_id = bech32("age-secret-key-pq-", long_seed, true);
    Decoded long_decoded = unbech32(long_id);
    expect(long_decoded.hrp == "age-secret-key-pq-" && eq(long_decoded.data, long_seed),
           "preallocated Bech32 encode/decode round-trips a long secret key");
}

#ifndef _WIN32
struct ScopedEnv {
    std::string name;
    bool had_value = false;
    bool active = true;
    std::string old_value;
    explicit ScopedEnv(std::string n) : name(std::move(n)) {
        if (const char* v = std::getenv(name.c_str()); v != nullptr) {
            had_value = true;
            old_value = v;
        }
    }
    ~ScopedEnv() { restore(); }
    void restore() {
        if (!active) return;
        active = false;
        if (had_value) setenv(name.c_str(), old_value.c_str(), 1);
        else unsetenv(name.c_str());
    }
    void set(const std::string& value) { setenv(name.c_str(), value.c_str(), 1); }
};
#endif

void test_hardening_policy_symmetry_with_plugin() {
#ifndef _WIN32
    namespace fs = std::filesystem;
    const fs::path root = BLOOM_SEAL_TEST_ROOT;
    const fs::path tmp = fs::temp_directory_path() / ("bloom-seal-unit-plugin-" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp / "bin");
    const fs::path plugin_src = root / "tests" / "mock_plugin.py";
    expect(fs::exists(plugin_src), "mock plugin source exists for unit policy-symmetry tests");
    fs::create_symlink(plugin_src, tmp / "bin" / "age-plugin-mock");
    fs::create_symlink(plugin_src, tmp / "bin" / "age-plugin-mockscrypt");
    ScopedEnv path_env("PATH");
    ScopedEnv log_allow("BLOOM_SEAL_PLUGIN_ENV_MOCK");
    ScopedEnv log_path("AGE_PLUGIN_MOCK_LOG");
    if (const char* old_path = std::getenv("PATH"); old_path != nullptr) {
        path_env.set(std::string(tmp / "bin") + ":" + old_path);
    } else {
        path_env.set((tmp / "bin").string());
    }
    log_allow.set("AGE_PLUGIN_MOCK_LOG");
    const fs::path log = tmp / "spawn.log";
    log_path.set(log.string());

    const Bytes payload = from_text("unit-policy-key");
    const std::string plugin_rec = bech32("age1mock", payload);
    const std::string plugin_identity_rec = bech32("age-plugin-mock-", payload, true);
    const std::array<std::string, 1> rec{plugin_rec};
    const std::array<std::string, 1> id_rec{plugin_identity_rec};

    // Strict PQ library encryption refuses before spawning / sending file key.
    {
        Policy pq = make_policy(Profile::hybrid_only);
        pq.allow_plugins = true;
        pq.allow_legacy_encryption = true;
        std::istringstream in("payload");
        std::ostringstream out;
        std::string error;
        try { encrypt(in, out, rec, pq); } catch (const PolicyError& e) { error = e.what(); }
        expect(error.find("hybrid-only policy") != std::string::npos && out.str().empty() && !fs::exists(log),
               "library hybrid-only refuses plugin recipient before launching it");
        in.clear(); in.str("payload"); out.str(""); out.clear(); error.clear();
        try { encrypt(in, out, id_rec, pq); } catch (const PolicyError& e) { error = e.what(); }
        expect(error.find("hybrid-only policy") != std::string::npos && out.str().empty() && !fs::exists(log),
               "library hybrid-only refuses plugin identity-as-recipient before launching it");
        expect(!fs::exists(log), "no plugin spawn occurred for refused strict-PQ library operations");
    }
    // Outgoing unknown-stanza policy symmetry: reject means plugin-produced
    // unknown stanzas cannot be emitted either.
    {
        Policy rej;
        rej.allow_plugins = true;
        rej.allow_legacy_encryption = true;
        rej.unknown_stanzas = UnknownStanzaPolicy::reject;
        std::istringstream in("payload");
        std::ostringstream out;
        std::string error;
        try { encrypt(in, out, rec, rej); } catch (const PolicyError& e) { error = e.what(); }
        expect(error.find("unknown or plugin stanzas rejected by policy") != std::string::npos && out.str().empty(),
               "outgoing unknown_stanzas=reject refuses plugin-generated unknown stanzas");
    }
    // Outgoing plugin scrypt cost symmetry.
    {
        const std::array<std::string, 1> scrypt_rec{bech32("age1mockscrypt", payload)};
        Policy tight;
        tight.allow_plugins = true;
        tight.allow_legacy_encryption = true;
        tight.scrypt_max_log_n = 16;
        std::istringstream in("payload");
        std::ostringstream out;
        std::string error;
        try { encrypt(in, out, scrypt_rec, tight); } catch (const PolicyError& e) { error = e.what(); }
        expect(error.find("scrypt work factor exceeds policy limit") != std::string::npos && out.str().empty(),
               "outgoing plugin scrypt stanza obeys scrypt_max_log_n");
        Policy allowed = tight;
        allowed.scrypt_max_log_n = 18;
        in.clear(); in.str("payload"); out.str(""); out.clear();
        bool ok = true;
        try { encrypt(in, out, scrypt_rec, allowed); } catch (const std::exception&) { ok = false; }
        expect(ok && out.str().find("-> scrypt ") != std::string::npos,
               "outgoing plugin scrypt stanza within scrypt_max_log_n is accepted");
    }
    path_env.restore(); // restore PATH before removing the temp plugin directory
    fs::remove_all(tmp, ec);
#else
    // Plugin subprocesses are POSIX-only; the CLI hardening suite covers the
    // Windows refusal path behavior where applicable.
#endif
}

void test_hardening_random_access_invalidation() {
    auto keys = generate_identity();
    std::array<std::string, 1> ids{keys.identity};
    std::array<std::string, 1> rcpts{keys.recipient};
    std::string plain(3 * 65536 + 100, '\0');
    for (std::size_t i = 0; i < plain.size(); ++i) plain[i] = static_cast<char>((i * 17u + 3u) & 0xff);
    std::istringstream input(plain);
    std::ostringstream encrypted;
    encrypt(input, encrypted, rcpts);
    const std::string ct = encrypted.str();
    const auto mac_line = ct.find("\n--- ");
    const std::size_t payload = ct.find('\n', mac_line + 1) + 1 + 16;

    std::stringstream ss;
    ss.str(ct);
    RandomAccessReader r(ss, ids);
    r.verify_all();
    expect(r.status().whole_file_verified && r.status().authenticated_chunks == 4,
           "random access reaches whole-file verification before tampering");
    std::string tampered = ct;
    tampered[payload + 5] ^= 0x01; // corrupt chunk 0 after verification
    ss.str(tampered);
    bool threw = false;
    try { (void)r.read(0, 16); } catch (const AuthenticationError&) { threw = true; }
    expect(threw, "modified input chunk fails authentication after prior verification");
    const auto st = r.status();
    expect(!st.whole_file_verified && st.authenticated_chunks == 0 && !st.final_chunk_authenticated,
           "authentication failure invalidates random-access verification state");
    bool subsequent = false;
    try { (void)r.read(65536, 1); } catch (const Error&) { subsequent = true; }
    expect(subsequent, "random-access reader refuses further operations after an authentication failure");
}

}

int main() {
    int failures = 0;
    auto run = [&](const char* name, void (*fn)()) {
        try {
            fn();
        } catch (const std::exception& e) {
            std::cerr << "FAIL " << name << ": " << e.what() << "\n";
            ++failures;
        }
    };
    run("rfc_hkdf", test_rfc_hkdf);
    run("rfc_hmac", test_rfc_hmac);
    run("scrypt", test_scrypt);
    run("aead_failures", test_aead_failures);
    run("descriptors_and_secret_lifecycle", test_descriptors_and_secret_lifecycle);
    run("encoding", test_encoding);
    run("malformed_mlkem", test_malformed_mlkem);
    run("provider_failures", test_provider_failures);
    run("recipient_and_policy_failures", test_recipient_and_policy_failures);
    run("ssh", test_ssh);
    run("plugin_parsing_and_policy", test_plugin_parsing_and_policy);
    run("tag_policy_and_grease", test_tag_policy_and_grease);
    run("policy_profiles", test_policy_profiles);
    run("keyring_module", test_keyring_module);
    run("keychain_consent_seam", test_keychain_consent_seam);
    run("random_access", test_random_access);
    run("hardening_aead_empty_plaintext_with_aad", test_hardening_aead_empty_plaintext_with_aad);
    run("hardening_secret_shrink_cleanses_tail", test_hardening_secret_shrink_cleanses_tail);
    run("hardening_rsa_validation", test_hardening_rsa_validation);
    run("hardening_file_key_length", test_hardening_file_key_length);
    run("hardening_matching_resource_limit", test_hardening_matching_resource_limit);
    run("hardening_encoding_buffers", test_hardening_encoding_buffers);
    run("hardening_policy_symmetry_with_plugin", test_hardening_policy_symmetry_with_plugin);
    run("hardening_random_access_invalidation", test_hardening_random_access_invalidation);
    run("secret_wipe_and_stream_helpers", test_secret_wipe_and_stream_helpers);
    if (failures != 0) {
        std::cerr << failures << " unit test group(s) failed\n";
        return 1;
    }
    std::cout << passed << " unit checks passed\n";
    return 0;
}
