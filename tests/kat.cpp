// Known-answer and adversarial regression tests. Built only with
// -DBLOOM_SEAL_TESTING (test library), which enables the internal deterministic
// RNG seam used for deterministic encapsulation and encryption checks.
#include "internal.hpp"
#include "tag.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
using namespace bloom::seal;
using namespace bloom::seal::detail;
using namespace bloom::seal::crypto;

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
    Bytes out; out.reserve(s.size() / 2);
    for (std::size_t i = 0; i < s.size(); i += 2) out.push_back(static_cast<Byte>((hexval(s[i]) << 4) | hexval(s[i + 1])));
    return out;
}
bool eq(View a, View b) { return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin()); }
bool eq(View a, const Bytes& b) { return eq(a, View(b)); }
bool eq(const Secret& a, const Bytes& b) { return eq(View(a), View(b)); }
std::string text(View v) { return std::string(reinterpret_cast<const char*>(v.data()), v.size()); }
std::string text(const Bytes& v) { return text(View(v)); }
Bytes from_text(std::string_view s) { return Bytes(s.begin(), s.end()); }
Bytes operator+(Bytes a, const Bytes& b) { a.insert(a.end(), b.begin(), b.end()); return a; }

struct TestRng {
    explicit TestRng(const Bytes& b) { set_test_rng(b); }
    TestRng(const TestRng&) = delete;
    TestRng& operator=(const TestRng&) = delete;
    ~TestRng() { clear_test_rng(); }
};

std::vector<std::string> lines_of(const std::string& path) {
    std::ifstream f(path);
    if (!f) throw std::runtime_error("cannot open vector file " + path);
    std::vector<std::string> lines; std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        lines.push_back(line);
    }
    return lines;
}
std::vector<std::map<std::string, std::string>> blocks_of(const std::string& path) {
    std::vector<std::map<std::string, std::string>> blocks;
    for (const auto& line : lines_of(path)) {
        if (line == "vector") { blocks.emplace_back(); continue; }
        auto p = line.find('=');
        if (p == std::string::npos || blocks.empty()) throw std::runtime_error("bad vector line: " + line);
        blocks.back()[line.substr(0, p)] = line.substr(p + 1);
    }
    return blocks;
}

const char* const low_order_hex[] = {
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
};
Bytes fixed_seed(Byte base = 0x11, std::size_t n = 32) { Bytes b(n); for (std::size_t i = 0; i < b.size(); ++i) b[i] = static_cast<Byte>(base + i); return b; }

void test_primitives() {
    // RFC 5869 Test Case 1 (HKDF-SHA256); the internal helper produces one 32-byte block.
    {
        Bytes ikm(22, 0x0b), salt = hex("000102030405060708090a0b0c"), info = hex("f0f1f2f3f4f5f6f7f8f9");
        auto okm = hkdf(ikm, salt, text(info));
        expect(eq(okm, hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf")), "RFC 5869 HKDF-SHA256 case 1");
    }
    // RFC 4231 Test Case 2 (HMAC-SHA-256).
    {
        auto mac = hmac(from_text("Jefe"), from_text("what do ya want for nothing?"));
        expect(eq(mac, hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")), "RFC 4231 HMAC-SHA-256 case 2");
    }
    // scrypt with age's fixed r=8, p=1 profile is covered by the published CCTV
    // scrypt vectors and cross-checked by the optional independent Python oracle.
    // RFC 8439 Section 2.8.2 AEAD_CHACHA20_POLY1305.
    {
        Bytes key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        Nonce nonce{};
        auto nonce_bytes = hex("070000004041424344454647");
        std::copy(nonce_bytes.begin(), nonce_bytes.end(), nonce.begin());
        Bytes aad = hex("50515253c0c1c2c3c4c5c6c7");
        Bytes plain = from_text("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
        Bytes expected = hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                             "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                             "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                             "3ff4def08e4b7a9de576d26586cec64b6116"
                             "1ae10b594f09e26a7e902ecbd0600691");
        auto sealed = seal(key, nonce, plain, aad);
        expect(sealed == expected, "RFC 8439 ChaCha20-Poly1305 seal");
        auto opened = open(key, nonce, sealed, aad);
        expect(opened && eq(*opened, plain), "RFC 8439 ChaCha20-Poly1305 open");
        auto bad = expected; bad.back() ^= 1;
        expect(!open(key, nonce, bad, aad).has_value(), "RFC 8439 ChaCha20-Poly1305 rejects bad tag");
        auto bad_aad = aad; bad_aad[0] ^= 1;
        expect(!open(key, nonce, sealed, bad_aad).has_value(), "ChaCha20-Poly1305 rejects modified AAD");
    }
    // RFC 7748 Section 5.2 X25519.
    {
        Bytes alice_sk = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        Bytes alice_pk = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        Bytes bob_sk = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        Bytes bob_pk = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        Bytes shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        expect(x_public(alice_sk) == alice_pk, "RFC 7748 X25519 Alice public");
        expect(x_public(bob_sk) == bob_pk, "RFC 7748 X25519 Bob public");
        expect(eq(x_shared(alice_sk, bob_pk), shared), "RFC 7748 X25519 shared (Alice)");
        expect(eq(x_shared(bob_sk, alice_pk), shared), "RFC 7748 X25519 shared (Bob)");
    }
}

void test_xwing(const std::string& dir) {
    auto vectors = blocks_of(dir + "/xwing_draft_a2.txt");
    expect(vectors.size() == 10, "X-Wing draft vector count");
    int index = 0;
    for (const auto& v : vectors) {
        const std::string label = "X-Wing draft vector " + std::to_string(index++);
        auto seed = hex(v.at("seed"));
        auto randomness = hex(v.at("randomness"));
        auto pk = hex(v.at("encapsulation_key"));
        auto ct = hex(v.at("ciphertext"));
        auto ss = hex(v.at("shared_secret"));
        auto dk_pq = hex(v.at("decapsulation_key_pq"));
        auto dk_t = hex(v.at("decapsulation_key_t"));
        expect(seed.size() == 32 && randomness.size() == 64 && pk.size() == 1216 && ct.size() == 1120 && ss.size() == 32, label + " field sizes");
        expect(pq_public(seed) == pk, label + " public key derivation");
        {
            auto expanded = shake(seed);
            Bytes all(View(expanded).begin(), View(expanded).end());
            expect(eq(View(all).first(64), dk_pq), label + " SHAKE256 ML-KEM seed expansion");
            expect(eq(View(all).subspan(64, 32), dk_t), label + " SHAKE256 X25519 seed expansion");
        }
        {
            TestRng rng(randomness);
            auto enc = pq_encap(pk);
            expect(enc.enc == ct, label + " deterministic encapsulation ciphertext");
            expect(eq(enc.shared, ss), label + " deterministic encapsulation shared secret");
            bool exhausted = false;
            try { (void)random_bytes(1); } catch (const Error&) { exhausted = true; }
            expect(exhausted, label + " deterministic encapsulation consumed exactly 64 bytes");
        }
        expect(eq(pq_decap(seed, ct), ss), label + " decapsulation");
        // The same ciphertext under a different seed must not produce the vector secret.
        auto other = seed; other[0] ^= 1;
        expect(!eq(pq_decap(other, ct), ss), label + " wrong seed does not recover shared secret");
    }
}

void test_hpke(const std::string& dir) {
    bool have_vector = false;
    std::map<std::string, std::string> f;
    std::vector<std::map<std::string, std::string>> encryptions;
    for (const auto& line : lines_of(dir + "/hpke_xwing_base.txt")) {
        if (line == "vector") { have_vector = true; continue; }
        if (line.starts_with("encryption ")) {
            std::map<std::string, std::string> e;
            std::string_view rest = line;
            rest.remove_prefix(11);
            while (!rest.empty()) {
                auto sp = rest.find(' ');
                auto part = rest.substr(0, sp);
                auto eqpos = part.find('=');
                if (eqpos == std::string_view::npos) throw std::runtime_error("bad encryption line");
                e[std::string(part.substr(0, eqpos))] = std::string(part.substr(eqpos + 1));
                if (sp == std::string_view::npos) break;
                rest.remove_prefix(sp + 1);
            }
            encryptions.push_back(std::move(e));
            continue;
        }
        auto p = line.find('=');
        if (p == std::string::npos) throw std::runtime_error("bad hpke vector line");
        f[line.substr(0, p)] = line.substr(p + 1);
    }
    expect(have_vector && encryptions.size() == 10, "HPKE-PQ vector loaded");
    auto sk = hex(f.at("skRm"));
    auto pk = hex(f.at("pkRm"));
    auto enc = hex(f.at("enc"));
    auto shared = hex(f.at("shared_secret"));
    auto expected_key = hex(f.at("key"));
    auto expected_nonce = hex(f.at("base_nonce"));
    auto info = hex(f.at("info"));
    expect(pq_public(sk) == pk, "HPKE-PQ vector public key matches X-Wing derivation");
    expect(eq(pq_decap(sk, enc), shared), "HPKE-PQ vector KEM shared secret");
    auto ctx = hpke_context(shared, text(info));
    expect(eq(ctx.key, expected_key), "HPKE-PQ key schedule key (RFC 9180 base mode, suite 647a/0001/0003)");
    expect(eq(View(ctx.nonce), expected_nonce), "HPKE-PQ key schedule base_nonce");
    int i = 0;
    for (const auto& e : encryptions) {
        std::string label = "HPKE-PQ encryption " + std::to_string(i++);
        auto nonce_bytes = hex(e.at("nonce"));
        Nonce nonce{}; std::copy(nonce_bytes.begin(), nonce_bytes.end(), nonce.begin());
        auto aad = hex(e.at("aad"));
        auto pt = hex(e.at("pt"));
        auto ct = hex(e.at("ct"));
        expect(seal(ctx.key, nonce, pt, aad) == ct, label + " ciphertext");
        auto opened = open(ctx.key, nonce, ct, aad);
        expect(opened && eq(*opened, pt), label + " open");
    }
    // The age info string must not be confused with the vector's arbitrary info.
    auto age_ctx = hpke_context(shared, "age-encryption.org/mlkem768x25519");
    expect(!eq(age_ctx.key, expected_key), "HPKE info string is domain-separated");
}

void test_low_order_and_malformed() {
    Bytes sk = fixed_seed(0x21);
    Bytes basepoint = hex("0900000000000000000000000000000000000000000000000000000000000000");
    Secret shared = x_shared(sk, basepoint);
    (void)shared;
    for (std::size_t i = 0; i < std::size(low_order_hex); ++i) {
        Bytes point = hex(low_order_hex[i]);
        bool rejected = false;
        try { (void)x_shared(sk, point); } catch (const Error&) { rejected = true; }
        expect(rejected, "low-order X25519 peer rejected #" + std::to_string(i));
        std::string recipient = bech32("age", point);
        auto identity = bech32("age-secret-key-", sk, true);
        Policy policy; policy.allow_legacy_encryption = true;
        bool encrypt_rejected = false;
        std::ostringstream out;
        try { std::istringstream in("data"); encrypt(in, out, std::span<const std::string>(&recipient, 1), policy); }
        catch (const Error&) { encrypt_rejected = true; }
        expect(encrypt_rejected && out.str().empty(), "legacy encrypt to low-order recipient rejected #" + std::to_string(i));
        std::string hybrid_recipient = bech32("age1pq", pq_public(fixed_seed(0x31)) + point);
        bool hybrid_rejected = false;
        std::ostringstream hybrid_out;
        try { std::istringstream in("data"); encrypt(in, hybrid_out, std::span<const std::string>(&hybrid_recipient, 1)); }
        catch (const Error&) { hybrid_rejected = true; }
        expect(hybrid_rejected && hybrid_out.str().empty(), "hybrid encrypt to low-order X25519 component rejected #" + std::to_string(i));
        (void)identity;
    }

    // Malformed headers must fail before authentication; a low-order share MUST abort.
    auto legacy_identity = bech32("age-secret-key-", sk, true);
    auto hybrid_identity = bech32("age-secret-key-pq-", fixed_seed(0x41), true);
    auto expect_header_error = [&](const std::string& header, std::span<const std::string> ids, const std::string& password, const Policy& policy, const std::string& name) {
        std::istringstream in(header + std::string(16, '\0'));
        std::ostringstream out;
        bool rejected = false, authenticated = false;
        try { decrypt(in, out, ids, password, policy); }
        catch (const AuthenticationError&) { authenticated = true; }
        catch (const Error&) { rejected = true; }
        expect(rejected && !authenticated, name);
    };
    auto header = [&](const std::string& stanza) {
        return "age-encryption.org/v1\n" + stanza + "\n" + b64(Bytes(32, 0)) + "\n--- " + b64(Bytes(32, 0)) + "\n";
    };
    std::vector<std::string> legacy_ids{legacy_identity}, hybrid_ids{hybrid_identity}, no_ids;
    for (std::size_t i = 0; i < std::size(low_order_hex); ++i) {
        Bytes point = hex(low_order_hex[i]);
        expect_header_error(header("-> X25519 " + b64(point)), legacy_ids, "", {},
                            "decrypt rejects low-order X25519 share #" + std::to_string(i));
        Bytes enc = Bytes(1088, 0) + point;
        expect_header_error(header("-> mlkem768x25519 " + b64(enc)), hybrid_ids, "", {},
                            "decrypt rejects low-order hybrid X25519 share #" + std::to_string(i));
    }
    Bytes valid_share = x_public(fixed_seed(0x51));
    expect_header_error(header("-> X25519 " + b64(Bytes(valid_share.begin(), valid_share.begin() + 31))), legacy_ids, "", {},
                        "decrypt rejects short X25519 share");
    expect_header_error(header("-> X25519 " + b64(valid_share) + " extra"), legacy_ids, "", {},
                        "decrypt rejects X25519 extra argument");
    expect_header_error(header("-> X25519"), legacy_ids, "", {}, "decrypt rejects X25519 missing argument");
    expect_header_error(header("-> mlkem768x25519 " + b64(Bytes(1119, 0))), hybrid_ids, "", {},
                        "decrypt rejects short hybrid encapsulation");
    expect_header_error(header("-> mlkem768x25519 " + b64(Bytes(1121, 0))), hybrid_ids, "", {},
                        "decrypt rejects long hybrid encapsulation");
    expect_header_error(header("-> mlkem768x25519"), hybrid_ids, "", {}, "decrypt rejects hybrid missing argument");
    expect_header_error(header("-> scrypt " + b64(Bytes(15, 0)) + " 10"), no_ids, "password", {},
                        "decrypt rejects short scrypt salt");
    expect_header_error(header("-> scrypt " + b64(Bytes(16, 0)) + " 0"), no_ids, "password", {},
                        "decrypt rejects scrypt work factor zero");
    expect_header_error(header("-> scrypt " + b64(Bytes(16, 0)) + " 010"), no_ids, "password", {},
                        "decrypt rejects scrypt leading zero work factor");
    expect_header_error(header("-> scrypt " + b64(Bytes(16, 0)) + " +10"), no_ids, "password", {},
                        "decrypt rejects scrypt signed work factor");
    expect_header_error(header("-> scrypt " + b64(Bytes(16, 0)) + " 21"), no_ids, "password", {},
                        "decrypt enforces scrypt policy limit");
    expect_header_error(header("-> scrypt " + b64(Bytes(16, 0)) + " 18 extra"), no_ids, "password", {},
                        "decrypt rejects scrypt extra argument");
    expect_header_error(header("-> scrypt " + b64(Bytes(16, 0)) + " 10\n" + b64(Bytes(32, 0)) + "\n-> X25519 " + b64(valid_share)), no_ids, "password", {},
                        "decrypt rejects scrypt mixed with another stanza");
    expect_header_error(header("-> X25519 " + b64(valid_share) + "\n" + b64(Bytes(32, 0)) + "\n--- notbase64!"), legacy_ids, "", {},
                        "decrypt rejects malformed header MAC");
    expect_header_error("age-encryption.org/v1\n--- " + b64(Bytes(32, 0)) + "\n", legacy_ids, "", {},
                        "decrypt rejects header without stanzas");
    expect_header_error("", legacy_ids, "", {}, "decrypt rejects empty input");
    expect_header_error("age-encryption.org/v2\n-> X25519 " + b64(valid_share) + "\n" + b64(Bytes(32, 0)) + "\n--- " + b64(Bytes(32, 0)) + "\n",
                        legacy_ids, "", {}, "decrypt rejects unsupported version");
    // A well-formed X25519 stanza with a wrong body authenticates as no-match.
    {
        std::istringstream in(header("-> X25519 " + b64(valid_share)) + std::string(16, '\0'));
        std::ostringstream out;
        bool no_match = false;
        try { decrypt(in, out, legacy_ids, ""); } catch (const AuthenticationError&) { no_match = true; }
        expect(no_match, "X25519 stanza with wrong tag is a no-match authentication failure");
    }
    // Low-order share in a second stanza must not be silently skipped when it is tried.
    {
        Policy policy; policy.require_pq = true;
        expect_header_error(header("-> X25519 " + b64(valid_share)), legacy_ids, "", policy,
                            "require-pq policy rejects legacy header");
    }
}

void test_deterministic() {
    // Deterministic and non-deterministic randomness plumbing.
    Bytes seed_bytes = from_text("bloom-seal test-only deterministic RNG");
    {
        TestRng rng(seed_bytes);
        expect(test_rng_active(), "test RNG active while installed");
        auto a = generate_identity();
        TestRng again(seed_bytes);
        auto b = generate_identity();
        expect(a.identity == b.identity && a.recipient == b.recipient, "key generation deterministic under test RNG");
        bool exhausted = false;
        try { (void)random_bytes(1000); } catch (const Error&) { exhausted = true; }
        expect(exhausted, "test RNG exhaustion is an error");
    }
    expect(!test_rng_active(), "test RNG cleared");
    auto fresh = generate_identity();
    expect(fresh.identity != generate_identity().identity, "real RNG generates distinct identities");

    // Full hybrid encryption with X-Wing draft vector randomness reproduces the vector ciphertext.
    auto vectors = blocks_of(std::string(KAT_DIR) + "/xwing_draft_a2.txt");
    const auto& v = vectors.at(0);
    Bytes xseed = hex(v.at("seed")), randomness = hex(v.at("randomness")), xpk = hex(v.at("encapsulation_key")), xct = hex(v.at("ciphertext"));
    std::string hybrid_recipient = bech32("age1pq", xpk);
    std::string hybrid_identity = bech32("age-secret-key-pq-", xseed, true);
    Bytes file_key = fixed_seed(0x61, 16), salt = fixed_seed(0x71, 16);
    Bytes stream = file_key + randomness + salt;
    std::string plain = "deterministic age payload spanning more than one chunk? no, short.";
    std::vector<std::string> recs{hybrid_recipient}, ids{hybrid_identity};
    std::ostringstream first, second;
    {
        TestRng rng(stream);
        std::istringstream in(plain);
        encrypt(in, first, std::span<const std::string>(recs));
    }
    {
        TestRng rng(stream);
        std::istringstream in(plain);
        encrypt(in, second, std::span<const std::string>(recs));
    }
    expect(first.str() == second.str(), "hybrid encryption deterministic under test RNG");
    expect(first.str().find("-> mlkem768x25519 " + b64(xct) + "\n") != std::string::npos,
           "deterministic hybrid stanza matches X-Wing draft ciphertext");
    {
        std::istringstream in(first.str());
        std::ostringstream out;
        decrypt(in, out, std::span<const std::string>(ids));
        expect(out.str() == plain, "deterministic hybrid ciphertext round-trips");
    }
    // Mixed hybrid and legacy recipients are refused before any output is written.
    {
        Bytes legacy_sk = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        std::string legacy_recipient = bech32("age", x_public(legacy_sk));
        std::vector<std::string> mixed{hybrid_recipient, legacy_recipient};
        Policy policy; policy.allow_legacy_encryption = true;
        std::ostringstream out; bool rejected = false;
        try { std::istringstream in(plain); encrypt(in, out, std::span<const std::string>(mixed), policy); } catch (const Error&) { rejected = true; }
        expect(rejected && out.str().empty(), "mixed hybrid/legacy recipients refused with no output");
    }

    // Full legacy encryption with RFC 7748 parties: ephemeral secret is Alice's private key.
    {
        Bytes alice_sk = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        Bytes alice_pk = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        Bytes bob_sk = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        Bytes bob_pk = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        std::string recipient = bech32("age", bob_pk);
        std::string identity = bech32("age-secret-key-", bob_sk, true);
        Bytes stream = file_key + alice_sk + salt;
        Policy policy; policy.allow_legacy_encryption = true;
        std::ostringstream out;
        {
            TestRng rng(stream);
            std::istringstream in(plain);
            encrypt(in, out, std::span<const std::string>(&recipient, 1), policy);
        }
        expect(out.str().find("-> X25519 " + b64(alice_pk) + "\n") != std::string::npos,
               "deterministic legacy stanza matches RFC 7748 ephemeral public key");
        std::istringstream in(out.str()); std::ostringstream round;
        std::vector<std::string> ids{identity};
        decrypt(in, round, std::span<const std::string>(ids));
        expect(round.str() == plain, "deterministic legacy ciphertext round-trips");
        // Legacy encryption is refused by default.
        std::ostringstream refused; bool rejected = false;
        try { std::istringstream in(plain); encrypt(in, refused, std::span<const std::string>(&recipient, 1)); } catch (const Error&) { rejected = true; }
        expect(rejected && refused.str().empty(), "legacy encryption requires explicit opt-in");
    }

    // Deterministic passphrase encryption.
    {
        Bytes stream = file_key + salt + fixed_seed(0x81);
        std::ostringstream first_pass, second_pass;
        {
            TestRng rng(stream); std::istringstream in(plain); encrypt_passphrase(in, first_pass, "correct horse battery staple");
        }
        {
            TestRng rng(stream); std::istringstream in(plain); encrypt_passphrase(in, second_pass, "correct horse battery staple");
        }
        expect(first_pass.str() == second_pass.str(), "passphrase encryption deterministic under test RNG");
        expect(first_pass.str().find("-> scrypt " + b64(salt) + " 18\n") != std::string::npos, "passphrase stanza uses 16-byte salt and work factor 18");
        std::istringstream in(first_pass.str()); std::ostringstream out;
        decrypt(in, out, std::span<const std::string>(), "correct horse battery staple");
        expect(out.str() == plain, "deterministic passphrase ciphertext round-trips");
        std::istringstream bad_in(first_pass.str()); std::ostringstream bad_out; bool failed = false;
        try { decrypt(bad_in, bad_out, std::span<const std::string>(), "wrong passphrase"); } catch (const AuthenticationError&) { failed = true; }
        expect(failed && bad_out.str().empty(), "wrong passphrase is rejected with no output");
        Policy pq; pq.require_pq = true; std::istringstream pq_in(first_pass.str()); std::ostringstream pq_out; bool pq_failed = false;
        try { decrypt(pq_in, pq_out, std::span<const std::string>(), "correct horse battery staple", pq); } catch (const Error&) { pq_failed = true; }
        expect(pq_failed, "passphrase file rejected by require-pq policy");
    }

    // Payload tampering/truncation after a valid header: no output without authentication.
    {
        TestRng rng(stream);
        std::ostringstream out;
        std::istringstream in(plain);
        encrypt(in, out, std::span<const std::string>(recs));
        std::string ct = out.str();
        for (int mode = 0; mode < 3; ++mode) {
            std::string bad = ct;
            if (mode == 0) bad.back() ^= 1;
            else if (mode == 1) bad.pop_back();
            else bad.append("x");
            std::istringstream bin(bad); std::ostringstream bout; bool failed = false;
            try { decrypt(bin, bout, std::span<const std::string>(ids)); } catch (const Error&) { failed = true; }
            expect(failed, "tampered or truncated payload rejected (mode " + std::to_string(mode) + ")");
        }
    }
}
}

void test_hpke_mlkem768_p256(const std::string& dir) {
    auto vectors = blocks_of(dir + "/hpke_mlkem768_p256.txt");
    expect(vectors.size() == 1, "HPKE-PQ MLKEM768-P256 vector loaded");
    const auto& v = vectors[0];
    Bytes seed = hex(v.at("skRm")), pk = hex(v.at("pkRm")), enc = hex(v.at("enc")), shared = hex(v.at("shared_secret"));
    expect(seed.size() == 32 && pk.size() == 1249 && enc.size() == 1153 && shared.size() == 32,
           "MLKEM768-P256 vector field sizes");
    auto expanded = mlkem768_p256_expand_private_key(seed);
    expect(expanded.mlkem_seed.size() == 64 && expanded.p256_scalar.size() == 32,
           "MLKEM768-P256 private seed expands to ML-KEM seed and P-256 scalar");
    expect(mlkem768_public(expanded.mlkem_seed) + p256_public_key(expanded.p256_scalar) == pk,
           "MLKEM768-P256 vector public key derivation");
    expect(eq(mlkem768_p256_hpke_decap(seed, enc), shared), "MLKEM768-P256 decapsulation matches HPKE-PQ vector");
    expect(eq(mlkem768_p256_decap_components(expanded.mlkem_seed, expanded.p256_scalar, enc), shared),
           "MLKEM768-P256 component decapsulation matches vector");
    Bytes corrupted = enc;
    corrupted[0] ^= 1;
    expect(!eq(mlkem768_p256_hpke_decap(seed, corrupted), shared),
           "corrupted MLKEM768-P256 ciphertext yields implicit-rejection secret");
    Bytes bad_point = enc;
    std::fill(bad_point.begin() + 1088, bad_point.end(), 0);
    bool threw = false;
    try { (void)mlkem768_p256_hpke_decap(seed, bad_point); } catch (const Error&) { threw = true; }
    expect(threw, "MLKEM768-P256 rejects invalid P-256 encapsulation point");
    threw = false;
    try { (void)mlkem768_p256_hpke_decap(seed, Bytes(1152)); } catch (const Error&) { threw = true; }
    expect(threw, "MLKEM768-P256 rejects short encapsulation");
    threw = false;
    try { (void)mlkem768_p256_expand_private_key(Bytes(31)); } catch (const Error&) { threw = true; }
    expect(threw, "MLKEM768-P256 rejects short private seed");
    expect(!mlkem768_public_valid(Bytes(1184, 0xff)), "MLKEM768-P256 rejects non-canonical ML-KEM public key");

    // Deterministic encapsulation with the test RNG seam: 32 bytes ML-KEM IKME
    // followed by a 32-byte P-256 scalar.
    Bytes rng_bytes(64);
    for (std::size_t i = 0; i < rng_bytes.size(); ++i) rng_bytes[i] = static_cast<Byte>(0x21 + i);
    KemEncapsulation e;
    { TestRng rng(rng_bytes); e = mlkem768_p256_hpke_encap(pk); }
    expect(e.enc.size() == 1153 && e.shared.size() == 32, "MLKEM768-P256 encapsulation sizes");
    expect(eq(mlkem768_p256_hpke_decap(seed, e.enc), e.shared), "MLKEM768-P256 deterministic encaps/decap round trip");
    // DHKEM(P-256) deterministic encapsulation round trip.
    Bytes p256_pk = p256_public_key(expanded.p256_scalar);
    KemEncapsulation pe;
    { TestRng rng(rng_bytes); pe = p256_hpke_encap(p256_pk); }
    expect(pe.enc.size() == 65 && pe.shared.size() == 32, "DHKEM(P-256) encapsulation sizes");
    expect(eq(p256_hpke_decap(expanded.p256_scalar, pe.enc), pe.shared), "DHKEM(P-256) deterministic encaps/decap round trip");
    // Low-order / malformed P-256 points are rejected.
    threw = false;
    try { (void)p256_decompress(Bytes(33, 0)); } catch (const Error&) { threw = true; }
    expect(threw, "P-256 rejects invalid compressed point");
    Bytes identity_point = hex("0100000000000000000000000000000000000000000000000000000000000000");
    threw = false;
    try { (void)ed25519_public_to_x25519(identity_point); } catch (const Error&) { threw = true; }
    expect(threw, "Ed25519 identity point rejected by X25519 conversion");
}

void test_tagged(const std::string& dir) {
    namespace tg = bloom::seal::tag;
    using recipient::Stanza;
    auto vectors = blocks_of(dir + "/tagged_vectors.txt");
    expect(vectors.size() == 8, "tagged recipient vector count");
    int tag_vectors = 0, stanza_vectors = 0;
    const Bytes file_key = hex("000102030405060708090a0b0c0d0e0f");
    for (const auto& v : vectors) {
        if (v.at("kind") == "tag") {
            tg::Recipient r = tg::parse_recipient(v.at("recipient"));
            Bytes enc = unb64(v.at("enc"));
            const bool v2 = v.at("stanza_type").ends_with("v2");
            Bytes tag = v2 ? tg::tag_v2(r, enc) : tg::tag_legacy(r, enc);
            expect(b64(tag) == v.at("tag"), "tagged spec vector " + v.at("stanza_type") + " tag");
            Bytes other = v2 ? tg::tag_legacy(r, enc) : tg::tag_v2(r, enc);
            expect(!eq(tag, other), "tagged spec vector " + v.at("stanza_type") + " v2/legacy tags differ");
            ++tag_vectors;
        } else if (v.at("kind") == "stanza") {
            const bool hybrid = v.at("identity_kind") == "hybrid";
            tg::Identity id;
            id.hybrid = hybrid;
            Bytes priv = hex(v.at("priv"));
            if (hybrid) {
                auto expanded = mlkem768_p256_expand_private_key(priv);
                id.mlkem_seed = std::move(expanded.mlkem_seed);
                id.p256_scalar = std::move(expanded.p256_scalar);
            } else {
                id.p256_scalar = Secret(priv);
            }
            tg::Recipient r = tg::recipient_from_identity(id);
            expect(bech32(hybrid ? "age1tagpq" : "age1tag", r.encoding) == v.at("recipient"),
                   "tagged stanza " + v.at("stanza_type") + " recipient derivation");
            Stanza s{v.at("stanza_type"), {v.at("arg0"), v.at("arg1")}, hex(v.at("body"))};
            tg::validate_stanza_shape(s);
            auto fk = tg::unwrap(id, std::span<const Stanza>(&s, 1));
            expect(fk && eq(*fk, file_key), "tagged stanza " + v.at("stanza_type") + " unwraps from Go age vector");
            Stanza bad_tag = s;
            bad_tag.args[0] = b64(Bytes(4, 0));
            expect(!tg::unwrap(id, std::span<const Stanza>(&bad_tag, 1)).has_value(),
                   "tagged stanza " + v.at("stanza_type") + " rejects wrong tag");
            Stanza bad_body = s;
            bad_body.body[0] ^= 1;
            expect(!tg::unwrap(id, std::span<const Stanza>(&bad_body, 1)).has_value(),
                   "tagged stanza " + v.at("stanza_type") + " rejects tampered body");
            // Deterministic v2 wrap round trip: 64 bytes cover ML-KEM IKME + P-256 scalar.
            Bytes rng_bytes(64);
            for (std::size_t i = 0; i < rng_bytes.size(); ++i) rng_bytes[i] = static_cast<Byte>(0x11 + i);
            Stanza produced;
            { TestRng rng(rng_bytes); produced = tg::wrap(r, file_key); }
            expect(produced.type == (hybrid ? "mlkem768p256tagv2" : "p256tagv2"),
                   "tagged wrap emits v2 stanza for " + v.at("stanza_type"));
            auto fk2 = tg::unwrap(id, std::span<const Stanza>(&produced, 1));
            expect(fk2 && eq(*fk2, file_key), "tagged wrap round trip " + produced.type);
            ++stanza_vectors;
        }
    }
    expect(tag_vectors == 4 && stanza_vectors == 4, "tagged vector coverage (4 tag, 4 stanza vectors)");

    // Structural validation and malformed recipient inputs.
    auto rejects = [&](auto&& fn, const std::string& name) {
        bool threw = false;
        try { fn(); } catch (const Error&) { threw = true; }
        expect(threw, name);
    };
    rejects([] { (void)tg::parse_recipient("age1tag1invalid"); }, "tagged recipient rejects malformed Bech32");
    rejects([] { (void)tg::parse_recipient(bech32("age1tag", Bytes(32))); }, "tagged recipient rejects wrong compressed point size");
    Bytes off_curve(33, 0xff);
    off_curve[0] = 0x02;
    rejects([&] { (void)tg::parse_recipient(bech32("age1tag", off_curve)); }, "tagged recipient rejects invalid curve point");
    rejects([] { (void)tg::parse_recipient(bech32("age1tag", Bytes(33, 0x04))); }, "tagged recipient rejects bad point prefix");
    rejects([] { (void)tg::parse_recipient(bech32("age1tagpq", Bytes(1248))); }, "tagpq recipient rejects wrong size");
    rejects([] { (void)tg::parse_recipient(bech32("agetag", Bytes(33))); }, "tagged recipient rejects wrong HRP");
    Stanza p256{"p256tag", {b64(Bytes(4, 0)), b64(Bytes(65))}, Bytes(32, 0)};
    tg::validate_stanza_shape(p256);
    Stanza wrong_args{"p256tag", {b64(Bytes(4, 0))}, Bytes(32, 0)};
    rejects([&] { tg::validate_stanza_shape(wrong_args); }, "p256tag shape rejects wrong argument count");
    Stanza wrong_tag{"p256tagv2", {b64(Bytes(3, 0)), b64(Bytes(65))}, Bytes(32, 0)};
    rejects([&] { tg::validate_stanza_shape(wrong_tag); }, "p256tagv2 shape rejects 3-byte tag");
    Stanza wrong_body{"mlkem768p256tagv2", {b64(Bytes(4, 0)), b64(Bytes(1153))}, Bytes(31, 0)};
    rejects([&] { tg::validate_stanza_shape(wrong_body); }, "mlkem768p256tagv2 shape rejects short body");
    Stanza wrong_len{"p256tagv2", {b64(Bytes(4, 0)), b64(Bytes(64))}, Bytes(32, 0)};
    rejects([&] { tg::validate_stanza_shape(wrong_len); }, "p256tagv2 shape rejects short encapsulation");
    Stanza bad_b64{"p256tagv2", {"!!!!", b64(Bytes(65))}, Bytes(32, 0)};
    rejects([&] { tg::validate_stanza_shape(bad_b64); }, "p256tagv2 shape rejects invalid base64");
}

int main(int argc, char** argv) {
    try {
        std::string dir = argc > 1 ? argv[1] : KAT_DIR;
        test_primitives();
        test_xwing(dir);
        test_hpke(dir);
        test_low_order_and_malformed();
        test_deterministic();
        test_hpke_mlkem768_p256(dir);
        test_tagged(dir);
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
    std::cout << passed << " KAT checks passed\n";
    return 0;
}
