// Detached signature (bloom-seal/signature/v1) and encrypted archive container
// (bloom-seal/archive/v1) library tests: official RFC 8032 / NIST ACVP vectors
// through the raw primitive layer, signature envelope canonicality and negative
// cases, canonical manifest parsing, path safety, limits, selective extraction,
// no-clobber / symlink / transactional-extraction behaviour.
#include "archive/archive.hpp"
#include "sig/sig.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifndef SIG_FIXTURE_DIR
#define SIG_FIXTURE_DIR "tests/fixtures/sig"
#endif

using namespace bloom::seal;
using namespace bloom::seal::detail;
using namespace bloom::seal::sig;

namespace {

int g_checks = 0;
int g_section_checks = 0;
int g_skipped = 0;
std::string g_section;

void section(const std::string& name) {
    if (!g_section.empty()) std::cout << "ok   " << g_section << " (" << g_section_checks << " checks)\n";
    g_section = name;
    g_section_checks = 0;
}
// Explicitly reported skip (never counted as passed). Used only for ML-DSA
// known-answer vectors when the OpenSSL provider genuinely lacks ML-DSA.
void skip(const std::string& what) {
    ++g_skipped;
    std::cout << "SKIP [" << g_section << "] " << what << "\n";
}
void expect(bool ok, const std::string& what) {
    ++g_checks;
    ++g_section_checks;
    if (!ok) throw std::runtime_error("FAILED [" + g_section + "]: " + what);
}
template <class Fn>
void expect_throws(Fn&& fn, const std::string& what) {
    ++g_checks;
    ++g_section_checks;
    try {
        fn();
    } catch (const std::exception&) {
        return;
    }
    throw std::runtime_error("FAILED [" + g_section + "]: " + what + " (no exception thrown)");
}
template <class Ex, class Fn>
void expect_throws_as(Fn&& fn, const std::string& what) {
    ++g_checks;
    ++g_section_checks;
    try {
        fn();
    } catch (const Ex&) {
        return;
    } catch (const std::exception& e) {
        throw std::runtime_error("FAILED [" + g_section + "]: " + what + " (wrong exception: " + e.what() + ")");
    }
    throw std::runtime_error("FAILED [" + g_section + "]: " + what + " (no exception thrown)");
}

Byte hexval(char c) {
    if (c >= '0' && c <= '9') return static_cast<Byte>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<Byte>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<Byte>(c - 'A' + 10);
    throw std::runtime_error("bad hex digit");
}
Bytes hex(std::string_view s) {
    if (s.size() % 2 != 0) throw std::runtime_error("odd hex length");
    Bytes out;
    out.reserve(s.size() / 2);
    for (std::size_t i = 0; i < s.size(); i += 2) out.push_back(static_cast<Byte>((hexval(s[i]) << 4) | hexval(s[i + 1])));
    return out;
}
std::string unhex(View v) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(v.size() * 2);
    for (Byte b : v) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0f]);
    }
    return out;
}
std::string hex_of(const Bytes& b) { return unhex(View(b)); }
std::string text_of(View v) { return std::string(reinterpret_cast<const char*>(v.data()), v.size()); }
Bytes from_text(std::string_view s) { return Bytes(s.begin(), s.end()); }

std::uint16_t read_u16_at(const Byte* p) { return static_cast<std::uint16_t>((p[0] << 8) | p[1]); }
std::uint64_t read_u64_at(const Byte* p) {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

struct WipeBytesGuard {
    Bytes& b;
    ~WipeBytesGuard() {
        if (!b.empty()) OPENSSL_cleanse(b.data(), b.size());
    }
};

// -------------------------- minimal JSON parser ---------------------------
struct Json {
    enum class Type { nullv, boolv, num, str, arr, obj } type = Type::nullv;
    bool b = false;
    std::uint64_t num = 0;
    std::string str;
    std::vector<Json> arr;
    std::map<std::string, Json> obj;
    const Json& at(const std::string& key) const {
        auto it = obj.find(key);
        if (type != Type::obj || it == obj.end()) throw std::runtime_error("missing JSON key: " + key);
        return it->second;
    }
    const Json& operator[](const std::string& key) const { return at(key); }
    const Json& operator[](std::size_t i) const { return arr.at(i); }
    std::size_t size() const { return type == Type::arr ? arr.size() : obj.size(); }
    const std::string& as_string() const {
        if (type != Type::str) throw std::runtime_error("JSON value is not a string");
        return str;
    }
    bool as_bool() const {
        if (type != Type::boolv) throw std::runtime_error("JSON value is not a bool");
        return b;
    }
};
struct JsonParser {
    const std::string& s;
    std::size_t p = 0;
    explicit JsonParser(const std::string& text) : s(text) {}
    void ws() {
        while (p < s.size() && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r')) ++p;
    }
    char peek() {
        ws();
        if (p >= s.size()) throw std::runtime_error("unexpected end of JSON");
        return s[p];
    }
    void literal(std::string_view lit) {
        if (s.compare(p, lit.size(), lit) != 0) throw std::runtime_error("bad JSON literal");
        p += lit.size();
    }
    std::string parse_string() {
        if (s[p] != '"') throw std::runtime_error("expected JSON string");
        ++p;
        std::string out;
        while (true) {
            if (p >= s.size()) throw std::runtime_error("unterminated JSON string");
            const char c = s[p++];
            if (c == '"') break;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            const char e = s[p++];
            switch (e) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            default: throw std::runtime_error("unsupported JSON escape");
            }
        }
        return out;
    }
    Json value() {
        const char c = peek();
        Json j;
        if (c == '{') {
            j.type = Json::Type::obj;
            ++p;
            if (peek() == '}') {
                ++p;
                return j;
            }
            while (true) {
                ws();
                std::string key = parse_string();
                if (peek() != ':') throw std::runtime_error("expected ':' in JSON object");
                ++p;
                j.obj.emplace(std::move(key), value());
                const char n = peek();
                if (n == ',') {
                    ++p;
                    continue;
                }
                if (n == '}') {
                    ++p;
                    break;
                }
                throw std::runtime_error("expected ',' or '}' in JSON object");
            }
            return j;
        }
        if (c == '[') {
            j.type = Json::Type::arr;
            ++p;
            if (peek() == ']') {
                ++p;
                return j;
            }
            while (true) {
                j.arr.push_back(value());
                const char n = peek();
                if (n == ',') {
                    ++p;
                    continue;
                }
                if (n == ']') {
                    ++p;
                    break;
                }
                throw std::runtime_error("expected ',' or ']' in JSON array");
            }
            return j;
        }
        if (c == '"') {
            j.type = Json::Type::str;
            j.str = parse_string();
            return j;
        }
        if (c == 't') {
            literal("true");
            j.type = Json::Type::boolv;
            j.b = true;
            return j;
        }
        if (c == 'f') {
            literal("false");
            j.type = Json::Type::boolv;
            j.b = false;
            return j;
        }
        if (c == 'n') {
            literal("null");
            j.type = Json::Type::nullv;
            return j;
        }
        if (c >= '0' && c <= '9') {
            j.type = Json::Type::num;
            std::uint64_t v = 0;
            while (p < s.size() && std::isdigit(static_cast<unsigned char>(s[p]))) {
                v = v * 10 + static_cast<unsigned>(s[p] - '0');
                ++p;
            }
            j.num = v;
            return j;
        }
        throw std::runtime_error("unexpected JSON token");
    }
};
Json parse_json_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open fixture " + path);
    std::ostringstream ss;
    ss << f.rdbuf();
    const std::string text = ss.str();
    JsonParser parser(text);
    Json root = parser.value();
    parser.ws();
    if (parser.p != text.size()) throw std::runtime_error("trailing data after JSON in " + path);
    return root;
}

// ===========================================================================
// Signature tests
// ===========================================================================
void test_signature_kats() {
    section("sig_kats");
    // RFC 8032 Section 7.1 Ed25519 test vectors through the raw EVP layer.
    const Json rfc = parse_json_file(std::string(SIG_FIXTURE_DIR) + "/rfc8032_ed25519.json");
    const AlgDesc& ed = *alg_by_id(0x0001);
    expect(rfc["vectors"].size() == 4, "RFC 8032 fixture has 4 vectors");
    for (std::size_t i = 0; i < rfc["vectors"].size(); ++i) {
        const Json& v = rfc["vectors"][i];
        Bytes seed = hex(v["secret_key"].as_string());
        WipeBytesGuard wg{seed};
        Bytes pub = hex(v["public_key"].as_string());
        Bytes msg = hex(v["message"].as_string());
        Bytes sig = hex(v["signature"].as_string());
        expect(derive_public_raw(ed, View(seed)) == pub, "RFC 8032 public key derivation " + v["name"].as_string());
        expect(sign_raw(ed, View(seed), View(msg)) == sig, "RFC 8032 deterministic signature " + v["name"].as_string());
        expect(verify_raw(ed, View(pub), View(msg), View(sig)), "RFC 8032 verify " + v["name"].as_string());
        Bytes bad = sig;
        bad[10] ^= 0x01;
        expect(!verify_raw(ed, View(pub), View(msg), View(bad)), "RFC 8032 tampered signature rejected");
        Bytes badmsg = msg;
        if (!badmsg.empty()) {
            badmsg[0] ^= 0x80;
            expect(!verify_raw(ed, View(pub), View(badmsg), View(sig)), "RFC 8032 tampered message rejected");
        }
    }
    // NIST ACVP ML-DSA sigGen deterministic external pure empty-context vectors.
    const Json gen = parse_json_file(std::string(SIG_FIXTURE_DIR) + "/mldsa_acvp_siggen.json");
    expect(gen["vectors"].size() == 2, "ACVP sigGen fixture has ML-DSA-65 and ML-DSA-87 vectors");
    for (std::size_t i = 0; i < gen["vectors"].size(); ++i) {
        const Json& v = gen["vectors"][i];
        const std::string alg_name = v["parameterSet"].as_string();
        const std::uint16_t id = alg_name == "ML-DSA-65" ? 0x0002 : 0x0003;
        const AlgDesc* alg = alg_by_id(id);
        expect(alg != nullptr, "ML-DSA algorithm descriptor present");
        if (!provider_supports(*alg)) {
            skip("ACVP ML-DSA sigGen vector " + alg_name + " (provider lacks ML-DSA)");
            continue;
        }
        Bytes expanded = hex(v["sk_expanded"].as_string());
        Bytes msg = hex(v["message"].as_string());
        Bytes sig = hex(v["signature"].as_string());
        expect(expanded.size() == (id == 0x0002 ? 4032u : 4896u), "ACVP expanded private key length");
        // OpenSSL accepts the FIPS 204 expanded key as a raw private key.
        Bytes pub(alg->public_key_size, 0);
        {
            EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key_ex(nullptr, alg->evp_name, nullptr, expanded.data(), expanded.size());
            expect(pkey != nullptr, "ACVP expanded key import");
            std::size_t publen = pub.size();
            expect(EVP_PKEY_get_raw_public_key(pkey, pub.data(), &publen) == 1 && publen == alg->public_key_size,
                   "ACVP public key derivation");
            EVP_PKEY_free(pkey);
        }
        expect(verify_raw(*alg, View(pub), View(msg), View(sig)), "ACVP sigGen signature verifies with derived public key");
        Bytes bad = sig;
        bad[100] ^= 0x01;
        expect(!verify_raw(*alg, View(pub), View(msg), View(bad)), "ACVP sigGen tampered signature rejected");
        WipeBytesGuard wg{expanded};
    }
    // NIST ACVP ML-DSA sigVer negative vectors (external, pure, empty context).
    const Json ver = parse_json_file(std::string(SIG_FIXTURE_DIR) + "/mldsa_acvp_sigver.json");
    expect(ver["vectors"].size() == 2, "ACVP sigVer fixture has two negative vectors");
    for (std::size_t i = 0; i < ver["vectors"].size(); ++i) {
        const Json& v = ver["vectors"][i];
        const std::string alg_name = v["parameterSet"].as_string();
        const AlgDesc* alg = alg_by_id(alg_name == "ML-DSA-65" ? 0x0002 : 0x0003);
        if (!provider_supports(*alg)) {
            skip("ACVP ML-DSA sigVer vector " + alg_name + " (provider lacks ML-DSA)");
            continue;
        }
        Bytes pk = hex(v["pk"].as_string());
        Bytes msg = hex(v["message"].as_string());
        Bytes sig = hex(v["signature"].as_string());
        expect(!v["expected_pass"].as_bool(), "ACVP sigVer vector is an expected failure");
        expect(!verify_raw(*alg, View(pk), View(msg), View(sig)), "ACVP sigVer failing vector rejected");
    }
}

void test_signature_textual_encodings() {
    section("sig_textual_encodings");
    for (SignatureAlgorithm a : {SignatureAlgorithm::ed25519, SignatureAlgorithm::ml_dsa_65, SignatureAlgorithm::ml_dsa_87}) {
        if (!signature_algorithm_available(a)) continue;
        const AlgDesc& alg = require_alg(a);
        SigningKeyPair kp = generate_signing_key(a);
        const std::string pub_text = kp.public_key;
        const std::string id_text = kp.identity;
        const std::string fp = kp.fingerprint;
        expect(pub_text.size() > 8 && pub_text == [&] {
                   std::string l = pub_text;
                   for (char& c : l) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                   return l;
               }(),
               "public key text is lowercase");
        expect(id_text == [&] {
                   std::string u = id_text;
                   for (char& c : u) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                   return u;
               }(),
               "identity text is uppercase");
        expect(is_signing_public_key(pub_text), "public key recognized");
        expect(is_signing_identity(id_text), "identity recognized");
        expect(!is_signing_identity(pub_text) && !is_signing_public_key(id_text), "public key and identity are distinct kinds");
        const SigningKeyInfo info = describe_signing_public_key(pub_text);
        expect(info.algorithm == a && info.public_key == pub_text && info.fingerprint == fp, "describe public key");
        expect(info.public_key_bytes == alg.public_key_size, "public key byte length");
        expect(derive_signing_public_key(id_text) == pub_text, "derive public key from identity");
        expect(fp.size() == 32, "fingerprint is 32 hex chars");
        expect(alg_by_id(alg.id) == &alg, "algorithm registry lookup by id");
        expect(signature_algorithm_name(a) == std::string_view(alg.name), "algorithm name");
        // Mixed case rejected.
        std::string mixed = pub_text;
        mixed[3] = static_cast<char>(std::toupper(static_cast<unsigned char>(mixed[3])));
        expect(!is_signing_public_key(mixed), "mixed-case public key rejected");
        // Wrong checksum rejected.
        std::string badck = pub_text;
        badck.back() = badck.back() == 'q' ? 'p' : 'q';
        expect(!is_signing_public_key(badck), "bad checksum rejected");
        // Truncated / extended rejected.
        expect(!is_signing_public_key(pub_text.substr(0, pub_text.size() - 3)), "truncated key rejected");
        expect(!is_signing_public_key(pub_text + "q"), "extended key rejected");
        // Wrong kind: identity string used as public key where expected.
        expect_throws([&] { describe_signing_public_key(id_text); }, "describe rejects identity");
        expect_throws([&] { derive_signing_public_key(pub_text); }, "derive rejects public key");
        expect_throws([&] { sign_detached(*std::make_unique<std::istringstream>("x"), *std::make_unique<std::ostringstream>(), pub_text); },
                      "sign rejects public key as identity");
        // e.g. age/native strings are never signing keys.
        expect(!is_signing_public_key("age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"), "age string rejected");
        expect(!is_signing_public_key("bloomseal-xw1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"), "native string rejected");
        expect(!is_signing_identity("BLOOMSEAL-SK-XW1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"), "native identity rejected");
    }
    expect(signature_algorithm_available(SignatureAlgorithm::ed25519), "Ed25519 is available");
    expect(!signature_algorithm_available(static_cast<SignatureAlgorithm>(0x0099)), "unknown algorithm unavailable");
    expect(alg_by_id(0x0000) == nullptr && alg_by_id(0x0004) == nullptr && alg_by_id(0xFFFF) == nullptr, "unknown algorithm ids rejected");
}

struct SignFixture {
    SigningKeyPair key;
    Bytes pub_raw;
    Bytes key_id;
    std::string key_id_hex;
};

SignFixture make_sign_fixture(SignatureAlgorithm a) {
    SignFixture f{generate_signing_key(a), {}, {}, {}};
    DecodedKey d = decode_key(f.key.public_key);
    f.pub_raw = std::move(d.data);
    f.key_id_hex = f.key.fingerprint;
    f.key_id.resize(16);
    for (std::size_t i = 0; i < 16; ++i) f.key_id[i] = static_cast<Byte>((hexval(f.key_id_hex[2 * i]) << 4) | hexval(f.key_id_hex[2 * i + 1]));
    return f;
}

std::string sign_to_string(const std::string& identity, const std::string& payload) {
    std::istringstream in(payload);
    std::ostringstream out;
    sign_detached(in, out, identity);
    return out.str();
}

SignatureVerification verify_from_string(const std::string& payload, const std::string& signature,
                                         const std::vector<std::string>& trusted) {
    std::istringstream in(payload);
    std::istringstream sig(signature);
    return verify_detached(in, sig, trusted);
}

void test_signature_roundtrips_and_envelope() {
    section("sig_roundtrips_envelope");
    const std::size_t expected_size[] = {148, 3393, 4711};
    int idx = 0;
    for (SignatureAlgorithm a : {SignatureAlgorithm::ed25519, SignatureAlgorithm::ml_dsa_65, SignatureAlgorithm::ml_dsa_87}) {
        const std::size_t want_size = expected_size[idx++];
        if (!signature_algorithm_available(a)) continue;
        SignFixture f = make_sign_fixture(a);
        for (const std::string& payload : {std::string(), std::string("a"), std::string("hello world\n"),
                                           std::string(70000, 'x'), std::string(300000, '\0')}) {
            const std::string sig = sign_to_string(f.key.identity, payload);
            expect(sig.size() == want_size, "signature envelope size for algorithm");
            expect(sig.compare(0, envelope_magic.size(), std::string(envelope_magic)) == 0, "signature envelope magic");
            // Manual envelope layout check (DESIGN.md section 1.4).
            const auto* p = reinterpret_cast<const Byte*>(sig.data());
            expect(read_u16_at(p + 24) == static_cast<std::uint16_t>(a), "envelope alg id");
            expect(std::equal(p + 26, p + 42, f.key_id.begin()), "envelope key id equals fingerprint bytes");
            expect(read_u64_at(p + 42) == payload.size(), "envelope payload length");
            std::istringstream payload_stream(payload);
            const std::string payload_hash = hex_of(crypto::sha256(View(from_text(payload))));
            (void)payload_stream;
            expect(Bytes(p + 50, p + 82) == hex(payload_hash), "envelope payload SHA-256");
            expect(read_u16_at(p + 82) == want_size - 84, "envelope sig_len field");
            const SignatureFileInfo info = parse_detached_signature(*std::make_unique<std::istringstream>(sig));
            expect(info.algorithm == a && info.key_id == f.key.fingerprint && info.payload_size == payload.size() &&
                       info.payload_sha256 == payload_hash && info.signature_bytes == want_size - 84,
                   "parse_detached_signature fields");
            const SignatureVerification v = verify_from_string(payload, sig, {f.key.public_key});
            expect(v.verified && v.algorithm == a && v.key_id == f.key.fingerprint && v.trusted_public_key == f.key.public_key &&
                       v.payload_size == payload.size() && v.payload_sha256 == payload_hash,
                   "verify_detached result");
        }
        // Verify the signature is computed over the documented domain-separated message.
        {
            const std::string payload = "domain check payload";
            const std::string sig = sign_to_string(f.key.identity, payload);
            const std::string hash_hex = hex_of(crypto::sha256(View(from_text(payload))));
            Bytes m = build_signed_message(require_alg(a), View(f.key_id), payload.size(), View(hex(hash_hex)));
            const auto* p = reinterpret_cast<const Byte*>(sig.data());
            Bytes sigbytes(p + 84, p + sig.size());
            expect(std::string(reinterpret_cast<const char*>(m.data()), m.size()) ==
                       std::string(require_alg(a).label) + std::string(1, '\0') + std::string(reinterpret_cast<const char*>(p + 24), 2) +
                           std::string(reinterpret_cast<const char*>(p + 26), 16) +
                           std::string(reinterpret_cast<const char*>(p + 42), 8) +
                           std::string(reinterpret_cast<const char*>(p + 50), 32),
                   "signed message layout matches envelope prefix");
            expect(verify_raw(require_alg(a), View(f.pub_raw), View(m), View(sigbytes)),
                   "raw verification of the domain-separated message");
        }
        if (a == SignatureAlgorithm::ed25519) {
            // Ed25519 is deterministic: signing twice yields identical envelopes.
            expect(sign_to_string(f.key.identity, "same") == sign_to_string(f.key.identity, "same"), "Ed25519 signatures deterministic");
        }
    }
}

void test_signature_negatives() {
    section("sig_negatives");
    if (!signature_algorithm_available(SignatureAlgorithm::ed25519)) throw std::runtime_error("Ed25519 unavailable");
    SignFixture a = make_sign_fixture(SignatureAlgorithm::ed25519);
    SignFixture b = make_sign_fixture(SignatureAlgorithm::ed25519);
    const std::string payload = "payload-1";
    const std::string sig_a = sign_to_string(a.key.identity, payload);
    const std::string sig_b = sign_to_string(b.key.identity, payload);

    // Trusted signer works and reports the signing key.
    expect(verify_from_string(payload, sig_a, {a.key.public_key}).key_id == a.key.fingerprint, "trusted A verifies");
    expect(verify_from_string(payload, sig_b, {b.key.public_key}).key_id == b.key.fingerprint, "trusted B verifies");
    // Rotation / wrong key: B's signature is not accepted when only A is trusted.
    expect_throws_as<SignatureError>([&] { verify_from_string(payload, sig_b, {a.key.public_key}); }, "untrusted signer (rotated key)");
    // Multiple trusted keys: both accepted, reported key id names the actual signer.
    expect(verify_from_string(payload, sig_b, {a.key.public_key, b.key.public_key}).key_id == b.key.fingerprint,
           "trust bundle reports actual signer");
    // Signature replacement by another trusted key is still reported honestly,
    // and pinning the trust store to A rejects B's signature.
    expect_throws_as<SignatureError>([&] { verify_from_string(payload, sig_b, {a.key.public_key}); }, "pinned trust rejects replacement key");
    // Signature swap between payloads.
    expect_throws_as<SignatureError>([&] { verify_from_string("payload-2", sig_a, {a.key.public_key}); }, "signature over different payload rejected");
    expect_throws_as<SignatureError>([&] { verify_from_string("payload-1-extended", sig_a, {a.key.public_key}); }, "payload length mismatch rejected");
    // Untrusted with empty trust list.
    expect_throws_as<SignatureError>([&] { verify_from_string(payload, sig_a, {}); }, "empty trust list rejected");
    // Invalid trust entries are configuration errors (Error, not SignatureError).
    expect_throws_as<Error>([&] { verify_from_string(payload, sig_a, {"not-a-key"}); }, "invalid trusted key text rejected");
    expect_throws_as<Error>([&] { verify_from_string(payload, sig_a, {a.key.public_key, "bloomseal-sig-ed2551912345"}); }, "mixed valid/invalid trust rejected");
    expect_throws_as<Error>([&] { verify_from_string(payload, sig_a, {b.key.identity}); }, "trust entry must be a public key, not an identity");
    // Identity strings with whitespace are trimmed by the API.
    expect(verify_from_string(payload, sig_a, {"  " + a.key.public_key + "\n"}).verified, "trusted key whitespace trimmed");
    // Truncation, trailing data, bad magic, unknown algorithm, sig_len mismatch.
    for (std::size_t cut : {std::size_t{0}, std::size_t{1}, std::size_t{24}, std::size_t{84}, sig_a.size() - 1}) {
        expect_throws_as<SignatureError>([&] { verify_from_string(payload, sig_a.substr(0, cut), {a.key.public_key}); },
                                         "truncated signature rejected at " + std::to_string(cut));
    }
    expect_throws_as<SignatureError>([&] { verify_from_string(payload, sig_a + "x", {a.key.public_key}); }, "trailing byte rejected");
    expect_throws_as<SignatureError>([&] { verify_from_string(payload, sig_a + std::string(100, 'z'), {a.key.public_key}); }, "trailing data rejected");
    {
        std::string bad_magic = sig_a;
        bad_magic[0] = 'X';
        expect_throws_as<SignatureError>([&] { verify_from_string(payload, bad_magic, {a.key.public_key}); }, "bad magic rejected");
    }
    {
        std::string bad_alg = sig_a;
        bad_alg[25] = 0x09; // alg id 0x0009
        expect_throws_as<SignatureError>([&] { verify_from_string(payload, bad_alg, {a.key.public_key}); }, "unknown algorithm id rejected");
        bad_alg[25] = 0x00;
        expect_throws_as<SignatureError>([&] { verify_from_string(payload, bad_alg, {a.key.public_key}); }, "algorithm id zero rejected");
    }
    {
        // Algorithm substitution: claim ML-DSA-65 for an Ed25519 envelope.
        std::string sub = sig_a;
        sub[25] = 0x02;
        expect_throws_as<SignatureError>([&] { verify_from_string(payload, sub, {a.key.public_key}); }, "algorithm substitution rejected (sig_len)");
    }
    {
        // sig_len field mismatch with algorithm's fixed length.
        std::string bad_len = sig_a;
        bad_len[83] = 0x41; // 65 instead of 64
        expect_throws_as<SignatureError>([&] { verify_from_string(payload, bad_len, {a.key.public_key}); }, "sig_len mismatch rejected");
    }
    {
        // Every byte of the envelope is covered by the signature or canonical parsing.
        for (std::size_t pos : {std::size_t{24}, std::size_t{25}, std::size_t{26}, std::size_t{41}, std::size_t{42},
                                std::size_t{49}, std::size_t{50}, std::size_t{81}, std::size_t{82}, std::size_t{83},
                                std::size_t{84}, std::size_t{100}, std::size_t{147}}) {
            std::string mut = sig_a;
            mut[pos] ^= 0x01;
            expect_throws_as<SignatureError>([&] { verify_from_string(payload, mut, {a.key.public_key}); },
                                             "envelope byte mutation rejected at " + std::to_string(pos));
        }
        // Unused high byte of sig_len (0x0100 -> 256) rejected.
        std::string mut = sig_a;
        mut[82] = 0x01;
        expect_throws_as<SignatureError>([&] { verify_from_string(payload, mut, {a.key.public_key}); }, "sig_len high byte rejected");
    }
    {
        // Domain separation: sign M' built with a different label using the same
        // identity seed; placing it in an otherwise valid envelope must fail.
        // We cannot read the seed back from the textual identity without decoding,
        // so decode the identity text to the raw seed.
        DecodedKey id = decode_key(a.key.identity);
        Bytes seed = id.data;
        WipeBytesGuard wg{seed};
        const std::string hash_hex = hex_of(crypto::sha256(View(from_text(payload))));
        Bytes m = build_signed_message(require_alg(SignatureAlgorithm::ed25519), View(a.key_id), payload.size(), View(hex(hash_hex)));
        // Flip one byte in the label portion of the signed message.
        Bytes altered = m;
        altered[0] ^= 0x01;
        Bytes sig = sign_raw(require_alg(SignatureAlgorithm::ed25519), View(seed), View(altered));
        Bytes env = build_envelope(require_alg(SignatureAlgorithm::ed25519), View(a.key_id), payload.size(), View(hex(hash_hex)), View(sig));
        const std::string env_text = text_of(View(env));
        expect_throws_as<SignatureError>([&] { verify_from_string(payload, env_text, {a.key.public_key}); },
                                         "signature over a differently labelled message rejected");
        // Sanity: the same construction with the unaltered message verifies.
        Bytes good_sig = sign_raw(require_alg(SignatureAlgorithm::ed25519), View(seed), View(m));
        Bytes good_env = build_envelope(require_alg(SignatureAlgorithm::ed25519), View(a.key_id), payload.size(), View(hex(hash_hex)), View(good_sig));
        expect(verify_from_string(payload, text_of(View(good_env)), {a.key.public_key}).verified, "manually constructed envelope verifies");
        // Envelope constructed for a different algorithm id with matching signature length is impossible
        // (fixed sizes differ); constructing one with an Ed25519 signature under ML-DSA-65 id fails parsing.
        Bytes sub_env = build_envelope(require_alg(SignatureAlgorithm::ed25519), View(a.key_id), payload.size(), View(hex(hash_hex)), View(good_sig));
        sub_env[25] = 0x02;
        expect_throws_as<SignatureError>([&] { verify_from_string(payload, text_of(View(sub_env)), {a.key.public_key}); },
                                         "Ed25519 envelope relabelled as ML-DSA-65 rejected");
    }
    // Envelope parser bounds: oversized input rejected without unbounded allocation.
    {
        std::string huge(envelope_magic);
        huge.resize(8000, 'A');
        expect_throws_as<SignatureError>([&] { parse_detached_signature(*std::make_unique<std::istringstream>(huge)); },
                                         "oversized signature file rejected");
        expect_throws_as<SignatureError>([&] { verify_from_string(payload, huge, {a.key.public_key}); }, "oversized signature rejected in verify");
    }
    // Unavailable-provider behaviour is reported as a clean error (only testable when ML-DSA is absent).
    if (!signature_algorithm_available(SignatureAlgorithm::ml_dsa_65)) {
        expect_throws_as<Error>([] { (void)generate_signing_key(SignatureAlgorithm::ml_dsa_65); }, "unavailable ML-DSA keygen fails cleanly");
    }
}

// P9-01: a stream read failure (anything other than clean EOF) must be an input
// error, never an empty or truncated payload. Directory-backed std::ifstreams
// are rejected by the CLI with stat() before opening (see tests/test_sign_cli.py).
class ThrowReadBuf : public std::streambuf {
public:
    std::streamsize xsgetn(char*, std::streamsize) override { throw std::ios_base::failure("simulated payload read error"); }
    int_type underflow() override { return traits_type::eof(); }
};

void test_signing_stream_errors() {
    section("sig_stream_errors");
    if (!signature_algorithm_available(SignatureAlgorithm::ed25519)) throw std::runtime_error("Ed25519 unavailable");
    SignFixture f = make_sign_fixture(SignatureAlgorithm::ed25519);
    // Signing: a read error (badbit) -> Error("payload read failed"), nothing written.
    {
        ThrowReadBuf buf;
        std::istream in(&buf);
        std::ostringstream out;
        bool read_error = false;
        try {
            sign_detached(in, out, f.key.identity);
        } catch (const Error& e) {
            read_error = std::string(e.what()).find("payload read failed") != std::string::npos;
        }
        expect(read_error, "sign: read error throws Error(payload read failed)");
        expect(out.str().empty(), "sign: no signature bytes written on read error");
    }
    // Verification: a valid signature over "" must not verify when the payload
    // stream fails; the failure is a read Error, not SignatureError (and never a
    // verified result).
    {
        const std::string sig_empty = sign_to_string(f.key.identity, "");
        ThrowReadBuf buf;
        std::istream in(&buf);
        std::istringstream sig(sig_empty);
        bool read_error = false;
        try {
            (void)verify_detached(in, sig, std::span<const std::string>(&f.key.public_key, 1));
        } catch (const SignatureError&) {
            throw std::runtime_error("FAILED [sig_stream_errors]: verify: read error was misreported as SignatureError");
        } catch (const Error& e) {
            read_error = std::string(e.what()).find("payload read failed") != std::string::npos;
        }
        expect(read_error, "verify: read error throws Error(payload read failed)");
    }
    // Streams already in bad or fail state without eof must not hash as empty.
    {
        std::istringstream bad("");
        bad.setstate(std::ios::badbit);
        std::ostringstream out;
        expect_throws([&] { sign_detached(bad, out, f.key.identity); }, "sign: badbit stream throws");
        expect(out.str().empty(), "sign: nothing written for badbit stream");
        std::istringstream fail("abc");
        fail.setstate(std::ios::failbit); // failbit without eofbit
        std::ostringstream out2;
        expect_throws([&] { sign_detached(fail, out2, f.key.identity); }, "sign: failbit-only stream throws");
        expect(out2.str().empty(), "sign: nothing written for failbit-only stream");
        std::istringstream bad_v("abc");
        bad_v.setstate(std::ios::badbit);
        std::istringstream sig_empty(sign_to_string(f.key.identity, "abc"));
        bool read_error = false;
        try {
            (void)verify_detached(bad_v, sig_empty, std::span<const std::string>(&f.key.public_key, 1));
        } catch (const SignatureError&) {
            throw std::runtime_error("FAILED [sig_stream_errors]: verify: badbit was misreported as SignatureError");
        } catch (const Error& e) {
            read_error = std::string(e.what()).find("payload read failed") != std::string::npos;
        }
        expect(read_error, "verify: badbit payload stream throws Error(payload read failed)");
    }
}

void test_ed25519_public_key_validation() {
    section("sig_public_key_validation");
    const AlgDesc& ed = require_alg(SignatureAlgorithm::ed25519);
    // The eight small-order points (order 1, 2, 4 or 8), enumerated independently.
    const char* small_order[] = {
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    };
    for (const char* h : small_order) {
        Bytes pk = hex(h);
        const std::string text = encode_public_key(ed, View(pk));
        expect(!is_signing_public_key(text), std::string("small-order public key rejected by is_signing_public_key: ") + h);
        expect_throws_as<Error>([&] { (void)describe_signing_public_key(text); }, "describe_signing_public_key rejects small-order key");
        expect_throws_as<Error>([&] { validate_public_key(ed, View(pk)); }, "validate_public_key rejects small-order key");
        expect(!verify_raw(ed, View(pk), View(from_text("m")), Bytes(64, 0)), "verify_raw refuses small-order public key");
    }
    // Non-canonical / off-curve encodings.
    for (const char* h : {"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  // y = p
                          "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  // y = p + 1
                          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  // y = 2^255 - 1
                          "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",  // y = p, sign bit set
                          "0100000000000000000000000000000000000000000000000000000000000080",  // x = 0 with sign bit
                          "0200000000000000000000000000000000000000000000000000000000000000"}) { // off curve
        Bytes pk = hex(h);
        expect(!is_signing_public_key(encode_public_key(ed, View(pk))), std::string("non-canonical/off-curve key rejected: ") + h);
        expect_throws_as<Error>([&] { validate_public_key(ed, View(pk)); }, "validate_public_key rejects non-canonical/off-curve key");
    }
    // Valid keys still pass: RFC 8032 test public keys and the base point.
    for (const char* h : {"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                          "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                          "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                          "5866666666666666666666666666666666666666666666666666666666666666"}) {
        Bytes pk = hex(h);
        validate_public_key(ed, View(pk));
        const std::string text = encode_public_key(ed, View(pk));
        expect(is_signing_public_key(text), "valid Ed25519 public key accepted");
        const SigningKeyInfo info = describe_signing_public_key(text);
        expect(info.algorithm == SignatureAlgorithm::ed25519 && info.public_key == text, "valid key canonical description");
        ++g_checks;
        ++g_section_checks;
    }
    // Length validation for every algorithm (ML-DSA keys are fixed-length only).
    {
        expect_throws_as<Error>([&] { validate_public_key(ed, View(Bytes(31, 0))); }, "Ed25519 31-byte key rejected");
        const AlgDesc& m65 = require_alg(SignatureAlgorithm::ml_dsa_65);
        const AlgDesc& m87 = require_alg(SignatureAlgorithm::ml_dsa_87);
        expect_throws_as<Error>([&] { validate_public_key(m65, View(Bytes(1951, 0))); }, "ML-DSA-65 short key rejected");
        expect_throws_as<Error>([&] { validate_public_key(m65, View(Bytes(1953, 0))); }, "ML-DSA-65 long key rejected");
        expect_throws_as<Error>([&] { validate_public_key(m87, View(Bytes(2591, 0))); }, "ML-DSA-87 short key rejected");
        validate_public_key(m65, View(Bytes(1952, 0)));
        validate_public_key(m87, View(Bytes(2592, 0)));
        ++g_checks;
        ++g_section_checks;
    }
    // Universal-forgery regression (P9-02): trust the identity public key
    // A = 01 00..00 and present the forged signature R = [1]B, S = 1 over an
    // arbitrary payload. [S]B = R + [k]A holds algebraically, so an unhardened
    // verifier accepts it. bloom-seal must reject the pathological key itself.
    {
        Bytes a_pub = hex("0100000000000000000000000000000000000000000000000000000000000000");
        const std::string payload = "forged-under-small-order-key";
        const std::string kid_hex = key_id_hex(ed, View(a_pub));
        Bytes kid = hex(kid_hex);
        Bytes forged = hex("5866666666666666666666666666666666666666666666666666666666666666"  // R = [1]B
                           "0100000000000000000000000000000000000000000000000000000000000000"); // S = 1
        const std::string payload_hash_hex = hex_of(crypto::sha256(View(from_text(payload))));
        Bytes env = build_envelope(ed, View(kid), payload.size(), View(hex(payload_hash_hex)), View(forged));
        const std::string env_text = text_of(View(env));
        const std::string a_text = "bloomseal-sig-ed255191qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9p96s8";
        expect(is_signing_public_key(a_text) == false, "identity public key text rejected");
        // Raw verification of the algebraically valid forgery under A fails.
        Bytes m = build_signed_message(ed, View(kid), payload.size(), View(hex(payload_hash_hex)));
        expect(!verify_raw(ed, View(a_pub), View(m), View(forged)), "raw verification rejects the identity-key forgery");
        // Trust parsing rejects the key as a configuration error (not "untrusted").
        bool invalid_key_error = false;
        try {
            (void)verify_from_string(payload, env_text, {a_text});
        } catch (const SignatureError&) {
            throw std::runtime_error("FAILED [sig_public_key_validation]: forged envelope with identity trust key was treated as a normal verification result");
        } catch (const Error& e) {
            invalid_key_error = std::string(e.what()).find("invalid trusted signing public key") != std::string::npos;
        }
        expect(invalid_key_error, "forged envelope with identity public key in trust list rejected as invalid key");
        // With a genuine trust key, the forged envelope is simply untrusted.
        SignFixture good = make_sign_fixture(SignatureAlgorithm::ed25519);
        expect_throws_as<SignatureError>([&] { verify_from_string(payload, env_text, {good.key.public_key}); },
                                         "forged envelope rejected as untrusted under a genuine key");
    }
    // Trust-store text parser (shared by the CLI and fuzz target).
    {
        SignFixture k1 = make_sign_fixture(SignatureAlgorithm::ed25519);
        SignFixture k2 = make_sign_fixture(SignatureAlgorithm::ed25519);
        const std::string text = "# comment\n\n  " + k1.key.public_key + "  \r\n" + k2.key.public_key + "\n" + k1.key.public_key + "\n# trailing\n";
        const std::vector<std::string> keys = parse_trust_store_text(text);
        expect(keys.size() == 2 && keys[0] == k1.key.public_key && keys[1] == k2.key.public_key, "trust store parser: comments/CRLF/duplicates");
        expect(parse_trust_store_text("# only comments\n\n   \n").empty(), "trust store parser: no keys returns empty list");
        expect_throws_as<Error>([] { (void)parse_trust_store_text("not-a-key\n"); }, "trust store parser rejects invalid line");
        expect_throws_as<Error>([&] { (void)parse_trust_store_text(k1.key.public_key + " # inline comment\n"); }, "trust store parser rejects inline comments");
        expect_throws_as<Error>([&] { (void)parse_trust_store_text(k1.key.identity + "\n"); }, "trust store parser rejects identity line");
        expect_throws_as<Error>([] { (void)parse_trust_store_text(std::string("\xef\xbb\xbf") + "x\n"); }, "trust store parser rejects UTF-8 BOM");
        expect_throws_as<Error>([] {
            (void)parse_trust_store_text("bloomseal-sig-ed255191qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9p96s8\n");
        }, "trust store parser rejects small-order key");
    }
}

// ===========================================================================
// Archive manifest / path tests
// ===========================================================================
using namespace bloom::seal::archive;

struct RawEntry {
    std::uint8_t type = 1;
    std::uint16_t mode = 0644;
    std::uint64_t size = 0;
    std::string sha_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    std::string path;
};

Bytes raw_manifest(const std::vector<RawEntry>& entries) {
    Bytes out;
    append_u32(out, static_cast<std::uint32_t>(entries.size()));
    for (const auto& e : entries) {
        out.push_back(e.type);
        append_u16(out, e.mode);
        append_u64(out, e.size);
        Byte digest[32] = {};
        if (e.type == 1) {
            Bytes d = hex(e.sha_hex);
            std::copy(d.begin(), d.end(), digest);
        }
        out.insert(out.end(), digest, digest + 32);
        append_u32(out, static_cast<std::uint32_t>(e.path.size()));
        out.insert(out.end(), e.path.begin(), e.path.end());
    }
    return out;
}

std::string hash_of(const std::string& data) {
    Bytes d = crypto::sha256(View(from_text(data)));
    return hex_of(d);
}

RawEntry file_entry(const std::string& path, const std::string& content, std::uint16_t mode = 0644) {
    RawEntry e;
    e.type = 1;
    e.mode = mode;
    e.size = content.size();
    e.sha_hex = hash_of(content);
    e.path = path;
    return e;
}
RawEntry dir_entry(const std::string& path, std::uint16_t mode = 0755) {
    RawEntry e;
    e.type = 2;
    e.mode = mode;
    e.size = 0;
    e.sha_hex.clear();
    e.path = path;
    return e;
}

#ifndef _WIN32
// Builds a complete archive plaintext (header + manifest + concatenated file data)
// from raw entries, for archive-layer tests and malicious-manifest crafting.
std::string build_plain_from_raw(const std::vector<RawEntry>& entries) {
    Bytes m = raw_manifest(entries);
    Bytes header = serialize_header(static_cast<std::uint32_t>(m.size()), 0);
    std::string out(reinterpret_cast<const char*>(header.data()), header.size());
    out.append(reinterpret_cast<const char*>(m.data()), m.size());
    for (const auto& e : entries) {
        if (e.type != 1) continue;
        std::string content(e.size, '\0');
        out += content;
    }
    return out;
}

#endif

void test_archive_paths() {
    section("archive_paths");
    const ArchivePolicy p{};
    for (const char* good : {"a", "a/b", "a/b/c.txt", "caf\xc3\xa9.txt", "\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e.txt", ".hidden",
                             "a..b", "a.b", "file name with spaces", "COM0", "con0", "xcon", "aux1", "a/b-c/d_e", "a/COM1x",
                             "COM\xe2\x81\xb4", "lpt\xe2\x81\xb5.log"}) {
        try {
            validate_archive_path(good, p);
            ++g_checks;
            ++g_section_checks;
        } catch (const std::exception& e) {
            throw std::runtime_error(std::string("FAILED [archive_paths]: valid path rejected: ") + good + " (" + e.what() + ")");
        }
    }
    const std::vector<std::string> bad = {
        "", "/", "/abs", "abs/", "a//b", "a/", "./a", "a/./b", "..", "../a", "a/../b", "a/..", "a\\b", "C:/x", "C:x", "a:b",
        "a/b:c", std::string("a\0b", 3), std::string("a\nb"), std::string("a\tb"), std::string("\x7f"), std::string("\xc2\x80"),
        std::string("\xc2\x9f"), "CON", "con", "CON.txt", "a/CON/b", "PRN", "AUX", "NUL", "NUL.tar.gz", "COM1", "com9.log", "LPT1",
        "lpt9", "CONIN$", "conout$", "a.", "a ", "a/b./c", "a/b /c", "a/.", std::string("\xff"), std::string("\xc0\xaf"),
        std::string("\xed\xa0\x80"), std::string("\xf4\x90\x80\x80"), std::string("a\xc3"), std::string("a\x80"),
        std::string("COM\xc2\xb9"), std::string("lpt\xc2\xb2.txt"), std::string("COM\xc2\xb3"), std::string("a/LPT\xc2\xb9")};
    for (const auto& b : bad) {
        expect_throws_as<ArchiveError>([&] { validate_archive_path(b, p); }, "bad path rejected: " + b);
    }
    // Policy-tunable limits.
    ArchivePolicy small;
    small.max_path_bytes = 8;
    small.max_path_depth = 2;
    small.max_component_bytes = 4;
    expect_throws_as<ArchiveError>([&] { validate_archive_path("123456789", small); }, "path byte limit");
    expect_throws_as<ArchiveError>([&] { validate_archive_path("abcd/efgh/i", small); }, "path depth limit");
    expect_throws_as<ArchiveError>([&] { validate_archive_path("abcde/f", small); }, "component limit");
    validate_archive_path("abc/efgh", small);
    ++g_checks;
    ++g_section_checks;
    // 64-deep path ok, 65 rejected.
    std::string deep;
    for (int i = 0; i < 64; ++i) deep += (i ? "/d" : "d");
    validate_archive_path(deep, p);
    ++g_checks;
    ++g_section_checks;
    expect_throws_as<ArchiveError>([&] { validate_archive_path(deep + "/x", p); }, "65 components rejected");
}

void test_archive_manifest_parsing() {
    section("archive_manifest_parsing");
    const ArchivePolicy p{};
    // Canonical manifest round trip with derived offsets.
    std::vector<RawEntry> good = {dir_entry("a"), dir_entry("a/empty"), file_entry("a/x.txt", "hello"), file_entry("b.bin", ""),
                                  file_entry("caf\xc3\xa9.txt", "unicode")};
    Bytes m = raw_manifest(good);
    ArchiveManifest man = parse_archive_manifest_bytes(View(m), p);
    expect(man.entries.size() == 5, "entry count");
    expect(man.manifest_bytes == m.size(), "manifest_bytes");
    expect(man.data_offset == header_size + m.size(), "data_offset");
    expect(man.total_file_bytes == 5 + 0 + 7, "total_file_bytes");
    expect(man.plaintext_size == man.data_offset + 12, "plaintext_size");
    expect(man.entries[0].type == ArchiveEntryType::directory && man.entries[2].type == ArchiveEntryType::file, "entry types");
    expect(man.entries[2].data_offset == 0, "first file offset");
    expect(man.entries[2].size == 5 && man.entries[2].sha256 == hash_of("hello"), "file size/hash");
    expect(man.entries[3].data_offset == 5, "second file offset");
    expect(man.entries[3].size == 0 && man.entries[3].sha256 == hash_of(""), "empty file hash");
    expect(man.entries[4].data_offset == 5 && man.entries[4].size == 7 && man.entries[4].sha256 == hash_of("unicode"),
           "file after empty file shares offset");
    expect(man.entries[1].sha256.empty(), "directory hash empty");
    // Deterministic re-serialization equals the input bytes.
    expect(serialize_manifest(man.entries) == m, "serialize(parse(m)) == m");
    // Empty archive (zero entries) is valid.
    {
        Bytes empty = raw_manifest({});
        ArchiveManifest em = parse_archive_manifest_bytes(View(empty), p);
        expect(em.entries.empty() && em.plaintext_size == header_size + 4 && em.manifest_bytes == 4, "empty manifest");
    }
    auto reject = [&](const Bytes& bytes, const std::string& what, const ArchivePolicy& pol = ArchivePolicy{}) {
        expect_throws_as<ArchiveError>([&] { parse_archive_manifest_bytes(View(bytes), pol); }, what);
    };
    reject(Bytes{}, "empty manifest");
    reject(Bytes{0, 0, 0}, "3-byte manifest");
    reject(Bytes{0, 0, 0, 1}, "entry count without entry");
    {
        Bytes b = raw_manifest({file_entry("a", "x")});
        b.push_back(0);
        reject(b, "trailing byte after last entry");
        Bytes b2 = raw_manifest({file_entry("a", "x")});
        b2.pop_back();
        reject(b2, "truncated entry path");
        Bytes b3 = m;
        b3.resize(b3.size() - 1);
        reject(b3, "truncated multi-entry manifest");
        Bytes b4 = m;
        b4[4] = 3; // first entry type byte = 3
        reject(b4, "unknown entry type");
        Bytes b5 = m;
        b5[4] = 0;
        reject(b5, "entry type zero");
    }
    // Entry count larger than manifest can hold and larger than the cap.
    {
        Bytes b;
        append_u32(b, 1);
        reject(b, "entry count exceeds manifest capacity");
        Bytes huge;
        append_u32(huge, 0xFFFFFFFFu);
        reject(huge, "huge entry count");
        ArchivePolicy one;
        one.max_entries = 1;
        reject(raw_manifest({file_entry("a", "x"), file_entry("b", "y")}), "entry count exceeds policy", one);
    }
    // Mode bits outside 0o777.
    {
        RawEntry e = file_entry("a", "x");
        e.mode = 01764;
        reject(raw_manifest({e}), "mode with setuid bit");
        e.mode = 01000;
        reject(raw_manifest({e}), "mode with sticky bit");
        e.mode = 0x8000;
        reject(raw_manifest({e}), "mode high bits");
    }
    // Directory with nonzero size / nonzero hash.
    {
        RawEntry e = dir_entry("d");
        e.size = 1;
        reject(raw_manifest({e}), "directory with nonzero size");
        e.size = 0;
        Bytes b;
        append_u32(b, 1);
        b.push_back(2);
        append_u16(b, 0755);
        append_u64(b, 0);
        b.insert(b.end(), 32, 0);
        b[4 + 11 + 31] = 1; // last hash byte nonzero
        append_u32(b, 1);
        b.push_back('d');
        reject(b, "directory with nonzero hash");
    }
    // Ordering: duplicate, unsorted.
    reject(raw_manifest({file_entry("a", "x"), file_entry("a", "y")}), "duplicate path");
    reject(raw_manifest({file_entry("b", "x"), file_entry("a", "y")}), "unsorted paths");
    reject(raw_manifest({file_entry("a/b", "x"), file_entry("a", "y")}), "child before parent");
    // ASCII case collision (sorted bytewise so both orders are in canonical order).
    reject(raw_manifest({file_entry("A", "x"), file_entry("a", "y")}), "ASCII case collision A/a");
    reject(raw_manifest({file_entry("Dir/x", "1"), file_entry("dir/x", "2")}), "ASCII case collision directory");
    // Non-ASCII distinct names are not ASCII-fold colliding (valid).
    {
        ArchiveManifest nc = parse_archive_manifest_bytes(View(raw_manifest({file_entry("\xc3\x89", "1"), file_entry("\xc3\xa9", "2")})), p);
        expect(nc.entries.size() == 2, "non-ASCII case variants pass ASCII-only collision check");
    }
    // File used as a directory (bytewise order: "a" < "a/b").
    reject(raw_manifest({file_entry("a", "x"), file_entry("a/b", "y")}), "file used as directory");
    // Explicit parent directory is fine; implicit parents are fine.
    {
        ArchiveManifest ok1 = parse_archive_manifest_bytes(View(raw_manifest({file_entry("p/q/r", "x")})), p);
        expect(ok1.entries.size() == 1, "implicit parent directories allowed");
        ArchiveManifest ok2 = parse_archive_manifest_bytes(View(raw_manifest({dir_entry("p"), file_entry("p/q", "x")})), p);
        expect(ok2.entries.size() == 2, "explicit parent directory allowed");
    }
    // Bad paths inside manifest.
    for (const char* bp : {"../a", "/a", "a/../b", "a\\b", "CON", "a.", "a//b"}) {
        reject(raw_manifest({file_entry(bp, "x")}), std::string("bad manifest path: ") + bp);
    }
    // Limits: per-entry and total size, manifest size, overflow.
    {
        RawEntry e = file_entry("a", "x");
        e.size = 100;
        ArchivePolicy small;
        small.max_entry_bytes = 99;
        reject(raw_manifest({e}), "entry size exceeds policy", small);
        e.size = 60;
        small.max_entry_bytes = 100;
        small.max_total_bytes = 50;
        reject(raw_manifest({e}), "total size exceeds policy", small);
        small.max_total_bytes = 9;
        reject(raw_manifest({file_entry("a", "12345"), file_entry("b", "67890")}), "total size exceeds policy across entries", small);
        small.max_total_bytes = 50;
        small.max_entry_bytes = 100;
        small.max_total_bytes = 100;
        ArchiveManifest ok = parse_archive_manifest_bytes(View(raw_manifest({e})), small);
        expect(ok.total_file_bytes == 60, "sizes at the cap accepted");
        ArchivePolicy tiny_manifest;
        tiny_manifest.max_manifest_bytes = m.size() - 1;
        reject(m, "manifest exceeds policy size", tiny_manifest);
    }
    {
        // Sum overflow: two entries of 2^63 bytes each.
        RawEntry e = file_entry("a", "x");
        e.size = std::uint64_t{1} << 63;
        RawEntry e2 = file_entry("b", "x");
        e2.size = std::uint64_t{1} << 63;
        ArchivePolicy big;
        big.max_entry_bytes = std::numeric_limits<std::uint64_t>::max();
        big.max_total_bytes = std::numeric_limits<std::uint64_t>::max();
        reject(raw_manifest({e, e2}), "size sum overflow", big);
        // plaintext_size overflow: data_offset + total overflows.
        RawEntry e3 = file_entry("a", "x");
        e3.size = std::numeric_limits<std::uint64_t>::max() - 10;
        reject(raw_manifest({e3}), "plaintext size overflow", big);
        // A file entry with malformed hash is impossible via binary parse; the
        // public struct API rejects it during extraction canonicalization.
        ArchiveManifest bad_man;
        ArchiveEntry be;
        be.path = "a";
        be.type = ArchiveEntryType::file;
        be.mode = 0644;
        be.size = 1;
        be.sha256 = "zz";
        bad_man.entries.push_back(be);
        bad_man.manifest_bytes = 4 + 48;
        bad_man.data_offset = 30 + bad_man.manifest_bytes;
        bad_man.plaintext_size = bad_man.data_offset + 1;
        std::istringstream fake_plain("x");
        expect_throws_as<ArchiveError>([&] {
            auto r = extract_archive(fake_plain, "/nonexistent-destination-for-test", bad_man, {}, ArchivePolicy{});
            (void)r;
        }, "malformed public manifest hash rejected before destination access");
    }
}

// ===========================================================================
// Archive header + plaintext stream + extraction tests (POSIX filesystem)
// ===========================================================================
#ifndef _WIN32
struct TempDir {
    std::filesystem::path path;
    TempDir() {
        const char* base = std::getenv("TMPDIR");
        std::string pattern = std::string(base != nullptr && *base != '\0' ? base : "/tmp") + "/bloom-seal-sa-XXXXXX";
        std::vector<char> buf(pattern.begin(), pattern.end());
        buf.push_back('\0');
        char* made = ::mkdtemp(buf.data());
        if (made == nullptr) throw std::runtime_error("cannot create temp dir");
        path = made;
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::permissions(path, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace, ec);
        // Restore permissions on everything so removal succeeds.
        for (auto it = std::filesystem::recursive_directory_iterator(path, std::filesystem::directory_options::skip_permission_denied, ec);
             !ec && it != std::filesystem::recursive_directory_iterator(); ++it) {
            std::error_code ec2;
            if (it->is_directory(ec2)) std::filesystem::permissions(it->path(), std::filesystem::perms::owner_all, std::filesystem::perm_options::replace, ec2);
        }
        std::filesystem::remove_all(path, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

void write_text(const std::filesystem::path& p, const std::string& content, mode_t mode = 0644) {
    std::filesystem::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.close();
    if (!f) throw std::runtime_error("cannot write test file " + p.string());
    ::chmod(p.c_str(), mode);
}
std::string read_text(const std::filesystem::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot read test file " + p.string());
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}
mode_t mode_of(const std::filesystem::path& p) {
    struct stat st {};
    if (::lstat(p.c_str(), &st) != 0) throw std::runtime_error("lstat failed for " + p.string());
    return st.st_mode & 07777;
}
bool path_exists(const std::filesystem::path& p) {
    struct stat st {};
    return ::lstat(p.c_str(), &st) == 0;
}
std::size_t count_entries(const std::filesystem::path& dir) {
    std::size_t n = 0;
    std::error_code ec;
    for (auto it = std::filesystem::recursive_directory_iterator(dir, ec); !ec && it != std::filesystem::recursive_directory_iterator(); ++it) ++n;
    return n;
}
bool has_stage_dir(const std::filesystem::path& dir) {
    for (const auto& de : std::filesystem::directory_iterator(dir)) {
        if (de.path().filename().string().starts_with(".bloom-seal-archive-stage-")) return true;
    }
    return false;
}

std::string big_content(std::size_t n) {
    std::string s(n, '\0');
    for (std::size_t i = 0; i < n; ++i) s[i] = static_cast<char>((i * 131 + 17) & 0xff);
    return s;
}

void test_archive_write_and_roundtrip() {
    section("archive_roundtrip");
    TempDir tmp;
    const auto src = tmp.path / "src";
    const auto dest = tmp.path / "dest";
    std::filesystem::create_directories(src / "sub" / "deeper");
    std::filesystem::create_directories(src / "emptydir");
    write_text(src / "a.txt", "alpha\n", 0644);
    write_text(src / "run.sh", "#!/bin/sh\necho hi\n", 0755);
    write_text(src / "sub" / "caf\xc3\xa9.txt", "unicode caf\xc3\xa9\n", 0644);
    write_text(src / "sub" / "deeper" / "big.bin", big_content(200000), 0644);
    write_text(src / "empty.txt", "", 0644);
    write_text(src / "world.txt", "rw for all\n", 0777);
    write_text(src / ".hidden", "hidden\n", 0600);
    ::chmod((src / "emptydir").c_str(), 0750);

    std::ostringstream out(std::ios::binary);
    const ArchiveManifest written = write_archive_plain(out, src.string(), ArchivePolicy{});
    const std::string plain = out.str();
    expect(written.entries.size() == 10, "written manifest entry count (7 files, 3 dirs)");
    expect(written.plaintext_size == plain.size(), "written plaintext size matches manifest");
    expect(written.total_file_bytes == 5 + 18 + 14 + 200000 + 0 + 12 + 7, "written total file bytes (7 files)");
    // Filenames must not appear in obvious plaintext form inside entry data (the
    // archive layer does not encrypt; the outer age/native layer does). The
    // manifest carries paths in clear in the container plaintext by design.
    std::istringstream in(plain);
    const ArchiveManifest parsed = read_archive_manifest(in, ArchivePolicy{});
    expect(parsed.entries.size() == written.entries.size(), "parsed entry count");
    for (std::size_t i = 0; i < parsed.entries.size(); ++i) {
        expect(parsed.entries[i].path == written.entries[i].path && parsed.entries[i].type == written.entries[i].type &&
                   parsed.entries[i].size == written.entries[i].size && parsed.entries[i].sha256 == written.entries[i].sha256 &&
                   parsed.entries[i].data_offset == written.entries[i].data_offset,
               "parsed entry matches written entry: " + parsed.entries[i].path);
    }
    // Sorted canonical order, modes stored as & 0o777.
    expect(std::is_sorted(parsed.entries.begin(), parsed.entries.end(),
                          [](const ArchiveEntry& a, const ArchiveEntry& b) { return a.path < b.path; }),
           "entries sorted");
    auto find_entry = [&](const ArchiveManifest& m, const std::string& path) -> const ArchiveEntry& {
        for (const auto& e : m.entries) if (e.path == path) return e;
        throw std::runtime_error("entry not found: " + path);
    };
    expect(find_entry(parsed, "run.sh").mode == 0755, "executable mode stored");
    expect(find_entry(parsed, "world.txt").mode == 0777, "world-writable mode stored masked to 0777");
    expect(find_entry(parsed, "emptydir").type == ArchiveEntryType::directory, "empty dir stored");
    expect(find_entry(parsed, "sub").mode == 0755 && find_entry(parsed, ".hidden").mode == 0600, "directory and hidden modes stored");

    // Full extraction.
    std::filesystem::create_directories(dest);
    in.clear();
    const ArchiveExtractResult res = extract_archive(in, dest.string(), parsed, {}, ArchivePolicy{});
    expect(res.extracted.size() == 10 && res.total_entries == 10 && res.selected_entries == 10, "full extraction counts");
    expect(res.verified_entries == 7 && res.whole_archive_verified, "all 7 files hash-verified");
    expect(!has_stage_dir(dest), "no stage directory left after extraction");
    expect(read_text(dest / "a.txt") == "alpha\n", "file content a.txt");
    expect(read_text(dest / "run.sh") == "#!/bin/sh\necho hi\n", "file content run.sh");
    expect(read_text(dest / "sub" / "caf\xc3\xa9.txt") == "unicode caf\xc3\xa9\n", "unicode file content");
    expect(read_text(dest / "sub" / "deeper" / "big.bin") == big_content(200000), "large file content");
    expect(read_text(dest / "empty.txt").empty(), "empty file content");
    expect(read_text(dest / ".hidden") == "hidden\n", "hidden file content");
    expect(std::filesystem::is_directory(dest / "emptydir"), "empty directory extracted");
    expect(mode_of(dest / "run.sh") == 0755, "executable bit preserved");
    expect(mode_of(dest / "a.txt") == 0644, "regular mode preserved");
    expect(mode_of(dest / "world.txt") == 0755, "world-writable mode reduced to 0755");
    expect(mode_of(dest / ".hidden") == 0600, "private mode preserved");
    expect(mode_of(dest / "emptydir") == 0750, "directory mode preserved (0750)");
    expect(mode_of(dest / "sub") == 0755, "directory mode preserved (0755)");

    // No-clobber: second extraction fails and publishes nothing new.
    in.clear();
    expect_throws_as<Error>([&] { (void)extract_archive(in, dest.string(), parsed, {}, ArchivePolicy{}); }, "no-clobber on existing files");
    expect(!has_stage_dir(dest), "no stage dir after no-clobber failure");

    // Selective extraction of a directory subtree.
    const auto dest_sub = tmp.path / "dest_sub";
    std::filesystem::create_directories(dest_sub);
    in.clear();
    const std::string sel_dir = "sub";
    const ArchiveExtractResult rsub = extract_archive(in, dest_sub.string(), parsed, std::span<const std::string>(&sel_dir, 1), ArchivePolicy{});
    expect(rsub.extracted.size() == 4 && rsub.selected_entries == 4 && rsub.total_entries == 10, "subtree selection counts");
    expect(rsub.verified_entries == 2 && !rsub.whole_archive_verified, "subtree selection verifies only selected files");
    expect(path_exists(dest_sub / "sub" / "deeper" / "big.bin") && path_exists(dest_sub / "sub" / "caf\xc3\xa9.txt"), "subtree files extracted");
    expect(!path_exists(dest_sub / "a.txt") && !path_exists(dest_sub / "run.sh"), "unselected files not extracted");
    expect(!has_stage_dir(dest_sub), "no stage dir after selective extraction");

    // Selective extraction of a single file + duplicate selections collapse.
    const auto dest_one = tmp.path / "dest_one";
    std::filesystem::create_directories(dest_one);
    in.clear();
    const std::vector<std::string> sel_one = {"a.txt", "a.txt"};
    const ArchiveExtractResult rone = extract_archive(in, dest_one.string(), parsed, sel_one, ArchivePolicy{});
    expect(rone.extracted.size() == 1 && rone.verified_entries == 1 && rone.selected_entries == 1, "single-file selection counts");
    expect(read_text(dest_one / "a.txt") == "alpha\n" && count_entries(dest_one) == 1, "only selected file extracted");
    expect(!rone.whole_archive_verified, "single-file selection is not whole-archive verification");

    // Unknown selection fails before anything is staged or published.
    const auto dest_unknown = tmp.path / "dest_unknown";
    std::filesystem::create_directories(dest_unknown);
    in.clear();
    const std::string sel_bad = "no/such/file";
    expect_throws_as<ArchiveError>([&] {
        (void)extract_archive(in, dest_unknown.string(), parsed, std::span<const std::string>(&sel_bad, 1), ArchivePolicy{});
    }, "unknown --entry rejected");
    expect(count_entries(dest_unknown) == 0 && !has_stage_dir(dest_unknown), "unknown selection publishes nothing");

    // Destination is not a directory / does not exist.
    in.clear();
    expect_throws([&] { (void)extract_archive(in, (tmp.path / "missing-dest").string(), parsed, {}, ArchivePolicy{}); }, "missing destination rejected");
    write_text(tmp.path / "a-file", "x");
    in.clear();
    expect_throws([&] { (void)extract_archive(in, (tmp.path / "a-file").string(), parsed, {}, ArchivePolicy{}); }, "non-directory destination rejected");
}

void test_archive_security_cases() {
    section("archive_security_cases");
    TempDir tmp;
    // ---- 1. Entry hash mismatch: nothing published, no stage dir. ----
    {
        // build_plain_from_raw writes zero-filled entry data, so the manifest
        // hashes of zero-filled files match; flip one byte of the second entry.
        std::vector<RawEntry> entries = {file_entry("a-good.txt", std::string(5, '\0')), file_entry("b-bad.txt", std::string(6, '\0'))};
        std::string plain = build_plain_from_raw(entries);
        plain[plain.size() - 1] = 1;
        const ArchiveManifest parsed = parse_archive_manifest_bytes(View(raw_manifest(entries)), ArchivePolicy{});
        std::istringstream in(plain);
        const auto dest = tmp.path / "hash_mismatch";
        std::filesystem::create_directories(dest);
        expect_throws_as<ArchiveError>([&] { (void)extract_archive(in, dest.string(), parsed, {}, ArchivePolicy{}); }, "entry hash mismatch rejected");
        expect(count_entries(dest) == 0 && !has_stage_dir(dest), "hash mismatch publishes nothing and removes staging");
    }
    // ---- 2. Truncated plaintext (entry data missing). ----
    {
        std::vector<RawEntry> entries = {file_entry("a.txt", "0123456789")};
        std::string plain = build_plain_from_raw(entries);
        plain.resize(30 + raw_manifest(entries).size() + 4); // only 4 of 10 data bytes
        const ArchiveManifest parsed = parse_archive_manifest_bytes(View(raw_manifest(entries)), ArchivePolicy{});
        std::istringstream in(plain);
        const auto dest = tmp.path / "truncated";
        std::filesystem::create_directories(dest);
        expect_throws_as<ArchiveError>([&] { (void)extract_archive(in, dest.string(), parsed, {}, ArchivePolicy{}); }, "truncated entry data rejected");
        expect(count_entries(dest) == 0 && !has_stage_dir(dest), "truncated plaintext publishes nothing");
    }
    // ---- 3. read_archive_manifest: header/plaintext truncation, trailing data, flags, manifest cap. ----
    {
        std::vector<RawEntry> entries = {file_entry("a.txt", "0123456789")};
        Bytes m = raw_manifest(entries);
        ArchiveManifest parsed = parse_archive_manifest_bytes(View(m), ArchivePolicy{});
        std::string full = build_plain_from_raw(entries);
        expect(full.size() == parsed.plaintext_size, "crafted plaintext size");
        {
            std::istringstream in(full);
            const ArchiveManifest r = read_archive_manifest(in, ArchivePolicy{});
            expect(r.entries.size() == 1, "read_archive_manifest accepts canonical plaintext");
        }
        auto bad_stream = [&](const std::string& bytes, const std::string& what) {
            std::istringstream in(bytes);
            expect_throws_as<ArchiveError>([&] { (void)read_archive_manifest(in, ArchivePolicy{}); }, what);
        };
        bad_stream(full.substr(0, 10), "read: truncated header");
        bad_stream(full.substr(0, 30 + 2), "read: truncated manifest");
        bad_stream(full.substr(0, full.size() - 1), "read: truncated plaintext");
        bad_stream(full + "x", "read: trailing plaintext byte");
        {
            std::string bad = full;
            bad[0] = 'X';
            bad_stream(bad, "read: bad magic");
        }
        {
            std::string bad = full;
            bad[29] = 1; // flags nonzero
            bad_stream(bad, "read: unsupported flags");
        }
        {
            std::string bad = full;
            // manifest_len = 0xFFFFFFFF
            bad[22] = bad[23] = bad[24] = bad[25] = 0xFF;
            bad_stream(bad, "read: huge manifest_len rejected before allocation");
        }
        {
            ArchivePolicy tiny;
            tiny.max_manifest_bytes = m.size() - 1;
            std::istringstream in(full);
            expect_throws_as<ArchiveError>([&] { (void)read_archive_manifest(in, tiny); }, "read: manifest_len above policy cap");
        }
        {
            // Not seekable: a custom stream whose seekg fails? Simpler: verify non-seekable input fails closed via tellg after seek.
            // istringstream is always seekable; skip explicit non-seekable check here (CLI always passes a seekable temp file).
        }
        // parse_archive_header direct checks.
        expect_throws_as<ArchiveError>([] { (void)parse_archive_header(Bytes(29, 0)); }, "header wrong length");
        expect_throws_as<ArchiveError>([] { (void)parse_archive_header(Bytes(30, 0)); }, "header bad magic");
        Bytes hdr = serialize_header(123, 0);
        expect(parse_archive_header(View(hdr)).manifest_len == 123, "header manifest_len");
        Bytes hdr_flags = serialize_header(123, 1);
        expect_throws_as<ArchiveError>([&] { (void)parse_archive_header(View(hdr_flags)); }, "header flags nonzero rejected");
    }
    // ---- 4. Destination no-clobber / symlink attacks / partial-failure rollback. ----
    {
        const std::string z3(3, '\0');
        std::vector<RawEntry> entries = {file_entry("a.txt", z3), dir_entry("sub"), file_entry("sub/b.txt", z3),
                                         file_entry("sub/c.txt", z3), file_entry("z.txt", z3)};
        std::string plain = build_plain_from_raw(entries);
        const ArchiveManifest parsed = parse_archive_manifest_bytes(View(raw_manifest(entries)), ArchivePolicy{});
        // 4a. Existing second entry: preflight fails, NOTHING (not even a.txt) is published.
        {
            const auto dest = tmp.path / "nc_existing";
            std::filesystem::create_directories(dest);
            write_text(dest / "sub" / "c.txt", "existing");
            std::istringstream in(plain);
            expect_throws([&] { (void)extract_archive(in, dest.string(), parsed, {}, ArchivePolicy{}); }, "existing nested entry rejected");
            expect(!path_exists(dest / "a.txt") && !path_exists(dest / "sub" / "b.txt") && !path_exists(dest / "z.txt"), "no partial publication before conflict");
            expect(read_text(dest / "sub" / "c.txt") == "existing", "existing file untouched");
            expect(!has_stage_dir(dest), "no stage dir after conflict");
        }
        // 4b. Existing symlink at an entry path: never followed, never overwritten.
        {
            const auto dest = tmp.path / "nc_symlink_file";
            const auto target = tmp.path / "target.txt";
            std::filesystem::create_directories(dest);
            write_text(target, "original-target");
            std::filesystem::create_symlink(target, dest / "a.txt");
            std::istringstream in(plain);
            expect_throws([&] { (void)extract_archive(in, dest.string(), parsed, {}, ArchivePolicy{}); }, "existing symlink at entry path rejected");
            expect(read_text(target) == "original-target", "symlink target untouched");
            expect(!path_exists(dest / "sub") && !path_exists(dest / "z.txt"), "nothing published after symlink conflict");
        }
        // 4c. Destination contains a symlinked directory component: extraction must not write through it.
        {
            const auto dest = tmp.path / "nc_symlink_dir";
            const auto outside = tmp.path / "outside";
            std::filesystem::create_directories(dest);
            std::filesystem::create_directories(outside);
            std::filesystem::create_symlink(outside, dest / "sub");
            std::istringstream in(plain);
            expect_throws([&] { (void)extract_archive(in, dest.string(), parsed, {}, ArchivePolicy{}); }, "symlinked destination directory rejected");
            expect(count_entries(outside) == 0, "nothing written through the destination symlink");
            expect(!path_exists(dest / "a.txt") && !path_exists(dest / "z.txt"), "nothing else published");
            expect(!has_stage_dir(dest), "no stage dir after symlink-dir failure");
        }
        // 4d. Existing implicit parent directory is reused (not an entry), other entries publish.
        {
            const auto dest = tmp.path / "reuse_parent";
            std::filesystem::create_directories(dest / "sub");
            write_text(dest / "sub" / "unrelated.txt", "keep");
            ::chmod((dest / "sub").c_str(), 0751);
            // Select only sub/b.txt; parent "sub" exists and is reused; no-clobber applies to the entry only.
            std::istringstream in(plain);
            const std::string sel = "sub/b.txt";
            const ArchiveExtractResult r = extract_archive(in, dest.string(), parsed, std::span<const std::string>(&sel, 1), ArchivePolicy{});
            expect(r.extracted.size() == 1 && read_text(dest / "sub" / "b.txt") == z3, "entry extracted into existing parent dir");
            expect(read_text(dest / "sub" / "unrelated.txt") == "keep", "unrelated file preserved");
            expect(mode_of(dest / "sub") == 0751, "pre-existing directory mode not modified");
        }
        // 4e. Read-only destination (non-root): staging fails cleanly with no output.
        if (::geteuid() != 0) {
            const auto dest = tmp.path / "readonly_dest";
            std::filesystem::create_directories(dest);
            ::chmod(dest.c_str(), 0500);
            std::istringstream in(plain);
            expect_throws([&] { (void)extract_archive(in, dest.string(), parsed, {}, ArchivePolicy{}); }, "read-only destination fails");
            ::chmod(dest.c_str(), 0700);
            expect(count_entries(dest) == 0, "read-only destination remains empty");
        }
    }
    // ---- 5. Source-side rejections: symlink, FIFO, invalid path, limits. ----
    {
        TempDir src_tmp;
        const auto src = tmp.path / "src_symlink";
        std::filesystem::create_directories(src);
        write_text(src / "a.txt", "x");
        std::filesystem::create_symlink("a.txt", src / "link.txt");
        std::ostringstream out;
        expect_throws([&] { (void)write_archive_plain(out, src.string(), ArchivePolicy{}); }, "symlink in source rejected");
        expect(out.str().empty(), "nothing written when a source symlink is rejected");
        std::filesystem::remove(src / "link.txt");
        expect(::mkfifo((src / "pipe").c_str(), 0600) == 0, "mkfifo for test");
        std::ostringstream out2;
        expect_throws([&] { (void)write_archive_plain(out2, src.string(), ArchivePolicy{}); }, "FIFO in source rejected");
        std::filesystem::remove(src / "pipe");
        write_text(src / "CON", "reserved name");
        std::ostringstream out3;
        expect_throws_as<ArchiveError>([&] { (void)write_archive_plain(out3, src.string(), ArchivePolicy{}); }, "Windows reserved source name rejected");
        std::filesystem::remove(src / "CON");
        write_text(src / "bad:name", "colon");
        std::ostringstream out4;
        expect_throws_as<ArchiveError>([&] { (void)write_archive_plain(out4, src.string(), ArchivePolicy{}); }, "colon source name rejected");
        std::filesystem::remove(src / "bad:name");
        write_text(src / "Case", "1");
        write_text(src / "case", "2");
        {
            struct stat st_case {}, st_lower {};
            const bool distinct = ::lstat((src / "Case").c_str(), &st_case) == 0 &&
                                  ::lstat((src / "case").c_str(), &st_lower) == 0 && st_case.st_ino != st_lower.st_ino;
            if (distinct) {
                std::ostringstream out5;
                expect_throws_as<ArchiveError>([&] { (void)write_archive_plain(out5, src.string(), ArchivePolicy{}); },
                                               "ASCII case-colliding source names rejected");
            }
            // On case-insensitive filesystems both names are the same file; the
            // manifest-level collision check is covered in archive_manifest_parsing.
        }
        std::filesystem::remove(src / "Case");
        std::filesystem::remove(src / "case");
        // Limits: entry count, total size, per-entry size.
        TempDir src2;
        const auto s2 = tmp.path / "src_limits";
        std::filesystem::create_directories(s2);
        write_text(s2 / "a", "12345");
        write_text(s2 / "b", "67890");
        ArchivePolicy lim;
        lim.max_entries = 1;
        std::ostringstream o1;
        expect_throws_as<ArchiveError>([&] { (void)write_archive_plain(o1, s2.string(), lim); }, "source entry count cap");
        lim = ArchivePolicy{};
        lim.max_entry_bytes = 4;
        std::ostringstream o2;
        expect_throws_as<ArchiveError>([&] { (void)write_archive_plain(o2, s2.string(), lim); }, "source per-entry size cap");
        lim = ArchivePolicy{};
        lim.max_total_bytes = 9;
        std::ostringstream o3;
        expect_throws_as<ArchiveError>([&] { (void)write_archive_plain(o3, s2.string(), lim); }, "source total size cap");
        lim = ArchivePolicy{};
        lim.max_path_depth = 1;
        std::filesystem::create_directories(s2 / "nested");
        write_text(s2 / "nested" / "f", "x");
        std::ostringstream o4;
        expect_throws_as<ArchiveError>([&] { (void)write_archive_plain(o4, s2.string(), lim); }, "source depth cap");
        // Root that is a file / missing.
        std::ostringstream o5;
        expect_throws([&] { (void)write_archive_plain(o5, (s2 / "a").string(), ArchivePolicy{}); }, "file root rejected");
        expect_throws([&] { (void)write_archive_plain(o5, (tmp.path / "no-such-dir").string(), ArchivePolicy{}); }, "missing root rejected");
    }
    // ---- 5b. Hard-linked source files are rejected at creation (P9-04). ----
    {
        const auto hl = tmp.path / "src_hardlink";
        std::filesystem::create_directories(hl);
        write_text(hl / "a.txt", "linked content");
        if (::link((hl / "a.txt").c_str(), (hl / "b.txt").c_str()) != 0) throw std::runtime_error("link() failed for hard-link test");
        std::ostringstream out;
        expect_throws([&] { (void)write_archive_plain(out, hl.string(), ArchivePolicy{}); }, "hard-linked source file rejected");
        expect(out.str().empty(), "nothing written when a hard-linked source file is rejected");
        bool saw_message = false;
        try {
            std::ostringstream o2;
            (void)write_archive_plain(o2, hl.string(), ArchivePolicy{});
        } catch (const Error& e) {
            saw_message = std::string(e.what()).find("hard link") != std::string::npos;
        }
        expect(saw_message, "hard-link rejection message mentions hard links");
    }
    // ---- 6. Empty archive round trip. ----
    {
        const auto src = tmp.path / "empty_src";
        const auto dest = tmp.path / "empty_dest";
        std::filesystem::create_directories(src);
        std::filesystem::create_directories(dest);
        std::ostringstream out;
        const ArchiveManifest m = write_archive_plain(out, src.string(), ArchivePolicy{});
        expect(m.entries.empty() && m.plaintext_size == 34 && out.str().size() == 34, "empty archive plaintext is 34 bytes");
        std::istringstream in(out.str());
        const ArchiveManifest parsed = read_archive_manifest(in, ArchivePolicy{});
        in.clear();
        const ArchiveExtractResult r = extract_archive(in, dest.string(), parsed, {}, ArchivePolicy{});
        expect(r.extracted.empty() && r.whole_archive_verified && r.verified_entries == 0, "empty archive extracts cleanly");
        expect(count_entries(dest) == 0 && !has_stage_dir(dest), "empty archive leaves destination empty");
    }
}
// P9-03: on case- or normalization-insensitive filesystems, directories that
// collide only under folding must NOT merge silently: staging/extraction
// verifies exact on-disk names and fails closed with rollback. On case- and
// normalization-sensitive filesystems the same archive extracts as two
// distinct directories.
void test_archive_folding_collisions() {
    section("archive_folding_collisions");
    TempDir tmp;
    const auto probe_dir = tmp.path / "probe_case";
    std::filesystem::create_directories(probe_dir / "ProbeDir");
    const bool case_insensitive = path_exists(probe_dir / "probedir");
    const auto norm_base = tmp.path / "probe_norm";
    std::filesystem::create_directories(norm_base);
    write_text(norm_base / "\xc3\xa9", "x"); // NFC e-acute
    const bool norm_insensitive = path_exists(norm_base / "e\xcc\x81");

    // Implicit parent directories: entries "Ä/x" (C3 84) and "ä/y" (C3 A4), no
    // explicit directory entries; not ASCII-fold equal, so the manifest is valid.
    {
        const std::string z1(1, '\0');
        std::vector<RawEntry> entries = {file_entry("\xc3\x84/x", z1), file_entry("\xc3\xa4/y", z1)};
        const ArchiveManifest parsed = parse_archive_manifest_bytes(View(raw_manifest(entries)), ArchivePolicy{});
        const std::string plain = build_plain_from_raw(entries);
        const auto dest = tmp.path / "dest_implicit_fold";
        std::filesystem::create_directories(dest);
        std::istringstream in(plain);
        if (case_insensitive) {
            const bool threw = [&] {
                try {
                    (void)extract_archive(in, dest.string(), parsed, {}, ArchivePolicy{});
                    return false;
                } catch (const Error&) {
                    return true;
                }
            }();
            expect(threw, "implicit directories colliding only under case folding are rejected (fail closed)");
            expect(count_entries(dest) == 0 && !has_stage_dir(dest), "no merged/partial directory and no staging left after implicit collision");
        } else {
            const ArchiveExtractResult r = extract_archive(in, dest.string(), parsed, {}, ArchivePolicy{});
            expect(r.extracted.size() == 2 && r.whole_archive_verified, "case-sensitive FS: distinct implicit directories extract separately");
            expect(read_text(dest / "\xc3\x84" / "x") == z1 && read_text(dest / "\xc3\xa4" / "y") == z1,
                   "case-sensitive FS: both implicit directories present with exact names");
        }
    }
    // Explicit directories colliding only under Unicode normalization (NFC vs NFD)
    // or case folding; bytewise sorted ("e\xcc\x81" < "\xc3\xa9").
    {
        const std::string z1(1, '\0');
        std::vector<RawEntry> entries = {dir_entry("e\xcc\x81"), file_entry("e\xcc\x81/y", z1), dir_entry("\xc3\xa9"),
                                         file_entry("\xc3\xa9/x", z1)};
        const ArchiveManifest parsed = parse_archive_manifest_bytes(View(raw_manifest(entries)), ArchivePolicy{});
        const std::string plain = build_plain_from_raw(entries);
        const auto dest = tmp.path / "dest_explicit_fold";
        std::filesystem::create_directories(dest);
        std::istringstream in(plain);
        if (norm_insensitive || case_insensitive) {
            const bool threw = [&] {
                try {
                    (void)extract_archive(in, dest.string(), parsed, {}, ArchivePolicy{});
                    return false;
                } catch (const Error&) {
                    return true;
                }
            }();
            expect(threw, "explicit directories colliding under case/normalization folding are rejected");
            expect(count_entries(dest) == 0 && !has_stage_dir(dest), "rollback/cleanup leaves destination empty and no staging after explicit collision");
        } else {
            const ArchiveExtractResult r = extract_archive(in, dest.string(), parsed, {}, ArchivePolicy{});
            expect(r.extracted.size() == 4 && r.whole_archive_verified, "sensitive FS: NFC and NFD directories extract separately");
            expect(read_text(dest / "e\xcc\x81" / "y") == z1 && read_text(dest / "\xc3\xa9" / "x") == z1,
                   "sensitive FS: both explicit directories present with exact names");
        }
    }
}
#endif // !_WIN32

} // namespace

int main() {
    try {
        test_signature_kats();
        test_signature_textual_encodings();
        test_signature_roundtrips_and_envelope();
        test_signature_negatives();
        test_signing_stream_errors();
        test_ed25519_public_key_validation();
        test_archive_paths();
        test_archive_manifest_parsing();
#ifndef _WIN32
        test_archive_write_and_roundtrip();
        test_archive_security_cases();
        test_archive_folding_collisions();
#endif
        section("done");
        std::cout << g_checks << " signature/archive checks passed";
        if (g_skipped > 0) std::cout << ", " << g_skipped << " ML-DSA KAT vector(s) skipped (OpenSSL provider lacks ML-DSA)";
        std::cout << "\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
