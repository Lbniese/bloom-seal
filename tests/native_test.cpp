// Native format v1 conformance tests: committed deterministic vectors
// (valid, tamper, malformed, negative-open, wrap-binding, random-access,
// policy, low-order X-Wing), official draft KATs through the native KEM/HPKE
// layer, §13.4 generated boundary selftests, round trips and textual
// encodings. Built only into the test library with the internal test RNG seam.
#include "native/native.hpp"
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iostream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace bloom::seal;
using namespace bloom::seal::detail;
using namespace bloom::seal::native;
using namespace bloom::seal::crypto;

#ifndef NATIVE_VECTOR_FILE
#define NATIVE_VECTOR_FILE "tests/fixtures/native/seal_v1_vectors.json"
#endif
#ifndef NATIVE_KAT_DIR
#define NATIVE_KAT_DIR "tests/fixtures/kat"
#endif

namespace {

int g_checks = 0;
int g_section_checks = 0;
std::string g_section;

void section(const std::string& name) {
    if (!g_section.empty()) std::cout << "ok   " << g_section << " (" << g_section_checks << " checks)\n";
    g_section = name;
    g_section_checks = 0;
}
void expect(bool ok, const std::string& what) {
    ++g_checks;
    ++g_section_checks;
    if (!ok) throw std::runtime_error("FAILED [" + g_section + "]: " + what);
}
template <class Fn>
NativeErrorClass expect_native_error(Fn&& fn, const std::string& what) {
    ++g_checks;
    ++g_section_checks;
    try {
        fn();
    } catch (const NativeError& e) {
        return e.error_class;
    } catch (const std::exception& e) {
        throw std::runtime_error("FAILED [" + g_section + "]: " + what + " (wrong exception: " + e.what() + ")");
    }
    throw std::runtime_error("FAILED [" + g_section + "]: " + what + " (expected a NativeError, none thrown)");
}

struct TestRng {
    explicit TestRng(View bytes) { set_test_rng(bytes); }
    TestRng(const TestRng&) = delete;
    TestRng& operator=(const TestRng&) = delete;
    ~TestRng() { clear_test_rng(); }
};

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
    for (std::size_t i = 0; i < s.size(); i += 2)
        out.push_back(static_cast<Byte>((hexval(s[i]) << 4) | hexval(s[i + 1])));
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
std::string sha256_hex(View v) { return unhex(sha256(v)); }
bool eq(View a, View b) { return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin()); }
bool eq(View a, const Bytes& b) { return eq(a, View(b)); }
std::string text_of(View v) { return std::string(reinterpret_cast<const char*>(v.data()), v.size()); }
std::string text_of(const Bytes& v) { return text_of(View(v)); }
Bytes from_text(std::string_view s) { return Bytes(s.begin(), s.end()); }

Bytes pattern_plaintext(std::uint64_t n) {
    Bytes p(static_cast<std::size_t>(n));
    for (std::uint64_t i = 0; i < n; ++i) p[static_cast<std::size_t>(i)] = static_cast<Byte>((31 * i + 7) & 0xff);
    return p;
}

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
    const Json& operator[](std::size_t i) const { return arr.at(i); }
    const Json& operator[](const std::string& key) const { return at(key); }
    std::size_t size() const { return type == Type::arr ? arr.size() : obj.size(); }
    bool is_null() const { return type == Type::nullv; }
    const std::string& as_string() const {
        if (type != Type::str) throw std::runtime_error("JSON value is not a string");
        return str;
    }
    std::uint64_t as_u64() const {
        if (type != Type::num) throw std::runtime_error("JSON value is not a number");
        return num;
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
    static void append_utf8(std::string& out, unsigned cp) {
        if (cp < 0x80) out.push_back(static_cast<char>(cp));
        else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
        } else {
            out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
        }
    }
    static unsigned hex4(const std::string& t, std::size_t& q) {
        unsigned v = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = t.at(q++);
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<unsigned>(c - 'A' + 10);
            else throw std::runtime_error("bad JSON escape");
        }
        return v;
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
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': append_utf8(out, hex4(s, p)); break;
            default: throw std::runtime_error("bad JSON escape");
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
            if (peek() == '}') { ++p; return j; }
            while (true) {
                ws();
                std::string key = parse_string();
                if (peek() != ':') throw std::runtime_error("expected ':' in JSON object");
                ++p;
                j.obj.emplace(std::move(key), value());
                const char n = peek();
                if (n == ',') { ++p; continue; }
                if (n == '}') { ++p; break; }
                throw std::runtime_error("expected ',' or '}' in JSON object");
            }
            return j;
        }
        if (c == '[') {
            j.type = Json::Type::arr;
            ++p;
            if (peek() == ']') { ++p; return j; }
            while (true) {
                j.arr.push_back(value());
                const char n = peek();
                if (n == ',') { ++p; continue; }
                if (n == ']') { ++p; break; }
                throw std::runtime_error("expected ',' or ']' in JSON array");
            }
            return j;
        }
        if (c == '"') {
            j.type = Json::Type::str;
            j.str = parse_string();
            return j;
        }
        if (c == 't') { literal("true"); j.type = Json::Type::boolv; j.b = true; return j; }
        if (c == 'f') { literal("false"); j.type = Json::Type::boolv; j.b = false; return j; }
        if (c == 'n') { literal("null"); j.type = Json::Type::nullv; return j; }
        if (c == '-' || (c >= '0' && c <= '9')) {
            j.type = Json::Type::num;
            const bool neg = c == '-';
            if (neg) ++p;
            std::uint64_t v = 0;
            while (p < s.size() && std::isdigit(static_cast<unsigned char>(s[p]))) {
                v = v * 10 + static_cast<unsigned>(s[p] - '0');
                ++p;
            }
            while (p < s.size() && (std::isdigit(static_cast<unsigned char>(s[p])) || s[p] == '.' || s[p] == 'e' || s[p] == 'E' || s[p] == '+' || s[p] == '-')) ++p;
            j.num = neg ? 0 : v;
            return j;
        }
        throw std::runtime_error("unexpected JSON token");
    }
};

Json parse_json(const std::string& text) {
    JsonParser parser(text);
    Json root = parser.value();
    parser.ws();
    if (parser.p != text.size()) throw std::runtime_error("trailing data after JSON");
    return root;
}

std::string read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + path);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// Key=value KAT files (official/third-party fixture format copied to the repo).
std::vector<std::map<std::string, std::string>> parse_kv_vectors(const std::string& path) {
    std::ifstream f(path);
    if (!f) throw std::runtime_error("cannot open KAT file " + path);
    std::vector<std::map<std::string, std::string>> vectors;
    std::map<std::string, std::string> cur;
    bool have = false;
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        if (line == "vector") {
            if (have) vectors.push_back(cur);
            cur.clear();
            have = true;
            continue;
        }
        const auto eqp = line.find('=');
        if (eqp != std::string::npos && have) cur[line.substr(0, eqp)] = line.substr(eqp + 1);
    }
    if (have) vectors.push_back(cur);
    return vectors;
}

// Non-seekable stream wrapper to exercise the §9.5 sequential reader.
class NoSeekBuf : public std::streambuf {
public:
    explicit NoSeekBuf(std::string data) : data_(std::move(data)) {
        char* base = data_.empty() ? nullptr : data_.data();
        setg(base, base, base + data_.size());
    }

protected:
    pos_type seekoff(off_type, std::ios_base::seekdir, std::ios_base::openmode) override { return pos_type(off_type(-1)); }
    pos_type seekpos(pos_type, std::ios_base::openmode) override { return pos_type(off_type(-1)); }

private:
    std::string data_;
};

std::string encrypt_deterministic(const Bytes& plaintext, const std::vector<std::string>& recipients,
                                  const Bytes& rng_stream, const NativePolicy& policy = {}) {
    std::istringstream in(std::string(plaintext.begin(), plaintext.end()));
    std::ostringstream out;
    TestRng rng(rng_stream);
    encrypt_native(in, out, recipients, policy);
    return out.str();
}

NativeSuite identity_suite_for(const Bytes& seed, const Bytes& expected_pk) {
    for (NativeSuite s : {NativeSuite::xwing_chacha20poly1305, NativeSuite::mlkem768_p256_chacha20poly1305}) {
        if (eq(public_key_from_seed(*suite_by_enum(s), seed), expected_pk)) return s;
    }
    throw std::runtime_error("listed identity public key does not match either native suite");
}

std::vector<std::string> identity_strings_for(const Json& vec) {
    std::vector<std::string> out;
    for (const auto& r : vec.at("recipients").arr) out.push_back(encode_identity(static_cast<NativeSuite>(vec.at("suite_id").as_u64()),
                                                                                 hex(r.at("identity_seed_hex").as_string())));
    return out;
}
Bytes vector_file_bytes(const Json& vec) {
    Bytes out = hex(vec.at("header_hex").as_string());
    Bytes payload = hex(vec.at("payload_hex").as_string());
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}
void check_file_matches_vector(const Bytes& file, const Json& vec, const std::string& tag) {
    expect(file.size() == vec.at("file_size").as_u64(), tag + " file_size");
    expect(sha256_hex(View(file)) == vec.at("file_sha256").as_string(), tag + " file_sha256");
    const Bytes expected_header = hex(vec.at("header_hex").as_string());
    expect(file.size() >= expected_header.size() && eq(View(file).first(expected_header.size()), expected_header), tag + " header bytes");
    const Bytes expected_payload = hex(vec.at("payload_hex").as_string());
    expect(file.size() == expected_header.size() + expected_payload.size(), tag + " payload length");
    expect(eq(View(file).subspan(expected_header.size()), expected_payload), tag + " payload bytes");
}

void apply_mutation(Bytes& data, const Json& m) {
    const std::string op = m.at("op").as_string();
    if (op == "xor") {
        const std::size_t off = m.at("offset").as_u64();
        const Bytes mask = hex(m.at("mask").as_string());
        expect(off + mask.size() <= data.size(), "xor mutation offset in range");
        for (std::size_t i = 0; i < mask.size(); ++i) data[off + i] ^= mask[i];
    } else if (op == "set") {
        const std::size_t off = m.at("offset").as_u64();
        const Bytes v = hex(m.at("hex").as_string());
        expect(off + v.size() <= data.size(), "set mutation offset in range");
        std::copy(v.begin(), v.end(), data.begin() + static_cast<std::ptrdiff_t>(off));
    } else if (op == "truncate") {
        data.resize(static_cast<std::size_t>(m.at("length").as_u64()));
    } else if (op == "append") {
        const Bytes v = hex(m.at("hex").as_string());
        data.insert(data.end(), v.begin(), v.end());
    } else if (op == "append_zeros") {
        data.insert(data.end(), static_cast<std::size_t>(m.at("length").as_u64()), 0);
    } else if (op == "swap") {
        const std::size_t a = m.at("offset_a").as_u64(), b = m.at("offset_b").as_u64(), n = m.at("length").as_u64();
        expect(a + n <= data.size() && b + n <= data.size(), "swap mutation in range");
        for (std::size_t i = 0; i < n; ++i) std::swap(data[a + i], data[b + i]);
    } else if (op == "copy") {
        const std::size_t src = m.at("src").as_u64(), dst = m.at("dst").as_u64(), n = m.at("length").as_u64();
        expect(src + n <= data.size() && dst + n <= data.size(), "copy mutation in range");
        Bytes tmp(data.begin() + static_cast<std::ptrdiff_t>(src), data.begin() + static_cast<std::ptrdiff_t>(src + n));
        std::copy(tmp.begin(), tmp.end(), data.begin() + static_cast<std::ptrdiff_t>(dst));
    } else {
        throw std::runtime_error("unknown mutation op " + op);
    }
}

std::vector<NativeSuite> suites_from_json(const Json& arr) {
    std::vector<NativeSuite> out;
    for (const auto& v : arr.arr) out.push_back(static_cast<NativeSuite>(v.as_u64()));
    return out;
}

std::optional<Bytes> unwrap_file_key_for_test(const Bytes& file_bytes, const std::vector<std::string>& id_texts,
                                              const NativePolicy& policy, NativeErrorClass* error_out = nullptr) {
    try {
        const Limits lim = resolve(policy);
        std::istringstream in(std::string(file_bytes.begin(), file_bytes.end()));
        ParsedHeader h = read_header(in, lim);
        std::vector<NativeIdentity> ids;
        for (const auto& t : id_texts) {
            DecodedText d = decode_native_string(t);
            NativeIdentity id;
            id.suite = d.suite;
            id.seed = Secret(std::move(d.data));
            ids.push_back(std::move(id));
        }
        UnwrapResult u = unwrap_header_file_key(h, ids, lim);
        return Bytes(View(u.file_key).begin(), View(u.file_key).end());
    } catch (const NativeError& e) {
        if (error_out != nullptr) *error_out = e.error_class;
        return std::nullopt;
    }
}

// ===========================================================================
// Section 1: official draft KATs through the native KEM/HPKE layer.
// ===========================================================================
void test_kats() {
    section("official KATs: X-Wing draft-irtf-cfrg-concrete-hybrid-kems-04 B.2");
    {
        const auto vectors = parse_kv_vectors(std::string(NATIVE_KAT_DIR) + "/xwing_draft_a2.txt");
        expect(vectors.size() == 10, "xwing_draft_a2.txt has 10 vectors");
        for (std::size_t i = 0; i < vectors.size(); ++i) {
            const auto& v = vectors[i];
            const Bytes seed = hex(v.at("seed")), rnd = hex(v.at("randomness"));
            const Bytes pk = hex(v.at("encapsulation_key")), ct = hex(v.at("ciphertext")), ss = hex(v.at("shared_secret"));
            expect(pk.size() == 1216 && ct.size() == 1120 && rnd.size() == 64, "xwing[" + std::to_string(i) + "] field sizes");
            expect(eq(pq_public(seed), pk), "xwing[" + std::to_string(i) + "] public key from seed");
            Secret expanded = shake(seed);
            expect(expanded.size() == 96, "xwing[" + std::to_string(i) + "] SHAKE256(seed,96) length");
            View e = expanded;
            expect(unhex(e.first(64)) == v.at("decapsulation_key_pq"), "xwing[" + std::to_string(i) + "] expanded pq seed");
            expect(unhex(e.subspan(64, 32)) == v.at("decapsulation_key_t"), "xwing[" + std::to_string(i) + "] expanded X25519 key");
            // Deterministic encapsulation through the native X-Wing KEM path.
            Encapsulation enc;
            {
                TestRng rng(rnd);
                enc = pq_encap(pk);
            }
            expect(eq(enc.enc, ct), "xwing[" + std::to_string(i) + "] deterministic encapsulation ciphertext");
            expect(eq(View(enc.shared), ss), "xwing[" + std::to_string(i) + "] deterministic shared secret");
            expect(eq(View(pq_decap(seed, ct)), ss), "xwing[" + std::to_string(i) + "] decapsulation");
        }
    }

    section("official KATs: MLKEM768-P256 draft-irtf-cfrg-concrete-hybrid-kems-04 B.1");
    {
        const auto vectors = parse_kv_vectors(std::string(NATIVE_KAT_DIR) + "/concrete_hybrid_kems_04_b1.txt");
        expect(vectors.size() == 10, "concrete_hybrid_kems_04_b1.txt has 10 vectors");
        for (std::size_t i = 0; i < vectors.size(); ++i) {
            const auto& v = vectors[i];
            const Bytes seed = hex(v.at("seed")), rnd = hex(v.at("randomness"));
            const Bytes pk = hex(v.at("encapsulation_key")), ct = hex(v.at("ciphertext")), ss = hex(v.at("shared_secret"));
            expect(rnd.size() == 160, "b1[" + std::to_string(i) + "] randomness is m || 128-byte seed_T");
            expect(v.at("decapsulation_key") == v.at("seed"), "b1[" + std::to_string(i) + "] decapsulation_key equals seed");
            expect(eq(mlkem768_p256_public_native(seed), pk), "b1[" + std::to_string(i) + "] public key from seed");
            HybridPrivateKey key = mlkem768_p256_expand_private_key_native(seed);
            expect(unhex(View(key.mlkem_seed)) == v.at("decapsulation_key_pq"), "b1[" + std::to_string(i) + "] decapsulation_key_pq");
            expect(unhex(View(key.p256_scalar)) == v.at("decapsulation_key_t"), "b1[" + std::to_string(i) + "] decapsulation_key_t");
            KemEncapsulation enc;
            {
                TestRng rng(rnd);
                enc = mlkem768_p256_encap_native(pk);
            }
            expect(eq(enc.enc, ct), "b1[" + std::to_string(i) + "] deterministic encapsulation ciphertext");
            expect(eq(View(enc.shared), ss), "b1[" + std::to_string(i) + "] deterministic shared secret");
            expect(eq(View(mlkem768_p256_decap_native(seed, ct)), ss), "b1[" + std::to_string(i) + "] decapsulation");
        }
    }

    section("official KATs: HPKE base mode draft-ietf-hpke-pq-05 Appendix A.5");
    {
        std::ifstream f(std::string(NATIVE_KAT_DIR) + "/hpke_pq_05_a5.txt");
        expect(f.good(), "open hpke_pq_05_a5.txt");
        std::map<std::string, std::string> fields;
        std::vector<std::map<std::string, std::string>> encryptions, exports;
        std::string line;
        while (std::getline(f, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty() || line[0] == '#' || line == "vector") continue;
            std::istringstream ls(line);
            std::string first;
            ls >> first;
            if (first == "encryption" || first == "export") {
                std::map<std::string, std::string> row;
                std::string tok;
                while (ls >> tok) {
                    const auto eqp = tok.find('=');
                    if (eqp != std::string::npos) row[tok.substr(0, eqp)] = tok.substr(eqp + 1);
                }
                (first == "encryption" ? encryptions : exports).push_back(std::move(row));
            } else {
                const auto eqp = line.find('=');
                if (eqp != std::string::npos) fields[line.substr(0, eqp)] = line.substr(eqp + 1);
            }
        }
        expect(fields.at("mode") == "00" && fields.at("kem_id") == "647a" && fields.at("kdf_id") == "0001" &&
                   fields.at("aead_id") == "0003",
               "A.5 mode and ids");
        expect(suite_by_id(0x0001)->hpke->suite_id == make_hpke_suite_id(0x647a, 0x0001, 0x0003), "suite 1 HPKE suite_id");
        const Bytes skRm = hex(fields.at("skRm")), pkRm = hex(fields.at("pkRm")), enc = hex(fields.at("enc"));
        expect(eq(pq_public(skRm), pkRm), "A.5 pkRm from skRm");
        const Bytes shared = hex(fields.at("shared_secret"));
        expect(eq(View(pq_decap(skRm, enc)), shared), "A.5 KEM decapsulation shared_secret");
        HpkeBaseSchedule sched = hpke_base_schedule(hpke_xwing_suite, shared, hex(fields.at("info")));
        expect(unhex(View(sched.key)) == fields.at("key"), "A.5 HPKE key");
        expect(unhex(View(sched.base_nonce)) == fields.at("base_nonce"), "A.5 HPKE base_nonce");
        expect(unhex(View(sched.exporter_secret)) == fields.at("exporter_secret"), "A.5 HPKE exporter_secret");
        expect(encryptions.size() == 10 && exports.size() == 5, "A.5 10 encryptions and 5 exports");
        for (std::size_t seq = 0; seq < encryptions.size(); ++seq) {
            const auto& row = encryptions[seq];
            Nonce nonce = sched.base_nonce;
            for (int j = 0; j < 8; ++j) {
                const auto shift = static_cast<unsigned>(8 * j);
                nonce[11 - j] ^= static_cast<Byte>((seq >> shift) & 0xff);
            }
            expect(unhex(nonce) == row.at("nonce"), "A.5 encryption " + std::to_string(seq) + " nonce");
            Bytes ct = seal(sched.key, nonce, hex(row.at("pt")), hex(row.at("aad")));
            expect(unhex(View(ct)) == row.at("ct"), "A.5 encryption " + std::to_string(seq) + " ChaCha20-Poly1305 ct");
        }
        for (std::size_t j = 0; j < exports.size(); ++j) {
            const auto& row = exports[j];
            Secret value = hpke_labeled_expand(hpke_xwing_suite, sched.exporter_secret, "sec", hex(row.at("context")),
                                               static_cast<std::size_t>(std::stoul(row.at("length"))));
            expect(unhex(View(value)) == row.at("value"), "A.5 export " + std::to_string(j));
        }
    }

    section("third-party supplementary HPKE/KEM vectors (filippo.io/hpke v0.4.0)");
    {
        const auto xw = parse_kv_vectors(std::string(NATIVE_KAT_DIR) + "/hpke_xwing_base.txt");
        expect(xw.size() == 1, "hpke_xwing_base.txt has one vector");
        const auto& v = xw[0];
        const Bytes sk = hex(v.at("skRm")), pk = hex(v.at("pkRm")), enc = hex(v.at("enc"));
        expect(eq(pq_public(sk), pk), "third-party X-Wing pkRm from skRm");
        const Bytes shared = hex(v.at("shared_secret"));
        expect(eq(View(pq_decap(sk, enc)), shared), "third-party X-Wing shared secret");
        HpkeBaseSchedule sched = hpke_base_schedule(hpke_xwing_suite, shared, hex(v.at("info")));
        expect(unhex(View(sched.key)) == v.at("key"), "third-party X-Wing key");
        expect(unhex(View(sched.base_nonce)) == v.at("base_nonce"), "third-party X-Wing base_nonce");
        expect(unhex(View(sched.exporter_secret)) == v.at("exporter_secret"), "third-party X-Wing exporter_secret");

        const auto pv = parse_kv_vectors(std::string(NATIVE_KAT_DIR) + "/hpke_mlkem768_p256.txt");
        expect(pv.size() == 1, "hpke_mlkem768_p256.txt has one vector");
        const auto& p2 = pv[0];
        const Bytes sk2 = hex(p2.at("skRm")), pk2 = hex(p2.at("pkRm")), enc2 = hex(p2.at("enc"));
        expect(eq(mlkem768_p256_public_native(sk2), pk2), "third-party MLKEM768-P256 pkRm from seed");
        expect(eq(View(mlkem768_p256_decap_native(sk2, enc2)), hex(p2.at("shared_secret"))),
               "third-party MLKEM768-P256 decapsulation shared secret");
    }
}

// ===========================================================================
// Section 2: committed deterministic valid vectors.
// ===========================================================================
void test_valid_vectors(const Json& root) {
    section("valid vectors: byte-for-byte reproduction and decryption");
    const auto& vecs = root.at("vectors");
    expect(vecs.size() == 12, "12 vectors");
    int valid_count = 0, reader_only_count = 0;
    for (const auto& vec : vecs.arr) {
        const std::string id = vec.at("id").as_string();
        const std::string kind = vec.at("kind").as_string();
        const NativeSuite suite_enum = static_cast<NativeSuite>(vec.at("suite_id").as_u64());
        const SuiteDesc* suite = suite_by_enum(suite_enum);
        expect(suite != nullptr, id + " suite registered");
        expect(vec.at("suite_name").as_string() == suite->name, id + " suite name");
        const std::uint16_t count = static_cast<std::uint16_t>(vec.at("recipient_count").as_u64());
        const Bytes ext = hex(vec.at("extension_block_hex").as_string());
        expect(count == vec.at("recipients").arr.size(), id + " recipient_count matches recipients[]");
        const Limits lim = resolve(NativePolicy{});
        // Header inputs.
        const Bytes file_key = hex(vec.at("file_key_hex").as_string());
        expect(file_key.size() == 32, id + " file_key length");
        // Recipients: derive public keys from identity seeds (identity path).
        std::vector<Bytes> pks;
        std::vector<std::string> recipients, identities;
        Bytes rng_stream = file_key;
        for (const auto& r : vec.at("recipients").arr) {
            const Bytes seed = hex(r.at("identity_seed_hex").as_string());
            const Bytes pk = hex(r.at("public_key_hex").as_string());
            expect(seed.size() == 32, id + " identity seed length");
            expect(eq(public_key_from_seed(*suite, seed), pk), id + " public key derived from identity seed");
            const std::string id_text = encode_identity(suite_enum, seed);
            expect(derive_native_recipient(id_text) == encode_recipient(suite_enum, pk), id + " recipient derived from identity");
            pks.push_back(pk);
            identities.push_back(id_text);
            recipients.push_back(encode_recipient(suite_enum, pk));
            const Bytes rnd = hex(r.at("encap_randomness_hex").as_string());
            expect(rnd.size() == (suite_enum == NativeSuite::xwing_chacha20poly1305 ? 64u : 160u), id + " encap randomness size");
            rng_stream.insert(rng_stream.end(), rnd.begin(), rnd.end());
        }
        // Plaintext from the pattern definition.
        const std::uint64_t pt_len = vec.at("plaintext").at("length").as_u64();
        const Bytes plaintext = pattern_plaintext(pt_len);
        expect(sha256_hex(View(plaintext)) == vec.at("plaintext").at("sha256").as_string(), id + " plaintext pattern sha256");
        if (pt_len <= 64) expect(unhex(View(plaintext)) == vec.at("plaintext").at("hex").as_string(), id + " plaintext hex");
        // Deterministic encryption reproduction.
        const Bytes expected_header = hex(vec.at("header_hex").as_string());
        const Bytes expected_payload = hex(vec.at("payload_hex").as_string());
        Bytes produced;
        if (ext.empty()) {
            ++valid_count;
            expect(kind == "valid", id + " kind valid when no extension block");
            std::istringstream in(text_of(plaintext));
            std::ostringstream out;
            {
                TestRng rng(rng_stream);
                encrypt_native(in, out, recipients);
            }
            produced = from_text(out.str());
            expect(eq(View(produced).first(expected_header.size()), expected_header), id + " encrypted header matches vector byte-for-byte");
            expect(eq(View(produced).subspan(expected_header.size()), expected_payload), id + " encrypted payload matches vector byte-for-byte");
            check_file_matches_vector(produced, vec, id);
        } else {
            ++reader_only_count;
            expect(kind == "valid-reader-only", id + " kind valid-reader-only when extension block present");
            // Reader-only fixture construction: test/fixture-generation code only
            // (§6.3 rule 5; the v1 encryption API rejects non-empty extensions).
            // rng_stream begins with the file key; the component wraps consume only
            // the recipients' encapsulation randomness.
            TestRng rng(View(rng_stream).subspan(32));
            for (std::size_t i = 0; i < pks.size(); ++i) {
                WrapResult w = wrap_file_key(*suite, pks[i], count, static_cast<std::uint16_t>(i), ext, file_key);
                expect(unhex(View(w.enc)) == vec.at("recipients").arr[i].at("enc_hex").as_string(), id + " reader-only enc");
            }
            // The wraps consumed RNG deterministically; rebuild header from the vector bytes and authenticate it.
            Bytes hdr = vec.at("header_prefix_hex").as_string().empty() ? Bytes{} : hex(vec.at("header_prefix_hex").as_string());
            Secret hk = header_key(file_key);
            expect(unhex(View(hk)) == vec.at("header_key_hex").as_string(), id + " header_key");
            expect(unhex(View(compute_header_tag(hk, hdr))) == vec.at("header_tag_hex").as_string(), id + " header_tag");
            Bytes header = hdr;
            Bytes tag = compute_header_tag(hk, hdr);
            header.insert(header.end(), tag.begin(), tag.end());
            Bytes header_hash;
            Secret payload_key(derive_payload_key(file_key, header, &header_hash));
            expect(unhex(View(payload_key)) == vec.at("payload_key_hex").as_string(), id + " payload_key");
            std::istringstream pin(text_of(plaintext));
            std::ostringstream pout;
            PayloadStats stats;
            seal_payload(pin, pout, payload_key, lim, &stats);
            expect(eq(from_text(pout.str()), expected_payload), id + " reader-only payload reproduction");
            produced = header;
            Bytes pay = from_text(pout.str());
            produced.insert(produced.end(), pay.begin(), pay.end());
            check_file_matches_vector(produced, vec, id);
        }
        // Header fields and intermediate values.
        expect(produced.size() >= 32, id + " produced file size");
        expect(eq(View(produced).first(expected_header.size() - 32), hex(vec.at("header_prefix_hex").as_string())), id + " header_prefix_hex");
        expect(unhex(View(produced).subspan(expected_header.size() - 32, 32)) == vec.at("header_tag_hex").as_string(), id + " header_tag_hex");
        expect(sha256_hex(View(produced).first(expected_header.size())) == vec.at("header_sha256").as_string(), id + " header_sha256");
        expect(sha256_hex(View(produced).subspan(expected_header.size())) == vec.at("payload_sha256").as_string(), id + " payload_sha256");
        expect(unhex(View(header_key(file_key))) == vec.at("header_key_hex").as_string(), id + " header_key_hex");
        Bytes hh;
        Secret pkey(derive_payload_key(file_key, View(produced).first(expected_header.size()), &hh));
        expect(unhex(View(hh)) == vec.at("header_hash_hex").as_string(), id + " header_hash_hex");
        expect(unhex(View(pkey)) == vec.at("payload_key_hex").as_string(), id + " payload_key_hex");
        // Per-recipient HPKE intermediates (enc, AAD, info, key schedule, wrapped key).
        for (std::size_t i = 0; i < pks.size(); ++i) {
            const auto& r = vec.at("recipients").arr[i];
            const SuiteDesc& sd = *suite;
            const Bytes enc = hex(r.at("enc_hex").as_string());
            const Bytes aad = hex(r.at("hpke_aad_hex").as_string());
            expect(eq(hex(r.at("hpke_info_hex").as_string()), bytes(label_hpke_info)), id + " hpke_info_hex");
            expect(eq(wrap_aad(sd, count, static_cast<std::uint16_t>(i), ext), aad), id + " hpke_aad_hex");
            expect(enc.size() == sd.nenc, id + " enc_hex length");
            const View record = View(produced).subspan(31 + ext.size() + i * sd.recipient_len, sd.recipient_len);
            expect(eq(record.first(sd.nenc), enc), id + " enc_hex matches record");
            expect(eq(record.subspan(sd.nenc, 48), hex(r.at("wrapped_key_hex").as_string())), id + " wrapped_key_hex matches record");
            Bytes shared_bytes;
            if (suite_enum == NativeSuite::xwing_chacha20poly1305) {
                Secret shared = pq_decap(hex(r.at("identity_seed_hex").as_string()), enc);
                shared_bytes.assign(View(shared).begin(), View(shared).end());
            } else {
                Secret shared = mlkem768_p256_decap_native(hex(r.at("identity_seed_hex").as_string()), enc);
                shared_bytes.assign(View(shared).begin(), View(shared).end());
            }
            expect(unhex(View(shared_bytes)) == r.at("shared_secret_hex").as_string(), id + " shared_secret_hex");
            HpkeBaseSchedule sched = hpke_base_schedule(*sd.hpke, shared_bytes, bytes(label_hpke_info));
            expect(unhex(View(sched.key)) == r.at("hpke_key_hex").as_string(), id + " hpke_key_hex");
            expect(unhex(sched.base_nonce) == r.at("hpke_base_nonce_hex").as_string(), id + " hpke_base_nonce_hex");
            expect(unhex(View(sched.exporter_secret)) == r.at("hpke_exporter_secret_hex").as_string(), id + " hpke_exporter_secret_hex");
            auto opened = open(sched.key, sched.base_nonce, hex(r.at("wrapped_key_hex").as_string()), aad);
            expect(opened.has_value() && eq(View(*opened), file_key), id + " HPKE open of wrapped_key yields file_key");
            // Candidate open through the native per-record component.
            NativeIdentity nid;
            nid.suite = suite_enum;
            nid.seed = Secret(hex(r.at("identity_seed_hex").as_string()));
            auto candidate = open_record(sd, nid, aad, enc, hex(r.at("wrapped_key_hex").as_string()));
            expect(candidate.has_value() && eq(View(*candidate), file_key), id + " open_record yields file_key");
        }
        // Chunk nonces and ciphertext hashes.
        std::size_t off = 0;
        for (const auto& ch : vec.at("chunks").arr) {
            const std::size_t clen = static_cast<std::size_t>(ch.at("ciphertext_len").as_u64());
            expect(off + clen <= expected_payload.size(), id + " chunk slice within payload");
            expect(unhex(chunk_nonce(ch.at("index").as_u64(), ch.at("final").as_bool())) == ch.at("nonce_hex").as_string(), id + " chunk nonce_hex");
            expect(sha256_hex(View(expected_payload).subspan(off, clen)) == ch.at("ciphertext_sha256").as_string(), id + " chunk ciphertext_sha256");
            off += clen;
        }
        expect(off == expected_payload.size(), id + " chunk slices cover payload");
        // Decrypt with each individual identity and with all identities.
        for (std::size_t i = 0; i < identities.size(); ++i) {
            std::istringstream in(text_of(produced));
            std::ostringstream out;
            decrypt_native(in, out, std::span<const std::string>(&identities[i], 1));
            expect(eq(from_text(out.str()), plaintext), id + " decrypt with identity " + std::to_string(i));
        }
        {
            std::istringstream in(text_of(produced));
            std::ostringstream out;
            decrypt_native(in, out, identities);
            expect(eq(from_text(out.str()), plaintext), id + " decrypt with all identities");
        }
        // Unauthenticated header metadata.
        {
            std::istringstream in(text_of(produced));
            NativeHeaderInfo info = inspect_native(in);
            expect(info.suite == suite_enum && info.suite_id == suite->id, id + " inspect suite");
            expect(info.recipient_count == count && info.ext_len == ext.size(), id + " inspect count/ext");
            expect(info.header_len == vec.at("header_len").as_u64() && info.header_bytes == vec.at("header_total_bytes").as_u64(), id + " inspect header sizes");
            expect(info.has_noncritical_extensions == !ext.empty(), id + " inspect extension flag");
        }
    }
    expect(valid_count == 10 && reader_only_count == 2, "10 valid + 2 reader-only vectors");
}

// ===========================================================================
// Section 3: tamper cases (49).
// ===========================================================================
void test_tamper_cases(const Json& root) {
    section("tamper cases: whole-buffer classification, sequential reader, no unauthenticated output");
    std::map<std::string, const Json*> by_id;
    for (const auto& v : root.at("vectors").arr) by_id[v.at("id").as_string()] = &v;
    const auto& cases = root.at("tamper_cases");
    expect(cases.size() == 49, "49 tamper cases");
    std::size_t seq_truncate_chunk_boundary_checked = 0;
    for (const auto& c : cases.arr) {
        const std::string cid = c.at("id").as_string();
        const Json& base = *by_id.at(c.at("base").as_string());
        const std::string expected_name = c.at("expected_error").as_string();
        Bytes data = vector_file_bytes(base);
        apply_mutation(data, c.at("mutation"));
        const std::vector<std::string> ids = identity_strings_for(base);
        // (1) Whole-buffer/random-access classification: open authenticates the
        // header, layout, chunk cap and final chunk; verify_all covers the rest.
        const std::string whole_class = [&]() -> std::string {
            try {
                std::istringstream in(text_of(data));
                NativeRandomAccessReader reader(in, ids);
                try {
                    reader.verify_all();
                } catch (const NativeError& e) {
                    return std::string(native_error_class_name(e.error_class));
                }
                return "accepted";
            } catch (const NativeError& e) {
                return std::string(native_error_class_name(e.error_class));
            }
        }();
        expect(whole_class == expected_name, cid + ": whole-buffer class " + whole_class + " expected " + expected_name);
        // (2) Transactional decrypt on a seekable stream must match exactly and release no bytes.
        {
            std::istringstream in(text_of(data));
            std::ostringstream out;
            NativeErrorClass cls = expect_native_error([&] { decrypt_native(in, out, ids); }, cid + " seekable decrypt rejects");
            expect(std::string(native_error_class_name(cls)) == expected_name, cid + ": seekable decrypt class");
            expect(out.str().empty(), cid + ": no plaintext released on failure");
        }
        // (3) Sequential reader (§9.5, NR1-01) on a non-seekable stream.
        {
            std::string backing = text_of(data);
            NoSeekBuf buf(std::move(backing));
            std::istream in(&buf);
            std::ostringstream out;
            NativeErrorClass cls = expect_native_error([&] { decrypt_native(in, out, ids); }, cid + " sequential decrypt rejects");
            expect(out.str().empty(), cid + ": sequential reader releases no plaintext on failure");
            const std::string seq = std::string(native_error_class_name(cls));
            const std::string op = c.at("mutation").at("op").as_string();
            const bool length_changing = op == "truncate" || op == "append" || op == "append_zeros";
            if (length_changing && (expected_name == "invalid_payload_layout" || expected_name == "authentication_failed" ||
                                    expected_name == "trailing_data")) {
                // §13.2 (revision 2, NR1-01): a sequential reader may report
                // trailing_data, a step 16/17 failure, or invalid_payload_layout where
                // §9.5 finds a zero-byte remainder after complete chunks.
                expect(seq == "authentication_failed" || seq == "trailing_data" || seq == "invalid_payload_layout",
                       cid + ": sequential class " + seq + " is an allowed length-changing rejection class");
            } else {
                expect(seq == expected_name, cid + ": sequential class " + seq + " expected " + expected_name);
            }
            if (cid == "truncate-to-chunk0-boundary") {
                // NR1-01: chunk 0 authenticates as non-final, then a zero-byte remainder
                // after a complete chunk is invalid_payload_layout for a sequential reader.
                expect(seq == "invalid_payload_layout", "truncate-to-chunk0-boundary sequential class is invalid_payload_layout");
                ++seq_truncate_chunk_boundary_checked;
            }
        }
    }
    expect(seq_truncate_chunk_boundary_checked == 1, "NR1-01 sequential truncate-to-chunk0-boundary checked");
}

// ===========================================================================
// Section 4: malformed headers (12).
// ===========================================================================
void test_malformed_cases(const Json& root) {
    section("malformed header cases: validation order and exact classes");
    std::map<std::string, const Json*> by_id;
    for (const auto& v : root.at("vectors").arr) by_id[v.at("id").as_string()] = &v;
    const auto& cases = root.at("malformed_header_cases");
    expect(cases.size() == 12, "12 malformed-header cases");
    for (const auto& c : cases.arr) {
        const std::string cid = c.at("id").as_string();
        const std::string expected_name = c.at("expected_error").as_string();
        Bytes data;
        std::vector<std::string> ids;
        if (c.obj.count("file_hex") != 0 && c.at("file_hex").type != Json::Type::nullv) {
            data = hex(c.at("file_hex").as_string());
        } else {
            const std::string base_id = c.at("base").as_string();
            data = vector_file_bytes(*by_id.at(base_id));
            ids = identity_strings_for(*by_id.at(base_id));
            data.resize(static_cast<std::size_t>(c.at("truncate_to").as_u64()));
        }
        // inspect (header steps 1-12) and decrypt must both classify identically.
        {
            std::istringstream in(text_of(data));
            NativeErrorClass cls = expect_native_error([&] { (void)inspect_native(in); }, cid + " inspect rejects");
            expect(std::string(native_error_class_name(cls)) == expected_name, cid + ": inspect class");
        }
        {
            std::istringstream in(text_of(data));
            std::ostringstream out;
            NativeErrorClass cls = expect_native_error([&] { decrypt_native(in, out, ids); }, cid + " decrypt rejects");
            expect(std::string(native_error_class_name(cls)) == expected_name, cid + ": decrypt class");
            expect(out.str().empty(), cid + ": no output");
        }
    }
}

// ===========================================================================
// Section 5: negative open cases (6).
// ===========================================================================
void test_negative_open_cases(const Json& root) {
    section("negative open cases: authentication_failed and no output");
    std::map<std::string, const Json*> by_id;
    for (const auto& v : root.at("vectors").arr) by_id[v.at("id").as_string()] = &v;
    const auto& cases = root.at("negative_open_cases");
    expect(cases.size() == 6, "6 negative-open cases");
    for (const auto& c : cases.arr) {
        const std::string cid = c.at("id").as_string();
        const Json& base = *by_id.at(c.at("base").as_string());
        const Bytes data = vector_file_bytes(base);
        std::vector<std::string> ids;
        if (c.at("identity_seed_hex").type != Json::Type::nullv) {
            const Bytes seed = hex(c.at("identity_seed_hex").as_string());
            const NativeSuite id_suite = identity_suite_for(seed, hex(c.at("identity_public_key_hex").as_string()));
            expect(true, cid + " listed identity public key derived from seed");
            ids.push_back(encode_identity(id_suite, seed));
        }
        {
            std::istringstream in(text_of(data));
            std::ostringstream out;
            NativeErrorClass cls = expect_native_error([&] { decrypt_native(in, out, ids); }, cid + " decrypt rejects");
            expect(cls == NativeErrorClass::authentication_failed, cid + " decrypt class is authentication_failed");
            expect(out.str().empty(), cid + " no output");
        }
        {
            std::istringstream in(text_of(data));
            NativeErrorClass cls = expect_native_error([&] {
                NativeRandomAccessReader reader(in, ids);
            }, cid + " random-access open rejects");
            expect(cls == NativeErrorClass::authentication_failed, cid + " random-access class is authentication_failed");
        }
    }
}

// ===========================================================================
// Section 6: negative wrap-binding cases (12).
// ===========================================================================
void test_wrap_binding_cases(const Json& root) {
    section("negative wrap-binding cases: every changed wrap_context field fails HPKE open");
    std::map<std::string, const Json*> by_id;
    for (const auto& v : root.at("vectors").arr) by_id[v.at("id").as_string()] = &v;
    const auto& cases = root.at("negative_wrap_binding_cases");
    expect(cases.size() == 12, "12 wrap-binding cases");
    for (const auto& c : cases.arr) {
        const std::string cid = c.at("id").as_string();
        const Json& vec = *by_id.at(c.at("vector").as_string());
        const NativeSuite suite_enum = static_cast<NativeSuite>(vec.at("suite_id").as_u64());
        const SuiteDesc& suite = *suite_by_enum(suite_enum);
        const std::size_t idx = static_cast<std::size_t>(c.at("recipient_index").as_u64());
        const Json& r = vec.at("recipients").arr[idx];
        const std::uint16_t count = static_cast<std::uint16_t>(vec.at("recipient_count").as_u64());
        const Bytes ext = hex(vec.at("extension_block_hex").as_string());
        const Bytes enc = hex(r.at("enc_hex").as_string());
        const Bytes wrapped = hex(r.at("wrapped_key_hex").as_string());
        const Bytes file_key = hex(vec.at("file_key_hex").as_string());
        NativeIdentity nid;
        nid.suite = suite_enum;
        nid.seed = Secret(hex(r.at("identity_seed_hex").as_string()));
        const Bytes orig_aad = wrap_aad(suite, count, static_cast<std::uint16_t>(idx), ext);
        auto good = open_record(suite, nid, orig_aad, enc, wrapped);
        expect(good.has_value() && eq(View(*good), file_key), cid + " original AAD opens to file_key");
        const std::string field = c.at("field").as_string();
        const Bytes value = hex(c.at("value_hex").as_string());
        Bytes aad;
        if (field == "index") {
            expect(value.size() == 2, cid + " index value size");
            aad = wrap_aad(suite, count, static_cast<std::uint16_t>((value[0] << 8) | value[1]), ext);
        } else if (field == "recipient_count") {
            expect(value.size() == 2, cid + " recipient_count value size");
            aad = wrap_aad(suite, static_cast<std::uint16_t>((value[0] << 8) | value[1]), static_cast<std::uint16_t>(idx), ext);
        } else if (field == "suite_id") {
            expect(value.size() == 2, cid + " suite_id value size");
            Bytes ctx;
            ctx.insert(ctx.end(), magic.begin(), magic.end());
            ctx.insert(ctx.end(), value.begin(), value.end());
            for (std::uint16_t v : {count, static_cast<std::uint16_t>(idx), static_cast<std::uint16_t>(ext.size())}) {
                ctx.push_back(static_cast<Byte>(v >> 8));
                ctx.push_back(static_cast<Byte>(v & 0xff));
            }
            ctx.insert(ctx.end(), ext.begin(), ext.end());
            aad.insert(aad.end(), label_wrap_aad.begin(), label_wrap_aad.end());
            aad.push_back(0x00);
            aad.insert(aad.end(), ctx.begin(), ctx.end());
        } else if (field == "ext_block") {
            aad = wrap_aad(suite, count, static_cast<std::uint16_t>(idx), value);
        } else {
            throw std::runtime_error("unknown wrap-binding field " + field);
        }
        auto bad = open_record(suite, nid, aad, enc, wrapped);
        expect(!bad.has_value(), cid + " modified AAD must fail HPKE open (per-record non-match)");
    }
}

// ===========================================================================
// Section 7: random-access cases (5).
// ===========================================================================
void test_random_access_cases(const Json& root) {
    section("random-access cases: exact schema semantics and partial/whole accounting");
    std::map<std::string, const Json*> by_id;
    for (const auto& v : root.at("vectors").arr) by_id[v.at("id").as_string()] = &v;
    const auto& cases = root.at("random_access_cases");
    expect(cases.size() == 5, "5 random-access cases");
    for (const auto& c : cases.arr) {
        const std::string cid = c.at("vector").as_string();
        const Json& vec = *by_id.at(cid);
        const Bytes file = vector_file_bytes(vec);
        const std::vector<std::string> ids = identity_strings_for(vec);
        const std::uint64_t k = c.at("chunk_count").as_u64();
        const std::uint64_t p_last = c.at("final_chunk_plaintext_len").as_u64();
        const std::uint64_t header_total = vec.at("header_total_bytes").as_u64();
        expect(c.at("chunk_size").as_u64() == 65536, cid + " chunk_size");
        expect(k == vec.at("chunks").arr.size(), cid + " chunk_count matches vector chunks");
        expect(c.at("final_chunk_file_offset").as_u64() == header_total + (k - 1) * full_chunk_ciphertext_size,
               cid + " final_chunk_file_offset is absolute header_total_bytes + (k-1)*65552");
        expect(c.at("final_chunk_ciphertext_len").as_u64() == p_last + tag_size, cid + " final_chunk_ciphertext_len");
        // Confirm the absolute final chunk offset actually holds the final chunk ciphertext.
        const Bytes payload = hex(vec.at("payload_hex").as_string());
        const std::size_t foff = static_cast<std::size_t>(c.at("final_chunk_file_offset").as_u64());
        expect(eq(View(file).subspan(foff, p_last + tag_size),
                  View(payload).subspan((k - 1) * full_chunk_ciphertext_size, p_last + tag_size)),
               cid + " final_chunk_file_offset points at final chunk ciphertext");
        std::istringstream in(text_of(file));
        NativeRandomAccessReader reader(in, ids);
        RandomAccessInfo st = reader.status();
        expect(reader.size() == c.at("plaintext_size").as_u64(), cid + " size");
        expect(reader.chunk_count() == k, cid + " chunk_count");
        expect(st.final_chunk_authenticated, cid + " final chunk authenticated at open");
        const auto& open_chunks = c.at("open_authenticated_chunks").arr;
        expect(open_chunks.size() == 1 && open_chunks[0].as_u64() == k - 1, cid + " open_authenticated_chunks == [k-1]");
        expect(st.authenticated_chunks == 1, cid + " authenticated_chunks == 1 after open");
        expect(st.whole_file_verified == c.at("open_whole_file_verified").as_bool(), cid + " open_whole_file_verified");
        std::set<std::uint64_t> auth{k - 1};
        if (c.obj.count("reads") != 0) for (const auto& rd : c.at("reads").arr) {
            const std::uint64_t offset = rd.at("offset").as_u64();
            const std::uint64_t length = rd.at("length").as_u64();
            // Compute the non-final chunks overlapped by [offset, offset+length).
            std::set<std::uint64_t> overlapped;
            if (length > 0) {
                for (std::uint64_t pos = offset; pos < offset + length;) {
                    const std::uint64_t ci = pos / chunk_size;
                    if (ci != k - 1) overlapped.insert(ci);
                    const std::uint64_t next = (ci + 1) * chunk_size;
                    pos = std::min<std::uint64_t>(next, offset + length);
                }
            }
            std::set<std::uint64_t> expect_overlap;
            for (const auto& o : rd.at("overlapped_nonfinal_chunks").arr) expect_overlap.insert(o.as_u64());
            expect(overlapped == expect_overlap, cid + " overlapped_nonfinal_chunks definition");
            std::string got = reader.read(offset, length);
            if (rd.obj.count("expected_sha256") != 0 && rd.at("expected_sha256").type != Json::Type::nullv) {
                expect(sha256_hex(bytes(got)) == rd.at("expected_sha256").as_string(), cid + " read sha256");
            } else {
                expect(got == text_of(hex(rd.at("expected_hex").as_string())), cid + " read bytes");
            }
            // copy_range must produce the identical slice.
            std::ostringstream copied;
            reader.copy_range(offset, length, copied);
            expect(copied.str() == got, cid + " copy_range equals read");
            for (auto ci : overlapped) auth.insert(ci);
            std::set<std::uint64_t> expect_auth;
            for (const auto& a : rd.at("authenticated_chunks_after").arr) expect_auth.insert(a.as_u64());
            expect(auth == expect_auth, cid + " authenticated_chunks_after");
            st = reader.status();
            expect(st.authenticated_chunks == auth.size(), cid + " status authenticated_chunks");
            expect(st.whole_file_verified == rd.at("whole_file_verified_after").as_bool(), cid + " whole_file_verified_after");
            expect(st.final_chunk_authenticated, cid + " final chunk remains authenticated");
        }
        if (c.obj.count("out_of_range") != 0 && c.at("out_of_range").type != Json::Type::nullv) {
            for (const auto& pair : c.at("out_of_range").arr) {
                const std::uint64_t off = pair[0].as_u64(), len = pair[1].as_u64();
                NativeErrorClass cls = expect_native_error([&] { (void)reader.read(off, len); }, cid + " out-of-range read");
                expect(cls == NativeErrorClass::invalid_range, cid + " out-of-range read class invalid_range");
                cls = expect_native_error([&] {
                    std::ostringstream sink;
                    reader.copy_range(off, len, sink);
                }, cid + " out-of-range copy_range");
                expect(cls == NativeErrorClass::invalid_range, cid + " out-of-range copy_range class invalid_range");
            }
        }
        // Bounds: offset == size with length 0 is an empty read; offset = size, length 1 is invalid.
        expect(reader.read(reader.size(), 0).empty(), cid + " read at size with zero length is empty");
        {
            // Oversized lengths and offsets (including SIZE_MAX-class values) must
            // fail with invalid_range before any size_t narrowing/allocation.
            const std::uint64_t huge[] = {std::numeric_limits<std::uint64_t>::max(),
                                          static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()),
                                          (std::uint64_t{1} << 32) + 1};
            for (const std::uint64_t len : huge) {
                const NativeErrorClass cls =
                    expect_native_error([&] { (void)reader.read(0, len); }, cid + " oversized random-access length");
                expect(cls == NativeErrorClass::invalid_range, cid + " oversized length class invalid_range");
            }
        }
        // verify_all authenticates everything and makes whole_file_verified true.
        reader.verify_all();
        st = reader.status();
        expect(st.whole_file_verified && st.authenticated_chunks == k, cid + " verify_all authenticates all chunks");
        // A zero-length read touches no chunk.
        std::istringstream in2(text_of(file));
        NativeRandomAccessReader r2(in2, ids);
        (void)r2.read(0, 0);
        expect(r2.status().authenticated_chunks == 1, cid + " zero-length read touches no chunk");
    }
}

// ===========================================================================
// Section 8: policy cases (8).
// ===========================================================================
void test_policy_cases(const Json& root) {
    section("policy cases: chunk cap before AEAD, unwrap cap, suite precedence");
    std::map<std::string, const Json*> by_id;
    for (const auto& v : root.at("vectors").arr) by_id[v.at("id").as_string()] = &v;
    const auto& cases = root.at("policy_cases");
    expect(cases.size() == 8, "8 policy cases");
    for (const auto& c : cases.arr) {
        const std::string cid = c.at("id").as_string();
        const Json& vec = *by_id.at(c.at("vector").as_string());
        Bytes data = vector_file_bytes(vec);
        if (c.at("mutation").type != Json::Type::nullv) apply_mutation(data, c.at("mutation"));
        NativePolicy np; // profile defaults
        const Json& pj = c.at("policy");
        if (pj.obj.count("max_header_bytes")) np.max_header_bytes = static_cast<std::size_t>(pj.at("max_header_bytes").as_u64());
        if (pj.obj.count("max_recipients")) np.max_recipients = static_cast<std::size_t>(pj.at("max_recipients").as_u64());
        if (pj.obj.count("max_ext_bytes")) np.max_ext_bytes = static_cast<std::size_t>(pj.at("max_ext_bytes").as_u64());
        if (pj.obj.count("max_chunks")) np.max_chunks = pj.at("max_chunks").as_u64();
        if (pj.obj.count("max_unwrap_attempts")) np.max_unwrap_attempts = static_cast<std::size_t>(pj.at("max_unwrap_attempts").as_u64());
        if (pj.obj.count("allowed_suites")) np.allowed_suites = suites_from_json(pj.at("allowed_suites"));
        bool implemented_override = pj.obj.count("implemented_suites") != 0;
        if (implemented_override) test_set_implemented_suites(suites_from_json(pj.at("implemented_suites")));
        struct Reset {
            bool active;
            ~Reset() {
                if (active) test_clear_implemented_suites();
            }
        } reset{implemented_override};
        const Bytes seed = hex(c.at("identity_seed_hex").as_string());
        const NativeSuite id_suite = identity_suite_for(seed, hex(c.at("identity_public_key_hex").as_string()));
        expect(true, cid + " identity public key derived from seed");
        const std::vector<std::string> ids{encode_identity(id_suite, seed)};
        const std::string expected = c.at("expected").as_string();
        if (expected == "valid") {
            std::istringstream in(text_of(data));
            std::ostringstream out;
            decrypt_native(in, out, ids, np);
            expect(sha256_hex(bytes(out.str())) == c.at("expected_plaintext_sha256").as_string(), cid + " valid plaintext sha256");
            NativeErrorClass err = NativeErrorClass::invalid_magic;
            auto fk = unwrap_file_key_for_test(data, ids, np, &err);
            expect(fk.has_value() && unhex(View(*fk)) == c.at("expected_file_key_hex").as_string(), cid + " valid file_key");
        } else {
            std::istringstream in(text_of(data));
            std::ostringstream out;
            NativeErrorClass cls = expect_native_error([&] { decrypt_native(in, out, ids, np); }, cid + " decrypt rejects");
            expect(std::string(native_error_class_name(cls)) == expected, cid + " class " + std::string(native_error_class_name(cls)) + " expected " + expected);
            expect(out.str().empty(), cid + " no output");
            // Random-access open/verify must classify identically (whole-buffer order).
            const std::string ra_class = [&]() -> std::string {
                try {
                    std::istringstream rain(text_of(data));
                    NativeRandomAccessReader reader(rain, ids, np);
                    try {
                        reader.verify_all();
                    } catch (const NativeError& e) {
                        return std::string(native_error_class_name(e.error_class));
                    }
                    return "accepted";
                } catch (const NativeError& e) {
                    return std::string(native_error_class_name(e.error_class));
                }
            }();
            expect(ra_class == expected, cid + " random-access class " + ra_class + " expected " + expected);
        }
    }
}

// ===========================================================================
// Section 9: low-order X-Wing cases (2).
// ===========================================================================
void test_low_order_cases(const Json& root) {
    section("low-order X-Wing cases: per-record non-match, skip and continue");
    const auto& cases = root.at("low_order_xwing_cases");
    expect(cases.size() == 2, "2 low-order X-Wing cases");
    for (const auto& c : cases.arr) {
        const std::string cid = c.at("id").as_string();
        expect(c.at("suite_id").as_u64() == 1, cid + " suite 1");
        const Bytes file = hex(c.at("file_hex").as_string());
        expect(file.size() == c.at("file_size").as_u64(), cid + " file_size");
        expect(sha256_hex(View(file)) == c.at("file_sha256").as_string(), cid + " file_sha256");
        const Bytes ct_x = hex(c.at("ct_x_hex").as_string());
        expect(ct_x == Bytes(32, 0), cid + " ct_x_hex is all zero");
        // Record 0's ct_X starts at offset 31 + 1088 within the header.
        expect(eq(View(file).subspan(31 + 1088, 32), ct_x), cid + " record 0 ct_X is the low-order point");
        std::vector<std::string> ids;
        for (const auto& idj : c.at("identities").arr) {
            const Bytes seed = hex(idj.at("identity_seed_hex").as_string());
            expect(eq(public_key_from_seed(*suite_by_id(1), seed), hex(idj.at("identity_public_key_hex").as_string())),
                   cid + " identity public key derived from seed");
            ids.push_back(encode_identity(NativeSuite::xwing_chacha20poly1305, seed));
        }
        if (c.at("expected_success").as_bool()) {
            const Bytes expected_pt = hex(c.at("plaintext_hex").as_string());
            std::istringstream in(text_of(file));
            std::ostringstream out;
            decrypt_native(in, out, ids);
            expect(eq(from_text(out.str()), expected_pt), cid + " decrypts via valid record 1 (record 0 skipped)");
            expect(sha256_hex(bytes(out.str())) == c.at("expected_plaintext_sha256").as_string(), cid + " plaintext sha256");
            NativeErrorClass err = NativeErrorClass::invalid_magic;
            auto fk = unwrap_file_key_for_test(file, ids, NativePolicy{}, &err);
            expect(fk.has_value() && unhex(View(*fk)) == c.at("file_key_hex").as_string(), cid + " file_key");
            std::istringstream rain(text_of(file));
            NativeRandomAccessReader reader(rain, ids);
            expect(reader.status().whole_file_verified, cid + " random-access open authenticates single chunk");
            expect(reader.read(0, static_cast<std::uint64_t>(expected_pt.size())) == text_of(expected_pt), cid + " random-access read");
        } else {
            std::istringstream in(text_of(file));
            std::ostringstream out;
            NativeErrorClass cls = expect_native_error([&] { decrypt_native(in, out, ids); }, cid + " decrypt rejects");
            expect(cls == NativeErrorClass::authentication_failed, cid + " class authentication_failed");
            expect(out.str().empty(), cid + " no output");
            std::istringstream rain(text_of(file));
            cls = expect_native_error([&] {
                NativeRandomAccessReader reader(rain, ids);
            }, cid + " random-access open rejects");
            expect(cls == NativeErrorClass::authentication_failed, cid + " random-access class authentication_failed");
        }
    }
}

// ===========================================================================
// Section 10: generated boundary selftests required by §13.4.
// ===========================================================================
void test_boundaries() {
    section("§13.4(a): layout canonicality for the 15 non-canonical p_last lengths, short payloads, empty trailing chunks");
    {
        const Limits lim = resolve(NativePolicy{});
        for (std::uint64_t p_last = 65537; p_last <= 65551; ++p_last) {
            // k = 1 representation: C = 16 + p_last.
            const std::uint64_t c1 = tag_size + p_last;
            expect(expect_native_error([&] { (void)layout_u64(c1); }, "p_last k=1") == NativeErrorClass::invalid_payload_layout,
                   "p_last=" + std::to_string(p_last) + " k=1 invalid_payload_layout");
            // k = 2 representation: C = 65552 + p_last + 16.
            const std::uint64_t c2 = full_chunk_ciphertext_size + p_last + tag_size;
            expect(expect_native_error([&] { (void)payload_layout_u64(c2, lim); }, "p_last k=2") == NativeErrorClass::invalid_payload_layout,
                   "p_last=" + std::to_string(p_last) + " k=2 invalid_payload_layout");
        }
        for (std::uint64_t c = 0; c < tag_size; ++c) {
            expect(expect_native_error([&] { (void)layout_u64(c); }, "short payload") == NativeErrorClass::invalid_payload_layout,
                   "C=" + std::to_string(c) + " invalid_payload_layout");
        }
        for (std::uint64_t m = 1; m <= 6; ++m) {
            const std::uint64_t c = m * full_chunk_ciphertext_size + tag_size; // k=m+1, p_last=0
            expect(expect_native_error([&] { (void)layout_u64(c); }, "empty trailing chunk") == NativeErrorClass::invalid_payload_layout,
                   "empty trailing chunk m=" + std::to_string(m) + " invalid_payload_layout");
        }
        // Canonical boundaries from the §7.3.3 table.
        struct Row {
            std::uint64_t C, k, p_last;
        };
        const Row rows[] = {{16, 1, 0}, {17, 1, 1}, {65551, 1, 65535}, {65552, 1, 65536}, {65569, 2, 1},
                            {131104, 2, 65536}, {131121, 3, 1}, {2 * 65552, 2, 65536}};
        for (const auto& r : rows) {
            const Layout l = layout_u64(r.C);
            expect(l.k == r.k && l.p_last == r.p_last, "canonical boundary C=" + std::to_string(r.C));
        }
        // Round trip every plaintext size in [0, 300000] and larger sizes.
        for (std::uint64_t n = 0; n <= 300000; ++n) {
            const std::uint64_t k = n == 0 ? 1 : (n + chunk_size - 1) / chunk_size;
            const std::uint64_t p_last = n == 0 ? 0 : n - (k - 1) * chunk_size;
            const std::uint64_t C = k == 1 && p_last == 0 ? tag_size : (k - 1) * full_chunk_ciphertext_size + p_last + tag_size;
            const Layout l = layout_u64(C);
            if (l.k != k || l.p_last != p_last) throw std::runtime_error("layout round trip failed at n=" + std::to_string(n));
        }
        ++g_checks;
        ++g_section_checks;
        const std::uint64_t big[] = {std::uint64_t{1} << 20, std::uint64_t{1} << 30, (std::uint64_t{1} << 48) - 1};
        for (std::uint64_t n : big) {
            const std::uint64_t k = (n + chunk_size - 1) / chunk_size;
            const std::uint64_t p_last = n - (k - 1) * chunk_size;
            const std::uint64_t C = (k - 1) * full_chunk_ciphertext_size + p_last + tag_size;
            const Layout l = layout_u64(C);
            expect(l.k == k && l.p_last == p_last, "layout round trip at large size " + std::to_string(n));
        }
    }

    section("§13.4(b): 2^88-1 / 2^88 chunk-counter boundary and policy max_chunks at k-1 / k");
    {
        // k = 2^88 - 1, p_last = 1.
        const u128 k_max = max_chunks_hard;
        const u128 c_max = (k_max - 1) * full_chunk_ciphertext_size + 1 + tag_size;
        const Layout128 lmax = layout_u128(c_max);
        expect(lmax.k == k_max && lmax.p_last == 1, "layout derives k=2^88-1");
        // Policy max_chunks may be as large as the counter bound 2^88-1; the
        // full-width helper evaluates that boundary exactly. Effective cap is
        // min(2^88-1, policy cap) = 2^88-1: accepted.
        const Layout128 accepted = payload_layout_u128(c_max, max_chunks_hard);
        expect(accepted.k == k_max && accepted.p_last == 1, "k=2^88-1 accepted by the layout/cap helper");
        // Policy caps above the counter bound are clamped: k=2^88 is rejected
        // with limit_exceeded even when the policy asks for more.
        const u128 c_over = (k_max) * full_chunk_ciphertext_size + 1 + tag_size;
        const Layout128 lover = layout_u128(c_over);
        expect(lover.k == k_max + 1 && lover.p_last == 1, "layout derives k=2^88");
        expect(expect_native_error([&] { (void)payload_layout_u128(c_over, max_chunks_hard); }, "k=2^88 cap") ==
                   NativeErrorClass::limit_exceeded,
               "k=2^88 rejected with limit_exceeded by the cap helper");
        expect(expect_native_error([&] { (void)payload_layout_u128(c_over, max_chunks_hard + 1000); }, "k=2^88 cap clamp") ==
                   NativeErrorClass::limit_exceeded,
               "policy caps above 2^88-1 are clamped to the counter bound");
        // The 64-bit policy surface cannot express 2^88-1; its maximum caps at 2^64-1.
        NativePolicy np;
        np.max_chunks = std::numeric_limits<std::uint64_t>::max();
        expect(expect_native_error([&] { (void)payload_layout_u128(c_max, resolve(np)); }, "u64 policy cap") ==
                   NativeErrorClass::limit_exceeded,
               "u64 policy max_chunks is below 2^88-1 (capped at 2^64-1)");
        // Policy max_chunks at k-1 / k for arbitrary k.
        for (std::uint64_t k : {std::uint64_t{2}, std::uint64_t{3}, std::uint64_t{1024}, std::uint64_t{1} << 40}) {
            const u128 C = static_cast<u128>(k - 1) * full_chunk_ciphertext_size + 1 + tag_size;
            NativePolicy p_low;
            p_low.max_chunks = k - 1;
            NativePolicy p_ok;
            p_ok.max_chunks = k;
            expect(expect_native_error([&] { (void)payload_layout_u128(C, resolve(p_low)); }, "cap k-1") == NativeErrorClass::limit_exceeded,
                   "max_chunks=k-1 rejects k=" + std::to_string(k));
            const Layout128 l = payload_layout_u128(C, resolve(p_ok));
            expect(l.k == k && l.p_last == 1, "max_chunks=k accepts k=" + std::to_string(k));
        }
        // Layout validity is checked before the chunk-count cap (NR-01): p_last=65537 with max_chunks=1.
        NativePolicy tiny;
        tiny.max_chunks = 1;
        const std::uint64_t bad_layout = full_chunk_ciphertext_size + 65537 + tag_size;
        expect(expect_native_error([&] { (void)payload_layout_u64(bad_layout, resolve(tiny)); }, "layout before cap") ==
                   NativeErrorClass::invalid_payload_layout,
               "invalid layout wins over chunk-count cap");
        // Chunk nonce layout: 11-byte big-endian counter || final flag.
        expect(unhex(chunk_nonce(0, true)) == "000000000000000000000001", "nonce(0, final)");
        expect(unhex(chunk_nonce(1, false)) == "000000000000000000000100", "nonce(1, non-final)");
        expect(unhex(chunk_nonce(0x0102030405ULL, true)) == "000000000000010203040501", "nonce(40-bit counter, final)");
    }

    section("§13.4(c): recipient_count = 512 acceptance boundary (suite 2) and 513 rejection");
    {
        // Deterministic test seeds and deterministic encapsulation stream.
        std::vector<NativeIdentity> ids;
        std::vector<std::string> recipients;
        Bytes rng_stream = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        const SuiteDesc& s2 = *suite_by_id(0x0002);
        const std::size_t n = 512;
        for (std::size_t i = 0; i < n; ++i) {
            NativeIdentity id;
            id.suite = NativeSuite::mlkem768_p256_chacha20poly1305;
            id.seed = Secret(sha256(bytes("native-512-seed-" + std::to_string(i))));
            id.public_key = public_key_from_seed(s2, id.seed);
            recipients.push_back(encode_recipient(id.suite, id.public_key));
            for (int j = 0; j < 5; ++j) {
                Bytes block = sha256(bytes("native-512-rnd-" + std::to_string(i) + "-" + std::to_string(j)));
                rng_stream.insert(rng_stream.end(), block.begin(), block.end());
            }
            ids.push_back(std::move(id));
        }
        expect(rng_stream.size() == 32 + n * 160, "512-recipient RNG stream size");
        NativePolicy big = NativePolicy{};
        big.max_recipients = 512;
        const Bytes pt = pattern_plaintext(1);
        const std::string file = encrypt_deterministic(pt, recipients, rng_stream, big);
        const std::uint64_t header_len = 38 + 512ull * s2.recipient_len;
        const std::uint64_t total_header = 25 + header_len;
        expect(header_len == 614950, "512-recipient suite-2 header_len equation");
        expect(total_header == 614975 && total_header <= max_header_bytes_hard, "512-recipient header within 1 MiB");
        expect(file.size() == total_header + 17, "512-recipient file size");
        // Default policy rejects 512 recipients with limit_exceeded (step 7: > 256).
        {
            std::istringstream in(file);
            std::ostringstream out;
            expect(expect_native_error([&] { decrypt_native(in, out, std::span<const std::string>(&recipients[0], 1)); }, "512 vs default policy") ==
                       NativeErrorClass::limit_exceeded,
                   "recipient_count 512 rejected under default max_recipients=256");
        }
        const std::string id_text = encode_identity(NativeSuite::mlkem768_p256_chacha20poly1305, ids[511].seed);
        {
            std::istringstream in(file);
            std::ostringstream out;
            decrypt_native(in, out, std::span<const std::string>(&id_text, 1), big);
            expect(eq(from_text(out.str()), pt), "512-recipient file decrypts via recipient 511 at the hard bound");
        }
        {
            std::istringstream in(file);
            NativeHeaderInfo info = inspect_native(in, big);
            expect(info.recipient_count == 512 && info.header_len == header_len && info.header_bytes == total_header, "512-recipient parse fields");
        }
        // 513 recipients are rejected before any cryptography.
        std::vector<std::string> too_many = recipients;
        NativeIdentity extra;
        extra.suite = NativeSuite::mlkem768_p256_chacha20poly1305;
        extra.seed = Secret(sha256(bytes("native-513-extra")));
        extra.public_key = public_key_from_seed(s2, extra.seed);
        too_many.push_back(encode_recipient(extra.suite, extra.public_key));
        {
            std::istringstream in(text_of(pt));
            std::ostringstream out;
            NativeErrorClass cls = expect_native_error([&] { encrypt_native(in, out, too_many, big); }, "513 encryption");
            expect(cls == NativeErrorClass::limit_exceeded, "513 recipients rejected with limit_exceeded");
            expect(out.str().empty(), "513 recipients produce no output");
        }
        // Random-access reader works at the hard recipient bound too.
        {
            std::istringstream in(file);
            NativeRandomAccessReader reader(in, std::span<const std::string>(&id_text, 1), big);
            expect(reader.size() == 1 && reader.status().whole_file_verified, "512-recipient random-access reader open");
            expect(reader.read(0, 1) == text_of(pt), "512-recipient random-access read");
        }
    }

    section("§13.4(d): ext_len = 4096 acceptance boundary and 4097 rejection");
    {
        const Limits lim = resolve(NativePolicy{});
        // Synthetic header with ext_len = 4096 (TLV tag 0x0001 len 4092) parses structurally.
        Bytes ext;
        ext.push_back(0x00);
        ext.push_back(0x01);
        ext.push_back(0x0f);
        ext.push_back(0xfc);
        ext.insert(ext.end(), 4092, 0);
        expect(ext.size() == 4096, "ext block size 4096");
        const std::uint64_t header_len = 38 + 4096 + 1 * 1168;
        Bytes header;
        header.insert(header.end(), magic.begin(), magic.end());
        auto put32 = [&](std::uint32_t v) {
            header.push_back(static_cast<Byte>(v >> 24));
            header.push_back(static_cast<Byte>((v >> 16) & 0xff));
            header.push_back(static_cast<Byte>((v >> 8) & 0xff));
            header.push_back(static_cast<Byte>(v & 0xff));
        };
        auto put16 = [&](std::uint16_t v) {
            header.push_back(static_cast<Byte>(v >> 8));
            header.push_back(static_cast<Byte>(v & 0xff));
        };
        put32(static_cast<std::uint32_t>(header_len));
        put16(0x0001);
        put16(1);
        put16(4096);
        header.insert(header.end(), ext.begin(), ext.end());
        header.insert(header.end(), 1168, 0);
        header.insert(header.end(), 32, 0);
        expect(header.size() == 25 + header_len, "synthetic ext-4096 header size");
        {
            std::istringstream in(text_of(header));
            NativeHeaderInfo info = inspect_native(in);
            expect(info.ext_len == 4096 && info.header_len == header_len, "ext_len 4096 accepted by the parser");
        }
        {
            std::istringstream in(text_of(header));
            std::ostringstream out;
            expect(expect_native_error([&] { decrypt_native(in, out, {}); }, "ext-4096 auth") == NativeErrorClass::authentication_failed,
                   "ext_len 4096 reaches authentication (fails authentication_failed with zero records matching)");
        }
        // ext_len = 4097 -> limit_exceeded at step 8 (before the length equation).
        Bytes bad = header;
        bad[29] = 0x10;
        bad[30] = 0x01;
        expect(expect_native_error([&] {
            std::istringstream in(text_of(bad));
            (void)inspect_native(in);
        }, "ext_len 4097") == NativeErrorClass::limit_exceeded,
               "ext_len 4097 rejected with limit_exceeded");
        // Policy max_ext_bytes lowers the reader acceptance limit.
        NativePolicy p;
        p.max_ext_bytes = 4095;
        expect(expect_native_error([&] {
            std::istringstream in(text_of(header));
            (void)inspect_native(in, p);
        }, "ext_len 4096 vs policy 4095") == NativeErrorClass::limit_exceeded,
               "ext_len 4096 rejected when policy max_ext_bytes=4095");
        // Policy max_ext_bytes = 0 governs reader acceptance only.
        NativePolicy p0;
        p0.max_ext_bytes = 0;
        Bytes small = header;
        // Build a structurally valid 4-byte-extension header.
        Bytes small_header;
        small_header.insert(small_header.end(), magic.begin(), magic.end());
        const std::uint32_t small_len = 38 + 4 + 1168;
        small_header.push_back(static_cast<Byte>(small_len >> 24));
        small_header.push_back(static_cast<Byte>((small_len >> 16) & 0xff));
        small_header.push_back(static_cast<Byte>((small_len >> 8) & 0xff));
        small_header.push_back(static_cast<Byte>(small_len & 0xff));
        small_header.push_back(0);
        small_header.push_back(1);
        small_header.push_back(0);
        small_header.push_back(1);
        small_header.push_back(0);
        small_header.push_back(4);
        small_header.insert(small_header.end(), {0x00, 0x01, 0x00, 0x00});
        small_header.insert(small_header.end(), 1168, 0);
        small_header.insert(small_header.end(), 32, 0);
        expect(expect_native_error([&] {
            std::istringstream in(text_of(small_header));
            (void)inspect_native(in, p0);
        }, "ext_len 4 vs policy 0") == NativeErrorClass::limit_exceeded,
               "ext_len 4 rejected when policy max_ext_bytes=0");
        // Unknown critical extension (any non-empty critical tag) is rejected before unwrap.
        Bytes crit = small_header;
        crit[31] = 0x80;
        expect(expect_native_error([&] {
            std::istringstream in(text_of(crit));
            (void)inspect_native(in);
        }, "critical extension") == NativeErrorClass::unsupported_critical_extension,
               "unknown critical extension rejected");
        // Optional strictness: reject unknown non-critical extensions with policy_rejected.
        NativePolicy strict;
        strict.reject_unknown_noncritical_extensions = true;
        expect(expect_native_error([&] {
            std::istringstream in(text_of(small_header));
            (void)inspect_native(in, strict);
        }, "noncritical strict") == NativeErrorClass::policy_rejected,
               "reject_unknown_noncritical_extensions rejects non-critical extension as policy_rejected");
        (void)lim;
    }

    section("§13.4(e): max_unwrap_attempts boundary and NR1-02 non-matching-KEM-type exclusion");
    {
        // Generated two-recipient suite-1 file (and a suite-2 file for cross-suite identities).
        const SuiteDesc& s1 = *suite_by_id(0x0001);
        NativeIdentity id0, id1, id_wrong, id_s2;
        id0.suite = NativeSuite::xwing_chacha20poly1305;
        id0.seed = Secret(sha256(bytes("unwrap-boundary-seed-0")));
        id0.public_key = public_key_from_seed(s1, id0.seed);
        id1.suite = NativeSuite::xwing_chacha20poly1305;
        id1.seed = Secret(sha256(bytes("unwrap-boundary-seed-1")));
        id1.public_key = public_key_from_seed(s1, id1.seed);
        id_wrong.suite = NativeSuite::xwing_chacha20poly1305;
        id_wrong.seed = Secret(sha256(bytes("unwrap-boundary-seed-wrong")));
        id_wrong.public_key = public_key_from_seed(s1, id_wrong.seed);
        id_s2.suite = NativeSuite::mlkem768_p256_chacha20poly1305;
        id_s2.seed = Secret(sha256(bytes("unwrap-boundary-seed-s2")));
        id_s2.public_key = public_key_from_seed(*suite_by_id(0x0002), id_s2.seed);

        Bytes rng = sha256(bytes("unwrap-boundary-fk"));
        for (int i = 0; i < 2; ++i) {
            Bytes r = sha256(bytes("unwrap-boundary-rnd-" + std::to_string(i)));
            Bytes r2 = sha256(bytes("unwrap-boundary-rnd2-" + std::to_string(i)));
            rng.insert(rng.end(), r.begin(), r.end());
            rng.insert(rng.end(), r2.begin(), r2.end());
        }
        const std::vector<std::string> recips{encode_recipient(id0.suite, id0.public_key), encode_recipient(id1.suite, id1.public_key)};
        const Bytes pt = pattern_plaintext(100);
        const std::string file = encrypt_deterministic(pt, recips, rng);
        const std::string s0 = encode_identity(id0.suite, id0.seed), s1t = encode_identity(id1.suite, id1.seed);
        const std::string sw = encode_identity(id_wrong.suite, id_wrong.seed), ss2 = encode_identity(id_s2.suite, id_s2.seed);
        auto run_with = [&](const std::vector<std::string>& ids, std::size_t cap, NativePolicy* custom = nullptr) -> std::string {
            NativePolicy p = custom ? *custom : NativePolicy{};
            p.max_unwrap_attempts = cap;
            std::istringstream in(file);
            std::ostringstream out;
            try {
                decrypt_native(in, out, ids, p);
                return eq(from_text(out.str()), pt) ? "valid" : "wrong_plaintext";
            } catch (const NativeError& e) {
                return std::string(native_error_class_name(e.error_class));
            }
        };
        // Identity of recipient 1: cap 2 accepted (record 0 fails, record 1 matches).
        expect(run_with({s1t}, 2) == "valid", "cap 2 with identity of recipient 1 accepted");
        // Cap 1 reached with candidate (identity x record 1) remaining -> limit_exceeded.
        expect(run_with({s1t}, 1) == "limit_exceeded", "cap 1 before the matching record -> limit_exceeded");
        expect(run_with({s1t}, 0) == "limit_exceeded", "cap 0 with candidates remaining -> limit_exceeded");
        // Identity of recipient 0: cap 1 exactly reaches the match and is accepted.
        expect(run_with({s0}, 1) == "valid", "cap 1 with identity of recipient 0 accepted (cap exactly reached at a match)");
        // Wrong identity then correct identity: 2 + 2 = 4 attempts.
        expect(run_with({sw, s1t}, 4) == "valid", "cap 4 for two identities accepted");
        expect(run_with({sw, s1t}, 3) == "limit_exceeded", "cap 3 with a remaining candidate -> limit_exceeded");
        // NR1-02: a suite-2 identity has a non-matching KEM type and is excluded
        // from candidate pairs (not counted, no decapsulation attempted).
        expect(run_with({ss2, s1t}, 2) == "valid", "non-matching-KEM-type identity excluded from attempt counting (cap 2)");
        expect(run_with({ss2, sw, s1t}, 4) == "valid", "mixed suite-type identity list counted only for matching identities");
        // Default policy limits: hybrid_only caps attempts at 1024 and recipients at 64.
        const NativePolicy ho = make_native_policy(Profile::hybrid_only);
        expect(ho.max_unwrap_attempts == 1024 && ho.max_recipients == 64 && ho.max_header_bytes == 256 * 1024, "hybrid_only native limits");
        expect(ho.allowed_suites.size() == 2, "hybrid_only keeps both hybrid suites allowed");
        const NativePolicy ldo = make_native_policy(Profile::legacy_decrypt_only);
        expect(!ldo.allow_encryption, "legacy_decrypt_only disables native encryption");
        const Limits r = resolve(NativePolicy{});
        expect(r.max_header_bytes == 1048576 && r.max_recipients == 256 && r.max_ext_bytes == 4096 &&
                   r.max_unwrap_attempts == 4096 && r.max_chunks == (std::uint64_t{1} << 32),
               "compatibility native defaults");
        // Clamping to hard bounds.
        NativePolicy over;
        over.max_header_bytes = 1 << 30;
        over.max_recipients = 10000;
        over.max_ext_bytes = 1 << 20;
        const Limits clamped = resolve(over);
        expect(clamped.max_header_bytes == 1048576 && clamped.max_recipients == 512 && clamped.max_ext_bytes == 4096,
               "policy limits clamped to hard protocol bounds");
        // Out-of-registry suite values in allowed_suites are dropped.
        NativePolicy odd;
        odd.allowed_suites = {static_cast<NativeSuite>(0x0000), static_cast<NativeSuite>(0x0003), NativeSuite::xwing_chacha20poly1305};
        expect(resolve(odd).allowed_suites.size() == 1, "unregistered allowed_suites entries are ignored");
        (void)run_with;
    }

    section("§5.3 P-256 RandomScalar four-candidate boundary and seed expansion");
    {
        const Bytes p256_order = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        Bytes seed(128, 0);
        // The provider helper throws plain Error; all-zero candidates fail closed.
        bool threw = false;
        try {
            (void)p256_random_scalar_from_seed(seed);
        } catch (const NativeError&) {
            throw std::runtime_error("p256_random_scalar_from_seed must throw plain Error");
        } catch (const Error&) {
            threw = true;
        }
        expect(threw, "all-zero 128-byte P-256 scalar seed throws");
        // Candidate 4 (the last 32-byte chunk) is the only valid one.
        seed.assign(128, 0);
        seed[127] = 0x01;
        Secret s = p256_random_scalar_from_seed(seed);
        expect(unhex(View(s)) == "0000000000000000000000000000000000000000000000000000000000000001", "fourth candidate accepted");
        // Order (>= n) rejected, next candidate used.
        seed.assign(128, 0);
        std::copy(p256_order.begin(), p256_order.end(), seed.begin());
        seed[127] = 0x02; // candidate 2 = 2
        Secret s2 = p256_random_scalar_from_seed(seed);
        expect(unhex(View(s2)) == "0000000000000000000000000000000000000000000000000000000000000002", "second candidate used after rejecting >= order");
        // Four invalid candidates (0, n, n, 0) fail closed and never consume a fifth chunk.
        seed.assign(128, 0);
        std::copy(p256_order.begin(), p256_order.end(), seed.begin() + 32);
        std::copy(p256_order.begin(), p256_order.end(), seed.begin() + 64);
        threw = false;
        try {
            (void)p256_random_scalar_from_seed(seed);
        } catch (const Error&) {
            threw = true;
        }
        expect(threw, "four rejected candidates fail closed");
        // Native private key expansion equals SHAKE256(seed, 192) split and RandomScalar.
        const Bytes sk = sha256(bytes("native-p256-expansion"));
        Secret expanded = shake256(sk, 192);
        HybridPrivateKey key = mlkem768_p256_expand_private_key_native(sk);
        expect(eq(View(key.mlkem_seed), View(expanded).first(64)), "native MLKEM768-P256 seed_PQ = SHAKE256(seed,192)[0:64]");
        Secret scalar = p256_random_scalar_from_seed(View(expanded).subspan(64, 128));
        expect(eq(View(key.p256_scalar), View(scalar)), "native MLKEM768-P256 scalar = RandomScalar(SHAKE256(seed,192)[64:192])");
    }
}

// ===========================================================================
// Section 11: round trips, multi-recipient, profiles, sequential reader.
// ===========================================================================
void test_round_trips() {
    section("round trips: both suites, boundary sizes, multi-recipient, wrong identity, policy profiles");
    const std::uint64_t sizes[] = {0, 1, 17, 65535, 65536, 65537, 131072, 131073, 131195};
    for (NativeSuite suite_enum : {NativeSuite::xwing_chacha20poly1305, NativeSuite::mlkem768_p256_chacha20poly1305}) {
        NativeKeyPair id0 = generate_native_identity(suite_enum);
        NativeKeyPair id1 = generate_native_identity(suite_enum);
        NativeKeyPair id2 = generate_native_identity(suite_enum);
        NativeKeyPair other = generate_native_identity(suite_enum);
        expect(describe_native_recipient(id0.recipient).suite == suite_enum, "describe_native_recipient suite");
        expect(describe_native_recipient(id0.recipient).fingerprint == id0.fingerprint, "fingerprint matches key pair");
        for (std::uint64_t n : sizes) {
            const Bytes pt = pattern_plaintext(n);
            std::istringstream in(text_of(pt));
            std::ostringstream out;
            encrypt_native(in, out, std::span<const std::string>(&id0.recipient, 1));
            const std::string ct = out.str();
            expect(ct.starts_with("bloom-seal/format/v1\n"), "ciphertext starts with native magic");
            {
                std::istringstream din(ct);
                std::ostringstream pout;
                decrypt_native(din, pout, std::span<const std::string>(&id0.identity, 1));
                expect(eq(from_text(pout.str()), pt), "decrypt size " + std::to_string(n));
            }
            {
                // Sequential (non-seekable) reader path must agree.
                NoSeekBuf buf(ct);
                std::istream din(&buf);
                std::ostringstream pout;
                decrypt_native(din, pout, std::span<const std::string>(&id0.identity, 1));
                expect(eq(from_text(pout.str()), pt), "sequential decrypt size " + std::to_string(n));
            }
            {
                std::istringstream rin(ct);
                NativeRandomAccessReader reader(rin, std::span<const std::string>(&id0.identity, 1));
                const std::uint64_t k = n == 0 ? 1 : (n + chunk_size - 1) / chunk_size;
                expect(reader.size() == n && reader.chunk_count() == k, "random-access sizes at n=" + std::to_string(n));
                expect(reader.status().whole_file_verified == (k == 1), "whole-file flag after open at n=" + std::to_string(n));
                if (n > 0) {
                    const std::uint64_t off = n - std::min<std::uint64_t>(5, n);
                    expect(reader.read(off, n - off) == text_of(View(pt).subspan(off)), "random-access tail read at n=" + std::to_string(n));
                }
                std::ostringstream full;
                reader.copy_range(0, n, full);
                expect(eq(from_text(full.str()), pt), "random-access full copy at n=" + std::to_string(n));
                expect(reader.status().authenticated_chunks == k, "all chunks authenticated after full read");
                expect(reader.status().whole_file_verified, "whole file verified after full range read");
                reader.verify_all();
            }
            {
                std::istringstream din(ct);
                std::ostringstream pout;
                NativeErrorClass cls = expect_native_error([&] { decrypt_native(din, pout, std::span<const std::string>(&other.identity, 1)); },
                                                           "wrong identity n=" + std::to_string(n));
                expect(cls == NativeErrorClass::authentication_failed, "wrong identity class n=" + std::to_string(n));
                expect(pout.str().empty(), "wrong identity releases no output n=" + std::to_string(n));
            }
        }
        // Multi-recipient file, every identity decrypts, and duplicate recipients are deduplicated.
        const Bytes pt = pattern_plaintext(70000);
        std::istringstream in(text_of(pt));
        std::ostringstream out;
        const std::vector<std::string> recips{id0.recipient, id1.recipient, id2.recipient, id1.recipient};
        encrypt_native(in, out, recips);
        const std::string ct = out.str();
        {
            std::istringstream hin(ct);
            NativeHeaderInfo info = inspect_native(hin);
            expect(info.recipient_count == 3, "duplicate recipient public key deduplicated (3 records)");
        }
        for (const NativeKeyPair* idp : {&id0, &id1, &id2}) {
            std::istringstream din(ct);
            std::ostringstream pout;
            decrypt_native(din, pout, std::span<const std::string>(&idp->identity, 1));
            expect(eq(from_text(pout.str()), pt), "multi-recipient decrypt with each identity");
        }
    }

    // Suite policy checks with a suite-2 file.
    {
        NativeKeyPair s2a = generate_native_identity(NativeSuite::mlkem768_p256_chacha20poly1305);
        NativeKeyPair s2b = generate_native_identity(NativeSuite::mlkem768_p256_chacha20poly1305);
        const Bytes pt = pattern_plaintext(1000);
        std::istringstream in(text_of(pt));
        std::ostringstream out;
        encrypt_native(in, out, std::span<const std::string>(&s2a.recipient, 1));
        const std::string ct = out.str();
        NativePolicy only1;
        only1.allowed_suites = {NativeSuite::xwing_chacha20poly1305};
        {
            std::istringstream ein(text_of(pt));
            std::ostringstream eout;
            NativeErrorClass cls = NativeErrorClass::invalid_magic;
            try {
                encrypt_native(ein, eout, std::span<const std::string>(&s2a.recipient, 1), only1);
            } catch (const NativeError& e) {
                cls = e.error_class;
            }
            expect(cls == NativeErrorClass::policy_rejected, "encrypt suite 2 disallowed by allowed_suites -> policy_rejected");
            expect(eout.str().empty(), "policy-rejected encryption produces no output");
        }
        {
            std::istringstream din(ct);
            std::ostringstream pout;
            NativeErrorClass cls = expect_native_error([&] {
                decrypt_native(din, pout, std::span<const std::string>(&s2a.identity, 1), only1);
            }, "decrypt suite 2 disallowed");
            expect(cls == NativeErrorClass::policy_rejected, "decrypt suite 2 disallowed -> policy_rejected");
        }
        {
            // NR-09: registered but unimplemented -> unsupported_suite even when allowed.
            test_set_implemented_suites({NativeSuite::xwing_chacha20poly1305});
            struct Reset {
                ~Reset() { test_clear_implemented_suites(); }
            } reset;
            std::istringstream din(ct);
            std::ostringstream pout;
            NativeErrorClass cls = expect_native_error([&] {
                decrypt_native(din, pout, std::span<const std::string>(&s2a.identity, 1));
            }, "unimplemented suite");
            expect(cls == NativeErrorClass::unsupported_suite, "unimplemented registered suite -> unsupported_suite before allowed_suites");
        }
        {
            NativePolicy ldo = make_native_policy(Profile::legacy_decrypt_only);
            std::istringstream ein(text_of(pt));
            std::ostringstream eout;
            NativeErrorClass cls = NativeErrorClass::invalid_magic;
            try {
                encrypt_native(ein, eout, std::span<const std::string>(&s2a.recipient, 1), ldo);
            } catch (const NativeError& e) {
                cls = e.error_class;
            }
            expect(cls == NativeErrorClass::policy_rejected, "legacy_decrypt_only refuses native encryption with policy_rejected");
            std::istringstream din(ct);
            std::ostringstream pout;
            decrypt_native(din, pout, std::span<const std::string>(&s2a.identity, 1), ldo);
            expect(eq(from_text(pout.str()), pt), "legacy_decrypt_only still decrypts native files");
        }
        // Fresh randomized encryption differs between runs (CSPRNG path, test RNG inactive).
        std::istringstream in2(text_of(pt));
        std::ostringstream out2;
        encrypt_native(in2, out2, std::span<const std::string>(&s2a.recipient, 1));
        expect(out2.str() != ct, "two encryptions of the same plaintext differ (fresh file key and encapsulation)");
        // Mixed-suite recipients rejected before any cryptography.
        NativeKeyPair s1 = generate_native_identity(NativeSuite::xwing_chacha20poly1305);
        std::istringstream mixin(text_of(pt));
        std::ostringstream mixout;
        NativeErrorClass mix_cls = expect_native_error([&] {
            const std::vector<std::string> mixed{s1.recipient, s2a.recipient};
            encrypt_native(mixin, mixout, mixed);
        }, "mixed suites");
        expect(mix_cls == NativeErrorClass::policy_rejected, "mixed-suite recipients -> policy_rejected");
        expect(mixout.str().empty(), "mixed-suite encryption produces no output");
        // Wrong input strings.
        for (const std::string& bad : {s1.identity, std::string("age1pq1qqqqqqqq"), std::string("bloomseal-xw1qqqqqq")}) {
            std::istringstream bin(text_of(pt));
            std::ostringstream bout;
            bool threw = false;
            try {
                encrypt_native(bin, bout, std::span<const std::string>(&bad, 1));
            } catch (const Error&) {
                threw = true;
            }
            expect(threw && bout.str().empty(), "invalid/identity/age recipient string rejected before output");
        }
        {
            std::istringstream bin(text_of(pt));
            std::ostringstream bout;
            bool threw = false;
            try {
                encrypt_native(bin, bout, {});
            } catch (const Error&) {
                threw = true;
            }
            expect(threw, "empty recipient list rejected");
        }
        // Non-native trailing data semantics for the sequential reader.
        {
            std::string with_junk = ct + "junk";
            NoSeekBuf buf(with_junk);
            std::istream din(&buf);
            std::ostringstream pout;
            NativeErrorClass cls = expect_native_error([&] {
                decrypt_native(din, pout, std::span<const std::string>(&s2a.identity, 1));
            }, "appended junk sequential");
            expect(cls == NativeErrorClass::authentication_failed || cls == NativeErrorClass::trailing_data ||
                       cls == NativeErrorClass::invalid_payload_layout,
                   "appended junk rejected sequentially");
            expect(pout.str().empty(), "appended junk releases no output");
        }
        // Full-final-chunk file with one appended byte: sequential reader authenticates
        // the full final chunk and then reports trailing_data; seekable reader reports
        // authentication_failed (changed layout opens the old final chunk as non-final).
        {
            const Bytes exact = pattern_plaintext(65536);
            std::istringstream ein(text_of(exact));
            std::ostringstream eout;
            encrypt_native(ein, eout, std::span<const std::string>(&s2a.recipient, 1));
            const std::string full_final = eout.str() + std::string(1, '\0');
            {
                std::istringstream din(full_final);
                std::ostringstream pout;
                NativeErrorClass cls = expect_native_error([&] {
                    decrypt_native(din, pout, std::span<const std::string>(&s2a.identity, 1));
                }, "full final + 1 seekable");
                // C = 65553 -> k=1, p_last=65537 > 65536: non-canonical final length.
                expect(cls == NativeErrorClass::invalid_payload_layout, "full-final chunk + 1 byte seekable -> invalid_payload_layout");
            }
            {
                NoSeekBuf buf(full_final);
                std::istream din(&buf);
                std::ostringstream pout;
                NativeErrorClass cls = expect_native_error([&] {
                    decrypt_native(din, pout, std::span<const std::string>(&s2a.identity, 1));
                }, "full final + 1 sequential");
                expect(cls == NativeErrorClass::trailing_data, "full-final chunk + 1 byte sequential -> trailing_data");
                expect(pout.str().empty(), "transactional decrypt releases no authenticated prefix on trailing-data failure");
            }
        }
        // Random-access invalidation after a tampered chunk is observed.
        {
            // 3-chunk file; tamper chunk 1; open reads final chunk (chunk 2) successfully.
            const Bytes three = pattern_plaintext(131073);
            std::istringstream ein(text_of(three));
            std::ostringstream eout;
            encrypt_native(ein, eout, std::span<const std::string>(&s2a.recipient, 1));
            std::string ct3 = eout.str();
            const std::size_t header_total = 25 + 1239;
            ct3[header_total + full_chunk_ciphertext_size + 100] ^= 1;
            std::istringstream rin(ct3);
            NativeRandomAccessReader reader(rin, std::span<const std::string>(&s2a.identity, 1));
            expect(!reader.status().whole_file_verified, "3-chunk open not whole-file verified");
            // Reading the untouched final chunk and chunk 0 still works.
            expect(reader.read(131072, 1) == text_of(View(three).subspan(131072, 1)), "untouched final chunk read");
            expect(reader.read(0, 1) == text_of(View(three).subspan(0, 1)), "untouched chunk 0 read");
            NativeErrorClass cls = expect_native_error([&] { (void)reader.read(65536, 1); }, "tampered chunk 1");
            expect(cls == NativeErrorClass::authentication_failed, "tampered chunk read -> authentication_failed");
            RandomAccessInfo st = reader.status();
            expect(!st.final_chunk_authenticated && st.authenticated_chunks == 0 && !st.whole_file_verified,
                   "status invalidated after authentication failure");
            expect(expect_native_error([&] { (void)reader.read(0, 1); }, "after invalidation") == NativeErrorClass::authentication_failed,
                   "subsequent reads throw authentication_failed after invalidation");
        }
        // Large recipient count under hybrid_only is rejected by the tightened max_recipients.
        // (Covered structurally by resolve() limits; no heavy fixture required.)
    }

    section("inspect and error taxonomy for non-native inputs");
    {
        for (const std::string& junk : {std::string(""), std::string("age-encryption.org/v1\n"), std::string("bloom-seal/format/v2\n"),
                                        std::string("not a file at all")}) {
            std::istringstream in(junk);
            expect(expect_native_error([&] { (void)inspect_native(in); }, "inspect junk") == NativeErrorClass::invalid_magic,
                   "inspect non-v1 input -> invalid_magic");
        }
        // Header prefix shorter than 21 / 25 / 31 bytes.
        const Bytes full = hex("626c6f6f6d2d7365616c2f666f726d61742f76310a000004b6000100010000000000000000");
        {
            std::istringstream in(text_of(View(full).first(21)));
            expect(expect_native_error([&] { (void)inspect_native(in); }, "truncated prefix 1") == NativeErrorClass::malformed_header,
                   "21-byte input -> malformed_header");
        }
        {
            std::istringstream in(text_of(View(full).first(27)));
            expect(expect_native_error([&] { (void)inspect_native(in); }, "truncated prefix 2") == NativeErrorClass::malformed_header,
                   "27-byte input -> malformed_header");
        }
        // header_len = 0xffffffff and 0xffffffe7 (u32 wrap) -> limit_exceeded (overflow-checked u64).
        for (const char* hlen : {"ffffffff", "ffffffe7"}) {
            Bytes b = full;
            const Bytes v = hex(hlen);
            std::copy(v.begin(), v.end(), b.begin() + 21);
            std::istringstream in(text_of(b));
            expect(expect_native_error([&] { (void)inspect_native(in); }, "huge header len") == NativeErrorClass::limit_exceeded,
                   std::string("header_len ") + hlen + " -> limit_exceeded");
        }
    }
}

// ===========================================================================
// Section 12: textual encodings and fingerprints (§14.5).
// ===========================================================================
void test_textual_encodings() {
    section("textual encodings: Bech32m HRPs, case, checksum, fingerprints, no age ambiguity");
    for (NativeSuite suite : {NativeSuite::xwing_chacha20poly1305, NativeSuite::mlkem768_p256_chacha20poly1305}) {
        NativeKeyPair pair = generate_native_identity(suite);
        const std::string rprefix = suite == NativeSuite::xwing_chacha20poly1305 ? "bloomseal-xw1" : "bloomseal-p2561";
        const std::string iprefix = suite == NativeSuite::xwing_chacha20poly1305 ? "BLOOMSEAL-SK-XW1" : "BLOOMSEAL-SK-P2561";
        expect(pair.recipient.starts_with(rprefix), "recipient prefix " + rprefix);
        expect(pair.identity.starts_with(iprefix), "identity prefix " + iprefix);
        expect(pair.identity.find_first_of("abcdefghijklmnopqrstuvwxyz") == std::string::npos, "canonical identity is uppercase");
        expect(pair.recipient.find_first_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ") == std::string::npos, "canonical recipient is lowercase");
        expect(is_native_recipient(pair.recipient) && !is_native_recipient(pair.identity), "is_native_recipient");
        expect(is_native_identity(pair.identity) && !is_native_identity(pair.recipient), "is_native_identity");
        expect(derive_native_recipient(pair.identity) == pair.recipient, "derive recipient from identity");
        // Lowercase identities decode to the same recipient.
        std::string lower = pair.identity;
        for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        expect(derive_native_recipient(lower) == pair.recipient, "lowercase identity accepted");
        // Uppercase recipient decodes too.
        std::string upper = pair.recipient;
        for (char& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        expect(describe_native_recipient(upper).suite == suite, "uppercase recipient accepted");
        // Fingerprint: 32 lowercase hex chars, matches describe_native_recipient.
        expect(pair.fingerprint.size() == 32, "fingerprint 32 hex chars");
        for (char c : pair.fingerprint) expect((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'), "fingerprint lowercase hex");
        NativeKeyInfo info = describe_native_recipient(pair.recipient);
        expect(info.suite == suite && info.public_key_bytes == (suite == NativeSuite::xwing_chacha20poly1305 ? 1216u : 1249u), "describe recipient info");
        expect(info.fingerprint == pair.fingerprint, "describe fingerprint matches");
        // Mixed-case strings are rejected.
        std::string mixed = pair.recipient;
        mixed[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(mixed[0])));
        expect(!is_native_recipient(mixed), "mixed-case recipient rejected");
        bool threw = false;
        try {
            (void)describe_native_recipient(mixed);
        } catch (const Error&) {
            threw = true;
        }
        expect(threw, "mixed-case recipient throws on decode");
        // Wrong checksum: flip the last symbol.
        std::string badsum = pair.recipient;
        badsum.back() = badsum.back() == 'q' ? 'p' : 'q';
        expect(!is_native_recipient(badsum), "bad checksum rejected");
        // Truncated string rejected.
        expect(!is_native_recipient(pair.recipient.substr(0, pair.recipient.size() - 1)), "truncated recipient rejected");
        // Identity as recipient / recipient as identity rejected.
        threw = false;
        try {
            std::istringstream in(std::string("data"));
            std::ostringstream out;
            encrypt_native(in, out, std::span<const std::string>(&pair.identity, 1));
        } catch (const Error&) {
            threw = true;
        }
        expect(threw, "identity string rejected as recipient");
        threw = false;
        try {
            (void)derive_native_recipient(pair.recipient);
        } catch (const Error&) {
            threw = true;
        }
        expect(threw, "recipient string rejected by derive_native_recipient");
        threw = false;
        try {
            (void)describe_native_recipient(pair.identity);
        } catch (const Error&) {
            threw = true;
        }
        expect(threw, "identity string rejected by describe_native_recipient");
        // Bech32 (checksum constant 1) encoding with the same HRP must be rejected:
        // the native decoder requires Bech32m. Re-encode by flipping the last six
        // characters to a valid Bech32 checksum computed here.
        {
            const std::string& s = pair.recipient;
            const std::size_t sep = s.rfind('1');
            const std::string hrp = s.substr(0, sep);
            const std::string_view alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
            auto step = [](std::uint32_t c, Byte b) {
                constexpr std::uint32_t g[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
                const std::uint32_t top = c >> 25;
                c = ((c & 0x1ffffffu) << 5) ^ b;
                for (unsigned i = 0; i < 5; ++i)
                    if ((top >> i) & 1u) c ^= g[i];
                return c;
            };
            std::uint32_t chk = 1;
            for (char ch : hrp) chk = step(chk, static_cast<Byte>(static_cast<unsigned char>(ch) >> 5));
            chk = step(chk, 0);
            for (char ch : hrp) chk = step(chk, static_cast<Byte>(static_cast<unsigned char>(ch) & 31));
            for (std::size_t i = sep + 1; i + 6 < s.size(); ++i) chk = step(chk, static_cast<Byte>(alphabet.find(s[i])));
            for (int i = 0; i < 6; ++i) chk = step(chk, 0);
            chk ^= 1; // Bech32 constant, not Bech32m
            std::string bech32 = s.substr(0, s.size() - 6);
            for (int i = 5; i >= 0; --i) bech32.push_back(alphabet[(chk >> (5 * i)) & 31]);
            expect(bech32 != s && !is_native_recipient(bech32), "Bech32 (non-m) checksum rejected");
        }
    }
    // Age strings are never native, and native strings never start with age.
    expect(!is_native_recipient("age1pq1qg5l8k74v3u0h5w7x2c8m4n6p9r2s5t8v0w3y6z9a2b5c8d0e3f6g9h2j5k8l0m3n6p9q2r5s8t0v3w6x9y2z5a8b0c3d6e9f2g5h8j0k3l6m9n2p5q8r0s3t6v9w2x5y8z0a3b6c7d9e2f5g8h0j3k6m9n2p5q8r0s3t6v9w2x5"),
           "age1pq recipient is not a native recipient");
    expect(!is_native_identity("AGE-SECRET-KEY-PQ-1Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9Q9QQ"),
           "AGE-SECRET-KEY-PQ identity is not a native identity");
}

} // namespace

int main(int argc, char** argv) {
    try {
        const std::string vector_path = argc > 1 ? argv[1] : std::string(NATIVE_VECTOR_FILE);
        const Json root = parse_json(read_file(vector_path));
        expect(root.at("schema").as_string() == "bloom-seal-native-vectors/v1", "vector schema id");
        test_kats();
        test_valid_vectors(root);
        test_tamper_cases(root);
        test_malformed_cases(root);
        test_negative_open_cases(root);
        test_wrap_binding_cases(root);
        test_random_access_cases(root);
        test_policy_cases(root);
        test_low_order_cases(root);
        test_boundaries();
        test_round_trips();
        test_textual_encodings();
        section("done");
        std::cout << g_checks << " native conformance checks passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
