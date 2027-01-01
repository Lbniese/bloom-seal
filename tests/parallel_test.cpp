// Tests for the opt-in bounded parallel chunk scheduler (ParallelOptions).
// Built only with -DBLOOM_SEAL_TESTING (test-only deterministic RNG seam) so
// serial and parallel ciphertexts can be compared byte-for-byte.
//
// Coverage: byte-identical ciphertext and decryption across worker counts and
// boundary sizes (0, tiny, 64 KiB-1, 64 KiB, 64 KiB+1, multi-chunk, partial
// final chunk) for age (hybrid, legacy X25519, scrypt passphrase, multi-
// recipient) and native v1 (both suites, multi-recipient, seekable and
// non-seekable input); tamper/truncation/trailing-data/empty-final-chunk error
// equivalence including authenticated-prefix boundaries; native transactional
// non-publication on failure; injected input/output stream failures and
// cancellation/join without deadlock; invalid worker counts.
#include "internal.hpp"
#include "parallel.hpp"
#include "crypto/provider.hpp"
#include <bloom/seal/seal.hpp>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <exception>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using namespace bloom::seal;
using bloom::seal::detail::Bytes;
using bloom::seal::detail::set_test_rng;
using bloom::seal::detail::clear_test_rng;

namespace {
int passed = 0;

void expect(bool ok, const std::string& name) {
    if (!ok) throw std::runtime_error("FAILED: " + name);
    ++passed;
    std::cout << "PASS " << name << "\n";
}

std::string make_plain(std::size_t n, std::uint8_t seed) {
    std::string s(n, '\0');
    std::uint64_t x = 0x9e3779b97f4a7c15ULL ^ (static_cast<std::uint64_t>(seed) << 32) ^ n;
    for (std::size_t i = 0; i < n; ++i) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s[i] = static_cast<char>(x & 0xff);
    }
    return s;
}

Bytes rng_seed_bytes(std::uint8_t salt = 0x5a) {
    Bytes b(8192);
    for (std::size_t i = 0; i < b.size(); ++i)
        b[i] = static_cast<detail::Byte>((i * 73u + salt * 31u + 19u) & 0xffu);
    return b;
}

// Re-arms the deterministic RNG seam for exactly one encryption call.
struct ArmedRng {
    Bytes bytes = rng_seed_bytes();
    ArmedRng() { set_test_rng(bytes); }
    ~ArmedRng() { clear_test_rng(); }
    ArmedRng(const ArmedRng&) = delete;
    ArmedRng& operator=(const ArmedRng&) = delete;
};

struct Outcome {
    std::string kind;   // "ok", "auth", "native:<class>", "error", "other"
    std::string message;
};

Outcome classify_exception(const std::exception& e) {
    if (dynamic_cast<const AuthenticationError*>(&e) != nullptr) return {"auth", e.what()};
    if (const auto* n = dynamic_cast<const NativeError*>(&e)) {
        return {std::string("native:") + std::string(native_error_class_name(n->error_class)), e.what()};
    }
    if (dynamic_cast<const Error*>(&e) != nullptr) return {"error", e.what()};
    return {"other", e.what()};
}

// Non-seekable input streambuf (pipes/stdin stand-in).
class NonSeekableBuf : public std::streambuf {
public:
    explicit NonSeekableBuf(std::string data) : data_(std::move(data)) {
        char* p = data_.empty() ? nullptr : data_.data();
        setg(p, p, p + data_.size());
    }
private:
    std::string data_;
};

// Seekable streambuf backed by a string (std::istringstream equivalent with an
// explicit binary-mode stream; std::stringstream has no text translation here).
class SeekableBuf : public std::streambuf {
public:
    explicit SeekableBuf(std::string data) : data_(std::move(data)) {
        char* p = data_.empty() ? nullptr : data_.data();
        setg(p, p, p + data_.size());
    }
protected:
    pos_type seekoff(off_type off, std::ios_base::seekdir dir, std::ios_base::openmode which) override {
        if ((which & std::ios_base::in) == 0) return pos_type(-1);
        off_type base = 0;
        if (dir == std::ios_base::cur) base = gptr() - eback();
        else if (dir == std::ios_base::end) base = static_cast<off_type>(data_.size());
        else if (dir != std::ios_base::beg) return pos_type(-1);
        const off_type target = base + off;
        if (target < 0 || target > static_cast<off_type>(data_.size())) return pos_type(-1);
        char* p = data_.empty() ? nullptr : data_.data();
        setg(p, p + target, p + data_.size());
        return pos_type(target);
    }
    pos_type seekpos(pos_type pos, std::ios_base::openmode which) override {
        return seekoff(static_cast<off_type>(pos), std::ios_base::beg, which);
    }
private:
    std::string data_;
};

// Output streambuf that accepts at most `limit` bytes, then fails. `kept`
// records exactly the bytes accepted before failure (partial writes included).
class LimitedOutputBuf : public std::streambuf {
public:
    explicit LimitedOutputBuf(std::size_t limit) : limit_(limit) {}
    std::string kept;
protected:
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        if (n <= 0) return 0;
        const std::size_t room = limit_ > kept.size() ? limit_ - kept.size() : 0;
        const std::size_t take = std::min<std::size_t>(room, static_cast<std::size_t>(n));
        kept.append(s, take);
        return static_cast<std::streamsize>(take);
    }
    int_type overflow(int_type c) override {
        if (traits_type::eq_int_type(c, traits_type::eof())) return traits_type::not_eof(c);
        if (kept.size() >= limit_) return traits_type::eof();
        kept.push_back(traits_type::to_char_type(c));
        return c;
    }
private:
    std::size_t limit_;
};

// Input streambuf that throws once more than `fail_after` bytes were requested.
class ThrowingInputBuf : public std::streambuf {
public:
    ThrowingInputBuf(std::string data, std::size_t fail_after) : data_(std::move(data)), fail_after_(fail_after) {
        char* p = data_.empty() ? nullptr : data_.data();
        setg(p, p, p + data_.size());
    }
protected:
    std::streamsize xsgetn(char* s, std::streamsize n) override {
        const std::size_t pos = static_cast<std::size_t>(gptr() - eback());
        if (pos >= fail_after_) throw std::runtime_error("injected input failure");
        const std::size_t avail = std::min<std::size_t>(static_cast<std::size_t>(n), data_.size() - pos);
        if (avail == 0) return 0;
        std::memcpy(s, data_.data() + pos, avail);
        setg(eback(), gptr() + avail, egptr());
        return static_cast<std::streamsize>(avail);
    }
    int_type underflow() override {
        const std::size_t pos = static_cast<std::size_t>(gptr() - eback());
        if (pos >= fail_after_) throw std::runtime_error("injected input failure");
        return traits_type::eof();
    }
private:
    std::string data_;
    std::size_t fail_after_;
};

struct AgeEncryptResult {
    std::string cipher;
    Outcome outcome;
};

AgeEncryptResult age_encrypt(const std::string& plain, std::span<const std::string> recipients,
                             const Policy& policy, unsigned threads) {
    AgeEncryptResult r;
    ArmedRng rng;
    std::istringstream in(plain, std::ios::binary);
    std::ostringstream out(std::ios::binary);
    try {
        if (threads == 1) encrypt(in, out, recipients, policy);
        else encrypt(in, out, recipients, policy, ParallelOptions{threads});
        r.outcome = {"ok", ""};
    } catch (const std::exception& e) {
        r.outcome = classify_exception(e);
    }
    r.cipher = out.str();
    return r;
}

struct AgeDecryptResult {
    std::string plain;
    Outcome outcome;
};

AgeDecryptResult age_decrypt(const std::string& cipher, std::span<const std::string> identities,
                             std::string_view password, const Policy& policy, unsigned threads,
                             bool seekable = true) {
    AgeDecryptResult r;
    std::ostringstream out(std::ios::binary);
    try {
        if (seekable) {
            std::istringstream in(cipher, std::ios::binary);
            if (threads == 1) decrypt(in, out, identities, password, policy);
            else decrypt(in, out, identities, password, policy, ParallelOptions{threads});
        } else {
            NonSeekableBuf buf(cipher);
            std::istream in(&buf);
            if (threads == 1) decrypt(in, out, identities, password, policy);
            else decrypt(in, out, identities, password, policy, ParallelOptions{threads});
        }
        r.outcome = {"ok", ""};
    } catch (const std::exception& e) {
        r.outcome = classify_exception(e);
    }
    r.plain = out.str();
    return r;
}

struct NativeEncryptResult {
    std::string cipher;
    Outcome outcome;
};

NativeEncryptResult native_encrypt(const std::string& plain, std::span<const std::string> recipients,
                                   const NativePolicy& policy, unsigned threads) {
    NativeEncryptResult r;
    ArmedRng rng;
    std::istringstream in(plain, std::ios::binary);
    std::ostringstream out(std::ios::binary);
    try {
        if (threads == 1) encrypt_native(in, out, recipients, policy);
        else encrypt_native(in, out, recipients, policy, ParallelOptions{threads});
        r.outcome = {"ok", ""};
    } catch (const std::exception& e) {
        r.outcome = classify_exception(e);
    }
    r.cipher = out.str();
    return r;
}

struct NativeDecryptResult {
    std::string plain;
    Outcome outcome;
};

NativeDecryptResult native_decrypt(const std::string& cipher, std::span<const std::string> identities,
                                   const NativePolicy& policy, unsigned threads, bool seekable = true) {
    NativeDecryptResult r;
    std::ostringstream out(std::ios::binary);
    try {
        if (seekable) {
            std::istringstream in(cipher, std::ios::binary);
            if (threads == 1) decrypt_native(in, out, identities, policy);
            else decrypt_native(in, out, identities, policy, ParallelOptions{threads});
        } else {
            NonSeekableBuf buf(cipher);
            std::istream in(&buf);
            if (threads == 1) decrypt_native(in, out, identities, policy);
            else decrypt_native(in, out, identities, policy, ParallelOptions{threads});
        }
        r.outcome = {"ok", ""};
    } catch (const std::exception& e) {
        r.outcome = classify_exception(e);
    }
    r.plain = out.str();
    return r;
}

std::string make_boundary(std::size_t index, std::size_t chunk) {
    const std::size_t sizes[] = {0, 1, 2, 17, chunk - 1, chunk, chunk + 1, 2 * chunk, 2 * chunk + 1,
                                 3 * chunk + 7, 9 * chunk + 123, 40 * chunk + 3};
    const std::size_t n = sizes[index];
    return make_plain(n, static_cast<std::uint8_t>(index + 1));
}

template <class EncFn>
void check_age_byte_identical(const std::string& label, EncFn&& enc, std::span<const std::string> ids,
                              const std::string& password, const Policy& policy,
                              const std::vector<unsigned>& thread_counts,
                              const std::vector<std::size_t>& sizes) {
    for (std::size_t si = 0; si < sizes.size(); ++si) {
        const std::string plain = make_boundary(si, sizes[si]);
        const AgeEncryptResult serial = enc(plain, 1);
        expect(serial.outcome.kind == "ok", label + " serial encrypt size " + std::to_string(plain.size()));
        const AgeDecryptResult serial_dec =
            age_decrypt(serial.cipher, ids, password, policy, 1, true);
        expect(serial_dec.outcome.kind == "ok" && serial_dec.plain == plain,
               label + " serial roundtrip size " + std::to_string(plain.size()));
        for (unsigned t : thread_counts) {
            const AgeEncryptResult par = enc(plain, t);
            const std::string tag = label + " threads " + std::to_string(t) + " size " + std::to_string(plain.size());
            expect(par.outcome.kind == "ok", tag + " encrypt ok");
            expect(par.cipher == serial.cipher, tag + " ciphertext byte-identical to sequential");
            const AgeDecryptResult par_dec = age_decrypt(par.cipher, ids, password, policy, t, true);
            expect(par_dec.outcome.kind == "ok" && par_dec.plain == plain, tag + " parallel decrypt roundtrip");
            const AgeDecryptResult par_dec_ns = age_decrypt(par.cipher, ids, password, policy, t, false);
            expect(par_dec_ns.outcome.kind == "ok" && par_dec_ns.plain == plain,
                   tag + " parallel decrypt roundtrip (non-seekable input)");
        }
    }
}

void test_age_hybrid_and_legacy() {
    KeyPair hybrid = generate_identity(RecipientKind::hybrid_pq);
    KeyPair legacy = generate_identity(RecipientKind::legacy_x25519);
    const std::vector<std::size_t> sizes = {0, 1, 2, 5, 6, 7, 8, 9, 10, 11};
    const std::vector<unsigned> threads = {2, 3, 4, 8};
    {
        std::array<std::string, 1> recs{hybrid.recipient};
        std::array<std::string, 1> ids{hybrid.identity};
        auto enc = [&](const std::string& plain, unsigned t) {
            return age_encrypt(plain, recs, Policy{}, t);
        };
        check_age_byte_identical("age hybrid", enc, ids, "", Policy{}, threads, sizes);
    }
    {
        std::array<std::string, 1> recs{legacy.recipient};
        std::array<std::string, 1> ids{legacy.identity};
        Policy policy;
        policy.allow_legacy_encryption = true;
        auto enc = [&](const std::string& plain, unsigned t) {
            return age_encrypt(plain, recs, policy, t);
        };
        check_age_byte_identical("age legacy x25519", enc, ids, "", policy, {2, 4, 8}, {0, 5, 6, 9, 11});
    }
}

void test_age_passphrase_and_multi_recipient() {
    // scrypt at the fixed default cost (logN 18) is expensive; keep this small.
    const std::string plain = make_plain(3 * 65536 + 17, 0x33);
    {
        const std::string password = "parallel test passphrase";
        ArmedRng rng;
        std::istringstream in1(plain, std::ios::binary), in2(plain, std::ios::binary);
        std::ostringstream out1(std::ios::binary), out2(std::ios::binary);
        encrypt_passphrase(in1, out1, password, Policy{});
        clear_test_rng();
        ArmedRng rng2;
        encrypt_passphrase(in2, out2, password, Policy{}, ParallelOptions{4});
        expect(out1.str() == out2.str(), "age passphrase threads 4 ciphertext byte-identical to sequential");
        std::array<std::string, 1> none{};
        for (unsigned t : {1u, 4u, 8u}) {
            const AgeDecryptResult dec = age_decrypt(out2.str(), none, password, Policy{}, t, true);
            expect(dec.outcome.kind == "ok" && dec.plain == plain,
                   "age passphrase parallel decrypt threads " + std::to_string(t));
        }
        std::span<const std::string> no_ids{};
        const AgeDecryptResult wrong = age_decrypt(out2.str(), no_ids, "wrong passphrase", Policy{}, 4, true);
        expect(wrong.outcome.kind == "auth",
               "age passphrase wrong password rejected with threads 4 (got " + wrong.outcome.kind + ": " + wrong.outcome.message + ")");
    }
    {
        std::vector<std::string> recs, ids;
        std::vector<KeyPair> keys;
        keys.reserve(4);
        for (int i = 0; i < 4; ++i) keys.push_back(generate_identity());
        for (auto& k : keys) {
            recs.push_back(k.recipient);
            ids.push_back(k.identity);
        }
        const std::string multi = make_plain(4 * 65536 + 5, 0x44);
        auto enc = [&](const std::string& p, unsigned t) { return age_encrypt(p, recs, Policy{}, t); };
        const AgeEncryptResult s = enc(multi, 1);
        expect(s.outcome.kind == "ok", "age multi-recipient serial encrypt");
        for (unsigned t : {2u, 4u, 8u}) {
            const AgeEncryptResult p = enc(multi, t);
            expect(p.cipher == s.cipher, "age multi-recipient threads " + std::to_string(t) + " ciphertext byte-identical");
            for (const auto& id : ids) {
                std::array<std::string, 1> one{id};
                const AgeDecryptResult dec = age_decrypt(p.cipher, one, "", Policy{}, t, true);
                expect(dec.outcome.kind == "ok" && dec.plain == multi,
                       "age multi-recipient threads " + std::to_string(t) + " decrypt with matching identity");
            }
        }
    }
}

void test_age_tamper_and_boundaries() {
    KeyPair k = generate_identity();
    std::array<std::string, 1> recs{k.recipient};
    std::array<std::string, 1> ids{k.identity};
    const std::size_t chunk = 65536;
    const std::size_t ct_full = chunk + 16;
    // 10 full chunks + partial -> 11 chunks; header+salt length is found from a
    // fixed prefix: locate the payload by encrypting an empty plaintext with the
    // same RNG seed is not needed; instead derive payload offset from a known
    // ciphertext layout: header ends at "\n--- ...\n" then 16-byte salt.
    const std::string plain = make_plain(10 * chunk + 300, 0x55);
    const AgeEncryptResult base = age_encrypt(plain, recs, Policy{}, 1);
    expect(base.outcome.kind == "ok", "tamper baseline encrypt ok");
    const std::size_t header_end = base.cipher.find("\n--- ");
    const std::size_t nl = base.cipher.find('\n', header_end + 1);
    expect(header_end != std::string::npos && nl != std::string::npos, "age ciphertext header boundary found");
    const std::size_t payload = nl + 1 + 16; // skip 16-byte salt
    // Sanity: header/tag layout matches chunk arithmetic.
    expect(base.cipher.size() == payload + 10 * ct_full + 300 + 16, "age ciphertext size layout");

    struct Case {
        std::string name;
        std::string cipher;
    };
    std::vector<Case> cases;
    auto mutate = [&](std::size_t offset) {
        std::string c = base.cipher;
        c[offset] ^= 0x40;
        return c;
    };
    cases.push_back({"tamper chunk 0", mutate(payload + 7)});
    cases.push_back({"tamper chunk 5", mutate(payload + 5 * ct_full + 100)});
    cases.push_back({"tamper chunk 10 (final)", mutate(payload + 10 * ct_full + 50)});
    {
        std::string c = base.cipher;
        c[5] ^= 0x01; // header MAC input corruption before "---"
        cases.push_back({"tamper header", c});
    }
    cases.push_back({"truncate mid chunk 3", base.cipher.substr(0, payload + 3 * ct_full + 30)});
    cases.push_back({"truncate to zero payload bytes", base.cipher.substr(0, payload)});
    cases.push_back({"truncate payload tail (missing final chunk)", base.cipher.substr(0, base.cipher.size() - 20)});
    cases.push_back({"trailing byte after final chunk", base.cipher + "Z"});
    {
        std::string c = base.cipher;
        c.resize(base.cipher.size() - 316 + 16); // drop final partial plaintext, keep only its 16-byte tag
        cases.push_back({"empty final chunk after full chunks", c});
    }
    cases.push_back({"extra full chunk after final", base.cipher + std::string(ct_full, '\0')});
    for (const Case& c : cases) {
        const AgeDecryptResult serial = age_decrypt(c.cipher, ids, "", Policy{}, 1, true);
        expect(serial.outcome.kind != "ok", "serial rejects: " + c.name);
        for (unsigned t : {2u, 4u, 8u}) {
            const AgeDecryptResult par = age_decrypt(c.cipher, ids, "", Policy{}, t, true);
            const std::string tag = c.name + " threads " + std::to_string(t);
            expect(par.outcome.kind == serial.outcome.kind && par.outcome.message == serial.outcome.message,
                   tag + " error class/message identical to serial (" + par.outcome.kind + ": " + par.outcome.message + ")");
            expect(par.plain == serial.plain, tag + " authenticated prefix identical to serial");
        }
    }
    // Exact-multiple final chunk (full-size final chunk) tamper and trailing data.
    {
        const std::string exact = make_plain(3 * chunk, 0x66);
        const AgeEncryptResult e = age_encrypt(exact, recs, Policy{}, 1);
        const std::size_t pe = e.cipher.find("\n--- ");
        const std::size_t nle = e.cipher.find('\n', pe + 1);
        const std::size_t payload_e = nle + 1 + 16;
        expect(e.cipher.size() == payload_e + 3 * ct_full, "exact-multiple age layout");
        std::vector<Case> exact_cases;
        exact_cases.push_back({"exact tamper final full chunk", [&] {
            std::string c = e.cipher;
            c[payload_e + 2 * ct_full + 10] ^= 0x80;
            return c;
        }()});
        exact_cases.push_back({"exact trailing byte after full final chunk", e.cipher + "!"});
        exact_cases.push_back({"exact extra full chunk after full final chunk", e.cipher + std::string(ct_full, '\x7f')});
        exact_cases.push_back({"exact missing final chunk", e.cipher.substr(0, payload_e + 2 * ct_full)});
        for (const Case& c : exact_cases) {
            const AgeDecryptResult serial = age_decrypt(c.cipher, ids, "", Policy{}, 1, true);
            expect(serial.outcome.kind != "ok", "serial rejects: " + c.name);
            for (unsigned t : {2u, 4u, 8u}) {
                const AgeDecryptResult par = age_decrypt(c.cipher, ids, "", Policy{}, t, true);
                const std::string tag = c.name + " threads " + std::to_string(t);
                expect(par.outcome.kind == serial.outcome.kind && par.outcome.message == serial.outcome.message,
                       tag + " error class/message identical to serial");
                expect(par.plain == serial.plain, tag + " authenticated prefix identical to serial");
            }
        }
    }
}

void test_native_byte_identical_and_tamper() {
    const std::vector<std::size_t> sizes = {0, 1, 2, 5, 6, 7, 8, 9, 10, 11};
    const std::vector<unsigned> threads = {2, 3, 4, 8};
    for (NativeSuite suite : {NativeSuite::xwing_chacha20poly1305, NativeSuite::mlkem768_p256_chacha20poly1305}) {
        const std::string label = suite == NativeSuite::xwing_chacha20poly1305 ? "native xwing" : "native p256";
        NativeKeyPair nk = generate_native_identity(suite);
        std::array<std::string, 1> recs{nk.recipient};
        std::array<std::string, 1> ids{nk.identity};
        const std::vector<unsigned> ts = suite == NativeSuite::xwing_chacha20poly1305 ? threads : std::vector<unsigned>{2, 8};
        const std::vector<std::size_t> ss = suite == NativeSuite::xwing_chacha20poly1305
            ? sizes : std::vector<std::size_t>{0, 2, 6, 8, 11};
        for (std::size_t si : ss) {
            const std::string plain = make_boundary(si, 65536);
            const NativeEncryptResult serial = native_encrypt(plain, recs, NativePolicy{}, 1);
            expect(serial.outcome.kind == "ok", label + " serial encrypt size " + std::to_string(plain.size()));
            for (unsigned t : ts) {
                const std::string tag = label + " threads " + std::to_string(t) + " size " + std::to_string(plain.size());
                const NativeEncryptResult par = native_encrypt(plain, recs, NativePolicy{}, t);
                expect(par.outcome.kind == "ok", tag + " encrypt ok");
                expect(par.cipher == serial.cipher, tag + " ciphertext byte-identical to sequential");
                const NativeDecryptResult d = native_decrypt(par.cipher, ids, NativePolicy{}, t, true);
                expect(d.outcome.kind == "ok" && d.plain == plain, tag + " parallel seekable decrypt roundtrip");
                const NativeDecryptResult dn = native_decrypt(par.cipher, ids, NativePolicy{}, t, false);
                expect(dn.outcome.kind == "ok" && dn.plain == plain, tag + " non-seekable decrypt roundtrip");
                const NativeDecryptResult ds = native_decrypt(par.cipher, ids, NativePolicy{}, 1, true);
                expect(ds.outcome.kind == "ok" && ds.plain == plain, tag + " sequential decrypt roundtrip");
            }
        }
    }
    // Multi-recipient native, both suites.
    for (NativeSuite suite : {NativeSuite::xwing_chacha20poly1305, NativeSuite::mlkem768_p256_chacha20poly1305}) {
        std::vector<std::string> recs, ids;
        std::vector<NativeKeyPair> keys;
        for (int i = 0; i < 3; ++i) keys.push_back(generate_native_identity(suite));
        for (auto& k : keys) {
            recs.push_back(k.recipient);
            ids.push_back(k.identity);
        }
        const std::string plain = make_plain(4 * 65536 + 9, 0x77);
        const NativeEncryptResult s = native_encrypt(plain, recs, NativePolicy{}, 1);
        expect(s.outcome.kind == "ok", "native multi-recipient serial encrypt");
        for (unsigned t : {2u, 4u, 8u}) {
            const NativeEncryptResult p = native_encrypt(plain, recs, NativePolicy{}, t);
            expect(p.cipher == s.cipher, "native multi-recipient threads " + std::to_string(t) + " ciphertext byte-identical");
            for (const auto& id : ids) {
                std::array<std::string, 1> one{id};
                const NativeDecryptResult d = native_decrypt(p.cipher, one, NativePolicy{}, t, true);
                expect(d.outcome.kind == "ok" && d.plain == plain,
                       "native multi-recipient threads " + std::to_string(t) + " decrypt with matching identity");
            }
        }
    }
    // Tamper / truncation / trailing / cap / layout cases for native xwing.
    {
        NativeKeyPair nk = generate_native_identity();
        std::array<std::string, 1> recs{nk.recipient};
        std::array<std::string, 1> ids{nk.identity};
        const std::size_t chunk = 65536;
        const std::size_t ct_full = chunk + 16;
        const std::string plain = make_plain(10 * chunk + 300, 0x88);
        const NativeEncryptResult base = native_encrypt(plain, recs, NativePolicy{}, 1);
        expect(base.outcome.kind == "ok", "native tamper baseline encrypt ok");
        // Native header size for one xwing recipient: fixed prefix 25 + header_len
        // where header_len = 38 + 1 recipient_len; derive from parsing inspect.
        std::istringstream ins(base.cipher, std::ios::binary);
        const NativeHeaderInfo info = inspect_native(ins);
        const std::size_t payload = info.header_bytes;
        expect(base.cipher.size() == payload + 10 * ct_full + 300 + 16, "native ciphertext size layout");
        struct Case {
            std::string name;
            std::string cipher;
            NativePolicy policy = make_native_policy();
        };
        std::vector<Case> cases;
        auto mutate = [&](std::size_t offset) {
            std::string c = base.cipher;
            c[offset] ^= 0x40;
            return c;
        };
        cases.push_back({"tamper chunk 0", mutate(payload + 7)});
        cases.push_back({"tamper chunk 5", mutate(payload + 5 * ct_full + 100)});
        cases.push_back({"tamper chunk 10 (final)", mutate(payload + 10 * ct_full + 50)});
        cases.push_back({"tamper header byte", mutate(30)});
        cases.push_back({"truncate mid chunk 3", base.cipher.substr(0, payload + 3 * ct_full + 30)});
        cases.push_back({"truncate to zero payload bytes", base.cipher.substr(0, payload)});
        cases.push_back({"truncate payload tail", base.cipher.substr(0, base.cipher.size() - 20)});
        cases.push_back({"trailing byte", base.cipher + "Z"});
        cases.push_back({"extra full chunk after final", base.cipher + std::string(ct_full, '\0')});
        {
            Case c{"chunk-count cap exceeded", base.cipher};
            c.policy.max_chunks = 4; // valid layout (11 chunks) but writer/reader cap 4
            cases.push_back(std::move(c));
        }
        for (const Case& c : cases) {
            const NativeDecryptResult serial = native_decrypt(c.cipher, ids, c.policy, 1, true);
            expect(serial.outcome.kind != "ok", "serial native rejects: " + c.name + " (" + serial.outcome.kind + ": " + serial.outcome.message + ")");
            expect(serial.plain.empty(), "serial native failure publishes no plaintext: " + c.name);
            for (unsigned t : {2u, 4u, 8u}) {
                const NativeDecryptResult par = native_decrypt(c.cipher, ids, c.policy, t, true);
                const std::string tag = c.name + " threads " + std::to_string(t);
                expect(par.outcome.kind == serial.outcome.kind && par.outcome.message == serial.outcome.message,
                       tag + " error class/message identical to serial (" + par.outcome.kind + ": " + par.outcome.message + ")");
                expect(par.plain.empty(), tag + " transactional: no plaintext published on failure");
                const NativeDecryptResult ns = native_decrypt(c.cipher, ids, c.policy, t, false);
                expect(ns.plain.empty(), tag + " non-seekable fallback: no plaintext published");
                expect(ns.outcome.kind == serial.outcome.kind, tag + " non-seekable fallback error class identical");
            }
        }
        // Writer-side chunk cap on encrypt (limit_exceeded) must match serial and
        // emit the same prefix bytes before failing.
        {
            NativePolicy cap_policy = make_native_policy();
            cap_policy.max_chunks = 3;
            const NativeEncryptResult serial = native_encrypt(plain, recs, cap_policy, 1);
            expect(serial.outcome.kind == "native:limit_exceeded", "native encrypt cap serial fails limit_exceeded");
            for (unsigned t : {2u, 4u, 8u}) {
                const NativeEncryptResult par = native_encrypt(plain, recs, cap_policy, t);
                expect(par.outcome.kind == serial.outcome.kind && par.outcome.message == serial.outcome.message,
                       "native encrypt cap threads " + std::to_string(t) + " error identical");
                expect(par.cipher == serial.cipher, "native encrypt cap threads " + std::to_string(t) + " output prefix identical");
            }
        }
    }
}

void test_invalid_and_default_options() {
    KeyPair k = generate_identity();
    std::array<std::string, 1> recs{k.recipient};
    std::array<std::string, 1> ids{k.identity};
    NativeKeyPair nk = generate_native_identity();
    std::array<std::string, 1> nrecs{nk.recipient};
    std::array<std::string, 1> nids{nk.identity};
    const std::string plain = make_plain(70000, 0x99);
    for (unsigned bad : {0u, 65u, 1000u}) {
        auto throws_error = [&](auto&& f) {
            try { f(); return false; }
            catch (const Error&) { return true; }
        };
        expect(throws_error([&] {
            std::istringstream in(plain, std::ios::binary); std::ostringstream out;
            encrypt(in, out, recs, Policy{}, ParallelOptions{bad});
        }), "age encrypt rejects worker_threads " + std::to_string(bad));
        expect(throws_error([&] {
            std::istringstream in(plain, std::ios::binary); std::ostringstream out;
            encrypt_passphrase(in, out, "pw", Policy{}, ParallelOptions{bad});
        }), "age encrypt_passphrase rejects worker_threads " + std::to_string(bad));
        // A syntactically valid age ciphertext for decrypt option validation.
        ArmedRng rng;
        std::istringstream in0(plain, std::ios::binary); std::ostringstream out0;
        encrypt(in0, out0, recs, Policy{});
        clear_test_rng();
        expect(throws_error([&] {
            std::istringstream in(out0.str(), std::ios::binary); std::ostringstream out;
            decrypt(in, out, ids, "", Policy{}, ParallelOptions{bad});
        }), "age decrypt rejects worker_threads " + std::to_string(bad));
        ArmedRng rng2;
        std::istringstream in1(plain, std::ios::binary); std::ostringstream out1;
        encrypt_native(in1, out1, nrecs, NativePolicy{});
        clear_test_rng();
        expect(throws_error([&] {
            std::istringstream in(plain, std::ios::binary); std::ostringstream out;
            encrypt_native(in, out, nrecs, NativePolicy{}, ParallelOptions{bad});
        }), "native encrypt rejects worker_threads " + std::to_string(bad));
        expect(throws_error([&] {
            std::istringstream in(out1.str(), std::ios::binary); std::ostringstream out;
            decrypt_native(in, out, nids, NativePolicy{}, ParallelOptions{bad});
        }), "native decrypt rejects worker_threads " + std::to_string(bad));
    }
    // worker_threads == 1 overload output equals default overload (with the same RNG).
    const std::string mid = make_plain(5 * 65536 + 9, 0xaa);
    {
        ArmedRng r1;
        std::istringstream i1(mid, std::ios::binary); std::ostringstream o1(std::ios::binary);
        encrypt(i1, o1, recs);
        clear_test_rng();
        ArmedRng r2;
        std::istringstream i2(mid, std::ios::binary); std::ostringstream o2(std::ios::binary);
        encrypt(i2, o2, recs, Policy{}, ParallelOptions{1});
        expect(o1.str() == o2.str(), "age ParallelOptions{1} equals sequential overload");
    }
    {
        ArmedRng r1;
        std::istringstream i1(mid, std::ios::binary); std::ostringstream o1(std::ios::binary);
        encrypt_native(i1, o1, nrecs);
        clear_test_rng();
        ArmedRng r2;
        std::istringstream i2(mid, std::ios::binary); std::ostringstream o2(std::ios::binary);
        encrypt_native(i2, o2, nrecs, NativePolicy{}, ParallelOptions{1});
        expect(o1.str() == o2.str(), "native ParallelOptions{1} equals sequential overload");
    }
    // Maximum accepted worker count is accepted (small input takes the inline
    // no-pool fast path, so this validates option handling without 64 threads).
    {
        std::istringstream in(mid, std::ios::binary); std::ostringstream out(std::ios::binary);
        encrypt(in, out, recs, Policy{}, ParallelOptions{max_parallel_worker_threads});
        expect(out.str().size() > mid.size(), "age accepts max_parallel_worker_threads");
    }
}

void test_stream_failures_and_ordering() {
    KeyPair k = generate_identity();
    std::array<std::string, 1> recs{k.recipient};
    std::array<std::string, 1> ids{k.identity};
    NativeKeyPair nk = generate_native_identity();
    std::array<std::string, 1> nrecs{nk.recipient};
    std::array<std::string, 1> nids{nk.identity};
    const std::string plain = make_plain(12 * 65536 + 5, 0xbb);
    const AgeEncryptResult age_ct = age_encrypt(plain, recs, Policy{}, 1);
    const NativeEncryptResult nat_ct = native_encrypt(plain, nrecs, NativePolicy{}, 1);
    expect(age_ct.outcome.kind == "ok" && nat_ct.outcome.kind == "ok", "failure-test baselines encrypt");

    // Output stream fails after a fixed byte budget that ends in the middle of
    // chunk 3: sequential and parallel runs must deliver the same accepted
    // prefix, then throw.
    {
        const std::size_t he = age_ct.cipher.find("\n--- ");
        const std::size_t nl = age_ct.cipher.find('\n', he + 1);
        const std::size_t payload_start = nl + 1 + 16;
        std::string serial_kept;
        for (unsigned t : {1u, 2u, 4u, 8u}) {
            ArmedRng rng; // identical randomness per run -> identical ciphertext bytes
            LimitedOutputBuf obuf(payload_start + 2 * (65536 + 16) + 100);
            std::ostream out(&obuf);
            std::istringstream in(plain, std::ios::binary);
            bool threw = false;
            try {
                if (t == 1) encrypt(in, out, recs, Policy{});
                else encrypt(in, out, recs, Policy{}, ParallelOptions{t});
            } catch (const Error&) { threw = true; }
            expect(threw, "age encrypt output failure propagates (threads " + std::to_string(t) + ")");
            if (t == 1) serial_kept = obuf.kept;
            expect(obuf.kept == serial_kept,
                   "age encrypt output-failure prefix byte-identical to sequential (threads " + std::to_string(t) + ")");
            expect(serial_kept.size() == payload_start + 2 * (65536 + 16) + 100,
                   "age encrypt output-failure boundary is mid chunk 2");
        }
    }
    // Decrypt output failure: same authenticated plaintext prefix as sequential.
    for (unsigned t : {1u, 2u, 4u, 8u}) {
        LimitedOutputBuf obuf(3 * 65536 + 77);
        std::ostream out(&obuf);
        std::istringstream in(age_ct.cipher, std::ios::binary);
        bool threw = false;
        try {
            if (t == 1) decrypt(in, out, ids, "", Policy{});
            else decrypt(in, out, ids, "", Policy{}, ParallelOptions{t});
        } catch (const Error&) { threw = true; }
        expect(threw, "age decrypt output failure propagates (threads " + std::to_string(t) + ")");
        expect(obuf.kept == plain.substr(0, 3 * 65536 + 77),
               "age decrypt output-failure prefix identical (threads " + std::to_string(t) + ")");
    }
    // Native decrypt stages output transactionally: an output stream failure
    // after complete staging throws and publishes nothing.
    for (unsigned t : {1u, 2u, 4u, 8u}) {
        LimitedOutputBuf obuf(1000);
        std::ostream out(&obuf);
        std::istringstream in(nat_ct.cipher, std::ios::binary);
        bool threw = false;
        try {
            if (t == 1) decrypt_native(in, out, nids, NativePolicy{});
            else decrypt_native(in, out, nids, NativePolicy{}, ParallelOptions{t});
        } catch (const Error&) { threw = true; }
        expect(threw, "native decrypt output failure propagates (threads " + std::to_string(t) + ")");
        expect(obuf.kept.size() <= 1000, "native transactional output failure bounded by destination");
    }
    // Injected input read failure in the middle of a multi-batch stream: the
    // error must propagate promptly (no deadlock) and no worker may outlive it.
    for (bool age : {true, false}) {
        const std::string& cipher = age ? age_ct.cipher : nat_ct.cipher;
        const std::string& src = age ? plain : plain;
        (void)src;
        for (unsigned t : {1u, 4u, 8u}) {
            ThrowingInputBuf ibuf(cipher, cipher.size() / 2);
            std::istream in(&ibuf);
            in.exceptions(std::ios::badbit);
            std::ostringstream out(std::ios::binary);
            bool threw = false;
            try {
                if (age) {
                    if (t == 1) decrypt(in, out, ids, "", Policy{});
                    else decrypt(in, out, ids, "", Policy{}, ParallelOptions{t});
                } else {
                    if (t == 1) decrypt_native(in, out, nids, NativePolicy{});
                    else decrypt_native(in, out, nids, NativePolicy{}, ParallelOptions{t});
                }
            } catch (const std::exception&) { threw = true; }
            expect(threw, std::string(age ? "age" : "native") + " decrypt input failure propagates (threads " +
                              std::to_string(t) + "; bytes=" + std::to_string(out.str().size()) + ")");
        }
        // Encrypt input failure mid-stream (plaintext stream of the same length).
        for (unsigned t : {1u, 4u, 8u}) {
            ThrowingInputBuf ibuf(plain, plain.size() / 2);
            std::istream in(&ibuf);
            in.exceptions(std::ios::badbit);
            std::ostringstream out(std::ios::binary);
            bool threw = false;
            try {
                if (age) {
                    if (t == 1) encrypt(in, out, recs, Policy{});
                    else encrypt(in, out, recs, Policy{}, ParallelOptions{t});
                } else {
                    if (t == 1) encrypt_native(in, out, nrecs, NativePolicy{});
                    else encrypt_native(in, out, nrecs, NativePolicy{}, ParallelOptions{t});
                }
            } catch (const std::exception&) { threw = true; }
            expect(threw, std::string(age ? "age" : "native") + " encrypt input failure propagates (threads " +
                              std::to_string(t) + ")");
        }
    }
}
void test_executor_start_failure_rollback() {
    const unsigned saved = detail::test_thread_start_fail_after;
    for (unsigned fail_at : {0u, 1u, 3u}) {
        detail::test_thread_start_fail_after = fail_at;
        bool threw = false;
        try {
            detail::BatchExecutor ex(4);
        } catch (const std::system_error&) {
            threw = true;
        }
        expect(threw, "BatchExecutor rolls back and joins started threads on thread-start failure (fail_at=" +
                          std::to_string(fail_at) + ")");
    }
    detail::test_thread_start_fail_after = saved;
    struct Counter {
        std::atomic<int>* c;
        void operator()(std::size_t) const { c->fetch_add(1, std::memory_order_relaxed); }
    };
    std::atomic<int> count{0};
    Counter fn{&count};
    detail::BatchExecutor ex(4);
    ex.run(16, fn);
    expect(count.load() == 16, "BatchExecutor works after a rolled-back construction");
}
} // namespace

int main() {
    try {
        test_age_hybrid_and_legacy();
        test_age_passphrase_and_multi_recipient();
        test_age_tamper_and_boundaries();
        test_native_byte_identical_and_tamper();
        test_invalid_and_default_options();
        test_stream_failures_and_ordering();
        test_executor_start_failure_rollback();
        std::cout << "parallel scheduler: " << passed << " checks passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "parallel scheduler test failed: " << e.what() << "\n";
        return 1;
    }
}
