#include "internal.hpp"
#include "parallel.hpp"
#include "recipient.hpp"
#include "ssh.hpp"
#include "tag.hpp"
#include <algorithm>
#include <cstdint>
#include <exception>
#include <istream>
#include <iterator>
#include <limits>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <utility>

namespace bloom::seal {
using namespace detail;
using namespace crypto;
using namespace recipient;

namespace {
constexpr std::string_view magic = "age-encryption.org/v1";

// Immutable age v1 payload framing descriptor.
struct PayloadSuite {
    std::size_t chunk_size;
    std::size_t salt_size;
    std::size_t file_key_size;
    std::string_view payload_info;
    std::string_view header_info;
};
inline constexpr PayloadSuite age_v1_payload{
    .chunk_size = 65536,
    .salt_size = 16,
    .file_key_size = 16,
    .payload_info = "payload",
    .header_info = "header",
};
inline constexpr std::uint64_t chunk_ciphertext_size =
    age_v1_payload.chunk_size + crypto::chacha20_poly1305.tag_size;

struct Header {
    std::vector<Stanza> stanzas;
    std::string mac_input;
    Bytes mac;
};

void write(std::ostream& out, View b) {
    if (!b.empty()) out.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
    check(out.good(), "output write failed");
}
void write(std::ostream& out, std::string_view s) { write(out, bytes(s)); }

std::string line(std::istream& in, std::size_t limit) {
    std::string s;
    char c;
    while (in.get(c)) {
        if (c == '\n') return s;
        check(s.size() < limit, "line exceeds limit");
        s += c;
    }
    throw Error("unterminated line or input error");
}

std::vector<std::string> tokens(std::string_view s) {
    std::vector<std::string> out;
    while (true) {
        auto pos = s.find(' ');
        auto v = s.substr(0, pos);
        check(!v.empty() && std::all_of(v.begin(), v.end(), [](unsigned char c) { return c >= 33 && c <= 126; }),
              "invalid stanza argument");
        out.emplace_back(v);
        if (pos == s.npos) break;
        s.remove_prefix(pos + 1);
        check(out.size() < 128, "too many stanza arguments");
    }
    return out;
}

Stanza make_stanza(std::string_view text) {
    auto parts = tokens(text);
    Stanza st;
    st.type = std::move(parts.front());
    st.args.assign(std::make_move_iterator(parts.begin() + 1), std::make_move_iterator(parts.end()));
    return st;
}

// Token-level syntax of a stanza as it will appear on the wire: type and
// arguments are non-empty printable ASCII tokens with no spaces, newlines or
// control characters. Applied to incoming stanzas and, critically, to all
// outgoing (including plugin-generated) stanzas before any byte is written.
void validate_stanza_syntax(const Stanza& s) {
    check(!s.type.empty() && s.type.size() <= 1024, "malformed stanza type");
    for (unsigned char c : s.type) check(c >= 33 && c <= 126, "malformed stanza type");
    check(s.args.size() <= 127, "too many stanza arguments");
    std::size_t line_size = 3 + s.type.size(); // "-> " + type
    for (const auto& a : s.args) {
        check(!a.empty() && a.size() <= 4096, "malformed stanza argument");
        for (unsigned char c : a) check(c >= 33 && c <= 126, "malformed stanza argument");
        line_size += 1 + a.size();
    }
    // The parser reads opening lines with a 4096-byte limit; an outgoing
    // stanza that could not be parsed back must be rejected before emission.
    check(line_size <= 4096, "stanza opening line exceeds limit");
}

// Structural validation shared by incoming headers and outgoing stanza sets.
// Unknown stanza types (grease or plugin-defined) remain opaque and are kept in
// the header MAC; known types must match their exact age shape.
void validate_stanza_shapes(const std::vector<Stanza>& stanzas) {
    check(!stanzas.empty(), "empty recipient header");
    for (const auto& s : stanzas) {
        validate_stanza_syntax(s);
        if (const WrapSuite* suite = wrap_suite_for_stanza(s.type)) {
            check(s.args.size() == 1 && s.body.size() == suite->body_size, "malformed asymmetric stanza");
            check(unb64(s.args[0]).size() == suite->share_size, "invalid encapsulation length");
        } else if (s.type == scrypt_suite.stanza_type) {
            check(stanzas.size() == 1 && s.args.size() == 2 && s.body.size() == scrypt_suite.body_size,
                  "invalid or mixed scrypt stanza");
            check(unb64(s.args[0]).size() == scrypt_suite.salt_size, "invalid scrypt salt");
            (void)parse_scrypt_work_factor(s.args[1]);
        } else if (s.type == "ssh-ed25519" || s.type == "ssh-rsa") {
            ssh::validate_stanza_shape(s);
        } else if (tag::is_tag_stanza(s.type)) {
            tag::validate_stanza_shape(s);
        }
        // Unknown stanza types (including plugin and grease stanzas) are
        // preserved in the MAC and ignored for age forward compatibility.
    }
}

void validate(const Header& h) {
    validate_stanza_shapes(h.stanzas);
}

Header parse(std::istream& in, const PolicyLimits& limits) {
    Header h;
    std::size_t used = 0;
    auto read = [&](std::size_t cap) {
        auto s = line(in, cap);
        used += s.size() + 1;
        check(used <= limits.max_header_bytes, "header exceeds limit");
        return s;
    };
    auto first = read(128);
    check(first == magic, "unsupported format/version (binary bloom-seal v1 wire format expected)");
    h.mac_input = first + "\n";
    for (;;) {
        auto l = read(4096);
        if (l.starts_with("--- ")) {
            h.mac = unb64(std::string_view(l).substr(4));
            check(h.mac.size() == 32, "invalid header MAC");
            h.mac_input += "---";
            break;
        }
        check(l.starts_with("-> "), "expected stanza");
        check(h.stanzas.size() < limits.max_recipients, "too many recipient stanzas");
        h.mac_input += l + "\n";
        Stanza s = make_stanza(std::string_view(l).substr(3));
        std::string body;
        for (;;) {
            auto b = read(64);
            h.mac_input += b + "\n";
            body += b;
            if (b.size() < 64) break;
        }
        s.body = unb64(body);
        h.stanzas.push_back(std::move(s));
    }
    validate(h);
    return h;
}

bool all_pq(const Header& h) {
    return std::all_of(h.stanzas.begin(), h.stanzas.end(), [](const Stanza& s) {
        if (const WrapSuite* suite = wrap_suite_for_stanza(s.type)) return suite->hybrid;
        return is_postquantum_stanza(s.type);
    });
}

bool has_unknown(const Header& h) {
    return std::any_of(h.stanzas.begin(), h.stanzas.end(), [](const Stanza& s) { return !is_known_stanza(s.type); });
}

void emit_header(std::ostream& out, const std::vector<Stanza>& stanzas, View file_key, const PolicyLimits& limits) {
    // Validate every outgoing stanza structure and bound before building or
    // writing anything, so plugin-generated or caller-derived stanzas can never
    // produce a malformed header or partial output.
    check(!stanzas.empty() && stanzas.size() <= limits.max_recipients, "invalid recipient count");
    validate_stanza_shapes(stanzas);
    for (const auto& s : stanzas) {
        check(s.body.size() <= limits.max_header_bytes, "stanza body exceeds header limit");
    }
    std::string h = std::string(magic) + "\n";
    for (const auto& s : stanzas) {
        h += "-> ";
        h += s.type;
        for (const auto& a : s.args) {
            h += " ";
            h += a;
        }
        h += "\n";
        auto b = b64(s.body);
        std::size_t off = 0;
        while (b.size() - off >= 64) {
            h += b.substr(off, 64) + "\n";
            off += 64;
        }
        h += b.substr(off) + "\n";
        check(h.size() <= limits.max_header_bytes, "header exceeds limit");
    }
    h += "---";
    auto mk = hkdf(file_key, View{}, age_v1_payload.header_info);
    auto m = b64(hmac(mk, bytes(h)));
    h += " " + m + "\n";
    check(h.size() <= limits.max_header_bytes, "header exceeds limit");
    // All validation succeeded; emit the complete header in one write.
    write(out, h);
}

void increment(Nonce& n) {
    for (int i = 10; i >= 0; --i) {
        if (++n[static_cast<std::size_t>(i)] != 0) return;
    }
    throw Error("chunk counter exhausted");
}

// Same nonce layout as increment(): 11-byte big-endian chunk counter followed
// by the final-chunk flag. Used by the parallel scheduler for chunk index i.
Nonce chunk_nonce(std::uint64_t index, bool final) {
    Nonce nonce{};
    for (int i = 10; i >= 0; --i) {
        nonce[static_cast<std::size_t>(i)] = static_cast<Byte>(index & 0xff);
        index >>= 8;
    }
    nonce[11] = static_cast<Byte>(final ? 1 : 0);
    return nonce;
}

std::size_t read_chunk(std::istream& in, std::span<Byte> b) {
    in.read(reinterpret_cast<char*>(b.data()), static_cast<std::streamsize>(b.size()));
    check(!in.bad() && (!in.fail() || in.eof()), "input read failed");
    return static_cast<std::size_t>(in.gcount());
}

bool end(std::istream& in) {
    if (in.eof()) return true;
    auto c = in.peek();
    check(!in.bad() && (!in.fail() || in.eof()), "input read failed");
    return c == std::char_traits<char>::eof();
}

void encrypt_payload(std::istream& in, std::ostream& out, View file_key) {
    auto salt = random_bytes(age_v1_payload.salt_size);
    write(out, salt);
    auto key = hkdf(file_key, salt, age_v1_payload.payload_info);
    Nonce nonce{};
    Secret block(age_v1_payload.chunk_size);
    for (;;) {
        auto n = read_chunk(in, std::span<Byte>(block.data(), block.size()));
        bool final = end(in);
        nonce[11] = static_cast<Byte>(final);
        write(out, seal(key, nonce, View(block).first(n)));
        if (final) break;
        increment(nonce);
    }
}

void decrypt_payload(std::istream& in, std::ostream& out, View file_key, View salt) {
    auto key = hkdf(file_key, salt, age_v1_payload.payload_info);
    Nonce nonce{};
    Bytes ct(age_v1_payload.chunk_size + chacha20_poly1305.tag_size);
    bool first = true;
    for (;;) {
        auto n = read_chunk(in, ct);
        if (n == 0) throw Error("missing or truncated final chunk");
        if (n < ct.size()) {
            // EOF: the remaining bytes must be the single final chunk.
            check(n >= chacha20_poly1305.tag_size, "missing or truncated final chunk");
            check(first || n != chacha20_poly1305.tag_size, "invalid empty final chunk");
            nonce[11] = 1;
            auto plaintext = open(key, nonce, View(ct).first(n));
            if (!plaintext) throw AuthenticationError("payload authentication failed");
            write(out, *plaintext);
            break;
        }
        // Full chunk: like the reference age stream, try it as non-final first
        // (a full-length final chunk is retried with the final flag).
        nonce[11] = 0;
        auto plaintext = open(key, nonce, View(ct).first(n));
        if (plaintext) {
            write(out, *plaintext);
            first = false;
            increment(nonce);
            continue;
        }
        nonce[11] = 1;
        auto final_plaintext = open(key, nonce, View(ct).first(n));
        if (!final_plaintext) throw AuthenticationError("payload authentication failed");
        write(out, *final_plaintext);
        // A final chunk must be followed by EOF. The authenticated chunk above
        // is emitted before this trailing-data error, as in the reference API.
        char c;
        check(!in.get(c) && in.eof(), in.bad() ? "input read failed" : "trailing data after final chunk");
        break;
    }
}

// ---------------------------------------------------------------------------
// Opt-in bounded parallel payload scheduler (ParallelOptions). All stream I/O
// runs on the calling thread; workers only seal/open independent chunks.
// Chunk counters and the final flag are derived exactly as in the sequential
// loops above (big-endian 11-byte counter || final flag), so nonces are unique
// and ciphertext bytes are identical for the same input and salt/file key.
// Every chunk is authenticated and validated by emit() in stream order before
// it is written; emit() mirrors the sequential checks and error order.
// ---------------------------------------------------------------------------
constexpr std::size_t age_full_chunk_ciphertext_size =
    age_v1_payload.chunk_size + crypto::chacha20_poly1305.tag_size;

void check_worker_threads(unsigned workers) {
    if (workers < 1 || workers > detail::max_worker_threads)
        throw Error("worker thread count must be between 1 and " + std::to_string(detail::max_worker_threads));
}

constexpr std::size_t parallel_batch_capacity(unsigned workers) {
    return static_cast<std::size_t>(workers) * 2;
}

void encrypt_payload_parallel(std::istream& in, std::ostream& out, View file_key, unsigned workers) {
    auto salt = random_bytes(age_v1_payload.salt_size);
    write(out, salt);
    auto key = hkdf(file_key, salt, age_v1_payload.payload_info);
    struct Slot {
        // Cleansed owning buffer: plaintext chunks are wiped on destruction
        // (including when a batch fails or is discarded).
        Secret plain;
        Bytes ct;
        std::size_t n = 0;
        bool final = false;
    };
    struct Batch {
        std::vector<Slot> slots;
        std::size_t count = 0;
        bool done = false;
        std::uint64_t base_index = 0;
        void prepare(std::size_t cap) {
            slots.resize(cap);
            for (auto& s : slots) s.plain.resize(age_v1_payload.chunk_size);
        }
    };
    std::uint64_t next_index = 0;
    auto fill = [&](Batch& b) {
        b.count = 0;
        b.done = false;
        b.base_index = next_index;
        while (b.count < b.slots.size()) {
            Slot& s = b.slots[b.count];
            s.ct.clear();
            s.n = read_chunk(in, std::span<Byte>(s.plain.data(), s.plain.size()));
            s.final = end(in);
            ++b.count;
            ++next_index;
            if (s.final) {
                b.done = true;
                break;
            }
        }
    };
    auto work = [&](Batch& b, std::size_t i) {
        Slot& s = b.slots[i];
        s.ct = seal(key, chunk_nonce(b.base_index + i, s.final),
                    View(s.plain.data(), s.plain.size()).first(s.n));
    };
    auto emit = [&](Batch& b, bool) {
        for (std::size_t i = 0; i < b.count; ++i) write(out, View(b.slots[i].ct));
    };
    detail::run_batch_pipeline<Batch>(workers, parallel_batch_capacity(workers), fill, work, emit);
}

void decrypt_payload_parallel(std::istream& in, std::ostream& out, View file_key, View salt, unsigned workers) {
    auto key = hkdf(file_key, salt, age_v1_payload.payload_info);
    constexpr std::size_t full = age_full_chunk_ciphertext_size;
    constexpr std::size_t tag = crypto::chacha20_poly1305.tag_size;
    struct Slot {
        std::vector<Byte> ct;
        std::size_t n = 0;
        std::optional<Secret> nonfinal;
        std::optional<Secret> final_pt;
    };
    struct Batch {
        std::vector<Slot> slots;
        std::size_t count = 0;
        bool done = false;
        std::uint64_t base_index = 0;
        void prepare(std::size_t cap) {
            slots.resize(cap);
            for (auto& s : slots) s.ct.resize(full);
        }
    };
    std::uint64_t next_index = 0;
    auto fill = [&](Batch& b) {
        b.count = 0;
        b.done = false;
        b.base_index = next_index;
        while (b.count < b.slots.size()) {
            Slot& s = b.slots[b.count];
            s.nonfinal.reset();
            s.final_pt.reset();
            s.n = read_chunk(in, std::span<Byte>(s.ct.data(), full));
            if (s.n == 0) {
                // EOF before any byte of the next chunk: no further chunk data.
                b.done = true;
                break;
            }
            ++b.count;
            ++next_index;
            if (s.n < full) {
                // read_chunk() hit EOF (short read): this must be the final chunk.
                b.done = true;
                break;
            }
        }
    };
    auto work = [&](Batch& b, std::size_t i) {
        Slot& s = b.slots[i];
        const std::uint64_t index = b.base_index + i;
        if (s.n == full) {
            s.nonfinal = open(key, chunk_nonce(index, false), View(s.ct.data(), s.n));
            if (!s.nonfinal) s.final_pt = open(key, chunk_nonce(index, true), View(s.ct.data(), s.n));
        } else if (s.n >= tag) {
            s.final_pt = open(key, chunk_nonce(index, true), View(s.ct.data(), s.n));
        }
    };
    bool first = true;
    auto emit = [&](Batch& b, bool have_next) {
        if (b.count == 0) throw Error("missing or truncated final chunk");
        for (std::size_t i = 0; i < b.count; ++i) {
            Slot& s = b.slots[i];
            if (s.n == 0) throw Error("missing or truncated final chunk");
            if (s.n < full) {
                // Short/EOF chunk: same checks and order as decrypt_payload().
                check(s.n >= tag, "missing or truncated final chunk");
                check(first || s.n != tag, "invalid empty final chunk");
                if (!s.final_pt) throw AuthenticationError("payload authentication failed");
                write(out, *s.final_pt);
                if (i + 1 < b.count || have_next) throw Error("trailing data after final chunk");
                return;
            }
            if (s.nonfinal) {
                write(out, *s.nonfinal);
                first = false;
                continue;
            }
            if (!s.final_pt) throw AuthenticationError("payload authentication failed");
            write(out, *s.final_pt);
            if (i + 1 < b.count || have_next) throw Error("trailing data after final chunk");
            return;
        }
        // No final chunk in this batch: valid only if more data follows.
        if (!have_next) throw Error("missing or truncated final chunk");
    };
    detail::run_batch_pipeline<Batch>(workers, parallel_batch_capacity(workers), fill, work, emit);
}

void encrypt_impl(std::istream& in, std::ostream& out, std::span<const std::string> recipients,
                  const Policy& p, unsigned workers) {
    const PolicyLimits limits = resolve_policy(p);
    if (!limits.encryption_allowed) throw PolicyError("legacy-decrypt-only profile permits decryption only");
    check(!recipients.empty() && recipients.size() <= limits.max_recipients, "invalid recipient count");
    auto fk = random_secret(age_v1_payload.file_key_size);
    std::vector<Stanza> stanzas;
    std::vector<std::string> labels;
    bool first = true;
    for (const auto& r : recipients) {
        WrappedStanzas w = wrap_file_key(r, fk, p);
        if (first) {
            labels = w.labels;
            first = false;
        } else if (w.labels != labels) {
            auto has_pq = [](const std::vector<std::string>& l) {
                return std::find(l.begin(), l.end(), "postquantum") != l.end();
            };
            throw PolicyError(has_pq(labels) != has_pq(w.labels)
                ? "incompatible recipients: can't mix post-quantum and classic recipients"
                : "incompatible recipients: recipient labels cannot be combined");
        }
        for (auto& s : w.stanzas) {
            check(stanzas.size() < limits.max_recipients, "too many recipient stanzas");
            stanzas.push_back(std::move(s));
        }
    }
    check(!stanzas.empty(), "invalid recipient count");
    if (limits.require_pq) {
        if (std::find(labels.begin(), labels.end(), "postquantum") == labels.end())
            throw PolicyError("recipient profile cannot satisfy hybrid-only policy");
    }
    emit_header(out, stanzas, fk, limits);
    if (workers == 1) encrypt_payload(in, out, fk);
    else encrypt_payload_parallel(in, out, fk, workers);
}

void encrypt_passphrase_impl(std::istream& in, std::ostream& out, std::string_view password,
                             const Policy& p, unsigned workers) {
    const PolicyLimits limits = resolve_policy(p);
    if (!limits.encryption_allowed) throw PolicyError("legacy-decrypt-only profile permits decryption only");
    if (limits.require_pq) throw PolicyError("passphrase profile cannot satisfy hybrid-only policy");
    check(!password.empty(), "empty passphrase refused");
    auto fk = random_secret(age_v1_payload.file_key_size);
    std::vector<Stanza> stanzas;
    stanzas.push_back(wrap_passphrase(password, fk, p));
    emit_header(out, stanzas, fk, limits);
    if (workers == 1) encrypt_payload(in, out, fk);
    else encrypt_payload_parallel(in, out, fk, workers);
}

void decrypt_impl(std::istream& in, std::ostream& out, std::span<const std::string> identities,
                  std::string_view password, const Policy& p, unsigned workers) {
    const PolicyLimits limits = resolve_policy(p);
    auto h = parse(in, limits);
    if (limits.reject_unknown_stanzas && has_unknown(h)) {
        // Unknown includes plugin and grease stanzas: they are authenticated by
        // the header MAC but are never treated as post-quantum or matched.
        if (limits.require_pq)
            throw PolicyError("header contains unknown or grease stanzas and does not satisfy hybrid-only policy");
        throw PolicyError("header contains unknown or grease stanzas rejected by policy");
    }
    if (limits.require_pq && !all_pq(h)) throw PolicyError("header does not satisfy hybrid-only policy");
    auto fk = unwrap_file_key(h.stanzas, identities, password, p);
    if (!fk) throw AuthenticationError("no matching identity or incorrect passphrase");
    if (fk->size() != age_v1_payload.file_key_size) throw AuthenticationError("invalid file key length");
    auto k = hkdf(*fk, View{}, age_v1_payload.header_info);
    auto m = hmac(k, bytes(h.mac_input));
    if (!constant_time_equal(m, h.mac)) throw AuthenticationError("header authentication failed");
    // The 16-byte payload nonce is read during setup, before stream decryption
    // begins (matching the reference API's header/nonce boundary).
    Bytes salt(age_v1_payload.salt_size);
    check(read_chunk(in, salt) == age_v1_payload.salt_size, "truncated payload nonce");
    if (workers == 1) decrypt_payload(in, out, *fk, salt);
    else decrypt_payload_parallel(in, out, *fk, salt, workers);
}
}

void encrypt(std::istream& in, std::ostream& out, std::span<const std::string> recipients, const Policy& p) {
    encrypt_impl(in, out, recipients, p, 1);
}

void encrypt(std::istream& in, std::ostream& out, std::span<const std::string> recipients,
             const Policy& p, ParallelOptions options) {
    check_worker_threads(options.worker_threads);
    encrypt_impl(in, out, recipients, p, options.worker_threads);
}

void encrypt_passphrase(std::istream& in, std::ostream& out, std::string_view password, const Policy& p) {
    encrypt_passphrase_impl(in, out, password, p, 1);
}

void encrypt_passphrase(std::istream& in, std::ostream& out, std::string_view password,
                        const Policy& p, ParallelOptions options) {
    check_worker_threads(options.worker_threads);
    encrypt_passphrase_impl(in, out, password, p, options.worker_threads);
}

void decrypt(std::istream& in, std::ostream& out, std::span<const std::string> identities,
             std::string_view password, const Policy& p) {
    decrypt_impl(in, out, identities, password, p, 1);
}

void decrypt(std::istream& in, std::ostream& out, std::span<const std::string> identities,
             std::string_view password, const Policy& p, ParallelOptions options) {
    check_worker_threads(options.worker_threads);
    decrypt_impl(in, out, identities, password, p, options.worker_threads);
}

HeaderInfo inspect(std::istream& in, const Policy& p) {
    const PolicyLimits limits = resolve_policy(p);
    auto h = parse(in, limits);
    HeaderInfo r;
    r.header_bytes = h.mac_input.size() + 1 + 43 + 1;
    for (const auto& s : h.stanzas) {
        r.recipient_types.push_back(s.type);
        if (!is_known_stanza(s.type)) r.unknown_recipient_types.push_back(s.type);
        if (is_deprecated_stanza(s.type)) r.deprecated_recipient_types.push_back(s.type);
    }
    r.all_hybrid_pq = all_pq(h);
    return r;
}

void armor(std::istream& in, std::ostream& out) {
    write(out, "-----BEGIN AGE ENCRYPTED FILE-----\n");
    Bytes block(48);
    for (;;) {
        auto n = read_chunk(in, block);
        if (n) write(out, b64(View(block).first(n), true) + "\n");
        if (end(in)) break;
    }
    write(out, "-----END AGE ENCRYPTED FILE-----\n");
}

// Reads one line, stripping LF and one optional trailing CR. Returns false only at
// EOF before any byte was read; a final line without LF is still returned.
bool armor_line(std::istream& in, std::string& s, std::size_t limit) {
    s.clear();
    char c;
    while (in.get(c)) {
        if (c == '\n') {
            if (!s.empty() && s.back() == '\r') s.pop_back();
            return true;
        }
        check(s.size() < limit, "line exceeds limit");
        s += c;
    }
    check(!in.bad() && in.eof(), "armor read failed");
    if (s.empty()) return false;
    if (s.back() == '\r') s.pop_back();
    return true;
}

bool armor_space(unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; }

void dearmor(std::istream& in, std::ostream& out) {
    // Strict PEM (RFC 7468): exact boundary lines, canonical padded base64 lines of
    // at most 64 columns, only a final short line, and only bounded whitespace
    // outside the block (age permits LF or CRLF line endings).
    constexpr std::size_t max_whitespace = 1024;
    auto blank = [](std::string_view s) {
        return std::all_of(s.begin(), s.end(), [](char c) { return armor_space(static_cast<unsigned char>(c)); });
    };
    std::string s;
    std::size_t ws = 0;
    for (;;) {
        check(armor_line(in, s, 1024), "invalid armor preamble");
        if (blank(s)) {
            ws += s.size() + 1;
            check(ws <= max_whitespace, "too much leading whitespace");
            continue;
        }
        check(s == "-----BEGIN AGE ENCRYPTED FILE-----", "invalid armor preamble");
        break;
    }
    bool last = false;
    for (;;) {
        check(armor_line(in, s, 1024), "unterminated armor");
        if (s == "-----END AGE ENCRYPTED FILE-----") break;
        check(!last && !s.empty() && s.size() <= 64, "invalid armored line");
        write(out, unb64(s, true));
        last = s.size() < 64 || s.ends_with('=');
    }
    char c;
    std::size_t trailing = 0;
    while (in.get(c)) {
        check(armor_space(static_cast<unsigned char>(c)), "trailing armor data");
        check(++trailing <= max_whitespace, "too much trailing whitespace");
    }
    check(!in.bad() && in.eof(), "armor read failed");
}

// ---------------------------------------------------------------------------
// Random-access age payload reader (C2SP age "Payload" / STREAM chunks).
// ---------------------------------------------------------------------------
struct RandomAccessReader::Impl {
    std::istream* in = nullptr;
    Secret key{0};
    std::uint64_t payload_start = 0; // absolute stream offset of the first ciphertext chunk
    std::uint64_t chunk_count = 0;
    std::uint64_t final_ct_len = 0;
    std::uint64_t final_plain_len = 0;
    std::uint64_t plaintext_size = 0;
    // Half-open ranges of chunk indexes that have been authenticated at least once.
    std::vector<std::pair<std::uint64_t, std::uint64_t>> verified;
    // Latched after any authentication failure or detected tampering/truncation:
    // previously reported verification results are no longer trustworthy.
    bool integrity_failed = false;

    void invalidate() noexcept {
        integrity_failed = true;
        verified.clear();
    }
    void ensure_usable() const {
        if (integrity_failed)
            throw AuthenticationError("random-access verification state invalidated by an earlier authentication failure");
    }

    void seek_to(std::uint64_t pos) {
        if (pos > static_cast<std::uint64_t>(std::numeric_limits<std::streamoff>::max()))
            throw Error("input offset exceeds stream limits");
        in->clear();
        in->seekg(static_cast<std::streamoff>(pos), std::ios::beg);
        check(in->good(), "input seek failed");
    }
    void mark_verified(std::uint64_t idx) {
        std::uint64_t lo = idx, hi = idx + 1;
        auto it = verified.begin();
        while (it != verified.end() && it->second < lo) ++it;
        while (it != verified.end() && it->first <= hi) {
            lo = std::min(lo, it->first);
            hi = std::max(hi, it->second);
            it = verified.erase(it);
        }
        verified.insert(it, {lo, hi});
    }
    Secret decrypt_chunk(std::uint64_t index) {
        ensure_usable();
        if (index >= chunk_count) throw Error("payload chunk index out of range");
        const bool final = index + 1 == chunk_count;
        const std::uint64_t len = final ? final_ct_len : chunk_ciphertext_size;
        // Validate offset arithmetic before converting to a stream offset.
        if (index > (std::numeric_limits<std::uint64_t>::max() - payload_start) / chunk_ciphertext_size)
            throw Error("payload chunk offset arithmetic overflow");
        const std::uint64_t off = payload_start + index * chunk_ciphertext_size;
        const std::uint64_t max_stream = static_cast<std::uint64_t>(std::numeric_limits<std::streamoff>::max());
        if (off > max_stream || len > max_stream - off) throw Error("payload chunk offset exceeds stream limits");
        seek_to(off);
        Bytes ct(static_cast<std::size_t>(len));
        if (read_chunk(*in, std::span<Byte>(ct.data(), ct.size())) != len) {
            invalidate();
            throw Error("truncated payload chunk");
        }
        // 11-byte big-endian chunk counter followed by the final-chunk flag.
        Nonce nonce{};
        std::uint64_t counter = index;
        for (int i = 10; i >= 0; --i) {
            nonce[static_cast<std::size_t>(i)] = static_cast<Byte>(counter & 0xff);
            counter >>= 8;
        }
        if (counter != 0) throw Error("payload chunk counter overflow");
        nonce[11] = static_cast<Byte>(final ? 1 : 0);
        auto pt = open(key, nonce, ct);
        if (!pt) {
            invalidate();
            throw AuthenticationError(final ? "final payload chunk authentication failed" : "payload chunk authentication failed");
        }
        const std::uint64_t expected = final ? final_plain_len : age_v1_payload.chunk_size;
        if (pt->size() != expected) {
            invalidate();
            throw Error("invalid payload chunk length");
        }
        mark_verified(index);
        return std::move(*pt);
    }
    std::uint64_t authenticated_count() const {
        std::uint64_t n = 0;
        for (const auto& r : verified) n += r.second - r.first;
        return n;
    }
    bool whole_verified() const {
        return verified.size() == 1 && verified[0].first == 0 && verified[0].second == chunk_count;
    }
    void validate_range(std::uint64_t offset, std::uint64_t length) const {
        if (offset > plaintext_size || length > plaintext_size - offset)
            throw Error("read range exceeds authenticated plaintext size");
        if (length > 0 && offset > std::numeric_limits<std::uint64_t>::max() - (length - 1))
            throw Error("read range arithmetic overflow");
    }
};

RandomAccessReader::RandomAccessReader(std::istream& in, std::span<const std::string> identities,
                                       std::string_view password, const Policy& p)
    : impl_(std::make_unique<Impl>()) {
    impl_->in = &in;
    const std::uint64_t tag = chacha20_poly1305.tag_size;
    in.clear();
    const std::streampos start_pos = in.tellg();
    check(start_pos >= 0, "random-access input is not seekable");
    const auto base = static_cast<std::uint64_t>(start_pos);
    const PolicyLimits limits = resolve_policy(p);
    auto h = parse(in, limits);
    if (limits.reject_unknown_stanzas && has_unknown(h)) {
        if (limits.require_pq)
            throw PolicyError("header contains unknown or grease stanzas and does not satisfy hybrid-only policy");
        throw PolicyError("header contains unknown or grease stanzas rejected by policy");
    }
    if (limits.require_pq && !all_pq(h)) throw PolicyError("header does not satisfy hybrid-only policy");
    auto fk = unwrap_file_key(h.stanzas, identities, password, p);
    if (!fk) throw AuthenticationError("no matching identity or incorrect passphrase");
    if (fk->size() != age_v1_payload.file_key_size) throw AuthenticationError("invalid file key length");
    auto k = hkdf(*fk, View{}, age_v1_payload.header_info);
    auto m = hmac(k, bytes(h.mac_input));
    if (!constant_time_equal(m, h.mac)) throw AuthenticationError("header authentication failed");
    in.clear();
    const std::streampos header_end = in.tellg();
    check(header_end >= 0 && static_cast<std::uint64_t>(header_end) >= base, "random-access input is not seekable");
    // The 16-byte payload nonce (salt) precedes the ciphertext chunks.
    Bytes salt(age_v1_payload.salt_size);
    check(read_chunk(in, salt) == age_v1_payload.salt_size, "truncated payload nonce");
    in.clear();
    const std::streampos payload_pos = in.tellg();
    check(payload_pos >= 0, "random-access input is not seekable");
    impl_->payload_start = static_cast<std::uint64_t>(payload_pos);
    in.clear();
    in.seekg(0, std::ios::end);
    const std::streampos end_pos = in.tellg();
    check(!in.fail() && end_pos >= payload_pos, "random-access input is not seekable");
    const auto end = static_cast<std::uint64_t>(end_pos);
    const std::uint64_t ct_len = end - impl_->payload_start;
    check(ct_len >= tag, "missing or truncated final chunk");
    const std::uint64_t count = ct_len / chunk_ciphertext_size + (ct_len % chunk_ciphertext_size != 0 ? 1 : 0);
    std::uint64_t final_len = ct_len % chunk_ciphertext_size;
    if (final_len == 0) final_len = chunk_ciphertext_size; // exact multiple: final chunk is full
    check(final_len >= tag, "missing or truncated final chunk");
    const std::uint64_t final_plain = final_len - tag;
    // The final chunk may be empty only when it is the whole payload.
    if (count > 1 && final_plain == 0) throw Error("invalid empty final chunk");
    // 11-byte counters allow 2^88-1 chunks; uint64 stream offsets are far stricter.
    check(count >= 1 && count - 1 <= (std::numeric_limits<std::uint64_t>::max() - final_plain) / age_v1_payload.chunk_size,
          "payload size arithmetic overflow");
    impl_->chunk_count = count;
    impl_->final_ct_len = final_len;
    impl_->final_plain_len = final_plain;
    impl_->plaintext_size = (count - 1) * age_v1_payload.chunk_size + final_plain;
    impl_->key = hkdf(*fk, salt, age_v1_payload.payload_info);
    // Seeking relative to the end must authenticate the final chunk first.
    Secret final_pt = impl_->decrypt_chunk(count - 1);
    check(final_pt.size() == final_plain, "invalid final chunk length");
}

RandomAccessReader::~RandomAccessReader() = default;
RandomAccessReader::RandomAccessReader(RandomAccessReader&&) noexcept = default;
RandomAccessReader& RandomAccessReader::operator=(RandomAccessReader&&) noexcept = default;

std::uint64_t RandomAccessReader::size() const {
    check(impl_ != nullptr, "random-access reader is not open");
    return impl_->plaintext_size;
}
std::uint64_t RandomAccessReader::chunk_count() const {
    check(impl_ != nullptr, "random-access reader is not open");
    return impl_->chunk_count;
}

std::string RandomAccessReader::read(std::uint64_t offset, std::uint64_t length) {
    check(impl_ != nullptr, "random-access reader is not open");
    impl_->ensure_usable();
    impl_->validate_range(offset, length);
    std::string out;
    if (length == 0) return out;
    // Reject lengths that cannot be represented/allocated on this platform
    // before narrowing to size_t (important on 32-bit builds).
    if (length > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()) ||
        length > static_cast<std::uint64_t>(out.max_size()))
        throw Error("read range exceeds addressable size");
    out.reserve(static_cast<std::size_t>(length));
    std::uint64_t produced = 0;
    while (produced < length) {
        const std::uint64_t pos = offset + produced;
        const std::uint64_t i = pos / age_v1_payload.chunk_size;
        Secret pt = impl_->decrypt_chunk(i);
        const std::uint64_t from = pos - i * age_v1_payload.chunk_size;
        if (from > pt.size()) throw Error("payload chunk range error");
        const std::uint64_t take = std::min<std::uint64_t>(pt.size() - from, length - produced);
        out.append(reinterpret_cast<const char*>(pt.data() + from), static_cast<std::size_t>(take));
        produced += take;
    }
    return out;
}

void RandomAccessReader::copy_range(std::uint64_t offset, std::uint64_t length, std::ostream& out) {
    check(impl_ != nullptr, "random-access reader is not open");
    impl_->ensure_usable();
    impl_->validate_range(offset, length);
    std::uint64_t produced = 0;
    while (produced < length) {
        const std::uint64_t pos = offset + produced;
        const std::uint64_t i = pos / age_v1_payload.chunk_size;
        Secret pt = impl_->decrypt_chunk(i);
        const std::uint64_t from = pos - i * age_v1_payload.chunk_size;
        if (from > pt.size()) throw Error("payload chunk range error");
        const std::uint64_t take = std::min<std::uint64_t>(pt.size() - from, length - produced);
        out.write(reinterpret_cast<const char*>(pt.data() + from), static_cast<std::streamsize>(take));
        check(out.good(), "output write failed");
        produced += take;
    }
}

void RandomAccessReader::verify_all() {
    check(impl_ != nullptr, "random-access reader is not open");
    impl_->ensure_usable();
    for (std::uint64_t i = 0; i < impl_->chunk_count; ++i) {
        Secret pt = impl_->decrypt_chunk(i);
        const std::uint64_t expected = (i + 1 == impl_->chunk_count) ? impl_->final_plain_len : age_v1_payload.chunk_size;
        check(pt.size() == expected, "invalid payload chunk length");
    }
}

RandomAccessInfo RandomAccessReader::status() const {
    check(impl_ != nullptr, "random-access reader is not open");
    RandomAccessInfo info;
    info.plaintext_size = impl_->plaintext_size;
    info.chunk_size = age_v1_payload.chunk_size;
    info.chunk_count = impl_->chunk_count;
    if (impl_->integrity_failed) {
        info.authenticated_chunks = 0;
        info.whole_file_verified = false;
        info.final_chunk_authenticated = false;
        return info;
    }
    info.authenticated_chunks = impl_->authenticated_count();
    info.whole_file_verified = impl_->whole_verified();
    info.final_chunk_authenticated = true;
    return info;
}
}
