// Native v1 payload component: STREAM-style chunk AEAD (age framing with
// native payload_key/header binding), streaming writer, whole-file/sequential
// decrypt driver (§7.3, §9.5) and the authenticated random-access reader (§10).
#include "native.hpp"
#include "../parallel.hpp"
#include <algorithm>
#include <exception>
#include <limits>
#include <map>
#include <utility>

namespace bloom::seal::native {

namespace {

std::size_t read_up_to(std::istream& in, Byte* dst, std::size_t max) {
    std::size_t total = 0;
    while (total < max) {
        in.read(reinterpret_cast<char*>(dst + total), static_cast<std::streamsize>(max - total));
        const auto got = in.gcount();
        if (got <= 0) break;
        total += static_cast<std::size_t>(got);
    }
    return total;
}

void write_all(std::ostream& out, View data) {
    if (!data.empty()) out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!out.good()) throw Error("output write failed");
}

void write_plain(std::ostream& out, const Secret& plain) { write_all(out, View(plain)); }

std::optional<Secret> open_chunk_optional(View payload_key, std::uint64_t index, bool final, View ct) noexcept {
    try {
        return crypto::open(payload_key, chunk_nonce(index, final), ct, View{});
    } catch (...) {
        return std::nullopt;
    }
}

// Returns true when `in` is seekable at its current position and reports the
// number of bytes remaining. On success the stream is positioned unchanged.
bool seekable_remaining(std::istream& in, std::uint64_t& remaining) {
    in.clear();
    const std::streampos cur = in.tellg();
    if (in.fail() || cur == std::streampos(-1)) {
        in.clear();
        return false;
    }
    in.seekg(0, std::ios::end);
    const std::streampos end = in.tellg();
    if (in.fail() || end == std::streampos(-1) || end < cur) {
        in.clear();
        in.seekg(cur);
        in.clear();
        return false;
    }
    const auto diff = end - cur;
    in.seekg(cur);
    const bool ok = !in.fail();
    in.clear();
    if (!ok) return false;
    remaining = static_cast<std::uint64_t>(diff);
    return true;
}

NativeHeaderInfo header_info_from(const ParsedHeader& h) {
    NativeHeaderInfo info;
    info.suite = h.suite->suite;
    info.suite_id = h.suite_id;
    info.suite_name = h.suite->name;
    info.recipient_count = h.recipient_count;
    info.ext_len = h.ext_len;
    info.header_len = h.header_len;
    info.header_bytes = h.total_header;
    info.has_noncritical_extensions = !h.ext_block.empty();
    return info;
}

} // namespace

// ---------------------------------------------------------------------------
// Opt-in bounded parallel payload scheduler (worker_threads > 1). Same
// invariants as the age scheduler in ../age.cpp: all stream I/O stays on the
// calling thread, workers seal/open independent chunk slots, double-buffered
// batches bound memory to 2 * 2*workers chunks, and emit() applies the
// sequential cap/authentication checks in stream order before publishing.
// ---------------------------------------------------------------------------
namespace {

constexpr std::size_t native_parallel_capacity(unsigned workers) {
    return static_cast<std::size_t>(workers) * 2;
}

void seal_payload_parallel(std::istream& in, std::ostream& out, View payload_key, const Limits& lim,
                           PayloadStats* stats, unsigned workers) {
    const std::uint64_t cap = effective_max_chunks(lim);
    struct Slot {
        // Cleansed owning buffer: plaintext chunks are wiped on destruction.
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
        void prepare(std::size_t c) {
            slots.resize(c);
            for (auto& s : slots) s.plain.resize(chunk_size);
        }
    };
    // One-chunk lookahead so every dispatched chunk knows whether it is final
    // (the writer must set the final flag before sealing; nonces are derived
    // from (index, final) exactly as in the sequential writer). Both the
    // lookahead and every slot buffer are cleansed on release.
    Secret pending(chunk_size);
    std::size_t pending_n = read_up_to(in, pending.data(), chunk_size);
    if (in.bad()) throw Error("input read failed");
    const bool empty_input = pending_n == 0;
    bool empty_emitted = false;
    std::uint64_t next_index = 0;
    auto fill = [&](Batch& b) {
        b.count = 0;
        b.done = false;
        b.base_index = next_index;
        if (empty_input) {
            // Empty plaintext: one 16-byte tag over the empty chunk, nonce(0, final=1).
            if (!empty_emitted) {
                empty_emitted = true;
                Slot& s = b.slots[0];
                s.n = 0;
                s.final = true;
                s.ct.clear();
                b.count = 1;
                b.done = true;
                next_index = 1;
            }
            return;
        }
        while (b.count < b.slots.size()) {
            Slot& s = b.slots[b.count];
            s.plain.swap(pending);
            s.n = pending_n;
            s.ct.clear();
            const std::size_t next_n = read_up_to(in, pending.data(), chunk_size);
            if (in.bad()) throw Error("input read failed");
            s.final = next_n == 0;
            ++b.count;
            ++next_index;
            pending_n = next_n;
            if (s.final) {
                b.done = true;
                break;
            }
        }
    };
    auto work = [&](Batch& b, std::size_t i) {
        Slot& s = b.slots[i];
        s.ct = crypto::seal(payload_key, chunk_nonce(b.base_index + i, s.final), View(s.plain.data(), s.n), View{});
    };
    PayloadStats st;
    auto emit = [&](Batch& b, bool) {
        for (std::size_t i = 0; i < b.count; ++i) {
            Slot& s = b.slots[i];
            const std::uint64_t idx = b.base_index + i;
            if (s.final) {
                if (cap < 1 || idx > cap - 1) fail(NativeErrorClass::limit_exceeded, "chunk count exceeds limit");
            } else {
                if (cap < 2 || idx > cap - 2) fail(NativeErrorClass::limit_exceeded, "chunk count exceeds limit");
            }
            write_all(out, View(s.ct));
            st.plaintext_size += s.n;
            st.ciphertext_size += s.ct.size();
            st.chunk_count = idx + 1;
        }
    };
    detail::run_batch_pipeline<Batch>(workers, native_parallel_capacity(workers), fill, work, emit);
    if (stats != nullptr) *stats = st;
}

void decrypt_seekable_parallel(View payload_key, std::istream& in, std::ostream& out, std::uint64_t k,
                               std::uint64_t p_last, unsigned workers) {
    struct Slot {
        std::vector<Byte> ct;
        std::size_t clen = 0;
        std::optional<Secret> pt;
    };
    struct Batch {
        std::vector<Slot> slots;
        std::size_t count = 0;
        bool done = false;
        std::uint64_t base_index = 0;
        void prepare(std::size_t c) {
            slots.resize(c);
            for (auto& s : slots) s.ct.resize(full_chunk_ciphertext_size);
        }
    };
    std::uint64_t next_index = 0;
    auto fill = [&](Batch& b) {
        b.count = 0;
        b.done = false;
        b.base_index = next_index;
        while (b.count < b.slots.size() && next_index < k) {
            const std::uint64_t i = next_index;
            const bool final = i + 1 == k;
            const std::size_t clen = final ? static_cast<std::size_t>(p_last) + tag_size : full_chunk_ciphertext_size;
            Slot& s = b.slots[b.count];
            s.pt.reset();
            s.clen = clen;
            const std::size_t got = read_up_to(in, s.ct.data(), clen);
            if (got != clen) fail(NativeErrorClass::authentication_failed, "payload authentication failed");
            ++b.count;
            ++next_index;
            if (final) {
                b.done = true;
                break;
            }
        }
    };
    auto work = [&](Batch& b, std::size_t j) {
        Slot& s = b.slots[j];
        const std::uint64_t i = b.base_index + j;
        const bool final = i + 1 == k;
        std::optional<Secret> pt = open_chunk_optional(payload_key, i, final, View(s.ct.data(), s.clen));
        const std::size_t want = final ? static_cast<std::size_t>(p_last) : chunk_size;
        if (pt.has_value() && pt->size() == want) s.pt = std::move(pt);
        else s.pt.reset();
    };
    auto emit = [&](Batch& b, bool) {
        for (std::size_t j = 0; j < b.count; ++j) {
            Slot& s = b.slots[j];
            if (!s.pt.has_value()) fail(NativeErrorClass::authentication_failed, "payload authentication failed");
            write_plain(out, *s.pt);
        }
    };
    detail::run_batch_pipeline<Batch>(workers, native_parallel_capacity(workers), fill, work, emit);
}

} // namespace

// ---------------------------------------------------------------------------
// Writer (§7.3.1, §8 step 6).
// ---------------------------------------------------------------------------
void seal_payload(std::istream& in, std::ostream& out, View payload_key, const Limits& lim, PayloadStats* stats,
                  unsigned worker_threads) {
    if (payload_key.size() != 32) throw Error("invalid native payload key");
    if (worker_threads > 1) {
        seal_payload_parallel(in, out, payload_key, lim, stats, worker_threads);
        return;
    }
    const std::uint64_t cap = effective_max_chunks(lim);
    Secret cur(chunk_size), next(chunk_size);
    PayloadStats st;
    std::size_t cur_n = read_up_to(in, cur.data(), chunk_size);
    if (in.bad()) throw Error("input read failed");
    if (cur_n == 0) {
        // Empty plaintext: one 16-byte tag over the empty chunk, nonce(0, final=1).
        if (cap < 1) fail(NativeErrorClass::limit_exceeded, "chunk count exceeds limit");
        Bytes ct = crypto::seal(payload_key, chunk_nonce(0, true), View{}, View{});
        write_all(out, View(ct));
        st = {1, 0, ct.size()};
        if (stats != nullptr) *stats = st;
        return;
    }
    std::uint64_t i = 0;
    for (;;) {
        const std::size_t next_n = read_up_to(in, next.data(), chunk_size);
        if (in.bad()) throw Error("input read failed");
        const bool final = next_n == 0;
        if (final) {
            // Total chunks k = i + 1 must satisfy k <= cap.
            if (cap < 1 || i > cap - 1) fail(NativeErrorClass::limit_exceeded, "chunk count exceeds limit");
        } else {
            // At least one more chunk follows: k >= i + 2 must fit the cap.
            if (cap < 2 || i > cap - 2) fail(NativeErrorClass::limit_exceeded, "chunk count exceeds limit");
        }
        Bytes ct = crypto::seal(payload_key, chunk_nonce(i, final), View(cur.data(), cur_n), View{});
        write_all(out, View(ct));
        st.plaintext_size += cur_n;
        st.ciphertext_size += ct.size();
        st.chunk_count = i + 1;
        if (final) break;
        cur.swap(next);
        cur_n = next_n;
        if (i == std::numeric_limits<std::uint64_t>::max() - 1) fail(NativeErrorClass::limit_exceeded, "chunk counter exhausted");
        ++i;
    }
    if (stats != nullptr) *stats = st;
}

// ---------------------------------------------------------------------------
// Decryption driver: seekable inputs know C and follow steps 14-15 before any
// chunk open; non-seekable inputs follow the sequential rules of §9.5.
// ---------------------------------------------------------------------------
void decrypt_parsed_stream(const ParsedHeader& h, View file_key, std::istream& in, std::ostream& out, const Limits& lim,
                           unsigned worker_threads) {
    Bytes header_hash;
    Bytes payload_key_bytes = derive_payload_key(file_key, h.header, &header_hash);
    Secret payload_key(std::move(payload_key_bytes));
    const std::uint64_t cap = effective_max_chunks(lim);

    std::uint64_t remaining = 0;
    if (seekable_remaining(in, remaining)) {
        const Layout lay = payload_layout_u64(remaining, lim);
        const std::uint64_t k = lay.k;
        const std::uint64_t p_last = lay.p_last;
        if (worker_threads > 1) {
            decrypt_seekable_parallel(payload_key, in, out, k, p_last, worker_threads);
            return;
        }
        std::vector<Byte> buf(full_chunk_ciphertext_size);
        for (std::uint64_t i = 0; i < k; ++i) {
            const bool final = i + 1 == k;
            const std::size_t clen = final ? static_cast<std::size_t>(p_last) + tag_size : full_chunk_ciphertext_size;
            const std::size_t got = read_up_to(in, buf.data(), clen);
            if (got != clen) fail(NativeErrorClass::authentication_failed, "payload authentication failed");
            std::optional<Secret> pt = open_chunk_optional(payload_key, i, final, View(buf.data(), clen));
            const std::size_t want = final ? static_cast<std::size_t>(p_last) : chunk_size;
            if (!pt.has_value() || pt->size() != want)
                fail(NativeErrorClass::authentication_failed, "payload authentication failed");
            write_plain(out, *pt);
        }
        return;
    }

    // Sequential reader (§9.5).
    std::vector<Byte> buf(full_chunk_ciphertext_size);
    std::uint64_t i = 0;
    for (;;) {
        const std::size_t n = read_up_to(in, buf.data(), full_chunk_ciphertext_size);
        if (in.bad()) throw Error("input read failed");
        if (n < tag_size) {
            // Fewer than 16 remaining payload bytes (including zero at the
            // start), or a zero-byte remainder after prior chunks: both are
            // invalid_payload_layout (single rule NR-02).
            fail(NativeErrorClass::invalid_payload_layout,
                 i == 0 ? "payload shorter than one AEAD tag" : "non-canonical empty final chunk");
        }
        if (n == full_chunk_ciphertext_size) {
            // The chunk is either a full non-final chunk or a full final chunk.
            if (cap == 0 || i > cap - 1) fail(NativeErrorClass::limit_exceeded, "chunk count exceeds limit");
            std::optional<Secret> nonfinal = open_chunk_optional(payload_key, i, false, View(buf.data(), n));
            if (nonfinal.has_value()) {
                if (nonfinal->size() != chunk_size)
                    fail(NativeErrorClass::authentication_failed, "payload authentication failed");
                // A non-final chunk at index i means k >= i + 2.
                if (cap < 2 || i > cap - 2) fail(NativeErrorClass::limit_exceeded, "chunk count exceeds limit");
                write_plain(out, *nonfinal);
                if (i == std::numeric_limits<std::uint64_t>::max() - 1)
                    fail(NativeErrorClass::limit_exceeded, "chunk counter exhausted");
                ++i;
                continue;
            }
            std::optional<Secret> final_pt = open_chunk_optional(payload_key, i, true, View(buf.data(), n));
            if (final_pt.has_value()) {
                if (final_pt->size() != chunk_size)
                    fail(NativeErrorClass::authentication_failed, "payload authentication failed");
                write_plain(out, *final_pt);
                if (in.peek() != std::char_traits<char>::eof())
                    fail(NativeErrorClass::trailing_data, "trailing data after final chunk");
                return;
            }
            fail(NativeErrorClass::authentication_failed, "payload authentication failed");
        }
        // 16..65551 bytes remain: this must be the final chunk with its actual length.
        if (cap == 0 || i > cap - 1) fail(NativeErrorClass::limit_exceeded, "chunk count exceeds limit");
        std::optional<Secret> pt = open_chunk_optional(payload_key, i, true, View(buf.data(), n));
        if (!pt.has_value() || pt->size() != n - tag_size)
            fail(NativeErrorClass::authentication_failed, "payload authentication failed");
        write_plain(out, *pt);
        if (in.peek() != std::char_traits<char>::eof())
            fail(NativeErrorClass::trailing_data, "trailing data after final chunk");
        return;
    }
}

// ---------------------------------------------------------------------------
// Random-access reader (§10).
// ---------------------------------------------------------------------------
struct RandomAccessCore::Impl {
    std::istream& in;
    std::streamoff base = 0;
    std::uint64_t file_size = 0;
    ParsedHeader header;
    Secret payload_key;
    std::uint64_t k = 0;
    std::uint64_t p_last = 0;
    std::uint64_t size = 0;
    Secret final_plain;
    std::map<std::uint64_t, std::uint64_t> intervals; // inclusive authenticated chunk ranges
    std::uint64_t authenticated = 0;
    bool failed = false;

    Impl(std::istream& stream, std::span<const NativeIdentity> ids, const Limits& lim) : in(stream) {
        in.clear();
        const std::streampos start = in.tellg();
        if (in.fail() || start == std::streampos(-1))
            throw Error("native random-access reader requires a seekable input");
        base = static_cast<std::streamoff>(start);
        in.seekg(0, std::ios::end);
        const std::streampos end = in.tellg();
        if (in.fail() || end == std::streampos(-1) || end < start)
            throw Error("native random-access reader requires a seekable input");
        file_size = static_cast<std::uint64_t>(end - start);
        in.seekg(start);
        if (in.fail()) throw Error("native random-access reader requires a seekable input");
        header = read_header(in, lim);
        UnwrapResult unwrapped = unwrap_header_file_key(header, ids, lim);
        Bytes header_hash;
        payload_key = Secret(derive_payload_key(unwrapped.file_key, header.header, &header_hash));
        if (file_size < header.total_header) fail(NativeErrorClass::invalid_payload_layout, "payload missing");
        const std::uint64_t C = file_size - header.total_header;
        const Layout lay = payload_layout_u64(C, lim);
        k = lay.k;
        p_last = lay.p_last;
        size = (k - 1) * chunk_size + p_last;
        // Open authenticates the final chunk and thereby the plaintext size and
        // the absence of trailing data (§10.1 step 4).
        final_plain = open_and_authenticate(k - 1);
    }

    NativeHeaderInfo header_info() const { return header_info_from(header); }

    void invalidate() noexcept {
        failed = true;
        intervals.clear();
        authenticated = 0;
        final_plain = Secret(0);
    }

    bool is_authenticated(std::uint64_t i) const noexcept {
        auto it = intervals.upper_bound(i);
        if (it == intervals.begin()) return false;
        --it;
        return it->second >= i;
    }

    void mark_authenticated(std::uint64_t i) {
        if (is_authenticated(i)) return;
        std::uint64_t lo = i, hi = i;
        auto next = intervals.upper_bound(i);
        if (next != intervals.begin()) {
            auto prev = std::prev(next);
            if (prev->second + 1 == i) {
                lo = prev->first;
                prev->second = hi;
                ++authenticated;
                if (next != intervals.end() && next->first == hi + 1) {
                    lo = prev->first;
                    prev->second = next->second;
                    intervals.erase(next);
                }
                (void)lo;
                return;
            }
        }
        if (next != intervals.end() && next->first == i + 1) {
            hi = next->second;
            intervals.erase(next);
            intervals.emplace(i, hi);
            ++authenticated;
            return;
        }
        intervals.emplace(lo, hi);
        ++authenticated;
    }

    void read_at(std::uint64_t offset, Byte* dst, std::size_t n) {
        const auto max_off = static_cast<std::uint64_t>(std::numeric_limits<std::streamoff>::max());
        if (offset > max_off || static_cast<std::uint64_t>(base) > max_off - offset) {
            invalidate();
            fail(NativeErrorClass::authentication_failed, "payload authentication failed");
        }
        in.clear();
        in.seekg(static_cast<std::streamoff>(static_cast<std::uint64_t>(base) + offset), std::ios::beg);
        if (in.fail()) {
            invalidate();
            fail(NativeErrorClass::authentication_failed, "payload authentication failed");
        }
        const std::size_t got = read_up_to(in, dst, n);
        if (got != n) {
            invalidate();
            fail(NativeErrorClass::authentication_failed, "payload authentication failed");
        }
    }

    Secret open_and_authenticate(std::uint64_t i) {
        if (failed) fail(NativeErrorClass::authentication_failed, "reader state was invalidated by an earlier failure");
        const bool final = i + 1 == k;
        const std::uint64_t rel = i * full_chunk_ciphertext_size;
        const std::size_t clen = final ? static_cast<std::size_t>(p_last) + tag_size : full_chunk_ciphertext_size;
        Bytes ct(clen);
        read_at(header.total_header + rel, ct.data(), clen);
        const std::size_t want = final ? static_cast<std::size_t>(p_last) : chunk_size;
        std::optional<Secret> pt = open_chunk_optional(payload_key, i, final, View(ct.data(), clen));
        if (!pt.has_value() || pt->size() != want) {
            invalidate();
            fail(NativeErrorClass::authentication_failed, "payload authentication failed");
        }
        mark_authenticated(i);
        return std::move(*pt);
    }

    void check_range(std::uint64_t offset, std::uint64_t length) const {
        if (failed) fail(NativeErrorClass::authentication_failed, "reader state was invalidated by an earlier failure");
        // Overflow-safe: reject length > size - offset instead of adding.
        if (offset > size || length > size - offset)
            fail(NativeErrorClass::invalid_range, "range outside authenticated plaintext size");
    }
};

RandomAccessCore::RandomAccessCore(std::istream& in, std::span<const NativeIdentity> identities, const Limits& lim)
    : impl_(std::make_unique<Impl>(in, identities, lim)) {}
RandomAccessCore::~RandomAccessCore() = default;
RandomAccessCore::RandomAccessCore(RandomAccessCore&&) noexcept = default;
RandomAccessCore& RandomAccessCore::operator=(RandomAccessCore&&) noexcept = default;

std::uint64_t RandomAccessCore::size() const { return impl_->failed ? 0 : impl_->size; }
std::uint64_t RandomAccessCore::chunk_count() const { return impl_->failed ? 0 : impl_->k; }

std::string RandomAccessCore::read(std::uint64_t offset, std::uint64_t length) {
    impl_->check_range(offset, length);
    if (length == 0) return {};
    // Validate the requested length against the platform size type and the
    // string allocation limit BEFORE narrowing to size_t. On 32-bit builds a
    // valid authenticated plaintext can exceed 4 GiB, so a range length larger
    // than SIZE_MAX must fail cleanly instead of truncating and overflowing.
    std::string out;
    if (length > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()) ||
        length > static_cast<std::uint64_t>(out.max_size()))
        fail(NativeErrorClass::invalid_range, "requested range exceeds addressable size");
    out.resize(static_cast<std::size_t>(length), '\0');
    std::uint64_t pos = offset, done = 0;
    while (done < length) {
        const std::uint64_t i = pos / chunk_size;
        const std::uint64_t within = pos % chunk_size;
        const std::uint64_t take = std::min<std::uint64_t>(chunk_size - within, length - done);
        if (i + 1 == impl_->k) {
            View src = impl_->final_plain;
            std::copy(src.begin() + static_cast<std::ptrdiff_t>(within),
                      src.begin() + static_cast<std::ptrdiff_t>(within + take),
                      out.begin() + static_cast<std::ptrdiff_t>(done));
        } else {
            Secret pt = impl_->open_and_authenticate(i);
            View src = pt;
            std::copy(src.begin() + static_cast<std::ptrdiff_t>(within),
                      src.begin() + static_cast<std::ptrdiff_t>(within + take),
                      out.begin() + static_cast<std::ptrdiff_t>(done));
        }
        pos += take;
        done += take;
    }
    return out;
}

void RandomAccessCore::copy_range(std::uint64_t offset, std::uint64_t length, std::ostream& out) {
    impl_->check_range(offset, length);
    std::uint64_t pos = offset, done = 0;
    while (done < length) {
        const std::uint64_t i = pos / chunk_size;
        const std::uint64_t within = pos % chunk_size;
        const std::uint64_t take = std::min<std::uint64_t>(chunk_size - within, length - done);
        if (i + 1 == impl_->k) {
            View src = impl_->final_plain;
            write_all(out, src.subspan(static_cast<std::size_t>(within), static_cast<std::size_t>(take)));
        } else {
            Secret pt = impl_->open_and_authenticate(i);
            write_all(out, View(pt).subspan(static_cast<std::size_t>(within), static_cast<std::size_t>(take)));
        }
        pos += take;
        done += take;
    }
}

void RandomAccessCore::verify_all() {
    if (impl_->failed) fail(NativeErrorClass::authentication_failed, "reader state was invalidated by an earlier failure");
    for (std::uint64_t i = 0; i + 1 < impl_->k; ++i) {
        if (!impl_->is_authenticated(i)) (void)impl_->open_and_authenticate(i);
    }
}

RandomAccessInfo RandomAccessCore::status() const {
    RandomAccessInfo info;
    if (impl_->failed) return info;
    info.plaintext_size = impl_->size;
    info.chunk_size = chunk_size;
    info.chunk_count = impl_->k;
    info.authenticated_chunks = impl_->authenticated;
    info.whole_file_verified = impl_->authenticated == impl_->k;
    info.final_chunk_authenticated = true;
    return info;
}

NativeHeaderInfo RandomAccessCore::header_info() const { return impl_->header_info(); }

} // namespace bloom::seal::native
