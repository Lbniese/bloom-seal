// Public native v1 API entry points (include/bloom/seal/seal.hpp): key
// generation, textual key helpers, transactional encrypt/decrypt, inspect and
// the random-access reader wrapper.
#include "native.hpp"
#include "../parallel.hpp"
#include "../wipe_stream.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace bloom::seal {

namespace {

std::vector<native::NativeIdentity> parse_identity_texts(std::span<const std::string> texts) {
    std::vector<native::NativeIdentity> out;
    for (const std::string& raw : texts) {
        std::string_view t(raw);
        while (!t.empty() && (t.front() == ' ' || t.front() == '\t' || t.front() == '\r' || t.front() == '\n')) t.remove_prefix(1);
        while (!t.empty() && (t.back() == ' ' || t.back() == '\t' || t.back() == '\r' || t.back() == '\n')) t.remove_suffix(1);
        if (t.empty()) continue;
        native::DecodedText d;
        try {
            d = native::decode_native_string(t);
        } catch (const Error&) {
            if (native::looks_like_native_identity(t)) throw;
            continue; // not a native identity (for example an age identity): cannot match a native file
        }
        if (!d.identity) continue; // a recipient string is not an identity
        native::NativeIdentity id;
        id.suite = d.suite;
        id.seed = native::Secret(std::move(d.data));
        id.public_key = native::public_key_from_seed(*native::suite_by_enum(id.suite), id.seed);
        out.push_back(std::move(id));
    }
    return out;
}

struct ParsedRecipients {
    NativeSuite suite = NativeSuite::xwing_chacha20poly1305;
    std::vector<native::Bytes> keys;
};

ParsedRecipients parse_recipient_texts(std::span<const std::string> texts) {
    ParsedRecipients r;
    bool have_suite = false;
    for (const std::string& raw : texts) {
        std::string_view t(raw);
        while (!t.empty() && (t.front() == ' ' || t.front() == '\t' || t.front() == '\r' || t.front() == '\n')) t.remove_prefix(1);
        while (!t.empty() && (t.back() == ' ' || t.back() == '\t' || t.back() == '\r' || t.back() == '\n')) t.remove_suffix(1);
        if (t.empty()) throw Error("empty native recipient string");
        native::DecodedText d;
        try {
            d = native::decode_native_string(t);
        } catch (const Error&) {
            throw Error("invalid native recipient string");
        }
        if (d.identity) throw Error("a native identity string cannot be used as a recipient; derive its recipient string first");
        if (!have_suite) {
            r.suite = d.suite;
            have_suite = true;
        } else if (d.suite != r.suite) {
            native::fail(NativeErrorClass::policy_rejected, "mixed native suites cannot be combined in one file");
        }
        // SHOULD deduplicate identical recipient public keys (first occurrence wins).
        const bool duplicate = std::any_of(r.keys.begin(), r.keys.end(), [&](const native::Bytes& k) {
            return k.size() == d.data.size() && std::equal(k.begin(), k.end(), d.data.begin());
        });
        if (!duplicate) r.keys.push_back(std::move(d.data));
    }
    return r;
}

void put_u16(native::Bytes& out, std::uint16_t v) {
    out.push_back(static_cast<native::Byte>(v >> 8));
    out.push_back(static_cast<native::Byte>(v & 0xff));
}

void put_u32(native::Bytes& out, std::uint32_t v) {
    out.push_back(static_cast<native::Byte>(v >> 24));
    out.push_back(static_cast<native::Byte>((v >> 16) & 0xff));
    out.push_back(static_cast<native::Byte>((v >> 8) & 0xff));
    out.push_back(static_cast<native::Byte>(v & 0xff));
}

class FileOutBuf : public std::streambuf {
public:
    explicit FileOutBuf(std::FILE* f) : f_(f), buf_(65536) { setp(buf_.data(), buf_.data() + buf_.size()); }
    ~FileOutBuf() override {
        if (!buf_.empty()) OPENSSL_cleanse(buf_.data(), buf_.size());
    }
    FileOutBuf(const FileOutBuf&) = delete;
    FileOutBuf& operator=(const FileOutBuf&) = delete;

protected:
    int_type overflow(int_type c) override {
        if (sync() != 0) return traits_type::eof();
        if (!traits_type::eq_int_type(c, traits_type::eof())) {
            *pptr() = traits_type::to_char_type(c);
            pbump(1);
        }
        return traits_type::not_eof(c);
    }
    int sync() override {
        const std::ptrdiff_t n = pptr() - pbase();
        if (n > 0) {
            if (std::fwrite(pbase(), 1, static_cast<std::size_t>(n), f_) != static_cast<std::size_t>(n)) return -1;
            setp(pbase(), epptr());
        }
        return 0;
    }

private:
    std::FILE* f_;
    std::vector<char> buf_;
};

struct FileCloser {
    void operator()(std::FILE* f) const noexcept {
        if (f != nullptr) std::fclose(f);
    }
};

// Private plaintext staging file: decrypt_native writes authenticated chunks
// here and copies to the caller's stream only after the whole file (including
// final chunk and EOF checks) authenticated. On POSIX the file is created
// mode 0600 with FD_CLOEXEC in TMPDIR (or /tmp), preferably with O_TMPFILE,
// and unlinked immediately so it never appears in the directory. The staging
// file is overwritten with zeros and truncated before close (best effort).
// Windows keeps the portable tmpfile() fallback (path semantics are untested).
class PlainSpool {
public:
    PlainSpool() {
#ifdef _WIN32
        std::FILE* raw = std::tmpfile();
        if (raw == nullptr) throw Error("cannot create plaintext staging file");
#else
        std::FILE* raw = open_private_temp();
#endif
        file_.reset(raw);
        buf_ = std::make_unique<FileOutBuf>(file_.get());
        os_ = std::make_unique<std::ostream>(buf_.get());
    }
    ~PlainSpool() {
        if (os_) {
            try { os_->flush(); } catch (...) {
            }
        }
        if (file_) (void)std::fflush(file_.get());
#ifndef _WIN32
        wipe_file();
#endif
    }
    PlainSpool(const PlainSpool&) = delete;
    PlainSpool& operator=(const PlainSpool&) = delete;
    std::ostream& stream() { return *os_; }
    void copy_to(std::ostream& out) {
        os_->flush();
        if (!os_->good()) throw Error("temporary staging write failed");
        if (std::fflush(file_.get()) != 0) throw Error("temporary staging write failed");
        if (std::fseek(file_.get(), 0, SEEK_SET) != 0) throw Error("temporary staging seek failed");
        std::vector<char> chunk(65536);
        try {
            for (;;) {
                const std::size_t n = std::fread(chunk.data(), 1, chunk.size(), file_.get());
                if (n > 0) {
                    out.write(chunk.data(), static_cast<std::streamsize>(n));
                    if (!out.good()) throw Error("output write failed");
                }
                if (n < chunk.size()) {
                    if (std::ferror(file_.get()) != 0) throw Error("temporary staging read failed");
                    break;
                }
            }
        } catch (...) {
            OPENSSL_cleanse(chunk.data(), chunk.size());
            throw;
        }
        OPENSSL_cleanse(chunk.data(), chunk.size());
    }

private:
#ifndef _WIN32
    static std::FILE* open_private_temp() {
        const char* env = std::getenv("TMPDIR");
        std::string dir = (env != nullptr && *env != '\0') ? std::string(env) : std::string("/tmp");
        while (dir.size() > 1 && dir.back() == '/') dir.pop_back();
#ifdef O_TMPFILE
        {
            const int fd = ::open(dir.c_str(), O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
            if (fd >= 0) {
                std::FILE* f = ::fdopen(fd, "w+b");
                if (f != nullptr) return f;
                const int e = errno;
                ::close(fd);
                throw Error(std::string("cannot attach private plaintext staging file: ") + std::strerror(e));
            }
        }
#endif
        std::string tmpl = dir + "/bloom-seal-spool-XXXXXX";
        std::vector<char> name(tmpl.begin(), tmpl.end());
        name.push_back('\0');
        const int fd = ::mkstemp(name.data());
        if (fd < 0)
            throw Error(std::string("cannot create private plaintext staging file: ") + std::strerror(errno));
        if (::fcntl(fd, F_SETFD, FD_CLOEXEC) != 0 || ::fchmod(fd, 0600) != 0 || ::unlink(name.data()) != 0) {
            const int e = errno;
            (void)::unlink(name.data());
            ::close(fd);
            throw Error(std::string("cannot secure private plaintext staging file: ") + std::strerror(e));
        }
        std::FILE* f = ::fdopen(fd, "w+b");
        if (f == nullptr) {
            const int e = errno;
            ::close(fd);
            throw Error(std::string("cannot attach private plaintext staging file: ") + std::strerror(e));
        }
        return f;
    }
    void wipe_file() noexcept {
        const int fd = ::fileno(file_.get());
        if (fd < 0) return;
        struct stat st {};
        if (::fstat(fd, &st) != 0 || st.st_size <= 0) return;
        if (::lseek(fd, 0, SEEK_SET) < 0) return;
        static const std::array<char, 65536> zeros{};
        std::uint64_t remaining = static_cast<std::uint64_t>(st.st_size);
        while (remaining > 0) {
            const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, zeros.size()));
            const ssize_t w = ::write(fd, zeros.data(), n);
            if (w < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (w == 0) break;
            remaining -= static_cast<std::uint64_t>(w);
        }
        (void)::ftruncate(fd, 0);
    }
#endif
    std::unique_ptr<std::FILE, FileCloser> file_;
    std::unique_ptr<FileOutBuf> buf_;
    std::unique_ptr<std::ostream> os_;
};

NativeHeaderInfo info_from_header(const native::ParsedHeader& h) {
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

unsigned checked_worker_threads(ParallelOptions options) {
    if (options.worker_threads < 1 || options.worker_threads > detail::max_worker_threads)
        throw Error("worker thread count must be between 1 and " + std::to_string(detail::max_worker_threads));
    return options.worker_threads;
}

} // namespace

// ---------------------------------------------------------------------------
// Key helpers and textual encodings (§14.5).
// ---------------------------------------------------------------------------
bool is_native_recipient(std::string_view text) noexcept {
    try {
        native::DecodedText d = native::decode_native_string(text);
        return !d.identity;
    } catch (...) {
        return false;
    }
}

bool is_native_identity(std::string_view text) noexcept {
    try {
        native::DecodedText d = native::decode_native_string(text);
        return d.identity;
    } catch (...) {
        return false;
    }
}

NativeKeyPair::~NativeKeyPair() {
    if (!identity.empty()) OPENSSL_cleanse(identity.data(), identity.size());
}

NativeKeyPair::NativeKeyPair(NativeKeyPair&& other) noexcept
    : suite(other.suite), identity(std::move(other.identity)), recipient(std::move(other.recipient)),
      fingerprint(std::move(other.fingerprint)) {
    other.suite = NativeSuite::xwing_chacha20poly1305;
}

NativeKeyPair& NativeKeyPair::operator=(NativeKeyPair&& other) noexcept {
    if (this != &other) {
        if (!identity.empty()) OPENSSL_cleanse(identity.data(), identity.size());
        suite = other.suite;
        identity = std::move(other.identity);
        recipient = std::move(other.recipient);
        fingerprint = std::move(other.fingerprint);
        other.suite = NativeSuite::xwing_chacha20poly1305;
    }
    return *this;
}

NativeKeyPair generate_native_identity(NativeSuite suite) {
    const native::SuiteDesc* s = native::suite_by_enum(suite);
    if (s == nullptr || !native::suite_implemented(s->id))
        native::fail(NativeErrorClass::unsupported_suite, "suite is not implemented");
    native::Secret seed = crypto::random_secret(32);
    native::Bytes pk = native::public_key_from_seed(*s, seed);
    NativeKeyPair pair;
    pair.suite = suite;
    pair.identity = native::encode_identity(suite, seed);
    pair.recipient = native::encode_recipient(suite, pk);
    pair.fingerprint = native::key_fingerprint(suite, pk);
    return pair;
}

std::string derive_native_recipient(std::string_view identity) {
    std::string_view t = identity;
    while (!t.empty() && (t.front() == ' ' || t.front() == '\t' || t.front() == '\r' || t.front() == '\n')) t.remove_prefix(1);
    while (!t.empty() && (t.back() == ' ' || t.back() == '\t' || t.back() == '\r' || t.back() == '\n')) t.remove_suffix(1);
    native::DecodedText d = native::decode_native_string(t);
    if (!d.identity) throw Error("not a native identity string");
    native::Secret seed(std::move(d.data));
    const native::SuiteDesc* s = native::suite_by_enum(d.suite);
    native::Bytes pk = native::public_key_from_seed(*s, seed);
    return native::encode_recipient(d.suite, pk);
}

NativeKeyInfo describe_native_recipient(std::string_view recipient) {
    native::DecodedText d = native::decode_native_string(recipient);
    if (d.identity) throw Error("native identity string given where a recipient was expected");
    NativeKeyInfo info;
    info.suite = d.suite;
    info.public_key_bytes = d.data.size();
    info.fingerprint = native::key_fingerprint(d.suite, d.data);
    return info;
}

// ---------------------------------------------------------------------------
// inspect / encrypt / decrypt.
// ---------------------------------------------------------------------------
NativeHeaderInfo inspect_native(std::istream& in, const NativePolicy& policy) {
    const native::Limits lim = native::resolve(policy);
    const native::ParsedHeader h = native::read_header(in, lim);
    return info_from_header(h);
}

namespace {
void encrypt_native_impl(std::istream& in, std::ostream& out, std::span<const std::string> recipients,
                         const NativePolicy& policy, unsigned workers) {
    const native::Limits lim = native::resolve(policy);
    ParsedRecipients r = parse_recipient_texts(recipients);
    if (r.keys.empty()) throw Error("no native recipients specified");
    if (!lim.allow_encryption) native::fail(NativeErrorClass::policy_rejected, "encryption refused by policy profile");
    const native::SuiteDesc* suite = native::suite_by_enum(r.suite);
    if (suite == nullptr || !native::suite_implemented(suite->id))
        native::fail(NativeErrorClass::unsupported_suite, "suite is not implemented");
    if (std::find(lim.allowed_suites.begin(), lim.allowed_suites.end(), suite->suite) == lim.allowed_suites.end())
        native::fail(NativeErrorClass::policy_rejected, "suite is not allowed by policy");
    if (r.keys.size() > std::min<std::size_t>(native::max_recipients_hard, lim.max_recipients))
        native::fail(NativeErrorClass::limit_exceeded, "recipient count exceeds limit");
    for (const native::Bytes& pk : r.keys) native::validate_recipient_public_key(*suite, pk);

    const auto count = static_cast<std::uint16_t>(r.keys.size());
    const std::uint64_t header_len64 = 38 + static_cast<std::uint64_t>(count) * suite->recipient_len;
    const std::uint64_t total_header = native::fixed_prefix_size + header_len64;
    if (total_header > std::min<std::uint64_t>(native::max_header_bytes_hard, lim.max_header_bytes))
        native::fail(NativeErrorClass::limit_exceeded, "header size exceeds limit");

    // Step 2: fresh 32-byte file key from the CSPRNG (deterministic only under
    // the test-only build seam, never in production targets).
    native::Secret file_key = crypto::random_secret(native::file_key_size);
    native::Bytes records;
    records.reserve(static_cast<std::size_t>(count) * suite->recipient_len);
    for (std::size_t i = 0; i < r.keys.size(); ++i) {
        native::WrapResult w = native::wrap_file_key(*suite, r.keys[i], count, static_cast<std::uint16_t>(i),
                                                     native::View{}, file_key);
        if (w.enc.size() != suite->nenc || w.wrapped_key.size() != native::wrapped_key_size)
            throw Error("native recipient wrap size mismatch");
        records.insert(records.end(), w.enc.begin(), w.enc.end());
        records.insert(records.end(), w.wrapped_key.begin(), w.wrapped_key.end());
    }
    native::Bytes header_prefix;
    header_prefix.reserve(static_cast<std::size_t>(total_header - native::header_tag_size));
    header_prefix.insert(header_prefix.end(), native::magic.begin(), native::magic.end());
    put_u32(header_prefix, static_cast<std::uint32_t>(header_len64));
    put_u16(header_prefix, suite->id);
    put_u16(header_prefix, count);
    put_u16(header_prefix, 0); // v1 writers emit ext_len = 0 and no extension entries
    header_prefix.insert(header_prefix.end(), records.begin(), records.end());
    native::Secret hk = native::header_key(file_key);
    native::Bytes tag = native::compute_header_tag(hk, header_prefix);
    native::Bytes header = header_prefix;
    header.insert(header.end(), tag.begin(), tag.end());
    native::Bytes header_hash;
    native::Secret payload_key(native::derive_payload_key(file_key, header, &header_hash));
    if (!out.write(reinterpret_cast<const char*>(header.data()), static_cast<std::streamsize>(header.size())) || !out.good())
        throw Error("output write failed");
    if (workers == 1) native::seal_payload(in, out, payload_key, lim, nullptr);
    else native::seal_payload(in, out, payload_key, lim, nullptr, workers);
}

void decrypt_native_impl(std::istream& in, std::ostream& out, std::span<const std::string> identities,
                         const NativePolicy& policy, unsigned workers, bool discard_only = false) {
    const native::Limits lim = native::resolve(policy);
    const native::ParsedHeader h = native::read_header(in, lim);
    std::vector<native::NativeIdentity> ids = parse_identity_texts(identities);
    native::UnwrapResult unwrapped = native::unwrap_header_file_key(h, ids, lim);
    if (discard_only) {
        // Verification: authenticate every chunk into a discarding sink; no
        // plaintext is buffered in memory or staged on disk.
        detail::DiscardBuf sink;
        std::ostream sink_stream(&sink);
        if (workers == 1) native::decrypt_parsed_stream(h, unwrapped.file_key, in, sink_stream, lim);
        else native::decrypt_parsed_stream(h, unwrapped.file_key, in, sink_stream, lim, workers);
        return;
    }
    PlainSpool spool;
    if (workers == 1) native::decrypt_parsed_stream(h, unwrapped.file_key, in, spool.stream(), lim);
    else native::decrypt_parsed_stream(h, unwrapped.file_key, in, spool.stream(), lim, workers);
    spool.copy_to(out);
}
} // namespace

void encrypt_native(std::istream& in, std::ostream& out, std::span<const std::string> recipients,
                    const NativePolicy& policy) {
    encrypt_native_impl(in, out, recipients, policy, 1);
}

void encrypt_native(std::istream& in, std::ostream& out, std::span<const std::string> recipients,
                    const NativePolicy& policy, ParallelOptions options) {
    encrypt_native_impl(in, out, recipients, policy, checked_worker_threads(options));
}

void decrypt_native(std::istream& in, std::ostream& out, std::span<const std::string> identities,
                    const NativePolicy& policy) {
    decrypt_native_impl(in, out, identities, policy, 1);
}

void decrypt_native(std::istream& in, std::ostream& out, std::span<const std::string> identities,
                    const NativePolicy& policy, ParallelOptions options) {
    decrypt_native_impl(in, out, identities, policy, checked_worker_threads(options));
}

void verify_native(std::istream& in, std::span<const std::string> identities, const NativePolicy& policy,
                   ParallelOptions options) {
    detail::DiscardBuf sink;
    std::ostream sink_stream(&sink);
    decrypt_native_impl(in, sink_stream, identities, policy, checked_worker_threads(options), true);
}

// ---------------------------------------------------------------------------
// NativeRandomAccessReader.
// ---------------------------------------------------------------------------
struct NativeRandomAccessReader::Impl {
    native::RandomAccessCore core;
    static native::RandomAccessCore make(std::istream& in, std::span<const std::string> ids, const NativePolicy& policy) {
        std::vector<native::NativeIdentity> parsed = parse_identity_texts(ids);
        return native::RandomAccessCore(in, parsed, native::resolve(policy));
    }
    Impl(std::istream& in, std::span<const std::string> ids, const NativePolicy& policy) : core(make(in, ids, policy)) {}
};

NativeRandomAccessReader::NativeRandomAccessReader(std::istream& in, std::span<const std::string> identities,
                                                   const NativePolicy& policy)
    : impl_(std::make_unique<Impl>(in, identities, policy)) {}
NativeRandomAccessReader::~NativeRandomAccessReader() = default;
NativeRandomAccessReader::NativeRandomAccessReader(NativeRandomAccessReader&&) noexcept = default;
NativeRandomAccessReader& NativeRandomAccessReader::operator=(NativeRandomAccessReader&&) noexcept = default;

std::uint64_t NativeRandomAccessReader::size() const { return impl_->core.size(); }
std::uint64_t NativeRandomAccessReader::chunk_count() const { return impl_->core.chunk_count(); }
std::string NativeRandomAccessReader::read(std::uint64_t offset, std::uint64_t length) {
    return impl_->core.read(offset, length);
}
void NativeRandomAccessReader::copy_range(std::uint64_t offset, std::uint64_t length, std::ostream& out) {
    impl_->core.copy_range(offset, length, out);
}
void NativeRandomAccessReader::verify_all() { impl_->core.verify_all(); }
RandomAccessInfo NativeRandomAccessReader::status() const { return impl_->core.status(); }
NativeHeaderInfo NativeRandomAccessReader::header_info() const { return impl_->core.header_info(); }

} // namespace bloom::seal
