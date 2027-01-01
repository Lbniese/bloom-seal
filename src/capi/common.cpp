// Stable C ABI: version, status/error handling, allocator/buffer ownership,
// string lists, immutable policy context and exclusive key-file creation.
#include "capi_internal.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <stdexcept>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace bloom::seal::capi {

namespace {
thread_local char tls_error[kMaxErrorLength] = {0};

void* builtin_alloc(void* /*user*/, size_t size) noexcept {
    try {
        return ::operator new(size, std::nothrow);
    } catch (...) {
        return nullptr;
    }
}
void builtin_free(void* /*user*/, void* ptr, size_t /*size*/) noexcept {
    try {
        ::operator delete(ptr);
    } catch (...) {
    }
}
void builtin_wipe(void* /*user*/, void* ptr, size_t size) noexcept { wipe_bytes(ptr, size); }
} // namespace

void set_error(std::string_view message) noexcept {
    const size_t n = std::min(message.size(), kMaxErrorLength - 1);
    if (n != 0) std::memcpy(tls_error, message.data(), n);
    tls_error[n] = '\0';
}
void clear_error() noexcept { tls_error[0] = '\0'; }
const char* last_error() noexcept { return tls_error; }

void wipe_bytes(void* data, size_t size) noexcept {
    if (data == nullptr || size == 0) return;
    volatile unsigned char* p = static_cast<volatile unsigned char*>(data);
    while (size-- != 0) *p++ = 0;
}

bloom_seal_allocator default_allocator() noexcept {
    bloom_seal_allocator a{};
    a.struct_size = sizeof(bloom_seal_allocator);
    a.user_data = nullptr;
    a.alloc = &builtin_alloc;
    a.free = &builtin_free;
    a.wipe = &builtin_wipe;
    return a;
}

bool resolve_allocator(const bloom_seal_allocator* in, bloom_seal_allocator* out) noexcept {
    if (in == nullptr) {
        *out = default_allocator();
        return true;
    }
    if (in->struct_size != sizeof(bloom_seal_allocator) || in->alloc == nullptr || in->free == nullptr) return false;
    *out = *in;
    if (out->wipe == nullptr) out->wipe = &builtin_wipe;
    return true;
}

bool alloc_block(const bloom_seal_allocator& a, size_t payload_size, void** out_payload) noexcept {
    if (payload_size > std::numeric_limits<size_t>::max() - sizeof(AllocHeader)) return false;
    const size_t total = sizeof(AllocHeader) + payload_size;
    void* raw = nullptr;
    try {
        raw = a.alloc(a.user_data, total);
    } catch (...) {
        raw = nullptr;
    }
    if (raw == nullptr) return false;
    auto* header = static_cast<AllocHeader*>(raw);
    header->magic = kBlockMagicLive;
    header->alloc = a;
    header->total_size = total;
    header->payload_size = payload_size;
    *out_payload = static_cast<void*>(header + 1);
    return true;
}

void free_block(void* payload, uint64_t expected_magic) noexcept {
    if (payload == nullptr) return;
    auto* header = static_cast<AllocHeader*>(payload) - 1;
    if (header->magic != expected_magic) {
        set_error("invalid allocation passed to a bloom-seal free function (header magic mismatch)");
        return;
    }
    const bloom_seal_allocator alloc = header->alloc;
    const size_t total = header->total_size;
    const size_t payload_size = header->payload_size;
    try {
        if (alloc.wipe != nullptr) alloc.wipe(alloc.user_data, payload, payload_size);
    } catch (...) {
    }
    header->magic = 0;
    try {
        if (alloc.free != nullptr) alloc.free(alloc.user_data, static_cast<void*>(header), total);
    } catch (...) {
    }
}

bool make_buf(const bloom_seal_allocator& a, const void* data, size_t len, bloom_seal_buf* out) noexcept {
    if (len == std::numeric_limits<size_t>::max()) return false;
    void* payload = nullptr;
    if (!alloc_block(a, len + 1, &payload)) return false;
    auto* p = static_cast<uint8_t*>(payload);
    if (len != 0 && data != nullptr) std::memcpy(p, data, len);
    p[len] = 0;
    out->data = p;
    out->len = len;
    return true;
}

bool make_buf(const bloom_seal_allocator& a, std::string_view text, bloom_seal_buf* out) noexcept {
    return make_buf(a, text.data(), text.size(), out);
}

bool make_strlist(const bloom_seal_allocator& a, const std::vector<std::string>& items,
                  bloom_seal_strlist* out) noexcept {
    if (items.empty()) {
        out->items = nullptr;
        out->count = 0;
        out->reserved = 0;
        return true;
    }
    size_t blob = 0;
    for (const auto& s : items) {
        if (s.size() == std::numeric_limits<size_t>::max()) return false;
        if (blob > std::numeric_limits<size_t>::max() - (s.size() + 1)) return false;
        blob += s.size() + 1;
    }
    if (items.size() > (std::numeric_limits<size_t>::max() - blob) / sizeof(char*)) return false;
    const size_t payload_size = items.size() * sizeof(char*) + blob;
    void* payload = nullptr;
    if (!alloc_block(a, payload_size, &payload)) return false;
    auto* array = static_cast<char**>(payload);
    char* dst = reinterpret_cast<char*>(array + items.size());
    for (size_t i = 0; i < items.size(); ++i) {
        array[i] = dst;
        std::memcpy(dst, items[i].data(), items[i].size());
        dst[items[i].size()] = '\0';
        dst += items[i].size() + 1;
    }
    out->items = array;
    out->count = items.size();
    out->reserved = 0;
    return true;
}

void free_strlist_payload(char** items) noexcept { free_block(items, kBlockMagicLive); }

bloom_seal_status fail(bloom_seal_status status, std::string_view message) noexcept {
    set_error(message);
    return status;
}

bloom_seal_status status_from_exception(const std::exception& e, bloom_seal_status fallback) noexcept {
    if (dynamic_cast<const std::bad_alloc*>(&e) != nullptr) return BLOOM_SEAL_ERR_OUT_OF_MEMORY;
    if (dynamic_cast<const std::invalid_argument*>(&e) != nullptr) return BLOOM_SEAL_ERR_INVALID_ARGUMENT;
    if (const auto* ne = dynamic_cast<const NativeError*>(&e)) {
        switch (ne->error_class) {
        case NativeErrorClass::invalid_magic:
        case NativeErrorClass::malformed_header:
        case NativeErrorClass::invalid_payload_layout:
        case NativeErrorClass::trailing_data:
            return BLOOM_SEAL_ERR_FORMAT;
        case NativeErrorClass::unsupported_suite:
        case NativeErrorClass::unsupported_critical_extension:
            return BLOOM_SEAL_ERR_UNSUPPORTED;
        case NativeErrorClass::policy_rejected:
            return BLOOM_SEAL_ERR_POLICY;
        case NativeErrorClass::limit_exceeded:
            return BLOOM_SEAL_ERR_LIMIT_EXCEEDED;
        case NativeErrorClass::authentication_failed:
            return BLOOM_SEAL_ERR_AUTHENTICATION;
        case NativeErrorClass::invalid_range:
            return BLOOM_SEAL_ERR_RANGE;
        }
        return BLOOM_SEAL_ERR_INTERNAL;
    }
    if (dynamic_cast<const PolicyError*>(&e) != nullptr) return BLOOM_SEAL_ERR_POLICY;
    if (dynamic_cast<const AuthenticationError*>(&e) != nullptr) return BLOOM_SEAL_ERR_AUTHENTICATION;
    if (dynamic_cast<const SignatureError*>(&e) != nullptr) return BLOOM_SEAL_ERR_SIGNATURE;
    if (dynamic_cast<const ArchiveError*>(&e) != nullptr) return BLOOM_SEAL_ERR_ARCHIVE;
    if (dynamic_cast<const Error*>(&e) != nullptr) return fallback;
    return BLOOM_SEAL_ERR_INTERNAL;
}

const ContextData* context_data(const bloom_seal_context* context) noexcept {
    static const ContextData defaults = [] {
        ContextData d;
        d.policy = make_policy(Profile::compatibility);
        d.native_policy = make_native_policy(Profile::compatibility);
        d.alloc = default_allocator();
        return d;
    }();
    return context != nullptr ? &context->impl : &defaults;
}

bloom_seal_allocator context_alloc(const bloom_seal_context* context) noexcept {
    return context != nullptr ? context->impl.alloc : default_allocator();
}

} // namespace bloom::seal::capi

using namespace bloom::seal;
using namespace bloom::seal::capi;

// ---------------------------------------------------------------------------
// Version
// ---------------------------------------------------------------------------
extern "C" BLOOM_SEAL_API uint32_t bloom_seal_abi_version(void) { return BLOOM_SEAL_ABI_VERSION; }
extern "C" BLOOM_SEAL_API const char* bloom_seal_version(void) { return BLOOM_SEAL_PRODUCT_VERSION; }
extern "C" BLOOM_SEAL_API const char* bloom_seal_abi_version_string(void) {
    static_assert(BLOOM_SEAL_ABI_VERSION_MAJOR == 1 && BLOOM_SEAL_ABI_VERSION_MINOR == 0,
                  "update bloom_seal_abi_version_string() when the ABI version changes");
    return "1.0";
}

// ---------------------------------------------------------------------------
// Status names / descriptions
// ---------------------------------------------------------------------------
extern "C" BLOOM_SEAL_API const char* bloom_seal_status_name(bloom_seal_status status) {
    switch (status) {
    case BLOOM_SEAL_OK: return "BLOOM_SEAL_OK";
    case BLOOM_SEAL_ERR_INVALID_ARGUMENT: return "BLOOM_SEAL_ERR_INVALID_ARGUMENT";
    case BLOOM_SEAL_ERR_INVALID_STATE: return "BLOOM_SEAL_ERR_INVALID_STATE";
    case BLOOM_SEAL_ERR_ABI_MISMATCH: return "BLOOM_SEAL_ERR_ABI_MISMATCH";
    case BLOOM_SEAL_ERR_UNSUPPORTED: return "BLOOM_SEAL_ERR_UNSUPPORTED";
    case BLOOM_SEAL_ERR_OUT_OF_MEMORY: return "BLOOM_SEAL_ERR_OUT_OF_MEMORY";
    case BLOOM_SEAL_ERR_AUTHENTICATION: return "BLOOM_SEAL_ERR_AUTHENTICATION";
    case BLOOM_SEAL_ERR_POLICY: return "BLOOM_SEAL_ERR_POLICY";
    case BLOOM_SEAL_ERR_SIGNATURE: return "BLOOM_SEAL_ERR_SIGNATURE";
    case BLOOM_SEAL_ERR_ARCHIVE: return "BLOOM_SEAL_ERR_ARCHIVE";
    case BLOOM_SEAL_ERR_FORMAT: return "BLOOM_SEAL_ERR_FORMAT";
    case BLOOM_SEAL_ERR_LIMIT_EXCEEDED: return "BLOOM_SEAL_ERR_LIMIT_EXCEEDED";
    case BLOOM_SEAL_ERR_RANGE: return "BLOOM_SEAL_ERR_RANGE";
    case BLOOM_SEAL_ERR_IO: return "BLOOM_SEAL_ERR_IO";
    case BLOOM_SEAL_ERR_OVERWRITE_REFUSED: return "BLOOM_SEAL_ERR_OVERWRITE_REFUSED";
    case BLOOM_SEAL_ERR_INTERNAL: return "BLOOM_SEAL_ERR_INTERNAL";
    }
    return "BLOOM_SEAL_ERR_UNKNOWN";
}

extern "C" BLOOM_SEAL_API const char* bloom_seal_strerror(bloom_seal_status status) {
    switch (status) {
    case BLOOM_SEAL_OK: return "success";
    case BLOOM_SEAL_ERR_INVALID_ARGUMENT: return "invalid argument";
    case BLOOM_SEAL_ERR_INVALID_STATE: return "operation is not valid in the current state";
    case BLOOM_SEAL_ERR_ABI_MISMATCH: return "ABI or struct_size mismatch";
    case BLOOM_SEAL_ERR_UNSUPPORTED: return "unsupported operation or unavailable algorithm";
    case BLOOM_SEAL_ERR_OUT_OF_MEMORY: return "out of memory";
    case BLOOM_SEAL_ERR_AUTHENTICATION: return "authentication failed (wrong key or passphrase, or tampered/truncated data)";
    case BLOOM_SEAL_ERR_POLICY: return "refused by security policy";
    case BLOOM_SEAL_ERR_SIGNATURE: return "detached signature verification failed";
    case BLOOM_SEAL_ERR_ARCHIVE: return "archive validation or extraction failed";
    case BLOOM_SEAL_ERR_FORMAT: return "malformed input";
    case BLOOM_SEAL_ERR_LIMIT_EXCEEDED: return "resource limit exceeded";
    case BLOOM_SEAL_ERR_RANGE: return "requested range is out of bounds";
    case BLOOM_SEAL_ERR_IO: return "input/output error";
    case BLOOM_SEAL_ERR_OVERWRITE_REFUSED: return "refusing to overwrite an existing file";
    case BLOOM_SEAL_ERR_INTERNAL: return "internal error";
    }
    return "unknown bloom-seal status";
}

extern "C" BLOOM_SEAL_API const char* bloom_seal_last_error_message(void) { return last_error(); }
extern "C" BLOOM_SEAL_API void bloom_seal_clear_error(void) { clear_error(); }

extern "C" BLOOM_SEAL_API void bloom_seal_secure_zero(void* data, size_t len) {
    try {
        wipe_bytes(data, len);
    } catch (...) {
    }
}

// ---------------------------------------------------------------------------
// Buffers and string lists
// ---------------------------------------------------------------------------
extern "C" BLOOM_SEAL_API void bloom_seal_buf_free(bloom_seal_buf* buf) {
    if (buf == nullptr) return;
    try {
        if (buf->data != nullptr) free_block(buf->data, kBlockMagicLive);
        buf->data = nullptr;
        buf->len = 0;
    } catch (...) {
    }
}

extern "C" BLOOM_SEAL_API void bloom_seal_strlist_free(bloom_seal_strlist* list) {
    if (list == nullptr) return;
    try {
        if (list->items != nullptr) free_strlist_payload(list->items);
        list->items = nullptr;
        list->count = 0;
        list->reserved = 0;
    } catch (...) {
    }
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------
extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_context_create(
    const bloom_seal_context_options* options, bloom_seal_context** out_context) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        if (out_context == nullptr) return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "out_context is NULL");
        bloom_seal_allocator alloc = default_allocator();
        Policy policy = make_policy(Profile::compatibility);
        NativePolicy native_policy = make_native_policy(Profile::compatibility);
        if (options != nullptr) {
            if (!valid_struct_size(options->struct_size, sizeof(bloom_seal_context_options)))
                return fail(BLOOM_SEAL_ERR_ABI_MISMATCH, "context options struct_size mismatch");
            Profile profile;
            switch (options->profile) {
            case BLOOM_SEAL_PROFILE_COMPATIBILITY: profile = Profile::compatibility; break;
            case BLOOM_SEAL_PROFILE_HYBRID_ONLY: profile = Profile::hybrid_only; break;
            case BLOOM_SEAL_PROFILE_LEGACY_DECRYPT_ONLY: profile = Profile::legacy_decrypt_only; break;
            default: return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "unknown policy profile");
            }
            policy = make_policy(profile);
            native_policy = make_native_policy(profile);
            // Fields may only add opt-ins or tighten limits; resolve_policy()/
            // native::resolve() clamp profile rules afterwards in the core.
            if (options->allow_legacy_encryption != 0) policy.allow_legacy_encryption = true;
            if (options->require_pq != 0) policy.require_pq = true;
            if (options->allow_plugins != 0) policy.allow_plugins = true;
            if (options->reject_unknown_stanzas != 0) policy.unknown_stanzas = UnknownStanzaPolicy::reject;
            if (options->scrypt_max_log_n != 0) policy.scrypt_max_log_n = options->scrypt_max_log_n;
            if (options->max_header_bytes != 0) policy.max_header_bytes = options->max_header_bytes;
            if (options->max_recipients != 0) policy.max_recipients = options->max_recipients;
            if (options->max_recipient_attempts != 0) policy.max_recipient_attempts = options->max_recipient_attempts;
            if (options->native_suite_mask != 0) {
                if ((options->native_suite_mask & ~3u) != 0)
                    return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "native_suite_mask has unknown bits");
                native_policy.allowed_suites.clear();
                if ((options->native_suite_mask & 1u) != 0)
                    native_policy.allowed_suites.push_back(NativeSuite::xwing_chacha20poly1305);
                if ((options->native_suite_mask & 2u) != 0)
                    native_policy.allowed_suites.push_back(NativeSuite::mlkem768_p256_chacha20poly1305);
            }
            if (options->native_max_header_bytes != 0) native_policy.max_header_bytes = options->native_max_header_bytes;
            if (options->native_max_recipients != 0) native_policy.max_recipients = options->native_max_recipients;
            if (options->native_max_ext_bytes != 0) native_policy.max_ext_bytes = options->native_max_ext_bytes;
            if (options->native_max_chunks != 0) native_policy.max_chunks = options->native_max_chunks;
            if (options->native_max_unwrap_attempts != 0)
                native_policy.max_unwrap_attempts = options->native_max_unwrap_attempts;
            if (options->native_reject_unknown_noncritical_extensions != 0)
                native_policy.reject_unknown_noncritical_extensions = true;
            if (options->allocator != nullptr && !resolve_allocator(options->allocator, &alloc))
                return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "invalid allocator hooks or allocator struct_size");
        }
        void* memory = nullptr;
        if (!alloc_block(alloc, sizeof(bloom_seal_context), &memory))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate context");
        auto* handle = new (memory) bloom_seal_context{};
        handle->impl.policy = std::move(policy);
        handle->impl.native_policy = std::move(native_policy);
        handle->impl.alloc = alloc;
        *out_context = handle;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API void bloom_seal_context_free(bloom_seal_context* context) {
    if (context == nullptr) return;
    try {
        context->~bloom_seal_context();
        free_block(context, kBlockMagicLive);
    } catch (...) {
    }
}

// ---------------------------------------------------------------------------
// Exclusive secret-file writing
// ---------------------------------------------------------------------------
namespace bloom::seal::capi {

#ifdef _WIN32
namespace {
std::wstring utf8_to_wide(std::string_view text) {
    if (text.empty()) return {};
    const int need = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                                           nullptr, 0);
    if (need <= 0) return {};
    std::wstring out(static_cast<size_t>(need), L'\0');
    if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), out.data(),
                              need) != need)
        return {};
    return out;
}
} // namespace
#endif

bloom_seal_status write_secret_file_exclusive(const char* path, std::string_view content) noexcept {
    if (path == nullptr || path[0] == '\0') return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "identity path is empty");
#ifdef _WIN32
    const std::wstring wide = utf8_to_wide(path);
    if (wide.empty()) return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "identity path is not valid UTF-8");
    errno = 0;
    const int fd = ::_wopen(wide.c_str(), _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
    if (fd < 0) {
        const int e = errno;
        if (e == EEXIST) return fail(BLOOM_SEAL_ERR_OVERWRITE_REFUSED, "identity file already exists");
        return fail(BLOOM_SEAL_ERR_IO, std::string("cannot create identity file: ") + std::strerror(e));
    }
    bool ok = true;
    size_t offset = 0;
    while (offset < content.size()) {
        const unsigned int chunk = static_cast<unsigned int>(
            std::min<size_t>(content.size() - offset, 1u << 20));
        const int wrote = ::_write(fd, content.data() + offset, chunk);
        if (wrote < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        offset += static_cast<size_t>(wrote);
    }
    if (ok && ::_commit(fd) != 0) ok = false;
    if (::_close(fd) != 0) ok = false;
    if (!ok) {
        ::_wunlink(wide.c_str());
        return fail(BLOOM_SEAL_ERR_IO, "cannot write identity file");
    }
    return BLOOM_SEAL_OK;
#else
    int flags = O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    errno = 0;
    const int fd = ::open(path, flags, 0600);
    if (fd < 0) {
        const int e = errno;
        if (e == EEXIST) return fail(BLOOM_SEAL_ERR_OVERWRITE_REFUSED, "identity file already exists");
        return fail(BLOOM_SEAL_ERR_IO, std::string("cannot create identity file: ") + std::strerror(e));
    }
    bool ok = true;
    size_t offset = 0;
    while (offset < content.size()) {
        const ssize_t wrote = ::write(fd, content.data() + offset, content.size() - offset);
        if (wrote < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        offset += static_cast<size_t>(wrote);
    }
    if (ok && ::fsync(fd) != 0) ok = false;
    if (::close(fd) != 0) ok = false;
    if (!ok) {
        (void)::unlink(path);
        return fail(BLOOM_SEAL_ERR_IO, "cannot write identity file");
    }
    return BLOOM_SEAL_OK;
#endif
}

} // namespace bloom::seal::capi
