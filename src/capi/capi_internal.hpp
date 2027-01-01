#pragma once
// Internal helpers for the stable C ABI implementation (src/capi/). Not a
// public header. Every exported C function catches all exceptions at the
// boundary; internal helpers may throw C++ exceptions and are always called
// from inside capi::guarded().
#include <bloom/seal/bloom_seal.h>
#include <bloom/seal/seal.hpp>
#include "../archive/archive.hpp"
#include "../native/native.hpp"
#include "../sig/sig.hpp"
#include "../wipe_stream.hpp"
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace bloom::seal::capi {

constexpr uint64_t kBlockMagicLive = 0x626c7365616c6231ULL; // "blsealb1"
constexpr size_t kMaxErrorLength = 2048;                     // including NUL

// Private header placed immediately before every library allocation that can
// cross the C ABI (buffers, string lists, handles, structured arrays). It
// records the allocator so the paired free function always releases memory
// through the allocator that created it, regardless of which CRT the caller
// uses. alignas(std::max_align_t) keeps payloads aligned for any type.
struct alignas(std::max_align_t) AllocHeader {
    uint64_t magic;
    bloom_seal_allocator alloc;
    size_t total_size;   // bytes requested from alloc (header + payload)
    size_t payload_size; // payload bytes after the header
};

// --- thread-local error detail -------------------------------------------------
void set_error(std::string_view message) noexcept;
void clear_error() noexcept;
const char* last_error() noexcept;

// --- wiping / allocators -------------------------------------------------------
void wipe_bytes(void* data, size_t size) noexcept;
bloom_seal_allocator default_allocator() noexcept;
// Validates a caller allocator (struct_size, alloc/free) and fills *out with a
// fully populated copy (wipe defaults to the library's volatile wipe). Returns
// false for an invalid allocator descriptor.
bool resolve_allocator(const bloom_seal_allocator* in, bloom_seal_allocator* out) noexcept;
// Allocates sizeof(AllocHeader) + payload_size via a.alloc, initializes the
// header, and stores the payload pointer (header + 1) in *out_payload. Returns
// false on allocation failure (nothing leaked).
bool alloc_block(const bloom_seal_allocator& a, size_t payload_size, void** out_payload) noexcept;
// Wipes the payload, invalidates the magic and releases the block via the
// recorded allocator. Does nothing (and sets the thread error) when the header
// magic does not match. Never throws.
void free_block(void* payload, uint64_t expected_magic) noexcept;

// Allocates a NUL-terminated owned buffer via a. Returns false on OOM; never
// modifies *out on failure. An empty input still allocates a 1-byte payload so
// out->data is always non-NULL on success.
bool make_buf(const bloom_seal_allocator& a, const void* data, size_t len, bloom_seal_buf* out) noexcept;
bool make_buf(const bloom_seal_allocator& a, std::string_view text, bloom_seal_buf* out) noexcept;

// Owned string list (single allocation: pointer array followed by NUL-terminated
// text). Items point into the allocation; free with free_strlist_payload().
bool make_strlist(const bloom_seal_allocator& a, const std::vector<std::string>& items,
                  bloom_seal_strlist* out) noexcept;
void free_strlist_payload(char** items) noexcept;

// --- status / exception mapping ------------------------------------------------
bloom_seal_status fail(bloom_seal_status status, std::string_view message) noexcept;
bloom_seal_status status_from_exception(const std::exception& e, bloom_seal_status fallback) noexcept;

// Runs fn, converting every exception to a status and storing its message in
// the thread-local error slot. `fallback` is used for generic Error exceptions
// that are not one of the typed subclasses.
template <class Fn>
bloom_seal_status guarded(bloom_seal_status fallback, Fn&& fn) noexcept {
    try {
        return fn();
    } catch (const std::bad_alloc&) {
        set_error("out of memory");
        return BLOOM_SEAL_ERR_OUT_OF_MEMORY;
    } catch (const std::exception& e) {
        const bloom_seal_status st = status_from_exception(e, fallback);
        set_error(e.what());
        return st;
    } catch (...) {
        set_error("unexpected internal error");
        return BLOOM_SEAL_ERR_INTERNAL;
    }
}

// --- context -------------------------------------------------------------------
struct ContextData {
    Policy policy;              // age policy (profile + tightened fields)
    NativePolicy native_policy; // native policy (same profile + tightened fields)
    bloom_seal_allocator alloc;
};

const ContextData* context_data(const bloom_seal_context* context) noexcept;
bloom_seal_allocator context_alloc(const bloom_seal_context* context) noexcept;

// --- wiping string helpers for secret inputs -----------------------------------
// Copies a byte range into a std::string that is wiped on destruction. Used
// for identities, signing identities and passphrases supplied by callers.
struct WipingString {
    std::string value;
    WipingString() = default;
    explicit WipingString(std::string s) : value(std::move(s)) {}
    ~WipingString() {
        if (!value.empty()) wipe_bytes(value.data(), value.size());
    }
    WipingString(const WipingString&) = delete;
    WipingString& operator=(const WipingString&) = delete;
    WipingString(WipingString&&) = delete;
    WipingString& operator=(WipingString&&) = delete;
};

// Owned list of NUL-terminated strings that wipes every element on destruction.
struct WipingStringList {
    std::vector<std::string> items;
    ~WipingStringList() {
        for (auto& s : items) {
            if (!s.empty()) wipe_bytes(s.data(), s.size());
        }
    }
};

// --- argument helpers ----------------------------------------------------------
inline bool valid_struct_size(size_t struct_size, size_t expected) noexcept { return struct_size == expected; }

// Copies a caller string list (NUL-terminated strings) into a WipingStringList.
// Returns false for NULL entries when out_of_line is true... Callers validate
// NULL pointers explicitly via invalid_argument(); this helper throws
// std::invalid_argument for a NULL item so guarded() maps it.
inline void copy_string_list(const char* const* list, size_t count, WipingStringList& out) {
    if (count != 0 && list == nullptr) throw std::invalid_argument("string list is NULL");
    out.items.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        if (list[i] == nullptr) throw std::invalid_argument("string list contains NULL");
        out.items.emplace_back(list[i]);
    }
}

inline bool checked_u64_to_size(std::uint64_t v, size_t* out) noexcept {
    if (v > static_cast<std::uint64_t>(std::numeric_limits<size_t>::max())) return false;
    *out = static_cast<size_t>(v);
    return true;
}

// --- files ---------------------------------------------------------------------
// Writes content to a NEW file at path (exclusive create, no clobber, 0600 on
// POSIX). Returns OK, OVERWRITE_REFUSED when the path already exists, or IO.
bloom_seal_status write_secret_file_exclusive(const char* path, std::string_view content) noexcept;

// --- stream helpers ------------------------------------------------------------
inline std::string to_string(const bloom_seal_buf& b) {
    return std::string(reinterpret_cast<const char*>(b.data), b.len);
}

} // namespace bloom::seal::capi

// Opaque handle definitions (never exposed in the public header).
struct bloom_seal_context {
    bloom::seal::capi::ContextData impl;
};
