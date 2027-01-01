// Stable C ABI: authenticated random-access reader for age v1 and native v1
// ciphertext files. The handle owns an open std::ifstream plus the core reader;
// reads authenticate only the chunks they touch (see bloom_seal.h).
#include "capi_internal.hpp"
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>

using namespace bloom::seal;
using namespace bloom::seal::capi;

namespace {

constexpr char kNativeMagic[] = "bloom-seal/format/v1\n";
constexpr size_t kNativeMagicSize = 21;

struct ReaderImpl {
    // Declaration order matters: the core readers hold a reference to `file`,
    // so `file` is constructed first and destroyed last (reverse order).
    std::ifstream file;
    std::unique_ptr<RandomAccessReader> age;
    std::unique_ptr<NativeRandomAccessReader> native_reader;
    bloom_seal_allocator alloc;
};

} // namespace

struct bloom_seal_reader {
    std::unique_ptr<ReaderImpl> impl;
};

namespace {

ReaderImpl* reader_impl(bloom_seal_reader* reader) noexcept {
    return reader != nullptr ? reader->impl.get() : nullptr;
}

const ReaderImpl* reader_impl(const bloom_seal_reader* reader) noexcept {
    return reader != nullptr ? reader->impl.get() : nullptr;
}

} // namespace

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_reader_open(
    const bloom_seal_context* context, const char* path, bloom_seal_format format,
    const char* const* identities, size_t identity_count,
    const uint8_t* passphrase, size_t passphrase_len, bloom_seal_reader** out_reader) {
    return guarded(BLOOM_SEAL_ERR_FORMAT, [&]() -> bloom_seal_status {
        if (out_reader == nullptr) return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "out_reader is NULL");
        if (path == nullptr || path[0] == '\0')
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "ciphertext path is empty");
        if (format != BLOOM_SEAL_FORMAT_AUTO && format != BLOOM_SEAL_FORMAT_AGE &&
            format != BLOOM_SEAL_FORMAT_NATIVE)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "unknown ciphertext format");
        if (passphrase_len != 0 && passphrase == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "passphrase is NULL with non-zero length");

        WipingStringList ids;
        copy_string_list(identities, identity_count, ids);
        WipingString pass;
        if (passphrase_len != 0)
            pass.value.assign(reinterpret_cast<const char*>(passphrase), passphrase_len);

        {
            std::error_code ec;
            if (!std::filesystem::is_regular_file(std::filesystem::path(path), ec) || ec)
                return fail(BLOOM_SEAL_ERR_IO, "ciphertext path is not a regular file");
        }
        auto impl = std::make_unique<ReaderImpl>();
        impl->alloc = context_alloc(context);
        impl->file.open(path, std::ios::binary);
        if (!impl->file.is_open()) return fail(BLOOM_SEAL_ERR_IO, "cannot open ciphertext file");

        bool native_format = format == BLOOM_SEAL_FORMAT_NATIVE;
        if (format == BLOOM_SEAL_FORMAT_AUTO) {
            char magic[kNativeMagicSize] = {0};
            impl->file.read(magic, static_cast<std::streamsize>(kNativeMagicSize));
            const std::streamsize got = impl->file.gcount();
            impl->file.clear();
            impl->file.seekg(0, std::ios::beg);
            if (!impl->file.good()) return fail(BLOOM_SEAL_ERR_IO, "cannot seek ciphertext file");
            native_format = got == static_cast<std::streamsize>(kNativeMagicSize) &&
                            std::memcmp(magic, kNativeMagic, kNativeMagicSize) == 0;
        }

        const ContextData* ctx = context_data(context);
        if (native_format) {
            if (identity_count == 0)
                return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "native ciphertext requires a native identity");
            if (!pass.value.empty())
                return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "native format does not support passphrases");
            impl->native_reader = std::make_unique<NativeRandomAccessReader>(impl->file, ids.items, ctx->native_policy);
        } else {
            if (identity_count == 0 && pass.value.empty())
                return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "an identity or passphrase is required");
            impl->age = std::make_unique<RandomAccessReader>(impl->file, ids.items, pass.value, ctx->policy);
        }

        void* memory = nullptr;
        if (!alloc_block(impl->alloc, sizeof(bloom_seal_reader), &memory))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate reader handle");
        auto* handle = new (memory) bloom_seal_reader{};
        handle->impl = std::move(impl);
        *out_reader = handle;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_reader_size(
    const bloom_seal_reader* reader, uint64_t* out_size) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        const ReaderImpl* impl = reader_impl(reader);
        if (impl == nullptr || out_size == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "reader or output pointer is NULL");
        *out_size = impl->native_reader ? impl->native_reader->size() : impl->age->size();
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_reader_chunk_count(
    const bloom_seal_reader* reader, uint64_t* out_chunk_count) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        const ReaderImpl* impl = reader_impl(reader);
        if (impl == nullptr || out_chunk_count == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "reader or output pointer is NULL");
        *out_chunk_count = impl->native_reader ? impl->native_reader->chunk_count() : impl->age->chunk_count();
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_reader_status(
    const bloom_seal_reader* reader, bloom_seal_reader_state* out_status) {
    return guarded(BLOOM_SEAL_ERR_INVALID_ARGUMENT, [&]() -> bloom_seal_status {
        const ReaderImpl* impl = reader_impl(reader);
        if (impl == nullptr || out_status == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "reader or output descriptor is NULL");
        if (!valid_struct_size(out_status->struct_size, sizeof(bloom_seal_reader_state)))
            return fail(BLOOM_SEAL_ERR_ABI_MISMATCH, "reader status struct_size mismatch");
        const RandomAccessInfo info = impl->native_reader ? impl->native_reader->status() : impl->age->status();
        *out_status = bloom_seal_reader_state{};
        out_status->struct_size = sizeof(bloom_seal_reader_state);
        out_status->plaintext_size = info.plaintext_size;
        out_status->chunk_size = info.chunk_size;
        out_status->chunk_count = info.chunk_count;
        out_status->authenticated_chunks = info.authenticated_chunks;
        out_status->whole_file_verified = info.whole_file_verified ? 1 : 0;
        out_status->final_chunk_authenticated = info.final_chunk_authenticated ? 1 : 0;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_reader_read(
    bloom_seal_reader* reader, uint64_t offset, uint64_t length, bloom_seal_buf* out_plaintext) {
    return guarded(BLOOM_SEAL_ERR_FORMAT, [&]() -> bloom_seal_status {
        ReaderImpl* impl = reader_impl(reader);
        if (impl == nullptr || out_plaintext == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "reader or output buffer is NULL");
        const uint64_t size = impl->native_reader ? impl->native_reader->size() : impl->age->size();
        if (offset > size || length > size - offset)
            return fail(BLOOM_SEAL_ERR_RANGE, "read range is outside the authenticated plaintext size");
        size_t length_size = 0;
        if (!checked_u64_to_size(length, &length_size))
            return fail(BLOOM_SEAL_ERR_RANGE, "read range exceeds addressable size");
        (void)length_size;
        std::string plaintext =
            impl->native_reader ? impl->native_reader->read(offset, length) : impl->age->read(offset, length);
        struct PlaintextWiper {
            std::string& s;
            ~PlaintextWiper() {
                if (!s.empty()) wipe_bytes(s.data(), s.size());
            }
        } wipe_plaintext{plaintext};
        bloom_seal_buf result{};
        if (!make_buf(impl->alloc, plaintext, &result))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate plaintext buffer");
        *out_plaintext = result;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_reader_verify_all(bloom_seal_reader* reader) {
    return guarded(BLOOM_SEAL_ERR_FORMAT, [&]() -> bloom_seal_status {
        ReaderImpl* impl = reader_impl(reader);
        if (impl == nullptr) return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "reader is NULL");
        if (impl->native_reader) impl->native_reader->verify_all();
        else impl->age->verify_all();
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API void bloom_seal_reader_close(bloom_seal_reader* reader) {
    if (reader == nullptr) return;
    try {
        reader->~bloom_seal_reader();
        free_block(reader, kBlockMagicLive);
    } catch (...) {
    }
}
