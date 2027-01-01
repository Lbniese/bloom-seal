// Stable C ABI: encrypted archive container plaintext layer
// (bloom-seal/archive/v1, experimental). The C ABI operates on in-memory
// plaintext archive buffers; callers encrypt/decrypt them with the age/native
// functions. Creation, manifest validation, staged transactional extraction
// and hash rules are the core library's.
#include "capi_internal.hpp"
#include <istream>
#include <ostream>

using namespace bloom::seal;
using namespace bloom::seal::capi;

namespace {

bool convert_policy(const bloom_seal_archive_policy* in, ArchivePolicy* out, bloom_seal_status* error) noexcept {
    *out = ArchivePolicy{};
    *error = BLOOM_SEAL_OK;
    if (in == nullptr) return true;
    if (!valid_struct_size(in->struct_size, sizeof(bloom_seal_archive_policy))) {
        *error = BLOOM_SEAL_ERR_ABI_MISMATCH;
        return false;
    }
    // Zero selects the default limit for that field.
    if (in->max_entries != 0) out->max_entries = in->max_entries;
    if (in->max_manifest_bytes != 0) out->max_manifest_bytes = in->max_manifest_bytes;
    if (in->max_path_bytes != 0) out->max_path_bytes = in->max_path_bytes;
    if (in->max_path_depth != 0) out->max_path_depth = in->max_path_depth;
    if (in->max_component_bytes != 0) out->max_component_bytes = in->max_component_bytes;
    if (in->max_entry_bytes != 0) out->max_entry_bytes = in->max_entry_bytes;
    if (in->max_total_bytes != 0) out->max_total_bytes = in->max_total_bytes;
    return true;
}

} // namespace

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_archive_create_plain(
    const char* root_directory, const bloom_seal_archive_policy* policy, bloom_seal_buf* out_plain) {
    return guarded(BLOOM_SEAL_ERR_IO, [&]() -> bloom_seal_status {
        if (root_directory == nullptr || root_directory[0] == '\0' || out_plain == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "root directory or output buffer is NULL/empty");
        ArchivePolicy pol;
        bloom_seal_status policy_status = BLOOM_SEAL_OK;
        if (!convert_policy(policy, &pol, &policy_status))
            return fail(policy_status, "archive policy struct_size mismatch");
        detail::WipingOutputBuf out_buf;
        std::ostream out(&out_buf);
        (void)write_archive_plain(out, std::string(root_directory), pol);
        out.flush();
        if (out_buf.out_of_memory()) throw std::bad_alloc();
        if (!out.good()) return fail(BLOOM_SEAL_ERR_IO, "archive plaintext write failed");
        bloom_seal_buf result{};
        if (!make_buf(default_allocator(), out_buf.view(), &result))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate archive plaintext buffer");
        *out_plain = result;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_archive_list_plain(
    const uint8_t* plain, size_t plain_len, const bloom_seal_archive_policy* policy,
    bloom_seal_archive_list* out_list) {
    return guarded(BLOOM_SEAL_ERR_ARCHIVE, [&]() -> bloom_seal_status {
        if (plain == nullptr || plain_len == 0 || out_list == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "plaintext archive or output descriptor is NULL/empty");
        if (!valid_struct_size(out_list->struct_size, sizeof(bloom_seal_archive_list)))
            return fail(BLOOM_SEAL_ERR_ABI_MISMATCH, "archive list struct_size mismatch");
        ArchivePolicy pol;
        bloom_seal_status policy_status = BLOOM_SEAL_OK;
        if (!convert_policy(policy, &pol, &policy_status))
            return fail(policy_status, "archive policy struct_size mismatch");
        detail::ConstInputBuf in_buf(plain, plain_len);
        std::istream in(&in_buf);
        const ArchiveManifest manifest = read_archive_manifest(in, pol);

        bloom_seal_archive_entry* entries = nullptr;
        if (!manifest.entries.empty()) {
            size_t blob = 0;
            for (const auto& e : manifest.entries) {
                if (e.path.size() == std::numeric_limits<size_t>::max() ||
                    e.sha256.size() == std::numeric_limits<size_t>::max())
                    return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "archive list size overflow");
                const size_t need = e.path.size() + 1 + e.sha256.size() + 1;
                if (blob > std::numeric_limits<size_t>::max() - need)
                    return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "archive list size overflow");
                blob += need;
            }
            if (manifest.entries.size() >
                (std::numeric_limits<size_t>::max() - blob) / sizeof(bloom_seal_archive_entry))
                return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "archive list size overflow");
            const size_t payload_size = manifest.entries.size() * sizeof(bloom_seal_archive_entry) + blob;
            const bloom_seal_allocator alloc = default_allocator();
            void* payload = nullptr;
            if (!alloc_block(alloc, payload_size, &payload))
                return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate archive list");
            entries = static_cast<bloom_seal_archive_entry*>(payload);
            char* cursor = reinterpret_cast<char*>(entries + manifest.entries.size());
            for (size_t i = 0; i < manifest.entries.size(); ++i) {
                const ArchiveEntry& src = manifest.entries[i];
                bloom_seal_archive_entry& dst = entries[i];
                dst = bloom_seal_archive_entry{};
                char* path = cursor;
                std::memcpy(path, src.path.data(), src.path.size());
                path[src.path.size()] = '\0';
                cursor += src.path.size() + 1;
                char* sha = cursor;
                std::memcpy(sha, src.sha256.data(), src.sha256.size());
                sha[src.sha256.size()] = '\0';
                cursor += src.sha256.size() + 1;
                dst.path = path;
                dst.sha256 = sha;
                dst.size = src.size;
                dst.data_offset = src.data_offset;
                dst.mode = src.mode;
                dst.type = static_cast<uint8_t>(src.type);
            }
        }
        *out_list = bloom_seal_archive_list{};
        out_list->struct_size = sizeof(bloom_seal_archive_list);
        out_list->entries = entries;
        out_list->count = manifest.entries.size();
        out_list->manifest_bytes = manifest.manifest_bytes;
        out_list->data_offset = manifest.data_offset;
        out_list->plaintext_size = manifest.plaintext_size;
        out_list->total_file_bytes = manifest.total_file_bytes;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API void bloom_seal_archive_list_free(bloom_seal_archive_list* list) {
    if (list == nullptr) return;
    try {
        if (list->entries != nullptr) free_block(list->entries, kBlockMagicLive);
        const size_t size = sizeof(bloom_seal_archive_list);
        *list = bloom_seal_archive_list{};
        list->struct_size = size;
    } catch (...) {
    }
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_archive_extract_plain(
    const uint8_t* plain, size_t plain_len, const char* destination_directory,
    const char* const* selected_entries, size_t selected_count,
    const bloom_seal_archive_policy* policy, bloom_seal_archive_extract_result* out_result) {
    return guarded(BLOOM_SEAL_ERR_IO, [&]() -> bloom_seal_status {
        if (plain == nullptr || plain_len == 0 || destination_directory == nullptr ||
            destination_directory[0] == '\0' || out_result == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "archive, destination or output descriptor is NULL/empty");
        if (selected_count != 0 && selected_entries == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "selected entries list is NULL");
        if (!valid_struct_size(out_result->struct_size, sizeof(bloom_seal_archive_extract_result)))
            return fail(BLOOM_SEAL_ERR_ABI_MISMATCH, "archive extract result struct_size mismatch");
        ArchivePolicy pol;
        bloom_seal_status policy_status = BLOOM_SEAL_OK;
        if (!convert_policy(policy, &pol, &policy_status))
            return fail(policy_status, "archive policy struct_size mismatch");
        WipingStringList selected;
        copy_string_list(selected_entries, selected_count, selected);
        detail::ConstInputBuf in_buf(plain, plain_len);
        std::istream in(&in_buf);
        const ArchiveManifest manifest = read_archive_manifest(in, pol);
        const ArchiveExtractResult result =
            extract_archive(in, std::string(destination_directory), manifest, selected.items, pol);
        bloom_seal_strlist extracted{};
        if (!make_strlist(default_allocator(), result.extracted, &extracted))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate extraction result");
        *out_result = bloom_seal_archive_extract_result{};
        out_result->struct_size = sizeof(bloom_seal_archive_extract_result);
        out_result->extracted = extracted;
        out_result->selected_entries = result.selected_entries;
        out_result->total_entries = result.total_entries;
        out_result->verified_entries = result.verified_entries;
        out_result->whole_archive_verified = result.whole_archive_verified ? 1 : 0;
        return BLOOM_SEAL_OK;
    });
}

extern "C" BLOOM_SEAL_API void bloom_seal_archive_extract_result_free(
    bloom_seal_archive_extract_result* result) {
    if (result == nullptr) return;
    try {
        bloom_seal_strlist_free(&result->extracted);
        const size_t size = sizeof(bloom_seal_archive_extract_result);
        *result = bloom_seal_archive_extract_result{};
        result->struct_size = size;
    } catch (...) {
    }
}

extern "C" BLOOM_SEAL_API bloom_seal_status bloom_seal_archive_read_plain(
    const uint8_t* plain, size_t plain_len, const char* entry_path, uint64_t offset, uint64_t length,
    const bloom_seal_archive_policy* policy, bloom_seal_buf* out_data) {
    return guarded(BLOOM_SEAL_ERR_ARCHIVE, [&]() -> bloom_seal_status {
        if (plain == nullptr || plain_len == 0 || entry_path == nullptr || out_data == nullptr)
            return fail(BLOOM_SEAL_ERR_INVALID_ARGUMENT, "archive, entry path or output buffer is NULL/empty");
        ArchivePolicy pol;
        bloom_seal_status policy_status = BLOOM_SEAL_OK;
        if (!convert_policy(policy, &pol, &policy_status))
            return fail(policy_status, "archive policy struct_size mismatch");
        detail::ConstInputBuf in_buf(plain, plain_len);
        std::istream in(&in_buf);
        const ArchiveManifest manifest = read_archive_manifest(in, pol);
        const std::string_view wanted(entry_path);
        const ArchiveEntry* found = nullptr;
        for (const auto& e : manifest.entries) {
            if (e.path == wanted) {
                found = &e;
                break;
            }
        }
        if (found == nullptr) return fail(BLOOM_SEAL_ERR_ARCHIVE, "selected entry not found in archive");
        if (found->type != ArchiveEntryType::file)
            return fail(BLOOM_SEAL_ERR_ARCHIVE, "selected archive entry is not a regular-file entry");
        if (offset > found->size || length > found->size - offset)
            return fail(BLOOM_SEAL_ERR_RANGE, "archive entry range is out of bounds");
        if (manifest.data_offset > UINT64_MAX - found->data_offset)
            return fail(BLOOM_SEAL_ERR_RANGE, "archive entry offset overflows");
        const uint64_t entry_start = manifest.data_offset + found->data_offset;
        if (entry_start > UINT64_MAX - offset)
            return fail(BLOOM_SEAL_ERR_RANGE, "archive entry offset overflows");
        const uint64_t start64 = entry_start + offset;
        if (start64 > UINT64_MAX - length || start64 + length > static_cast<uint64_t>(plain_len))
            return fail(BLOOM_SEAL_ERR_RANGE, "archive entry range exceeds the plaintext buffer");
        const uint8_t* source = plain + static_cast<size_t>(start64);
        if (offset == 0 && length == found->size) {
            const auto view = detail::View(reinterpret_cast<const unsigned char*>(source),
                                           static_cast<size_t>(length));
            if (archive::sha256_hex(view) != found->sha256)
                return fail(BLOOM_SEAL_ERR_ARCHIVE, "archive entry content hash mismatch");
        }
        bloom_seal_buf result{};
        if (!make_buf(default_allocator(), source, static_cast<size_t>(length), &result))
            return fail(BLOOM_SEAL_ERR_OUT_OF_MEMORY, "cannot allocate archive entry data");
        *out_data = result;
        return BLOOM_SEAL_OK;
    });
}
