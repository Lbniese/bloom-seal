// libFuzzer target: encrypted archive container header/manifest parsing and
// path validation (bloom-seal/archive/v1). Inputs are capped at 1 MiB; all
// allocations are bounded by the input size. No filesystem access.
#include "archive/archive.hpp"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>
using namespace bloom::seal;
using namespace bloom::seal::archive;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 1024 * 1024) return 0;
    const View input(data, size);
    // 1. Header parsing (exactly 30 bytes).
    try {
        (void)parse_archive_header(input.first(std::min<std::size_t>(size, header_size)));
    } catch (const std::exception&) {
    }
    // 2. Manifest parsing with the default policy and with tight policy caps.
    try {
        (void)parse_archive_manifest_bytes(input, ArchivePolicy{});
    } catch (const std::exception&) {
    }
    try {
        ArchivePolicy tight;
        tight.max_manifest_bytes = size;
        tight.max_entries = 16;
        tight.max_path_bytes = 96;
        tight.max_path_depth = 5;
        tight.max_component_bytes = 24;
        tight.max_entry_bytes = 4096;
        tight.max_total_bytes = 8192;
        (void)parse_archive_manifest_bytes(input, tight);
    } catch (const std::exception&) {
    }
    // 3. Path validation on an input-selected slice.
    if (size >= 2) {
        const std::size_t n = std::min<std::size_t>((static_cast<std::size_t>(data[0]) << 8) | data[1], 512);
        if (n <= size - 2) {
            try {
                validate_archive_path(std::string_view(reinterpret_cast<const char*>(data + 2), n), ArchivePolicy{});
            } catch (const std::exception&) {
            }
        }
    }
    // 4. Full plaintext header + manifest read; manifest allocation bounded by
    //    the input length.
    try {
        ArchivePolicy bounded;
        bounded.max_manifest_bytes = std::max<std::size_t>(size, 4);
        bounded.max_total_bytes = 1u << 20;
        bounded.max_entry_bytes = 1u << 20;
        std::istringstream in(std::string(reinterpret_cast<const char*>(data), size));
        (void)read_archive_manifest(in, bounded);
    } catch (const std::exception&) {
    }
    return 0;
}
