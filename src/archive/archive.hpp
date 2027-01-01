#pragma once
// Internal umbrella header for the bloom-seal encrypted archive container
// (bloom-seal/archive/v1; design: DESIGN.md outside the repo).
//
//   manifest.cpp  canonical header/manifest parse + serialize, path rules,
//                 limits and consistency validation (no I/O, no cryptography)
//   archive.cpp   directory scan, plaintext archive writer, staged transactional
//                 extraction with no-clobber publication and rollback
//
// The archive layer adds no cipher or envelope: the plaintext container defined
// here is encrypted as one ordinary age v1 or native v1 file by the caller.
#include "../internal.hpp"
#include <bloom/seal/seal.hpp>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace bloom::seal::archive {

using detail::Byte;
using detail::Bytes;
using detail::View;

inline constexpr std::string_view magic = "bloom-seal-archive/v1\n";
inline constexpr std::size_t magic_size = 22;
inline constexpr std::size_t header_size = 30;
inline constexpr std::size_t entry_fixed_size = 47; // type(1)+mode(2)+size(8)+sha256(32)+path_len(4)
inline constexpr std::size_t min_entry_record = 48; // + at least 1 path byte

// Unsigned big-endian helpers (shared with tests through this internal header).
inline void append_u16(Bytes& out, std::uint16_t v) {
    out.push_back(static_cast<Byte>(v >> 8));
    out.push_back(static_cast<Byte>(v & 0xff));
}
inline void append_u32(Bytes& out, std::uint32_t v) {
    for (int i = 3; i >= 0; --i) out.push_back(static_cast<Byte>((v >> (8 * i)) & 0xff));
}
inline void append_u64(Bytes& out, std::uint64_t v) {
    for (int i = 7; i >= 0; --i) out.push_back(static_cast<Byte>((v >> (8 * i)) & 0xff));
}
inline std::uint16_t read_u16(const Byte* p) { return static_cast<std::uint16_t>((p[0] << 8) | p[1]); }
inline std::uint32_t read_u32(const Byte* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}
inline std::uint64_t read_u64(const Byte* p) {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

std::string hex_encode(View bytes);
std::string sha256_hex(View data);

// Serializes a validated, canonically ordered manifest (no trailing bytes).
Bytes serialize_manifest(const std::vector<ArchiveEntry>& entries);
// Serializes the 30-byte archive header.
Bytes serialize_header(std::uint32_t manifest_len, std::uint32_t flags = 0);

// Lowercase ASCII case fold used for collision checks.
std::string ascii_fold(std::string_view s);

// Incremental SHA-256 with lowercase hex output (used by the CLI to verify a
// fully-read random-access entry against the authenticated manifest).
class Sha256Accumulator {
public:
    Sha256Accumulator();
    ~Sha256Accumulator();
    Sha256Accumulator(const Sha256Accumulator&) = delete;
    Sha256Accumulator& operator=(const Sha256Accumulator&) = delete;
    void update(const void* data, std::size_t n);
    std::string finish_hex();

private:
    void* ctx_ = nullptr;
};

// Shared manifest consistency validation (used by the parser and by writers):
// entries must already be sorted canonically; checks caps, duplicates, ASCII
// case collisions and file/directory conflicts. On success fills offsets and
// totals in `manifest`.
void finalize_manifest(ArchiveManifest& manifest, const ArchivePolicy& policy);

} // namespace bloom::seal::archive
