// Archive container (bloom-seal/archive/v1): canonical header/manifest parsing
// and serialization, path validation, resource limits. Pure byte logic; no file
// system access and no cryptography.
#include "archive.hpp"
#include <openssl/evp.h>
#include <istream>
#include <ostream>
#include <cctype>
#include <cstring>
#include <limits>
#include <unordered_map>

namespace bloom::seal::archive {

namespace {

bool is_reserved_device_name(std::string_view comp) {
    std::string base;
    for (char c : comp) {
        if (c == '.') break;
        base.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    static constexpr std::string_view names[] = {"con", "prn", "aux", "nul", "conin$", "conout$"};
    for (auto n : names) {
        if (base == n) return true;
    }
    if (base.size() == 4 && (base.starts_with("com") || base.starts_with("lpt")) && base[3] >= '1' && base[3] <= '9')
        return true;
    // Windows also treats the superscript-digit forms COM¹/COM²/COM³ and
    // LPT¹/LPT²/LPT³ (U+00B9, U+00B2, U+00B3; UTF-8 C2 B9 / C2 B2 / C2 B3) as
    // reserved device names (P9-13). `base` has only ASCII letters lowercased.
    if (base.size() == 5 && (base.starts_with("com") || base.starts_with("lpt")) &&
        static_cast<unsigned char>(base[3]) == 0xC2 &&
        (static_cast<unsigned char>(base[4]) == 0xB9 || static_cast<unsigned char>(base[4]) == 0xB2 ||
         static_cast<unsigned char>(base[4]) == 0xB3)) {
        return true;
    }
    return false;
}

bool all_zero(View v) {
    for (Byte b : v) {
        if (b != 0) return false;
    }
    return true;
}

bool parse_hex32(std::string_view hex, Byte* out) {
    if (hex.size() != 64) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < 32; ++i) {
        const int hi = nibble(hex[2 * i]);
        const int lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<Byte>((hi << 4) | lo);
    }
    return true;
}

} // namespace

std::string ascii_fold(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

std::string hex_encode(View bytes) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (Byte b : bytes) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0f]);
    }
    return out;
}

std::string sha256_hex(View data) {
    Bytes digest = crypto::sha256(data);
    return hex_encode(View(digest));
}

Sha256Accumulator::Sha256Accumulator() {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr || EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        if (ctx != nullptr) EVP_MD_CTX_free(ctx);
        throw Error("cannot initialize SHA-256");
    }
    ctx_ = ctx;
}
Sha256Accumulator::~Sha256Accumulator() {
    if (ctx_ != nullptr) EVP_MD_CTX_free(static_cast<EVP_MD_CTX*>(ctx_));
}
void Sha256Accumulator::update(const void* data, std::size_t n) {
    if (n != 0 && EVP_DigestUpdate(static_cast<EVP_MD_CTX*>(ctx_), data, n) != 1) throw Error("SHA-256 update failed");
}
std::string Sha256Accumulator::finish_hex() {
    Bytes out(32, 0);
    unsigned int len = 0;
    if (EVP_DigestFinal_ex(static_cast<EVP_MD_CTX*>(ctx_), out.data(), &len) != 1 || len != 32)
        throw Error("SHA-256 finalization failed");
    return hex_encode(View(out));
}

void validate_path_impl(std::string_view path, const ArchivePolicy& policy) {
    auto fail = [](std::string_view why) { throw ArchiveError("unsafe or invalid archive entry path: " + std::string(why)); };
    if (path.empty()) fail("empty path");
    if (path.size() > policy.max_path_bytes) fail("path longer than the configured limit");
    if (path.front() == '/' || path.back() == '/') fail("absolute path or trailing slash");
    // UTF-8 decoding plus control-character rejection (NUL, C0, DEL, C1).
    for (std::size_t i = 0; i < path.size();) {
        const auto c = static_cast<unsigned char>(path[i]);
        std::uint32_t cp = 0;
        std::size_t n = 0;
        if (c < 0x80) {
            cp = c;
            n = 1;
        } else if ((c & 0xE0) == 0xC0) {
            cp = c & 0x1Fu;
            n = 2;
        } else if ((c & 0xF0) == 0xE0) {
            cp = c & 0x0Fu;
            n = 3;
        } else if ((c & 0xF8) == 0xF0) {
            cp = c & 0x07u;
            n = 4;
        } else {
            fail("invalid UTF-8");
        }
        if (i + n > path.size()) fail("truncated UTF-8");
        for (std::size_t k = 1; k < n; ++k) {
            const auto cc = static_cast<unsigned char>(path[i + k]);
            if ((cc & 0xC0) != 0x80) fail("invalid UTF-8");
            cp = (cp << 6) | (cc & 0x3Fu);
        }
        if ((n == 2 && cp < 0x80) || (n == 3 && cp < 0x800) || (n == 4 && cp < 0x10000) || cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF)) {
            fail("invalid UTF-8");
        }
        if (cp < 0x20 || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F)) fail("control character in path");
        i += n;
    }
    for (char ch : path) {
        if (ch == '\\') fail("backslash in path");
        if (ch == ':') fail("colon in path");
    }
    std::size_t depth = 0;
    std::size_t start = 0;
    while (start <= path.size()) {
        const auto slash = path.find('/', start);
        const std::string_view comp = slash == std::string_view::npos ? path.substr(start) : path.substr(start, slash - start);
        if (comp.empty()) fail("empty path component");
        if (comp == "." || comp == "..") fail("'.' or '..' path component");
        if (comp.size() > policy.max_component_bytes) fail("path component longer than the configured limit");
        if (comp.back() == '.' || comp.back() == ' ') fail("path component ends with a dot or space");
        if (is_reserved_device_name(comp)) fail("Windows reserved device name");
        ++depth;
        if (slash == std::string_view::npos) break;
        start = slash + 1;
    }
    if (depth > policy.max_path_depth) fail("path deeper than the configured limit");
}

void finalize_manifest(ArchiveManifest& manifest, const ArchivePolicy& policy) {
    if (manifest.entries.size() > policy.max_entries) throw ArchiveError("archive entry count exceeds the configured limit");
    std::unordered_map<std::string, std::uint8_t> types;
    types.reserve(manifest.entries.size() * 2 + 1);
    std::unordered_map<std::string, std::string> folded;
    folded.reserve(manifest.entries.size() * 2 + 1);
    std::uint64_t total = 0;
    std::uint64_t offset = 0;
    for (std::size_t i = 0; i < manifest.entries.size(); ++i) {
        ArchiveEntry& e = manifest.entries[i];
        validate_path_impl(e.path, policy);
        if (i > 0 && !(manifest.entries[i - 1].path < e.path))
            throw ArchiveError("invalid archive manifest: entries are not in strictly ascending canonical path order");
        if (e.mode & ~static_cast<std::uint16_t>(0777))
            throw ArchiveError("invalid archive manifest: entry mode has bits outside 0777");
        if (e.type == ArchiveEntryType::directory) {
            if (e.size != 0) throw ArchiveError("invalid archive manifest: directory entry with non-zero size");
            bool zero = true;
            if (!e.sha256.empty()) {
                for (char c : e.sha256) {
                    if (c != '0') zero = false;
                }
            }
            if (!zero || (!e.sha256.empty() && e.sha256.size() != 64))
                throw ArchiveError("invalid archive manifest: directory entry with non-zero content hash");
            e.sha256.clear();
            e.size = 0;
        } else if (e.type == ArchiveEntryType::file) {
            if (e.size > policy.max_entry_bytes) throw ArchiveError("archive entry size exceeds the configured limit");
            Byte digest[32];
            if (!parse_hex32(e.sha256, digest))
                throw ArchiveError("invalid archive manifest: file entry with malformed SHA-256");
            if (e.size > std::numeric_limits<std::uint64_t>::max() - total || e.size > policy.max_total_bytes ||
                total > policy.max_total_bytes - e.size)
                throw ArchiveError("archive total content size exceeds the configured limit");
        } else {
            throw ArchiveError("invalid archive manifest: unknown entry type");
        }
        auto ins = types.emplace(e.path, static_cast<std::uint8_t>(e.type));
        if (!ins.second) throw ArchiveError("invalid archive manifest: duplicate entry path");
        auto f = folded.emplace(ascii_fold(e.path), e.path);
        if (!f.second) throw ArchiveError("invalid archive manifest: ASCII case-colliding entry paths");
        e.data_offset = offset;
        if (e.type == ArchiveEntryType::file) {
            offset += e.size;
            total += e.size;
        }
    }
    for (const auto& e : manifest.entries) {
        for (std::size_t pos = e.path.find('/'); pos != std::string::npos; pos = e.path.find('/', pos + 1)) {
            const auto it = types.find(e.path.substr(0, pos));
            if (it != types.end() && it->second == static_cast<std::uint8_t>(ArchiveEntryType::file))
                throw ArchiveError("invalid archive manifest: an entry path uses a file as a directory");
        }
    }
    manifest.total_file_bytes = total;
    if (manifest.manifest_bytes > std::numeric_limits<std::uint64_t>::max() - header_size)
        throw ArchiveError("invalid archive manifest: size overflow");
    manifest.data_offset = header_size + manifest.manifest_bytes;
    if (total > std::numeric_limits<std::uint64_t>::max() - manifest.data_offset)
        throw ArchiveError("invalid archive manifest: size overflow");
    manifest.plaintext_size = manifest.data_offset + total;
}

Bytes serialize_manifest(const std::vector<ArchiveEntry>& entries) {
    Bytes out;
    out.reserve(4 + entries.size() * 64);
    if (entries.size() > std::numeric_limits<std::uint32_t>::max()) throw ArchiveError("too many archive entries");
    append_u32(out, static_cast<std::uint32_t>(entries.size()));
    for (const auto& e : entries) {
        if (e.path.size() > std::numeric_limits<std::uint32_t>::max()) throw ArchiveError("archive entry path too long");
        out.push_back(static_cast<Byte>(e.type));
        append_u16(out, e.mode);
        append_u64(out, e.size);
        Byte digest[32] = {};
        if (e.type == ArchiveEntryType::file) {
            if (!parse_hex32(e.sha256, digest)) throw ArchiveError("cannot serialize archive entry with malformed SHA-256");
        }
        out.insert(out.end(), digest, digest + 32);
        append_u32(out, static_cast<std::uint32_t>(e.path.size()));
        out.insert(out.end(), e.path.begin(), e.path.end());
    }
    return out;
}

Bytes serialize_header(std::uint32_t manifest_len, std::uint32_t flags) {
    Bytes out;
    out.reserve(header_size);
    out.insert(out.end(), magic.begin(), magic.end());
    append_u32(out, manifest_len);
    append_u32(out, flags);
    return out;
}

} // namespace bloom::seal::archive

namespace bloom::seal {

using namespace archive;

ArchiveHeader parse_archive_header(std::span<const std::uint8_t> bytes) {
    if (bytes.size() != header_size) throw ArchiveError("invalid archive header: wrong length");
    if (std::memcmp(bytes.data(), magic.data(), magic_size) != 0)
        throw ArchiveError("invalid archive header: bad magic (not a bloom-seal archive plaintext)");
    ArchiveHeader h;
    h.manifest_len = read_u32(bytes.data() + magic_size);
    h.flags = read_u32(bytes.data() + magic_size + 4);
    if (h.flags != 0) throw ArchiveError("invalid archive header: unsupported flags");
    return h;
}

ArchiveManifest parse_archive_manifest_bytes(std::span<const std::uint8_t> bytes, const ArchivePolicy& policy) {
    if (bytes.size() > policy.max_manifest_bytes) throw ArchiveError("archive manifest exceeds the configured size limit");
    if (bytes.size() < 4) throw ArchiveError("invalid archive manifest: truncated entry count");
    const std::uint32_t count = read_u32(bytes.data());
    if (count > policy.max_entries) throw ArchiveError("archive entry count exceeds the configured limit");
    if (static_cast<std::size_t>(count) > (bytes.size() - 4) / min_entry_record)
        throw ArchiveError("invalid archive manifest: entry count does not fit in the manifest");
    ArchiveManifest manifest;
    manifest.manifest_bytes = bytes.size();
    manifest.entries.reserve(count);
    std::size_t pos = 4;
    for (std::uint32_t i = 0; i < count; ++i) {
        if (bytes.size() - pos < entry_fixed_size)
            throw ArchiveError("invalid archive manifest: truncated entry header");
        const Byte* p = bytes.data() + pos;
        ArchiveEntry e;
        const std::uint8_t type = p[0];
        if (type == static_cast<std::uint8_t>(ArchiveEntryType::file)) e.type = ArchiveEntryType::file;
        else if (type == static_cast<std::uint8_t>(ArchiveEntryType::directory)) e.type = ArchiveEntryType::directory;
        else throw ArchiveError("invalid archive manifest: unknown entry type");
        e.mode = read_u16(p + 1);
        e.size = read_u64(p + 3);
        const View digest(p + 11, 32);
        const std::uint32_t path_len = read_u32(p + 43);
        pos += entry_fixed_size;
        if (path_len == 0) throw ArchiveError("invalid archive manifest: empty entry path");
        if (path_len > policy.max_path_bytes) throw ArchiveError("archive entry path exceeds the configured limit");
        if (bytes.size() - pos < path_len) throw ArchiveError("invalid archive manifest: truncated entry path");
        e.path.assign(reinterpret_cast<const char*>(bytes.data() + pos), path_len);
        pos += path_len;
        if (e.type == ArchiveEntryType::directory) {
            if (e.size != 0) throw ArchiveError("invalid archive manifest: directory entry with non-zero size");
            if (!all_zero(digest)) throw ArchiveError("invalid archive manifest: directory entry with non-zero content hash");
            e.sha256.clear();
        } else {
            e.sha256 = hex_encode(digest);
        }
        manifest.entries.push_back(std::move(e));
    }
    if (pos != bytes.size()) throw ArchiveError("invalid archive manifest: trailing bytes after last entry");
    // finalize_manifest checks paths, order, collisions, conflicts and totals.
    finalize_manifest(manifest, policy);
    return manifest;
}

ArchiveManifest read_archive_manifest(std::istream& plain, const ArchivePolicy& policy) {
    plain.clear();
    plain.seekg(0, std::ios::beg);
    if (!plain.good()) throw ArchiveError("archive plaintext stream is not seekable");
    Bytes header(header_size, 0);
    plain.read(reinterpret_cast<char*>(header.data()), static_cast<std::streamsize>(header.size()));
    if (plain.gcount() != static_cast<std::streamsize>(header.size()))
        throw ArchiveError("invalid archive: truncated archive header");
    const ArchiveHeader h = parse_archive_header(View(header));
    if (h.manifest_len > policy.max_manifest_bytes)
        throw ArchiveError("archive manifest length exceeds the configured limit");
    Bytes manifest_bytes(h.manifest_len, 0);
    if (h.manifest_len != 0) {
        plain.read(reinterpret_cast<char*>(manifest_bytes.data()), static_cast<std::streamsize>(manifest_bytes.size()));
        if (plain.gcount() != static_cast<std::streamsize>(manifest_bytes.size()))
            throw ArchiveError("invalid archive: truncated archive manifest");
    }
    ArchiveManifest manifest = parse_archive_manifest_bytes(View(manifest_bytes), policy);
    plain.clear();
    plain.seekg(0, std::ios::end);
    if (!plain.good()) throw ArchiveError("archive plaintext stream is not seekable");
    const std::streampos end = plain.tellg();
    if (end < 0 || static_cast<std::uint64_t>(end) != manifest.plaintext_size)
        throw ArchiveError("invalid archive: plaintext size does not match manifest (truncated or trailing data)");
    plain.clear();
    plain.seekg(0, std::ios::beg);
    if (!plain.good()) throw ArchiveError("archive plaintext stream is not seekable");
    return manifest;
}

void validate_archive_path(std::string_view path, const ArchivePolicy& policy) {
    archive::validate_path_impl(path, policy);
}

} // namespace bloom::seal
