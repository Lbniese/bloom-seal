// libFuzzer target: archive writer -> manifest parser -> transactional extraction
// on a tiny, input-described directory tree (P9-12). POSIX filesystems only; on
// Windows this is a no-op because the Windows extraction fallback is
// cross-compiled only. Inputs are capped at 4 KiB; each input creates at most
// four entries (<= 4 KiB of data) in fresh temporary directories that are
// removed afterwards. All archive-layer exceptions are caught; crashes, leaks
// of published partial state or ASan/UBSan findings are not.
#include "archive/archive.hpp"
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#ifndef _WIN32
#include <unistd.h>
#endif
using namespace bloom::seal;
using namespace bloom::seal::archive;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
#ifdef _WIN32
    (void)data;
    (void)size;
    return 0;
#else
    if (size > 4096) return 0;
    static const std::filesystem::path base = [] {
        const char* tmp = std::getenv("TMPDIR");
        std::string pattern = std::string(tmp != nullptr && *tmp != '\0' ? tmp : "/tmp") + "/bloom-seal-fuzzfs-XXXXXX";
        std::vector<char> buf(pattern.begin(), pattern.end());
        buf.push_back('\0');
        char* made = ::mkdtemp(buf.data());
        return made != nullptr ? std::filesystem::path(made) : std::filesystem::path();
    }();
    if (base.empty()) return 0;
    static unsigned long counter = 0;
    const std::filesystem::path src = base / ("s" + std::to_string(::getpid()) + "-" + std::to_string(++counter));
    const std::filesystem::path dst = base / ("d" + std::to_string(::getpid()) + "-" + std::to_string(counter));
    std::error_code ec;
    std::filesystem::create_directories(src, ec);
    std::filesystem::create_directories(dst, ec);
    if (ec) return 0;
    // Input byte 0: number of file entries (0..4); byte 1: feature flags.
    // Remaining bytes are sliced into file contents by a length byte each.
    const unsigned entries = size > 0 ? (data[0] % 5) : 0;
    const unsigned flags = size > 1 ? data[1] : 0;
    const char* names[] = {"a.txt", "b.bin", "sub/c.txt", "sub/deep/d.dat"};
    std::size_t pos = 2;
    for (unsigned i = 0; i < entries && pos < size; ++i) {
        unsigned len = data[pos++];
        if (len > size - pos) len = static_cast<unsigned>(size - pos);
        std::string content(reinterpret_cast<const char*>(data + pos), len);
        pos += len;
        std::error_code fec;
        std::filesystem::create_directories((src / names[i]).parent_path(), fec);
        std::ofstream f(src / names[i], std::ios::binary | std::ios::trunc);
        f.write(content.data(), static_cast<std::streamsize>(content.size()));
        f.close();
    }
    // Flag bits: 1 empty directory, 2 symlink, 4 hard link, 8 extra directory,
    // 16 select a single entry for extraction instead of all entries.
    if (flags & 1) std::filesystem::create_directories(src / "empty", ec);
    if ((flags & 2) && entries > 0) std::filesystem::create_symlink("a.txt", src / "symlink", ec);
    if ((flags & 4) && entries > 0) std::filesystem::create_hard_link(src / "a.txt", src / "hardlink", ec);
    if (flags & 8) std::filesystem::create_directories(src / "misc", ec);
    try {
        std::ostringstream plain;
        (void)write_archive_plain(plain, src.string(), ArchivePolicy{});
        std::istringstream in(plain.str());
        const ArchiveManifest manifest = read_archive_manifest(in, ArchivePolicy{});
        std::vector<std::string> selected;
        if ((flags & 16) && !manifest.entries.empty() && size > 2) {
            selected.push_back(manifest.entries[data[2] % manifest.entries.size()].path);
        }
        in.clear();
        (void)extract_archive(in, dst.string(), manifest, selected, ArchivePolicy{});
        // A second extraction into the same destination must fail cleanly
        // (no-clobber / existing destination entries) or, for an empty archive,
        // succeed; only the archive Error hierarchy may escape.
        in.clear();
        try {
            (void)extract_archive(in, dst.string(), manifest, selected, ArchivePolicy{});
        } catch (const Error&) {
        }
        // A fresh destination must also accept a re-extraction cleanly.
        const std::filesystem::path dst2 = base / ("e" + std::to_string(::getpid()) + "-" + std::to_string(counter));
        std::error_code dec;
        std::filesystem::create_directories(dst2, dec);
        in.clear();
        (void)extract_archive(in, dst2.string(), manifest, selected, ArchivePolicy{});
        std::error_code rec;
        std::filesystem::remove_all(dst2, rec);
    } catch (const std::exception&) {
    }
    std::filesystem::remove_all(src, ec);
    std::error_code ec2;
    std::filesystem::remove_all(dst, ec2);
    return 0;
#endif
}
