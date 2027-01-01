// Archive container (bloom-seal/archive/v1): directory scan, plaintext archive
// writer, and staged transactional extraction with no-clobber publication and
// rollback. POSIX uses dirfd-relative *at() calls with O_NOFOLLOW; Windows is a
// best-effort cross-compiled fallback (not runtime-tested).
#include "archive.hpp"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <limits>
#include <memory>
#include <optional>
#include <unordered_map>

#ifndef _WIN32
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#include <filesystem>
#endif

namespace bloom::seal::archive {

namespace {

class Sha256Stream {
public:
    Sha256Stream() : ctx_(EVP_MD_CTX_new()) {
        if (ctx_ == nullptr || EVP_DigestInit_ex(ctx_, EVP_sha256(), nullptr) != 1) {
            if (ctx_ != nullptr) EVP_MD_CTX_free(ctx_);
            throw Error("cannot initialize SHA-256");
        }
    }
    ~Sha256Stream() { EVP_MD_CTX_free(ctx_); }
    Sha256Stream(const Sha256Stream&) = delete;
    Sha256Stream& operator=(const Sha256Stream&) = delete;
    void update(const void* data, std::size_t n) {
        if (n != 0 && EVP_DigestUpdate(ctx_, data, n) != 1) throw Error("SHA-256 update failed");
    }
    Bytes finish() {
        Bytes out(32, 0);
        unsigned int len = 0;
        if (EVP_DigestFinal_ex(ctx_, out.data(), &len) != 1 || len != 32) throw Error("SHA-256 finalization failed");
        return out;
    }

private:
    EVP_MD_CTX* ctx_;
};

std::string random_hex(std::size_t bytes) {
    Bytes raw(bytes, 0);
    if (RAND_bytes(raw.data(), static_cast<int>(raw.size())) != 1) throw Error("secure random generation failed");
    return hex_encode(View(raw));
}

std::vector<std::string_view> split_path(std::string_view path) {
    std::vector<std::string_view> comps;
    std::size_t start = 0;
    while (start <= path.size()) {
        const auto slash = path.find('/', start);
        if (slash == std::string_view::npos) {
            comps.push_back(path.substr(start));
            break;
        }
        comps.push_back(path.substr(start, slash - start));
        start = slash + 1;
    }
    return comps;
}

[[maybe_unused]] std::string join_comps(const std::vector<std::string>& comps) {
    std::string out;
    for (std::size_t i = 0; i < comps.size(); ++i) {
        if (i) out.push_back('/');
        out += comps[i];
    }
    return out;
}

// Re-serializes and re-parses a manifest so extraction only ever operates on a
// canonically validated manifest with internally consistent derived fields.
ArchiveManifest canonicalize_manifest(const ArchiveManifest& manifest, const ArchivePolicy& policy) {
    const Bytes bytes = serialize_manifest(manifest.entries);
    ArchiveManifest m = parse_archive_manifest_bytes(View(bytes), policy);
    if (m.manifest_bytes != manifest.manifest_bytes || m.data_offset != manifest.data_offset ||
        m.plaintext_size != manifest.plaintext_size || m.total_file_bytes != manifest.total_file_bytes) {
        throw ArchiveError("invalid archive manifest: derived size fields are inconsistent");
    }
    return m;
}

struct Selection {
    std::vector<char> selected;
    std::size_t count = 0;
};

Selection resolve_selection(const ArchiveManifest& manifest, std::span<const std::string> requested) {
    Selection sel;
    sel.selected.assign(manifest.entries.size(), 0);
    if (requested.empty()) {
        std::fill(sel.selected.begin(), sel.selected.end(), 1);
        sel.count = manifest.entries.size();
        return sel;
    }
    std::unordered_map<std::string_view, std::size_t> index;
    index.reserve(manifest.entries.size() * 2 + 1);
    for (std::size_t i = 0; i < manifest.entries.size(); ++i) index.emplace(manifest.entries[i].path, i);
    for (const auto& name : requested) {
        const auto it = index.find(std::string_view(name));
        if (it == index.end()) throw ArchiveError("selected entry not found in archive: " + name);
        sel.selected[it->second] = 1;
        if (manifest.entries[it->second].type == ArchiveEntryType::directory) {
            const std::string prefix = name + "/";
            for (std::size_t j = 0; j < manifest.entries.size(); ++j) {
                if (manifest.entries[j].path.size() > prefix.size() &&
                    manifest.entries[j].path.compare(0, prefix.size(), prefix) == 0) {
                    sel.selected[j] = 1;
                }
            }
        }
    }
    for (char c : sel.selected) sel.count += c ? 1u : 0u;
    return sel;
}

#ifndef _WIN32

std::uint16_t final_file_mode(std::uint16_t stored) {
    return static_cast<std::uint16_t>((stored & 0777) & ~0022);
}
std::uint16_t final_dir_mode(std::uint16_t stored) {
    return static_cast<std::uint16_t>(((stored & 0777) | 0700) & ~0022);
}

struct Fd {
    int fd = -1;
    explicit Fd(int f = -1) : fd(f) {}
    ~Fd() {
        if (fd >= 0) ::close(fd);
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    int release() {
        const int f = fd;
        fd = -1;
        return f;
    }
};

void write_all_fd(int fd, const char* data, std::size_t n) {
    std::size_t off = 0;
    while (off < n) {
        const ssize_t w = ::write(fd, data + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            throw Error(std::string("archive write failed: ") + std::strerror(errno));
        }
        off += static_cast<std::size_t>(w);
    }
}

int open_dir_nofollow(int dirfd, const char* name) {
    return ::openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
}

// Verifies that the directory opened as `child_fd` for component `name` in
// `parent_fd` is reachable under exactly that byte name (not only under a
// case- or normalization-folded alias on a case/normalization-insensitive
// filesystem). Fails closed with ArchiveError when the exact name is absent.
void verify_exact_dir_name(int parent_fd, const std::string& name, int child_fd, const std::string& walked) {
    struct stat cst {};
    if (::fstat(child_fd, &cst) != 0)
        throw Error("cannot stat directory component '" + walked + "': " + std::strerror(errno));
    // Open a fresh description for "." rather than dup(): a dup shares the
    // directory offset with the caller's descriptor, and readdir would then start
    // at an arbitrary position.
    const int scanfd = ::openat(parent_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (scanfd < 0) throw Error("cannot inspect directory for '" + walked + "': " + std::string(std::strerror(errno)));
    DIR* d = ::fdopendir(scanfd);
    if (d == nullptr) {
        const int e = errno;
        ::close(scanfd);
        throw Error("cannot inspect directory for '" + walked + "': " + std::strerror(e));
    }
    bool exact = false;
    errno = 0;
    while (const dirent* ent = ::readdir(d)) {
        if (std::strcmp(ent->d_name, name.c_str()) == 0) {
            exact = true;
            break;
        }
        errno = 0;
    }
    const int readerr = errno;
    ::closedir(d);
    if (readerr != 0) throw Error("cannot inspect directory for '" + walked + "': " + std::strerror(readerr));
    if (!exact) {
        throw ArchiveError("case/normalization collision: directory component '" + walked +
                           "' resolves only under a case/normalization fold (no exact-name entry); refusing to merge directories");
    }
    struct stat est {};
    if (::fstatat(parent_fd, name.c_str(), &est, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(est.st_mode) ||
        est.st_dev != cst.st_dev || est.st_ino != cst.st_ino) {
        throw ArchiveError("case/normalization collision: directory component '" + walked + "' changed during extraction");
    }
}

// Creates (if allowed) and walks the first `count` path components below
// `base_fd`, returning a descriptor for that directory. Newly created
// directories are 0700 and are recorded in `journal` (with the final mode to
// apply after publication) so they can be rolled back or finalized. Existing
// directory components must exist under exactly the requested byte name: on
// case/normalization-insensitive filesystems a folded alias would otherwise let
// two logically distinct archive directories merge silently (P9-03).
int open_parents(int base_fd, const std::vector<std::string_view>& comps, std::size_t count, bool create,
                 std::vector<ArchiveEntry>* journal, bool implicit_dir) {
    if (journal == nullptr) (void)implicit_dir;
    int cur = ::dup(base_fd);
    if (cur < 0) throw Error(std::string("cannot duplicate directory descriptor: ") + std::strerror(errno));
    std::string walked;
    for (std::size_t j = 0; j < count; ++j) {
        const std::string comp(comps[j]);
        walked += (j ? "/" : "");
        walked += comp;
        int next = open_dir_nofollow(cur, comp.c_str());
        if (next >= 0) {
            // Pre-existing directory component: it must match the exact requested name.
            try {
                verify_exact_dir_name(cur, comp, next, walked);
            } catch (...) {
                ::close(next);
                ::close(cur);
                throw;
            }
        } else {
            const int e = errno;
            if (e == ENOENT && create) {
                bool created = false;
                if (::mkdirat(cur, comp.c_str(), 0700) == 0) {
                    created = true;
                } else if (errno != EEXIST) {
                    const int me = errno;
                    ::close(cur);
                    throw Error("cannot create destination directory '" + comp + "': " + std::strerror(me));
                }
                next = open_dir_nofollow(cur, comp.c_str());
                if (next < 0) {
                    const int e2 = errno;
                    ::close(cur);
                    throw Error("cannot open destination directory '" + comp + "': " + std::strerror(e2));
                }
                if (!created) {
                    // Lost a creation race; the re-opened directory must still match the exact name.
                    try {
                        verify_exact_dir_name(cur, comp, next, walked);
                    } catch (...) {
                        ::close(next);
                        ::close(cur);
                        throw;
                    }
                }
                if (created && journal != nullptr) {
                    // Implicit parent directories are recorded as directory entries
                    // with a marker mode; explicit entries are recorded by the caller.
                    ArchiveEntry marker;
                    for (std::size_t k = 0; k <= j; ++k) {
                        if (k) marker.path.push_back('/');
                        marker.path.append(comps[k]);
                    }
                    marker.type = ArchiveEntryType::directory;
                    marker.mode = implicit_dir ? 0xFFFF : 0; // 0xFFFF = implicit parent (final mode 0755)
                    journal->push_back(std::move(marker));
                }
            } else {
                ::close(cur);
                throw Error("cannot extract: destination path component is not a directory or is a symlink ('" +
                            walked + "'): " + std::strerror(e));
            }
        }
        ::close(cur);
        cur = next;
    }
    return cur;
}

void remove_tree(int dirfd) noexcept {
    try {
        // Fresh open file description for "." (independent directory offset).
        const int scanfd = ::openat(dirfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (scanfd < 0) return;
        DIR* d = ::fdopendir(scanfd);
        if (d == nullptr) {
            ::close(scanfd);
            return;
        }
        std::vector<std::string> names;
        while (const dirent* ent = ::readdir(d)) {
            if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) continue;
            names.emplace_back(ent->d_name);
        }
        ::closedir(d);
        for (auto& name : names) {
            struct stat st {};
            if (::fstatat(dirfd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
            if (S_ISDIR(st.st_mode)) {
                const int child = open_dir_nofollow(dirfd, name.c_str());
                if (child >= 0) {
                    remove_tree(child);
                    ::close(child);
                }
                (void)::unlinkat(dirfd, name.c_str(), AT_REMOVEDIR);
            } else {
                (void)::unlinkat(dirfd, name.c_str(), 0);
            }
        }
    } catch (...) {
    }
}

// ---------------------------------------------------------------------------
// Directory scan (pass 1) and plaintext archive writing (pass 2), POSIX.
// ---------------------------------------------------------------------------
struct ScanContext {
    const ArchivePolicy* policy;
    std::vector<ArchiveEntry> entries;
    std::uint64_t total = 0;
};

Bytes hash_fd(int fd, std::uint64_t* out_size) {
    Sha256Stream h;
    std::array<char, 65536> buf{};
    std::uint64_t total = 0;
    for (;;) {
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            throw Error(std::string("archive source read failed: ") + std::strerror(errno));
        }
        if (n == 0) break;
        h.update(buf.data(), static_cast<std::size_t>(n));
        total += static_cast<std::uint64_t>(n);
    }
    *out_size = total;
    return h.finish();
}

void scan_dir(int dirfd, const std::string& prefix, std::size_t depth, ScanContext& ctx) {
    const int dupfd = ::dup(dirfd);
    if (dupfd < 0) throw Error("cannot read archive source directory: " + std::string(std::strerror(errno)));
    DIR* d = ::fdopendir(dupfd);
    if (d == nullptr) {
        const int e = errno;
        ::close(dupfd);
        throw Error("cannot read archive source directory: " + std::string(std::strerror(e)));
    }
    std::vector<std::string> names;
    errno = 0;
    while (const dirent* ent = ::readdir(d)) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) continue;
        names.emplace_back(ent->d_name);
        errno = 0;
    }
    const int read_error = errno;
    ::closedir(d);
    if (read_error != 0) throw Error("archive source directory read failed: " + std::string(std::strerror(read_error)));
    std::sort(names.begin(), names.end());
    for (const auto& name : names) {
        const std::string path = prefix.empty() ? name : prefix + "/" + name;
        validate_archive_path(path, *ctx.policy);
        struct stat st {};
        if (::fstatat(dirfd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0)
            throw Error("archive source changed while scanning ('" + path + "'): " + std::strerror(errno));
        ArchiveEntry e;
        e.path = path;
        if (S_ISDIR(st.st_mode)) {
            if (depth + 1 > ctx.policy->max_path_depth)
                throw ArchiveError("archive source path exceeds the configured depth limit: " + path);
            e.type = ArchiveEntryType::directory;
            e.mode = static_cast<std::uint16_t>(st.st_mode & 0777);
            const int child = open_dir_nofollow(dirfd, name.c_str());
            if (child < 0) throw Error("archive source changed while scanning ('" + path + "'): " + std::strerror(errno));
            Fd child_guard(child);
            struct stat fst {};
            if (::fstat(child, &fst) != 0 || fst.st_dev != st.st_dev || fst.st_ino != st.st_ino || !S_ISDIR(fst.st_mode))
                throw Error("archive source changed while scanning ('" + path + "')");
            if (ctx.entries.size() + 1 > ctx.policy->max_entries)
                throw ArchiveError("archive source entry count exceeds the configured limit");
            ctx.entries.push_back(std::move(e));
            scan_dir(child, path, depth + 1, ctx);
        } else if (S_ISREG(st.st_mode)) {
            // Hard-linked files are rejected at creation (P9-04): hard-link identity
            // is never stored or recreated, so such sources are refused explicitly.
            if (st.st_nlink > 1)
                throw Error("unsupported archive source: hard-linked file (hard links are rejected; only single-link regular files are archived): " + path);
            const int file = ::openat(dirfd, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            if (file < 0) throw Error("cannot open archive source file ('" + path + "'): " + std::strerror(errno));
            Fd file_guard(file);
            struct stat fst {};
            if (::fstat(file, &fst) != 0 || fst.st_dev != st.st_dev || fst.st_ino != st.st_ino || !S_ISREG(fst.st_mode))
                throw Error("archive source changed while scanning ('" + path + "')");
            if (fst.st_nlink > 1)
                throw Error("unsupported archive source: hard-linked file (hard links are rejected; only single-link regular files are archived): " + path);
            std::uint64_t size = 0;
            const Bytes digest = hash_fd(file, &size);
            if (size > ctx.policy->max_entry_bytes)
                throw ArchiveError("archive entry exceeds the configured size limit: " + path);
            if (size > std::numeric_limits<std::uint64_t>::max() - ctx.total || size > ctx.policy->max_total_bytes ||
                ctx.total > ctx.policy->max_total_bytes - size)
                throw ArchiveError("archive total content size exceeds the configured limit");
            ctx.total += size;
            e.type = ArchiveEntryType::file;
            e.mode = static_cast<std::uint16_t>(st.st_mode & 0777);
            e.size = size;
            e.sha256 = hex_encode(View(digest));
            if (ctx.entries.size() + 1 > ctx.policy->max_entries)
                throw ArchiveError("archive source entry count exceeds the configured limit");
            ctx.entries.push_back(std::move(e));
        } else {
            throw Error("unsupported file type in archive source (only regular files and directories are allowed): " + path);
        }
    }
}

int open_relative_file(int rootfd, const std::vector<std::string_view>& comps) {
    int cur = ::dup(rootfd);
    if (cur < 0) throw Error("cannot duplicate archive source descriptor");
    for (std::size_t i = 0; i + 1 < comps.size(); ++i) {
        const std::string comp(comps[i]);
        const int next = open_dir_nofollow(cur, comp.c_str());
        if (next < 0) {
            const int e = errno;
            ::close(cur);
            throw Error("archive source changed while reading ('" + comp + "'): " + std::strerror(e));
        }
        ::close(cur);
        cur = next;
    }
    const std::string base(comps.back());
    const int file = ::openat(cur, base.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    const int e = errno;
    ::close(cur);
    if (file < 0) throw Error("archive source changed while reading ('" + base + "'): " + std::strerror(e));
    return file;
}

ArchiveManifest write_archive_plain_posix(std::ostream& out, const std::string& root, const ArchivePolicy& policy) {
    const int rootfd = ::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (rootfd < 0) throw Error("cannot open archive source directory '" + root + "': " + std::strerror(errno));
    Fd root_guard(rootfd);
    ScanContext ctx;
    ctx.policy = &policy;
    scan_dir(rootfd, "", 0, ctx);
    std::sort(ctx.entries.begin(), ctx.entries.end(),
              [](const ArchiveEntry& a, const ArchiveEntry& b) { return a.path < b.path; });
    const Bytes manifest_bytes = serialize_manifest(ctx.entries);
    const ArchiveManifest manifest = parse_archive_manifest_bytes(View(manifest_bytes), policy);
    const Bytes header = serialize_header(static_cast<std::uint32_t>(manifest_bytes.size()), 0);
    out.write(reinterpret_cast<const char*>(header.data()), static_cast<std::streamsize>(header.size()));
    out.write(reinterpret_cast<const char*>(manifest_bytes.data()), static_cast<std::streamsize>(manifest_bytes.size()));
    if (!out.good()) throw Error("archive plaintext write failed");
    std::array<char, 65536> buf{};
    for (const auto& e : manifest.entries) {
        if (e.type != ArchiveEntryType::file) continue;
        const auto comps = split_path(e.path);
        Fd file(open_relative_file(rootfd, comps));
        struct stat st {};
        if (::fstat(file.fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink > 1)
            throw Error("archive source changed while reading ('" + e.path + "')");
        Sha256Stream h;
        std::uint64_t total = 0;
        for (;;) {
            const ssize_t n = ::read(file.fd, buf.data(), buf.size());
            if (n < 0) {
                if (errno == EINTR) continue;
                throw Error("archive source read failed ('" + e.path + "'): " + std::strerror(errno));
            }
            if (n == 0) break;
            if (static_cast<std::uint64_t>(n) > e.size - total)
                throw Error("archive source changed while reading ('" + e.path + "')");
            out.write(buf.data(), static_cast<std::streamsize>(n));
            if (!out.good()) throw Error("archive plaintext write failed");
            h.update(buf.data(), static_cast<std::size_t>(n));
            total += static_cast<std::uint64_t>(n);
        }
        const Bytes digest = h.finish();
        if (total != e.size || hex_encode(View(digest)) != e.sha256)
            throw Error("archive source changed while reading ('" + e.path + "'); no archive was written");
    }
    out.flush();
    if (!out.good()) throw Error("archive plaintext write failed");
    return manifest;
}

// ---------------------------------------------------------------------------
// Transactional extraction, POSIX.
// ---------------------------------------------------------------------------
class StageDir {
public:
    explicit StageDir(int dest_fd) : dest_fd_(dest_fd) {
        for (int attempt = 0; attempt < 64; ++attempt) {
            const std::string name = ".bloom-seal-archive-stage-" + random_hex(12);
            if (::mkdirat(dest_fd_, name.c_str(), 0700) == 0) {
                name_ = name;
                fd_ = open_dir_nofollow(dest_fd_, name.c_str());
                if (fd_ < 0) {
                    const int e = errno;
                    (void)::unlinkat(dest_fd_, name_.c_str(), AT_REMOVEDIR);
                    throw Error("cannot open archive staging directory: " + std::string(std::strerror(e)));
                }
                return;
            }
            if (errno != EEXIST) {
                throw Error("cannot create archive staging directory: " + std::string(std::strerror(errno)));
            }
        }
        throw Error("cannot create archive staging directory: too many name collisions");
    }
    ~StageDir() {
        if (fd_ >= 0) {
            remove_tree(fd_);
            ::close(fd_);
            fd_ = -1;
        }
        if (dest_fd_ >= 0 && !name_.empty()) (void)::unlinkat(dest_fd_, name_.c_str(), AT_REMOVEDIR);
    }
    StageDir(const StageDir&) = delete;
    StageDir& operator=(const StageDir&) = delete;
    int fd() const { return fd_; }

private:
    int dest_fd_ = -1;
    int fd_ = -1;
    std::string name_;
};

void rollback_created(int dest_fd, std::vector<ArchiveEntry>& created) noexcept {
    for (auto it = created.rbegin(); it != created.rend(); ++it) {
        try {
            const auto comps = split_path(it->path);
            if (comps.empty()) continue;
            Fd parent(open_parents(dest_fd, comps, comps.size() - 1, false, nullptr, false));
            const std::string base(comps.back());
            if (it->type == ArchiveEntryType::directory) (void)::unlinkat(parent.fd, base.c_str(), AT_REMOVEDIR);
            else (void)::unlinkat(parent.fd, base.c_str(), 0);
        } catch (...) {
        }
    }
}

ArchiveExtractResult extract_archive_posix(std::istream& plain, const std::string& destination,
                                           const ArchiveManifest& input_manifest,
                                           std::span<const std::string> selected, const ArchivePolicy& policy) {
    const ArchiveManifest manifest = canonicalize_manifest(input_manifest, policy);
    const Selection sel = resolve_selection(manifest, selected);
    const int dest_fd = ::open(destination.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dest_fd < 0)
        throw Error("cannot open archive destination directory '" + destination + "': " + std::strerror(errno));
    Fd dest_guard(dest_fd);
    plain.clear();
    plain.seekg(0, std::ios::beg);
    if (!plain.good()) throw Error("archive plaintext stream is not seekable");

    ArchiveExtractResult result;
    result.total_entries = manifest.entries.size();
    result.selected_entries = sel.count;

    StageDir stage(dest_fd);
    std::array<char, 65536> buf{};

    // ---- Stage: write, hash-verify and fsync every selected entry. ----
    for (std::size_t i = 0; i < manifest.entries.size(); ++i) {
        if (!sel.selected[i]) continue;
        const ArchiveEntry& e = manifest.entries[i];
        const auto comps = split_path(e.path);
        const std::string base(comps.back());
        if (e.type == ArchiveEntryType::directory) {
            Fd parent(open_parents(stage.fd(), comps, comps.size() - 1, true, nullptr, true));
            if (::mkdirat(parent.fd, base.c_str(), 0700) != 0) {
                const int err = errno;
                if (err == EEXIST)
                    throw ArchiveError("case/normalization collision: archive directory entry '" + e.path +
                                       "' collides with another entry under case/normalization folding");
                throw Error("cannot stage archive directory '" + e.path + "': " + std::strerror(err));
            }
            continue;
        }
        Fd parent(open_parents(stage.fd(), comps, comps.size() - 1, true, nullptr, true));
        Fd file(::openat(parent.fd, base.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
        if (file.fd < 0) throw Error("cannot create staged file '" + e.path + "': " + std::strerror(errno));
        const std::uint64_t absolute = manifest.data_offset + e.data_offset;
        plain.seekg(static_cast<std::streamoff>(absolute), std::ios::beg);
        if (!plain.good()) throw ArchiveError("invalid archive: plaintext truncated before entry '" + e.path + "'");
        Sha256Stream h;
        std::uint64_t remaining = e.size;
        while (remaining > 0) {
            const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, buf.size()));
            plain.read(buf.data(), static_cast<std::streamsize>(want));
            const std::streamsize got = plain.gcount();
            if (got <= 0) throw ArchiveError("invalid archive: plaintext truncated inside entry '" + e.path + "'");
            write_all_fd(file.fd, buf.data(), static_cast<std::size_t>(got));
            h.update(buf.data(), static_cast<std::size_t>(got));
            remaining -= static_cast<std::uint64_t>(got);
        }
        const Bytes digest = h.finish();
        if (hex_encode(View(digest)) != e.sha256)
            throw ArchiveError("archive entry content hash mismatch: " + e.path);
        if (::fchmod(file.fd, final_file_mode(e.mode)) != 0)
            throw Error("cannot set mode on staged file '" + e.path + "': " + std::strerror(errno));
        if (::fsync(file.fd) != 0) throw Error("cannot sync staged file '" + e.path + "': " + std::strerror(errno));
        ++result.verified_entries;
    }

    // ---- Preflight: no-clobber and no symlink components in the destination. ----
    for (std::size_t i = 0; i < manifest.entries.size(); ++i) {
        if (!sel.selected[i]) continue;
        const ArchiveEntry& e = manifest.entries[i];
        const auto comps = split_path(e.path);
        int cur = ::dup(dest_fd);
        if (cur < 0) throw Error("cannot duplicate destination descriptor");
        Fd cur_guard(cur);
        bool missing_ancestor = false;
        std::string walked;
        for (std::size_t j = 0; j + 1 < comps.size(); ++j) {
            const std::string comp(comps[j]);
            if (j) walked.push_back('/');
            walked += comp;
            const int next = open_dir_nofollow(cur, comp.c_str());
            if (next < 0) {
                const int err = errno;
                if (err == ENOENT) {
                    missing_ancestor = true;
                    break;
                }
                throw Error("cannot extract: destination path component is not a directory or is a symlink ('" +
                            walked + "'): " + std::strerror(err));
            }
            ::close(cur);
            cur = next;
        }
        if (!missing_ancestor) {
            struct stat st {};
            if (::fstatat(cur, std::string(comps.back()).c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
                throw Error("cannot extract: existing files are never overwritten: " + e.path);
            } else if (errno != ENOENT) {
                throw Error("cannot check destination path '" + e.path + "': " + std::strerror(errno));
            }
        }
    }

    // ---- Publish with rollback journal. ----
    std::vector<ArchiveEntry> created; // path/type/mode marker: 0xFFFF = implicit parent (0755)
    try {
        for (std::size_t i = 0; i < manifest.entries.size(); ++i) {
            if (!sel.selected[i]) continue;
            const ArchiveEntry& e = manifest.entries[i];
            const auto comps = split_path(e.path);
            const std::string base(comps.back());
            if (e.type == ArchiveEntryType::directory) {
                Fd parent(open_parents(dest_fd, comps, comps.size() - 1, true, &created, true));
                if (::mkdirat(parent.fd, base.c_str(), 0700) != 0) {
                    const int err = errno;
                    if (err == EEXIST) throw Error("cannot extract: existing files are never overwritten: " + e.path);
                    throw Error("cannot create directory '" + e.path + "': " + std::strerror(err));
                }
                ArchiveEntry entry;
                entry.path = e.path;
                entry.type = ArchiveEntryType::directory;
                entry.mode = e.mode;
                created.push_back(std::move(entry));
                result.extracted.push_back(e.path);
            } else {
                Fd parent(open_parents(dest_fd, comps, comps.size() - 1, true, &created, true));
                Fd stage_parent(open_parents(stage.fd(), comps, comps.size() - 1, false, nullptr, true));
                struct stat sst {};
                if (::fstatat(stage_parent.fd, base.c_str(), &sst, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(sst.st_mode))
                    throw Error("staged file is missing for '" + e.path + "'");
                if (::linkat(stage_parent.fd, base.c_str(), parent.fd, base.c_str(), 0) != 0) {
                    const int err = errno;
                    if (err == EEXIST) throw Error("cannot extract: existing files are never overwritten: " + e.path);
                    if (err == EPERM || err == EOPNOTSUPP || err == ENOTSUP)
                        throw Error("cannot extract: filesystem does not support no-clobber hard-link publication: " +
                                    std::string(std::strerror(err)));
                    throw Error("cannot publish '" + e.path + "': " + std::strerror(err));
                }
                ArchiveEntry entry;
                entry.path = e.path;
                entry.type = ArchiveEntryType::file;
                created.push_back(std::move(entry));
                (void)::unlinkat(stage_parent.fd, base.c_str(), 0);
                result.extracted.push_back(e.path);
            }
        }
        // Finalize directory modes (reverse creation order: children before parents).
        for (auto it = created.rbegin(); it != created.rend(); ++it) {
            if (it->type != ArchiveEntryType::directory) continue;
            const auto comps = split_path(it->path);
            Fd parent(open_parents(dest_fd, comps, comps.size() - 1, false, nullptr, true));
            Fd dir(open_dir_nofollow(parent.fd, std::string(comps.back()).c_str()));
            if (dir.fd < 0) throw Error("cannot reopen created directory '" + it->path + "': " + std::strerror(errno));
            const std::uint16_t mode = it->mode == 0xFFFF ? 0755 : final_dir_mode(it->mode);
            if (::fchmod(dir.fd, mode) != 0)
                throw Error("cannot set mode on directory '" + it->path + "': " + std::strerror(errno));
        }
    } catch (...) {
        rollback_created(dest_fd, created);
        throw;
    }
    (void)::fsync(dest_fd); // best effort, like output publication
    result.whole_archive_verified = result.selected_entries == result.total_entries;
    return result;
}

#else // _WIN32

// Best-effort Windows fallback (cross-compiled only; not runtime-tested).
std::wstring widen_utf8(const std::string& s) {
    if (s.empty()) return {};
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) throw Error("invalid path encoding");
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    if (::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n) != n)
        throw Error("invalid path encoding");
    return out;
}

std::string narrow_utf8(const std::wstring& s) {
    if (s.empty()) return {};
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) throw Error("invalid path encoding");
    std::string out(static_cast<std::size_t>(n), '\0');
    if (::WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n, nullptr, nullptr) != n)
        throw Error("invalid path encoding");
    return out;
}

std::filesystem::path fs_u8path(const std::string& s) {
    return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(s.data()), s.size()));
}

bool is_reparse_or_missing(const std::wstring& path, bool& exists) {
    const DWORD attrs = ::GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        exists = false;
        return false;
    }
    exists = true;
    return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

struct WinScan {
    const ArchivePolicy* policy;
    std::vector<ArchiveEntry> entries;
    std::uint64_t total = 0;
};

// Number of hard links of a file, or 0 when unavailable (best effort on the
// runtime-untested Windows path; the POSIX path uses st_nlink directly).
DWORD win_link_count(const std::wstring& path) {
    HANDLE h = ::CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BY_HANDLE_FILE_INFORMATION info{};
    const BOOL ok = ::GetFileInformationByHandle(h, &info);
    ::CloseHandle(h);
    return ok ? info.nNumberOfLinks : 0;
}

// Private staging DACL (full control only for the owning user and LocalSystem),
// mirroring the CLI's private temporary-file ACL. Used for the Windows staging
// directory; staged files inherit the user's default DACL inside that directory.
struct WinPrivateSd {
    PSECURITY_DESCRIPTOR sd = nullptr;
    WinPrivateSd() {
        if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)(A;;FA;;;SY)", SDDL_REVISION_1, &sd, nullptr))
            throw Error("cannot build private archive staging ACL");
    }
    ~WinPrivateSd() {
        if (sd != nullptr) ::LocalFree(sd);
    }
    WinPrivateSd(const WinPrivateSd&) = delete;
    WinPrivateSd& operator=(const WinPrivateSd&) = delete;
};

void win_scan(const std::string& root, const std::string& prefix, std::size_t depth, WinScan& ctx) {
    const std::string dir = prefix.empty() ? root : root + "/" + prefix;
    std::error_code ec;
    std::vector<std::string> names;
    for (const auto& de : std::filesystem::directory_iterator(fs_u8path(dir), ec)) {
        names.push_back(narrow_utf8(de.path().filename().wstring()));
    }
    if (ec) throw Error("cannot read archive source directory: " + ec.message());
    std::sort(names.begin(), names.end());
    for (const auto& name : names) {
        const std::string path = prefix.empty() ? name : prefix + "/" + name;
        validate_archive_path(path, *ctx.policy);
        const std::string full = root + "/" + path;
        const std::wstring wfull = widen_utf8(full);
        const DWORD attrs = ::GetFileAttributesW(wfull.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) throw Error("cannot stat archive source entry: " + path);
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT)
            throw Error("unsupported file type in archive source (symlinks/reparse points are not allowed): " + path);
        ArchiveEntry e;
        e.path = path;
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) {
            if (depth + 1 > ctx.policy->max_path_depth)
                throw ArchiveError("archive source path exceeds the configured depth limit: " + path);
            e.type = ArchiveEntryType::directory;
            e.mode = 0755;
            if (ctx.entries.size() + 1 > ctx.policy->max_entries)
                throw ArchiveError("archive source entry count exceeds the configured limit");
            ctx.entries.push_back(std::move(e));
            win_scan(root, path, depth + 1, ctx);
        } else {
            // Hard-linked files are rejected at creation, matching the POSIX path (P9-04).
            if (win_link_count(wfull) > 1)
                throw Error("unsupported archive source: hard-linked file (hard links are rejected; only single-link regular files are archived): " + path);
            std::ifstream f(fs_u8path(full), std::ios::binary);
            if (!f.good()) throw Error("cannot open archive source file: " + path);
            Sha256Stream h;
            std::array<char, 65536> buf{};
            std::uint64_t size = 0;
            while (f) {
                f.read(buf.data(), static_cast<std::streamsize>(buf.size()));
                const auto n = f.gcount();
                if (n > 0) {
                    h.update(buf.data(), static_cast<std::size_t>(n));
                    size += static_cast<std::uint64_t>(n);
                }
            }
            if (!f.eof()) throw Error("archive source read failed: " + path);
            if (size > ctx.policy->max_entry_bytes) throw ArchiveError("archive entry exceeds the configured size limit: " + path);
            if (size > std::numeric_limits<std::uint64_t>::max() - ctx.total || size > ctx.policy->max_total_bytes ||
                ctx.total > ctx.policy->max_total_bytes - size)
                throw ArchiveError("archive total content size exceeds the configured limit");
            ctx.total += size;
            e.type = ArchiveEntryType::file;
            e.mode = 0644;
            e.size = size;
            e.sha256 = hex_encode(View(h.finish()));
            if (ctx.entries.size() + 1 > ctx.policy->max_entries)
                throw ArchiveError("archive source entry count exceeds the configured limit");
            ctx.entries.push_back(std::move(e));
        }
    }
}

ArchiveManifest write_archive_plain_win(std::ostream& out, const std::string& root, const ArchivePolicy& policy) {
    WinScan ctx;
    ctx.policy = &policy;
    if (::GetFileAttributesW(widen_utf8(root).c_str()) == INVALID_FILE_ATTRIBUTES)
        throw Error("cannot open archive source directory: " + root);
    win_scan(root, "", 0, ctx);
    std::sort(ctx.entries.begin(), ctx.entries.end(),
              [](const ArchiveEntry& a, const ArchiveEntry& b) { return a.path < b.path; });
    const Bytes manifest_bytes = serialize_manifest(ctx.entries);
    const ArchiveManifest manifest = parse_archive_manifest_bytes(View(manifest_bytes), policy);
    const Bytes header = serialize_header(static_cast<std::uint32_t>(manifest_bytes.size()), 0);
    out.write(reinterpret_cast<const char*>(header.data()), static_cast<std::streamsize>(header.size()));
    out.write(reinterpret_cast<const char*>(manifest_bytes.data()), static_cast<std::streamsize>(manifest_bytes.size()));
    if (!out.good()) throw Error("archive plaintext write failed");
    std::array<char, 65536> buf{};
    for (const auto& e : manifest.entries) {
        if (e.type != ArchiveEntryType::file) continue;
        std::ifstream f(fs_u8path(root + "/" + e.path), std::ios::binary);
        if (!f.good()) throw Error("archive source changed while reading: " + e.path);
        Sha256Stream h;
        std::uint64_t total = 0;
        while (f) {
            f.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            const auto n = f.gcount();
            if (n <= 0) break;
            if (static_cast<std::uint64_t>(n) > e.size - total)
                throw Error("archive source changed while reading: " + e.path);
            out.write(buf.data(), static_cast<std::streamsize>(n));
            if (!out.good()) throw Error("archive plaintext write failed");
            h.update(buf.data(), static_cast<std::size_t>(n));
            total += static_cast<std::uint64_t>(n);
        }
        if (!f.eof()) throw Error("archive source read failed: " + e.path);
        if (total != e.size || hex_encode(View(h.finish())) != e.sha256)
            throw Error("archive source changed while reading: " + e.path);
    }
    out.flush();
    if (!out.good()) throw Error("archive plaintext write failed");
    return manifest;
}

ArchiveExtractResult extract_archive_win(std::istream& plain, const std::string& destination,
                                         const ArchiveManifest& input_manifest,
                                         std::span<const std::string> selected, const ArchivePolicy& policy) {
    const ArchiveManifest manifest = canonicalize_manifest(input_manifest, policy);
    const Selection sel = resolve_selection(manifest, selected);
    const std::wstring wdest = widen_utf8(destination);
    const DWORD dattrs = ::GetFileAttributesW(wdest.c_str());
    if (dattrs == INVALID_FILE_ATTRIBUTES || (dattrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (dattrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        throw Error("archive destination is not an existing real directory: " + destination);
    plain.clear();
    plain.seekg(0, std::ios::beg);
    if (!plain.good()) throw Error("archive plaintext stream is not seekable");
    ArchiveExtractResult result;
    result.total_entries = manifest.entries.size();
    result.selected_entries = sel.count;
    const std::string stage_name = ".bloom-seal-archive-stage-" + random_hex(12);
    const std::wstring wstage = wdest + L"\\" + widen_utf8(stage_name);
    WinPrivateSd stage_sd;
    SECURITY_ATTRIBUTES stage_sa{};
    stage_sa.nLength = sizeof(stage_sa);
    stage_sa.lpSecurityDescriptor = stage_sd.sd;
    stage_sa.bInheritHandle = FALSE;
    if (!::CreateDirectoryW(wstage.c_str(), &stage_sa))
        throw Error("cannot create archive staging directory: " + std::to_string(::GetLastError()));
    // NOTE: this Windows fallback is cross-compiled only and has never been executed
    // on Windows. Preflight/publish checks are path-based (GetFileAttributesW with
    // reparse-point checks) rather than handle-based, so a concurrent ancestor swap
    // on a hostile destination remains a theoretical TOCTOU on that platform.
    std::vector<std::pair<std::string, bool>> created;
    auto cleanup = [&]() {
        for (auto it = created.rbegin(); it != created.rend(); ++it) {
            const std::wstring w = wdest + L"\\" + widen_utf8(it->first);
            if (it->second) (void)::RemoveDirectoryW(w.c_str());
            else (void)::DeleteFileW(w.c_str());
        }
        std::error_code ec;
        std::filesystem::remove_all(std::filesystem::path(wstage), ec);
    };
    try {
        std::array<char, 65536> buf{};
        for (std::size_t i = 0; i < manifest.entries.size(); ++i) {
            if (!sel.selected[i]) continue;
            const ArchiveEntry& e = manifest.entries[i];
            if (e.type == ArchiveEntryType::directory) continue;
            const std::wstring wfull = wstage + L"\\" + widen_utf8(e.path);
            std::error_code ec;
            std::filesystem::create_directories(std::filesystem::path(wfull).parent_path(), ec);
            if (ec) throw Error("cannot create staging directory: " + ec.message());
            std::ofstream f(std::filesystem::path(wfull), std::ios::binary | std::ios::trunc);
            if (!f.good()) throw Error("cannot create staged file: " + e.path);
            const std::uint64_t absolute = manifest.data_offset + e.data_offset;
            plain.seekg(static_cast<std::streamoff>(absolute), std::ios::beg);
            if (!plain.good()) throw ArchiveError("invalid archive: plaintext truncated before entry '" + e.path + "'");
            Sha256Stream h;
            std::uint64_t remaining = e.size;
            while (remaining > 0) {
                const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, buf.size()));
                plain.read(buf.data(), static_cast<std::streamsize>(want));
                const std::streamsize got = plain.gcount();
                if (got <= 0) throw ArchiveError("invalid archive: plaintext truncated inside entry '" + e.path + "'");
                f.write(buf.data(), got);
                if (!f.good()) throw Error("staged file write failed: " + e.path);
                h.update(buf.data(), static_cast<std::size_t>(got));
                remaining -= static_cast<std::uint64_t>(got);
            }
            f.close();
            if (hex_encode(View(h.finish())) != e.sha256) throw ArchiveError("archive entry content hash mismatch: " + e.path);
            ++result.verified_entries;
        }
        // Preflight: reject existing targets and reparse-point components.
        for (std::size_t i = 0; i < manifest.entries.size(); ++i) {
            if (!sel.selected[i]) continue;
            const auto comps = split_path(manifest.entries[i].path);
            std::wstring cur = wdest;
            for (std::size_t j = 0; j < comps.size(); ++j) {
                cur += L"\\" + widen_utf8(std::string(comps[j]));
                bool exists = false;
                const bool reparse = is_reparse_or_missing(cur, exists);
                if (!exists) break;
                if (reparse) throw Error("cannot extract: destination path contains a symlink or reparse point: " + manifest.entries[i].path);
                const DWORD attrs = ::GetFileAttributesW(cur.c_str());
                if (j + 1 == comps.size()) throw Error("cannot extract: existing files are never overwritten: " + manifest.entries[i].path);
                if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0)
                    throw Error("cannot extract: destination path component is not a directory: " + manifest.entries[i].path);
            }
        }
        // Publish (no replace).
        for (std::size_t i = 0; i < manifest.entries.size(); ++i) {
            if (!sel.selected[i]) continue;
            const ArchiveEntry& e = manifest.entries[i];
            const auto comps = split_path(e.path);
            std::wstring cur = wdest;
            for (std::size_t j = 0; j + 1 < comps.size(); ++j) {
                cur += L"\\" + widen_utf8(std::string(comps[j]));
                const DWORD attrs = ::GetFileAttributesW(cur.c_str());
                if (attrs == INVALID_FILE_ATTRIBUTES) {
                    if (!::CreateDirectoryW(cur.c_str(), nullptr))
                        throw Error("cannot create destination directory: " + e.path);
                    std::vector<std::string> prefix_comps;
                    for (std::size_t k = 0; k <= j; ++k) prefix_comps.emplace_back(comps[k]);
                    created.emplace_back(join_comps(prefix_comps), true);
                } else if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    throw Error("cannot extract: destination path component is not a real directory: " + e.path);
                }
            }
            const std::wstring target = cur + L"\\" + widen_utf8(std::string(comps.back()));
            if (e.type == ArchiveEntryType::directory) {
                if (!::CreateDirectoryW(target.c_str(), nullptr)) {
                    const DWORD err = ::GetLastError();
                    if (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS)
                        throw Error("cannot extract: existing files are never overwritten: " + e.path);
                    throw Error("cannot create directory: " + e.path);
                }
                created.emplace_back(e.path, true);
                result.extracted.push_back(e.path); // directories recorded like POSIX (P9-05)
            } else {
                const std::wstring source = wstage + L"\\" + widen_utf8(e.path);
                if (!::MoveFileExW(source.c_str(), target.c_str(), 0)) {
                    const DWORD err = ::GetLastError();
                    if (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS)
                        throw Error("cannot extract: existing files are never overwritten: " + e.path);
                    throw Error("cannot publish entry: " + e.path + " (error " + std::to_string(err) + ")");
                }
                created.emplace_back(e.path, false);
                result.extracted.push_back(e.path);
            }
        }
    } catch (...) {
        cleanup();
        throw;
    }
    std::error_code ec;
    std::filesystem::remove_all(std::filesystem::path(wstage), ec);
    result.whole_archive_verified = result.selected_entries == result.total_entries;
    return result;
}

#endif

} // namespace

} // namespace bloom::seal::archive

namespace bloom::seal {

ArchiveManifest write_archive_plain(std::ostream& out, const std::string& root, const ArchivePolicy& policy) {
#ifdef _WIN32
    return archive::write_archive_plain_win(out, root, policy);
#else
    return archive::write_archive_plain_posix(out, root, policy);
#endif
}

ArchiveExtractResult extract_archive(std::istream& plain, const std::string& destination,
                                     const ArchiveManifest& manifest,
                                     std::span<const std::string> selected,
                                     const ArchivePolicy& policy) {
#ifdef _WIN32
    return archive::extract_archive_win(plain, destination, manifest, selected, policy);
#else
    return archive::extract_archive_posix(plain, destination, manifest, selected, policy);
#endif
}

} // namespace bloom::seal
