#include <bloom/seal/seal.hpp>
#include "archive/archive.hpp"
#include "sig/sig.hpp"
#include "keychain.hpp"
#include "encoding.hpp"
#include "keyring.hpp"
#include "plugin.hpp"
#include "secure_input.hpp"
#include "terminal_sanitize.hpp"
#include "native/native.hpp"
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <streambuf>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#include <fcntl.h>
#include <io.h>
#include <share.h>
#include <sys/stat.h>
#else
#include <csignal>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#endif

using namespace bloom::seal;

namespace {
// CLI-level exit-code categories (see help and README):
//   0 success, 1 runtime/I-O failure, 2 command-line usage error,
//   3 authentication/decryption failure, 4 recipient policy refusal.
struct UsageError : Error { using Error::Error; };
struct DecryptError : Error { using Error::Error; };

void require(bool ok, std::string_view msg) { if (!ok) throw Error(std::string(msg)); }
bool constant_time_equal(std::string_view a, std::string_view b) {
    return a.size() == b.size() && (a.empty() || CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0);
}
void active_wipe(std::string& s) { if (!s.empty()) OPENSSL_cleanse(s.data(), s.size()); }
struct WipeStrings { std::vector<std::string>& values; ~WipeStrings() { for (auto& s : values) active_wipe(s); } };
struct WipeString { std::string& value; ~WipeString() { active_wipe(value); } };

// ---------------------------------------------------------------------------
// Portable low-level descriptor I/O (binary mode on Windows).
// ---------------------------------------------------------------------------
std::ptrdiff_t raw_read(int fd, void* buf, std::size_t n) {
#ifdef _WIN32
    const unsigned chunk = static_cast<unsigned>(std::min<std::size_t>(n, 1u << 30));
    return static_cast<std::ptrdiff_t>(::_read(fd, buf, chunk));
#else
    return static_cast<std::ptrdiff_t>(::read(fd, buf, n));
#endif
}
std::ptrdiff_t raw_write(int fd, const void* buf, std::size_t n) {
#ifdef _WIN32
    const unsigned chunk = static_cast<unsigned>(std::min<std::size_t>(n, 1u << 30));
    return static_cast<std::ptrdiff_t>(::_write(fd, buf, chunk));
#else
    return static_cast<std::ptrdiff_t>(::write(fd, buf, n));
#endif
}
int raw_sync(int fd) {
#ifdef _WIN32
    return ::_commit(fd);
#else
    return ::fsync(fd);
#endif
}
int raw_seek0(int fd) {
#ifdef _WIN32
    return ::_lseeki64(fd, 0, SEEK_SET) < 0 ? -1 : 0;
#else
    return ::lseek(fd, 0, SEEK_SET) < 0 ? -1 : 0;
#endif
}
std::int64_t raw_seek(int fd, std::int64_t offset, int whence) {
#ifdef _WIN32
    return static_cast<std::int64_t>(::_lseeki64(fd, offset, whence));
#else
    return static_cast<std::int64_t>(::lseek(fd, static_cast<off_t>(offset), whence));
#endif
}

void write_fd_all(int fd, const char* data, std::size_t n, const char* what) {
    std::size_t off = 0;
    while (off < n) {
        const auto w = raw_write(fd, data + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            throw Error(std::string(what) + ": " + std::strerror(errno));
        }
        if (w == 0) throw Error(std::string(what) + ": short write");
        off += static_cast<std::size_t>(w);
    }
}
void write_stdout(std::string_view text) { write_fd_all(1, text.data(), text.size(), "stdout write failed"); }

#ifdef _WIN32
std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    if (s.size() > static_cast<std::size_t>(INT_MAX)) throw Error("path is too long");
    const int n = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) throw Error("path is not valid UTF-8");
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), w.data(), n) != n) {
        throw Error("path is not valid UTF-8");
    }
    return w;
}
std::string narrow(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) throw Error("cannot convert Windows path to UTF-8");
    std::string s(static_cast<std::size_t>(n), '\0');
    if (::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr) != n) {
        throw Error("cannot convert Windows path to UTF-8");
    }
    return s;
}
std::string win_error_text(DWORD code) {
    std::string out = "Windows error " + std::to_string(static_cast<unsigned long>(code));
    wchar_t* buffer = nullptr;
    const DWORD n = ::FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                                     nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                                     reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    if (n != 0 && buffer != nullptr) {
        try {
            std::string text = narrow(std::wstring(buffer, n));
            while (!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == ' ')) text.pop_back();
            if (!text.empty()) out = text;
        } catch (...) {
        }
    }
    if (buffer != nullptr) ::LocalFree(buffer);
    return out;
}
#endif

std::filesystem::path fs_path(const std::string& s) {
#ifdef _WIN32
    return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(s.data()), s.size()));
#else
    return std::filesystem::path(s);
#endif
}

// ---------------------------------------------------------------------------
// Standard descriptor validation. A closed fd 0/1/2 is redirected to the null
// device so that private temporary files can never be assigned fd 0/1/2 by
// accident; commands that need a closed standard stream fail explicitly.
// ---------------------------------------------------------------------------
struct StdState { bool stdin_closed = false, stdout_closed = false, stderr_closed = false; };

StdState init_standard_fds() {
    StdState st;
#ifdef _WIN32
    const int fds[3] = {0, 1, 2};
    for (int fd : fds) {
        const intptr_t h = ::_get_osfhandle(fd);
        if (h == -1) {
            const int flags = (fd == 0 ? _O_RDONLY : _O_WRONLY) | _O_BINARY;
            const int nf = ::_open("NUL", flags);
            if (nf >= 0) {
                if (nf != fd) { (void)::_dup2(nf, fd); (void)::_close(nf); }
            }
            if (fd == 0) st.stdin_closed = true;
            else if (fd == 1) st.stdout_closed = true;
            else st.stderr_closed = true;
        }
        (void)::_setmode(fd, _O_BINARY);
    }
#else
    for (int fd = 0; fd < 3; ++fd) {
        if (::fcntl(fd, F_GETFD) != -1 || errno != EBADF) continue;
        const int nf = ::open("/dev/null", fd == 0 ? O_RDONLY : O_WRONLY);
        if (nf >= 0) {
            if (nf != fd) { (void)::dup2(nf, fd); (void)::close(nf); }
        }
        if (fd == 0) st.stdin_closed = true;
        else if (fd == 1) st.stdout_closed = true;
        else st.stderr_closed = true;
    }
#endif
    return st;
}

// ---------------------------------------------------------------------------
// Fast buffered stdin. libc++'s std::cin (stdio-synchronised __stdinbuf) was
// measured at ~18-30 MiB/s on a pipe because bulk reads degrade to per-character
// getc/flockfile calls (see the Prompt 11 benchmark report). This streambuf
// reads fd 0 directly with 64 KiB read(2) calls (EINTR-safe) and is installed as
// std::cin's buffer at startup on POSIX. It preserves normal istream semantics
// (peek/get/read/gcount, EOF on a zero-length read, no C stdio buffering).
// ---------------------------------------------------------------------------
#ifndef _WIN32
class FastStdinBuf : public std::streambuf {
public:
    explicit FastStdinBuf(int fd) : fd_(fd), buffer_(65536) {
        setg(buffer_.data(), buffer_.data(), buffer_.data());
    }
protected:
    int_type underflow() override {
        if (gptr() < egptr()) return traits_type::to_int_type(*gptr());
        for (;;) {
            const ssize_t n = ::read(fd_, buffer_.data(), buffer_.size());
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                setg(buffer_.data(), buffer_.data(), buffer_.data());
                return traits_type::eof();
            }
            setg(buffer_.data(), buffer_.data(), buffer_.data() + n);
            return traits_type::to_int_type(*gptr());
        }
    }
    std::streamsize xsgetn(char* s, std::streamsize n) override {
        std::streamsize total = 0;
        if (gptr() < egptr()) {
            const std::streamsize avail = static_cast<std::streamsize>(egptr() - gptr());
            const std::streamsize take = std::min(n, avail);
            std::memcpy(s, gptr(), static_cast<std::size_t>(take));
            setg(eback(), gptr() + take, egptr());
            total += take;
        }
        while (total < n) {
            const ssize_t r = ::read(fd_, s + total, static_cast<std::size_t>(n - total));
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) break;
            total += static_cast<std::streamsize>(r);
        }
        return total;
    }
private:
    int fd_;
    std::vector<char> buffer_;
};
FastStdinBuf g_fast_stdin(0);
#endif

// ---------------------------------------------------------------------------
// Temporary-file cleanup on fatal signals. Paths are registered as immutable
// C strings behind atomic pointers so the signal handler only needs
// async-signal-safe unlink/DeleteFileW calls.
// ---------------------------------------------------------------------------
constexpr std::size_t kMaxRegisteredTemps = 8;
std::array<std::atomic<const char*>, kMaxRegisteredTemps> g_temp_paths{};
static_assert(std::atomic<const char*>::is_always_lock_free, "temporary-file registry must be lock-free for signal handlers");

const char* register_temp_path(const std::string& path) {
    char* copy = ::strdup(path.c_str());
    if (copy == nullptr) return nullptr;
    for (auto& slot : g_temp_paths) {
        const char* expected = nullptr;
        if (slot.compare_exchange_strong(expected, copy)) return copy;
    }
    std::free(copy);
    return nullptr;
}
void unregister_temp_path(const char* token) {
    if (token == nullptr) return;
    for (auto& slot : g_temp_paths) {
        if (slot.load(std::memory_order_relaxed) == token) {
            slot.store(nullptr, std::memory_order_relaxed);
            break;
        }
    }
}

#ifdef _WIN32
BOOL WINAPI console_cleanup_handler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT ||
        type == CTRL_LOGOFF_EVENT || type == CTRL_SHUTDOWN_EVENT) {
        for (auto& slot : g_temp_paths) {
            const char* path = slot.load(std::memory_order_relaxed);
            if (path == nullptr) continue;
            wchar_t wide[4096];
            const int n = ::MultiByteToWideChar(CP_UTF8, 0, path, -1, wide, static_cast<int>(std::size(wide)));
            if (n > 0) (void)::DeleteFileW(wide);
        }
    }
    return FALSE; // let the default handler terminate the process
}
void install_fatal_handlers() {
    (void)::SetConsoleCtrlHandler(console_cleanup_handler, TRUE);
}
#else
constexpr std::array<int, 4> kFatalSignals{SIGINT, SIGTERM, SIGHUP, SIGQUIT};
extern "C" void fatal_cleanup_handler(int sig) {
    for (auto& slot : g_temp_paths) {
        const char* path = slot.load(std::memory_order_relaxed);
        if (path != nullptr) (void)::unlink(path);
    }
    struct sigaction dfl {};
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    (void)::sigaction(sig, &dfl, nullptr);
    (void)::raise(sig);
    // When chained from another handler the signal is still blocked; unblocking
    // delivers the pending default action so the process dies by signal.
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, sig);
    (void)::sigprocmask(SIG_UNBLOCK, &unblock, nullptr);
    ::_exit(128 + sig);
}
void install_fatal_handlers() {
    struct sigaction action {};
    action.sa_handler = fatal_cleanup_handler;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;
    for (int sig : kFatalSignals) (void)::sigaction(sig, &action, nullptr);
    // Deterministic write-error reporting instead of signal death.
    (void)::signal(SIGPIPE, SIG_IGN);
    (void)::signal(SIGXFSZ, SIG_IGN);
}
class FatalSignalBlock {
    sigset_t old_{};
    bool active_ = false;
public:
    FatalSignalBlock() {
        sigset_t set;
        sigemptyset(&set);
        for (int sig : kFatalSignals) sigaddset(&set, sig);
        active_ = ::sigprocmask(SIG_BLOCK, &set, &old_) == 0;
    }
    ~FatalSignalBlock() { if (active_) (void)::sigprocmask(SIG_SETMASK, &old_, nullptr); }
    FatalSignalBlock(const FatalSignalBlock&) = delete;
    FatalSignalBlock& operator=(const FatalSignalBlock&) = delete;
};
#endif

// ---------------------------------------------------------------------------
// Stream buffers.
// ---------------------------------------------------------------------------
class FdBuffer : public std::streambuf {
    int fd_;
    int error_ = 0;
    std::array<char, 65536> buf_{};
protected:
    std::streampos seekoff(std::streamoff off, std::ios_base::seekdir dir, std::ios_base::openmode which) override {
        if (!(which & std::ios_base::in)) return std::streampos(-1);
        const std::int64_t current = raw_seek(fd_, 0, SEEK_CUR);
        if (current < 0) return std::streampos(-1);
        std::int64_t base = current;
        if (gptr() != nullptr && egptr() != nullptr && gptr() <= egptr())
            base -= static_cast<std::int64_t>(egptr() - gptr());
        std::int64_t target = 0;
        if (dir == std::ios_base::beg) target = static_cast<std::int64_t>(off);
        else if (dir == std::ios_base::cur) target = base + static_cast<std::int64_t>(off);
        else if (dir == std::ios_base::end) {
            const std::int64_t end = raw_seek(fd_, 0, SEEK_END);
            if (end < 0) return std::streampos(-1);
            target = end + static_cast<std::int64_t>(off);
        } else {
            return std::streampos(-1);
        }
        if (target < 0 || raw_seek(fd_, target, SEEK_SET) < 0) return std::streampos(-1);
        setg(nullptr, nullptr, nullptr);
        return std::streampos(target);
    }
    std::streampos seekpos(std::streampos pos, std::ios_base::openmode which) override {
        if (pos < 0) return std::streampos(-1);
        return seekoff(static_cast<std::streamoff>(pos), std::ios_base::beg, which);
    }
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        std::streamsize total = 0;
        while (total < n) {
            const auto w = raw_write(fd_, s + total, static_cast<std::size_t>(n - total));
            if (w < 0) {
                if (errno == EINTR) continue;
                error_ = errno;
                break;
            }
            if (w == 0) { error_ = EIO; break; }
            total += w;
        }
        return total;
    }
    int_type overflow(int_type c) override {
        if (traits_type::eq_int_type(c, traits_type::eof())) return traits_type::not_eof(c);
        const auto ch = traits_type::to_char_type(c);
        return xsputn(&ch, 1) == 1 ? c : traits_type::eof();
    }
    int_type underflow() override {
        if (gptr() && gptr() < egptr()) return traits_type::to_int_type(*gptr());
        std::ptrdiff_t n = 0;
        do { n = raw_read(fd_, buf_.data(), buf_.size()); } while (n < 0 && errno == EINTR);
        if (n < 0) {
            error_ = errno;
            throw Error(std::string("temporary file read failed: ") + std::strerror(error_));
        }
        if (n == 0) return traits_type::eof();
        setg(buf_.data(), buf_.data(), buf_.data() + n);
        return traits_type::to_int_type(*gptr());
    }
public:
    explicit FdBuffer(int fd) : fd_(fd) {}
    ~FdBuffer() { OPENSSL_cleanse(buf_.data(), buf_.size()); }
    FdBuffer(const FdBuffer&) = delete;
    FdBuffer& operator=(const FdBuffer&) = delete;
    void reset() { setg(nullptr, nullptr, nullptr); }
    int error() const { return error_; }
};

// Replays already-inspected prefix bytes, then reads from the underlying stream.
class ReplayBuf : public std::streambuf {
    std::string prefix_; std::size_t pos_ = 0; std::streambuf* source_;
public:
    ReplayBuf(std::string prefix, std::streambuf* source) : prefix_(std::move(prefix)), source_(source) {}
    int_type underflow() override {
        if (pos_ < prefix_.size()) return traits_type::to_int_type(static_cast<unsigned char>(prefix_[pos_]));
        return source_->sgetc();
    }
    int_type uflow() override {
        if (pos_ < prefix_.size()) return traits_type::to_int_type(static_cast<unsigned char>(prefix_[pos_++]));
        return source_->sbumpc();
    }
    std::streamsize xsgetn(char* s, std::streamsize n) override {
        std::streamsize got = 0;
        if (pos_ < prefix_.size()) {
            const auto k = std::min<std::streamsize>(n, static_cast<std::streamsize>(prefix_.size() - pos_));
            std::memcpy(s, prefix_.data() + pos_, static_cast<std::size_t>(k));
            pos_ += static_cast<std::size_t>(k);
            got += k;
        }
        if (got < n) { const auto k = source_->sgetn(s + got, n - got); if (k > 0) got += k; }
        return got;
    }
};

class NullBuffer : public std::streambuf {
    std::streamsize xsputn(const char*, std::streamsize n) override { return n; }
    int_type overflow(int_type c) override { return traits_type::not_eof(c); }
};

// Discards plaintext while counting authenticated bytes (inventory mode).
class CountingBuffer : public std::streambuf {
    std::uint64_t count_ = 0;
protected:
    std::streamsize xsputn(const char*, std::streamsize n) override {
        if (n > 0) count_ += static_cast<std::uint64_t>(n);
        return n;
    }
    int_type overflow(int_type c) override {
        if (c != traits_type::eof()) ++count_;
        return traits_type::not_eof(c);
    }
public:
    std::uint64_t count() const { return count_; }
};

// Compares written bytes against an expected stream (round-trip verification of
// freshly produced ciphertext) with bounded memory.
class CompareBuffer : public std::streambuf {
    std::istream& expected_;
    std::uint64_t expected_size_;
    std::uint64_t compared_ = 0;
    bool mismatch_ = false;
protected:
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        if (n <= 0) return 0;
        if (!mismatch_) {
            std::array<char, 65536> buf{};
            std::streamsize off = 0;
            while (off < n) {
                const std::streamsize want = std::min<std::streamsize>(static_cast<std::streamsize>(buf.size()), n - off);
                expected_.read(buf.data(), want);
                const auto got = expected_.gcount();
                if (got != want || std::memcmp(buf.data(), s + off, static_cast<std::size_t>(want)) != 0) mismatch_ = true;
                off += want;
            }
            OPENSSL_cleanse(buf.data(), buf.size());
        }
        compared_ += static_cast<std::uint64_t>(n);
        return n;
    }
    int_type overflow(int_type c) override {
        if (traits_type::eq_int_type(c, traits_type::eof())) return traits_type::not_eof(c);
        const auto ch = traits_type::to_char_type(c);
        return xsputn(&ch, 1) == 1 ? c : traits_type::eof();
    }
public:
    CompareBuffer(std::istream& expected, std::uint64_t expected_size)
        : expected_(expected), expected_size_(expected_size) {}
    bool ok() const { return !mismatch_ && compared_ == expected_size_; }
};

// ---------------------------------------------------------------------------
// Path helpers and private staging files.
// ---------------------------------------------------------------------------
std::string directory_of(const std::string& path) {
    const auto pos = path.find_last_of(
#ifdef _WIN32
        "/\\"
#else
        '/'
#endif
    );
    if (pos == std::string::npos) return ".";
#ifdef _WIN32
    if (pos == 2 && path[1] == ':') return path.substr(0, 3); // drive root such as "C:\"
#endif
    if (pos == 0) return path.substr(0, 1);
    return path.substr(0, pos);
}

[[maybe_unused]] std::string destination_basename(const std::string& path) {
    const auto pos = path.find_last_of(
#ifdef _WIN32
        "/\\"
#else
        '/'
#endif
    );
    return pos == std::string::npos ? path : path.substr(pos + 1);
}

void check_output_destination(const std::string& dest, const std::string& input) {
    if (dest.empty()) throw Error("output path is empty");
    if (dest == "-") return;
    const char last = dest.back();
    if (last == '/'
#ifdef _WIN32
        || last == '\\'
#endif
       ) {
        throw Error("output path must name a file, not a directory: " + dest);
    }
#ifdef _WIN32
    (void)input; // same-inode comparison is POSIX-only; existing paths are refused below and at publication
    const std::wstring wdest = widen(dest);
    const DWORD attrs = ::GetFileAttributesW(wdest.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        throw Error("cannot publish output: existing files are never overwritten: " + dest);
    }
    const DWORD err = ::GetLastError();
    if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
        throw Error("cannot access output path " + dest + ": " + win_error_text(err));
    }
    const std::string dir = directory_of(dest);
    const DWORD dattrs = ::GetFileAttributesW(widen(dir).c_str());
    if (dattrs == INVALID_FILE_ATTRIBUTES || (dattrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        throw Error("output directory is not accessible: " + dir);
    }
#else
    struct stat st {};
    if (::lstat(dest.c_str(), &st) == 0) {
        if (!input.empty() && input != "-") {
            struct stat in_st {};
            if (::stat(input.c_str(), &in_st) == 0 && in_st.st_dev == st.st_dev && in_st.st_ino == st.st_ino) {
                throw Error("input and output refer to the same file: " + dest);
            }
        }
        throw Error("cannot publish output: existing files are never overwritten: " + dest);
    }
    if (errno != ENOENT) throw Error("cannot access output path " + dest + ": " + std::strerror(errno));
    const std::string dir = directory_of(dest);
    struct stat dirst {};
    if (::stat(dir.c_str(), &dirst) != 0) {
        throw Error("output directory is not accessible (" + dir + "): " + std::strerror(errno));
    }
    if (!S_ISDIR(dirst.st_mode)) throw Error("output directory is not a directory: " + dir);
#endif
}

// Destination checks for in-place keyring updates (atomic replace, not no-clobber).
void check_replace_destination(const std::string& dest) {
    if (dest.empty() || dest == "-") throw Error("keyring path must name a file");
#ifdef _WIN32
    const DWORD attrs = ::GetFileAttributesW(widen(dest).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) throw Error("keyring file does not exist: " + dest);
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) throw Error("keyring path is a directory: " + dest);
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) throw Error("keyring path must not be a symlink or reparse point: " + dest);
    const std::string dir = directory_of(dest);
    const DWORD dattrs = ::GetFileAttributesW(widen(dir).c_str());
    if (dattrs == INVALID_FILE_ATTRIBUTES || (dattrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        throw Error("keyring directory is not accessible: " + dir);
    }
#else
    struct stat st {};
    if (::lstat(dest.c_str(), &st) != 0) throw Error("keyring file does not exist: " + dest);
    if (S_ISLNK(st.st_mode)) throw Error("keyring path must not be a symlink: " + dest);
    if (!S_ISREG(st.st_mode)) throw Error("keyring path is not a regular file: " + dest);
    const std::string dir = directory_of(dest);
    struct stat dirst {};
    if (::stat(dir.c_str(), &dirst) != 0 || !S_ISDIR(dirst.st_mode)) {
        throw Error("keyring directory is not accessible: " + dir);
    }
#endif
}

#ifndef _WIN32
void fsync_directory_fd(int dfd) {
    if (dfd < 0) return;
    const int r = ::fsync(dfd);
    if (r == 0) return;
    const int e = errno;
    // Some filesystems do not support directory fsync; treat that as best effort.
    if (e == EINVAL || e == ENOTSUP || e == EOPNOTSUPP || e == EBADF || e == EROFS || e == EACCES) return;
    throw Error("directory sync after publication failed (output was published): " + std::string(std::strerror(e)));
}
#endif

class TempFile {
#ifdef _WIN32
    int fd_ = -1;
    std::string path_;
    const char* cleanup_token_ = nullptr;
    BY_HANDLE_FILE_INFORMATION staging_info_{};
    bool has_staging_info_ = false;
    bool published_ = false;
    std::string random_hex(std::size_t bytes) {
        std::vector<unsigned char> raw(bytes);
        if (RAND_bytes(raw.data(), static_cast<int>(raw.size())) != 1) throw Error("secure random generation failed");
        static constexpr char hex[] = "0123456789abcdef";
        std::string out;
        out.reserve(bytes * 2);
        for (unsigned char b : raw) { out.push_back(hex[b >> 4]); out.push_back(hex[b & 15]); }
        return out;
    }
    static int wrap_handle(HANDLE h, const std::string& path) {
        const int fd = ::_open_osfhandle(reinterpret_cast<intptr_t>(h), _O_RDWR | _O_BINARY);
        if (fd < 0) {
            const int e = errno;
            ::CloseHandle(h);
            (void)::DeleteFileW(widen(path).c_str());
            throw Error(std::string("cannot attach private temporary file: ") + std::strerror(e));
        }
        return fd;
    }
    static std::wstring temp_directory() {
        DWORD n = ::GetTempPathW(0, nullptr);
        if (n == 0) throw Error("cannot determine temporary directory: " + win_error_text(::GetLastError()));
        std::wstring buffer(n, L'\0');
        n = ::GetTempPathW(n, buffer.data());
        if (n == 0 || n >= buffer.size()) throw Error("cannot determine temporary directory: " + win_error_text(::GetLastError()));
        buffer.resize(n);
        return buffer;
    }
    // Private DACL: protected (no inherited ACEs), full control only for the
    // owning user (OW) and LocalSystem (SY). Used for every staging file,
    // including named outputs such as generated identities and decrypted
    // plaintext, so the DACL survives publication through hard link or move.
    struct PrivateSecurity {
        PSECURITY_DESCRIPTOR sd = nullptr;
        PrivateSecurity() {
            if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)(A;;FA;;;SY)", SDDL_REVISION_1, &sd, nullptr)) {
                throw Error("cannot build private temporary-file ACL: " + win_error_text(::GetLastError()));
            }
        }
        ~PrivateSecurity() { if (sd != nullptr) ::LocalFree(sd); }
        PrivateSecurity(const PrivateSecurity&) = delete;
        PrivateSecurity& operator=(const PrivateSecurity&) = delete;
    };
    static bool same_file_info(const BY_HANDLE_FILE_INFORMATION& a, const BY_HANDLE_FILE_INFORMATION& b) {
        return a.dwVolumeSerialNumber == b.dwVolumeSerialNumber &&
               a.nFileIndexHigh == b.nFileIndexHigh && a.nFileIndexLow == b.nFileIndexLow;
    }
    static bool inspect_path(const std::wstring& path, BY_HANDLE_FILE_INFORMATION& info) {
        HANDLE h = ::CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        const bool ok = ::GetFileInformationByHandle(h, &info) != 0 &&
                        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
        ::CloseHandle(h);
        return ok;
    }
    void verify_staging() {
        if (!has_staging_info_ || path_.empty() || staging_info_.nNumberOfLinks != 1) {
            throw Error("staging file changed before publication");
        }
        BY_HANDLE_FILE_INFORMATION now{};
        if (!inspect_path(widen(path_), now) || !same_file_info(now, staging_info_) || now.nNumberOfLinks != 1) {
            throw Error("staging file changed before publication");
        }
    }
    void capture_staging_info(int fd) {
        BY_HANDLE_FILE_INFORMATION info{};
        HANDLE h = reinterpret_cast<HANDLE>(::_get_osfhandle(fd));
        if (h == INVALID_HANDLE_VALUE || !::GetFileInformationByHandle(h, &info)) {
            throw Error("cannot verify private temporary file identity");
        }
        staging_info_ = info;
        has_staging_info_ = true;
    }
    int create(const std::string& dest) {
        PrivateSecurity security;
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = security.sd;
        sa.bInheritHandle = FALSE;
        if (dest.empty()) {
            // Anonymous staging file for stdout: delete-on-close, private DACL.
            const std::wstring dir = temp_directory();
            for (int attempt = 0; attempt < 64; ++attempt) {
                const std::string candidate = narrow(dir + L"bloom-seal-" + widen(random_hex(12)) + L".tmp");
                const std::wstring wcandidate = widen(candidate);
                HANDLE h = ::CreateFileW(wcandidate.c_str(), GENERIC_READ | GENERIC_WRITE, 0, &sa, CREATE_NEW,
                                         FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
                if (h != INVALID_HANDLE_VALUE) {
                    const int fd = wrap_handle(h, candidate);
                    try { capture_staging_info(fd); } catch (...) { ::_close(fd); fd_ = -1; throw; }
                    return fd;
                }
                const DWORD err = ::GetLastError();
                if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) {
                    throw Error("cannot create private temporary file: " + win_error_text(err));
                }
            }
            throw Error("cannot create private temporary file: too many name collisions");
        }
        // Named output: stage in the destination directory with an explicit
        // private DACL (owner + LocalSystem only), created with CREATE_NEW.
        const std::wstring dir = widen(directory_of(dest));
        const std::wstring wdir = (dir.empty() ? L"." : dir);
        const std::wstring prefix = (wdir.back() == L'\\' || wdir.back() == L'/') ? wdir : wdir + L"\\";
        for (int attempt = 0; attempt < 64; ++attempt) {
            const std::string candidate = narrow(prefix + L".bloom-seal-" + widen(random_hex(8)) + L".tmp");
            const std::wstring wcandidate = widen(candidate);
            HANDLE h = ::CreateFileW(wcandidate.c_str(), GENERIC_READ | GENERIC_WRITE, 0, &sa, CREATE_NEW,
                                     FILE_ATTRIBUTE_TEMPORARY, nullptr);
            if (h != INVALID_HANDLE_VALUE) {
                path_ = candidate;
                cleanup_token_ = register_temp_path(path_);
                const int fd = wrap_handle(h, candidate);
                try { capture_staging_info(fd); } catch (...) { ::_close(fd); fd_ = -1; throw; }
                return fd;
            }
            const DWORD err = ::GetLastError();
            if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) {
                throw Error("cannot create private temporary file for output: " + win_error_text(err));
            }
        }
        throw Error("cannot create private temporary file for output: too many name collisions");
    }
#else
    int fd_ = -1;
    int dir_fd_ = -1; // pinned destination/TMPDIR directory for *at() publication
    std::string path_;
    std::string dir_path_;
    std::string staging_name_;
    const char* cleanup_token_ = nullptr;
    dev_t staging_dev_ = 0;
    ino_t staging_ino_ = 0;
    bool has_identity_ = false;
    bool published_ = false;
    static std::string random_hex(std::size_t bytes) {
        std::vector<unsigned char> raw(bytes);
        if (RAND_bytes(raw.data(), static_cast<int>(raw.size())) != 1) throw Error("secure random generation failed");
        static constexpr char hex[] = "0123456789abcdef";
        std::string out;
        out.reserve(bytes * 2);
        for (unsigned char b : raw) { out.push_back(hex[b >> 4]); out.push_back(hex[b & 15]); }
        return out;
    }
    static std::string join_path(const std::string& dir, const std::string& name) {
        return (dir == "/" ? std::string("/") : dir + "/") + name;
    }
    static int open_dir_or_throw(const std::string& dir, bool output) {
        int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_DIRECTORY
        flags |= O_DIRECTORY;
#endif
        const int dfd = ::open(dir.c_str(), flags);
        if (dfd < 0) {
            throw Error(std::string(output ? "cannot create private temporary file for output: "
                                           : "cannot create private temporary file: ") +
                        std::strerror(errno));
        }
        return dfd;
    }
    static void finish_setup(int fd, const std::string& full_path) {
        if (::fchmod(fd, 0600) != 0 || ::fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
            const int e = errno;
            ::close(fd);
            (void)::unlink(full_path.c_str());
            throw Error("temporary file permission setup failed: " + std::string(std::strerror(e)));
        }
    }
    int create(const std::string& dest) {
        // Fatal signals stay blocked until the temporary name is either
        // unlinked (anonymous) or registered for cleanup (named), so a signal
        // arriving right after creation cannot leave the file behind.
        FatalSignalBlock signal_block;
        const bool named = !dest.empty();
        std::string dir;
        if (named) {
            dir = directory_of(dest);
        } else {
            const char* tmp = std::getenv("TMPDIR");
            dir = (tmp != nullptr && *tmp != '\0') ? std::string(tmp) : std::string("/tmp");
            while (dir.size() > 1 && dir.back() == '/') dir.pop_back();
        }
        int dfd = open_dir_or_throw(dir, named);
        try {
            std::string name;
            int fd = -1;
            for (int attempt = 0; attempt < 64; ++attempt) {
                // openat with O_CREAT|O_EXCL|O_NOFOLLOW relative to the pinned
                // directory descriptor: never follows a symlink at the staging
                // name, never reuses an existing name.
                name = std::string(named ? ".bloom-seal-" : "bloom-seal-") + random_hex(named ? 8 : 6);
                fd = ::openat(dfd, name.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (fd >= 0) break;
                if (errno != EEXIST) {
                    throw Error(std::string(named ? "cannot create private temporary file for output: "
                                                  : "cannot create private temporary file: ") +
                                std::strerror(errno));
                }
            }
            if (fd < 0) throw Error("cannot create private temporary file: too many name collisions");
            const std::string full = join_path(dir, name);
            try {
                finish_setup(fd, full);
            } catch (...) {
                throw;
            }
            struct stat st {};
            if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
                ::close(fd);
                (void)::unlinkat(dfd, name.c_str(), 0);
                throw Error("cannot verify private temporary file identity");
            }
            dir_fd_ = dfd;
            dfd = -1;
            dir_path_ = dir;
            staging_dev_ = st.st_dev;
            staging_ino_ = st.st_ino;
            has_identity_ = true;
            if (named) {
                staging_name_ = name;
                path_ = full;
                cleanup_token_ = register_temp_path(path_);
            } else {
                // Anonymous staging for stdout: unlink immediately so nothing
                // remains on disk even after SIGKILL. The directory descriptor
                // is no longer needed.
                if (::unlinkat(dir_fd_, name.c_str(), 0) != 0) {
                    const int e = errno;
                    ::close(fd);
                    ::close(dir_fd_);
                    dir_fd_ = -1;
                    throw Error(std::string("cannot unlink temporary file: ") + std::strerror(e));
                }
                ::close(dir_fd_);
                dir_fd_ = -1;
                dir_path_.clear();
                staging_name_.clear();
                has_identity_ = false;
            }
            return fd;
        } catch (...) {
            (void)::close(dfd);
            throw;
        }
    }
#endif
public:
    FdBuffer buffer;
    std::iostream stream;
    explicit TempFile(std::string dest = {})
        : buffer(fd_ = create(dest)), stream(&buffer) {}
    ~TempFile() {
        if (fd_ >= 0) {
#ifdef _WIN32
            ::_close(fd_);
#else
            // Private staging holds plaintext (or intermediary ciphertext) that
            // was never published: overwrite it with zeros and truncate before
            // closing/unlinking (best effort; skipped after publication).
            if (!published_) wipe_staging();
            ::close(fd_);
#endif
            fd_ = -1;
        }
#ifdef _WIN32
        if (!path_.empty()) (void)::DeleteFileW(widen(path_).c_str());
#else
        if (dir_fd_ >= 0 && !staging_name_.empty()) {
            struct stat st {};
            // Only remove the staging name if it still refers to the inode we
            // created; never unlink a file swapped in by another process.
            if (has_identity_ && ::fstatat(dir_fd_, staging_name_.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISREG(st.st_mode) && st.st_dev == staging_dev_ && st.st_ino == staging_ino_) {
                (void)::unlinkat(dir_fd_, staging_name_.c_str(), 0);
            }
            staging_name_.clear();
        }
        if (dir_fd_ >= 0) {
            ::close(dir_fd_);
            dir_fd_ = -1;
        }
#endif
        unregister_temp_path(cleanup_token_);
        cleanup_token_ = nullptr;
    }
    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;

    void rewind() {
        if (stream.bad()) throw Error("temporary file write failed");
        stream.clear();
        stream.flush();
        require(stream.good(), "temporary file write failed");
        buffer.reset();
        if (raw_seek0(fd_) != 0) throw Error(std::string("temporary file seek failed: ") + std::strerror(errno));
        stream.clear();
    }
    std::uint64_t size() {
        if (stream.bad()) throw Error("temporary file write failed");
        stream.clear();
        stream.flush();
        require(stream.good(), "temporary file write failed");
        buffer.reset();
        const std::int64_t end = raw_seek(fd_, 0, SEEK_END);
        if (end < 0) throw Error(std::string("temporary file seek failed: ") + std::strerror(errno));
        if (raw_seek0(fd_) != 0) throw Error(std::string("temporary file seek failed: ") + std::strerror(errno));
        stream.clear();
        return static_cast<std::uint64_t>(end);
    }
#ifndef _WIN32
    void verify_staging() {
        if (dir_fd_ < 0 || staging_name_.empty() || !has_identity_) throw Error("internal destination mismatch");
        struct stat fd_st {}, name_st {};
        require(::fstat(fd_, &fd_st) == 0 && S_ISREG(fd_st.st_mode) && fd_st.st_nlink == 1 &&
                fd_st.st_dev == staging_dev_ && fd_st.st_ino == staging_ino_,
                "staging file changed before publication");
        require(::fstatat(dir_fd_, staging_name_.c_str(), &name_st, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISREG(name_st.st_mode) && name_st.st_nlink == 1 &&
                name_st.st_dev == staging_dev_ && name_st.st_ino == staging_ino_,
                "staging file changed before publication");
    }
    // Best-effort zero-overwrite + truncate of an unpublished staging file.
    void wipe_staging() noexcept {
        struct stat st {};
        if (::fstat(fd_, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) return;
        if (::lseek(fd_, 0, SEEK_SET) < 0) return;
        static const std::array<char, 65536> zeros{};
        std::uint64_t remaining = static_cast<std::uint64_t>(st.st_size);
        while (remaining > 0) {
            const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, zeros.size()));
            const ssize_t w = ::write(fd_, zeros.data(), n);
            if (w < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (w == 0) break;
            remaining -= static_cast<std::uint64_t>(w);
        }
        (void)::ftruncate(fd_, 0);
    }
#endif
    void publish(const std::string& dest) {
        if (stream.bad()) throw Error("output write failed");
        stream.clear();
        stream.flush();
        require(stream.good(), "output write failed");
        if (raw_sync(fd_) != 0) throw Error(std::string("output sync failed: ") + std::strerror(errno));
        if (dest == "-") {
            rewind();
            struct CleansedBuffer {
                std::array<char, 65536> data{};
                ~CleansedBuffer() { OPENSSL_cleanse(data.data(), data.size()); }
            } buf;
            for (;;) {
                std::ptrdiff_t n = 0;
                do { n = raw_read(fd_, buf.data.data(), buf.data.size()); } while (n < 0 && errno == EINTR);
                if (n < 0) throw Error(std::string("temporary file read failed: ") + std::strerror(errno));
                if (n == 0) break;
                write_fd_all(1, buf.data.data(), static_cast<std::size_t>(n), "stdout write failed");
            }
            return;
        }
        if (path_.empty()) throw Error("internal destination mismatch");
#ifdef _WIN32
        verify_staging();
        // Close the staging handle before publishing so link/move semantics do
        // not depend on sharing flags.
        if (fd_ >= 0) { ::_close(fd_); fd_ = -1; }
        const std::wstring wtemp = widen(path_);
        const std::wstring wdest = widen(dest);
        if (::CreateHardLinkW(wdest.c_str(), wtemp.c_str(), nullptr)) {
            BY_HANDLE_FILE_INFORMATION published{};
            if (!inspect_path(wdest, published) || !same_file_info(published, staging_info_)) {
                (void)::DeleteFileW(wdest.c_str());
                throw Error("cannot publish output: destination changed during publication");
            }
            unregister_temp_path(cleanup_token_);
            cleanup_token_ = nullptr;
            published_ = true;
            if (::DeleteFileW(wtemp.c_str())) path_.clear();
            return;
        }
        DWORD err = ::GetLastError();
        if (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS) {
            throw Error("cannot publish output: existing files are never overwritten: " + dest);
        }
        // Filesystems without hard links: MoveFileExW without
        // MOVEFILE_REPLACE_EXISTING refuses to overwrite an existing path.
        if (!::MoveFileExW(wtemp.c_str(), wdest.c_str(), 0)) {
            const DWORD move_err = ::GetLastError();
            if (move_err == ERROR_ALREADY_EXISTS || move_err == ERROR_FILE_EXISTS) {
                throw Error("cannot publish output: existing files are never overwritten: " + dest);
            }
            throw Error("cannot publish output: " + win_error_text(move_err));
        }
        BY_HANDLE_FILE_INFORMATION published{};
        if (!inspect_path(wdest, published) || !same_file_info(published, staging_info_)) {
            (void)::DeleteFileW(wdest.c_str());
            throw Error("cannot publish output: destination changed during publication");
        }
        unregister_temp_path(cleanup_token_);
        cleanup_token_ = nullptr;
        published_ = true;
        path_.clear();
#else
        const std::string dest_base = destination_basename(dest);
        require(!dest_base.empty() && dest_base != "." && dest_base != "..", "output path does not name a file: " + dest);
        require(directory_of(dest) == dir_path_, "internal destination mismatch");
        verify_staging();
        {
            // Keep fatal-signal cleanup from removing the temporary name between
            // linkat() and unlinkat(): publication is atomic with respect to cleanup.
            FatalSignalBlock block;
            if (::linkat(dir_fd_, staging_name_.c_str(), dir_fd_, dest_base.c_str(), 0) != 0) {
                const int e = errno;
                if (e == EEXIST) throw Error("cannot publish output: existing files are never overwritten: " + dest);
                if (e == EPERM || e == EOPNOTSUPP || e == ENOTSUP) {
                    throw Error("cannot publish output: filesystem does not support no-clobber hard-link publication: " + std::string(std::strerror(e)));
                }
                throw Error("cannot publish output: " + std::string(std::strerror(e)));
            }
            struct stat published {};
            if (::fstatat(dir_fd_, dest_base.c_str(), &published, AT_SYMLINK_NOFOLLOW) != 0 ||
                !S_ISREG(published.st_mode) || published.st_dev != staging_dev_ || published.st_ino != staging_ino_) {
                (void)::unlinkat(dir_fd_, dest_base.c_str(), 0);
                throw Error("cannot publish output: destination changed during publication");
            }
            if (::unlinkat(dir_fd_, staging_name_.c_str(), 0) == 0) {
                staging_name_.clear();
                path_.clear();
            }
            unregister_temp_path(cleanup_token_);
            cleanup_token_ = nullptr;
            published_ = true;
        }
        fsync_directory_fd(dir_fd_);
#endif
    }
    // Atomically replaces an existing regular file (used only for in-place
    // keyring updates after check_replace_destination() and the keyring lock).
    // The staging file is fsynced and rename(2)/renameat(2) is atomic, so an
    // interruption leaves either the complete old file or the complete new
    // file, never a partial keyring.
    void replace(const std::string& dest) {
        if (stream.bad()) throw Error("output write failed");
        stream.clear();
        stream.flush();
        require(stream.good(), "output write failed");
        if (raw_sync(fd_) != 0) throw Error(std::string("output sync failed: ") + std::strerror(errno));
        if (path_.empty()) throw Error("internal destination mismatch");
#ifdef _WIN32
        verify_staging();
        if (fd_ >= 0) { ::_close(fd_); fd_ = -1; }
        const std::wstring wtemp = widen(path_);
        const std::wstring wdest = widen(dest);
        if (!::MoveFileExW(wtemp.c_str(), wdest.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            throw Error("cannot replace keyring file: " + win_error_text(::GetLastError()));
        }
        BY_HANDLE_FILE_INFORMATION published{};
        if (!inspect_path(wdest, published) || !same_file_info(published, staging_info_)) {
            throw Error("cannot replace keyring file: destination changed during publication");
        }
        unregister_temp_path(cleanup_token_);
        cleanup_token_ = nullptr;
        published_ = true;
        path_.clear();
#else
        const std::string dest_base = destination_basename(dest);
        require(!dest_base.empty() && dest_base != "." && dest_base != "..", "keyring path must name a file");
        require(directory_of(dest) == dir_path_, "internal destination mismatch");
        verify_staging();
        {
            FatalSignalBlock block;
            struct stat existing {};
            require(::fstatat(dir_fd_, dest_base.c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISREG(existing.st_mode) && !S_ISLNK(existing.st_mode),
                    "keyring path is not a regular file: " + dest);
            if (::renameat(dir_fd_, staging_name_.c_str(), dir_fd_, dest_base.c_str()) != 0) {
                throw Error("cannot replace keyring file: " + std::string(std::strerror(errno)));
            }
            staging_name_.clear();
            path_.clear();
            unregister_temp_path(cleanup_token_);
            cleanup_token_ = nullptr;
            published_ = true;
        }
        fsync_directory_fd(dir_fd_);
#endif
    }
};

// ---------------------------------------------------------------------------
// Argument parsing, help, completions.
// ---------------------------------------------------------------------------
Profile profile_from_name(const std::string& name) {
    if (name == "compatibility") return Profile::compatibility;
    if (name == "hybrid-only") return Profile::hybrid_only;
    if (name == "legacy-decrypt-only") return Profile::legacy_decrypt_only;
    throw UsageError("unsupported --profile value; expected hybrid-only, compatibility or legacy-decrypt-only");
}

// Maximum scrypt log N a profile accepts when explicitly tuned upward. A
// profile still caps the effective value in resolve_policy().
unsigned profile_scrypt_cap(Profile profile) {
    if (profile == Profile::hybrid_only) return 16;
    if (profile == Profile::legacy_decrypt_only) return 18;
    return 20;
}

struct KeyringArgs {
    std::string subcommand;
    std::string keyring_path, output;
    bool output_set = false;
    std::vector<std::string> inputs, names, to_names, recipients, recipient_files;
    std::string name, new_name, kind, provider = "password", keychain_account, keychain_path;
    std::string passphrase_file, backup_passphrase_file, format;
    bool consent_keychain = false, generate_recovery_code = false, armor = false, json = false, retire_old = false;
    bool dry_run = false;
    bool keychain_account_set = false;
    bool allow_legacy = false, allow_plugins = false, require_pq = false;
    std::string profile_name;
    Policy policy = make_policy(Profile::compatibility);
};

// Detached signature commands (sign-keygen, sign, verify-signature).
struct SignArgs {
    std::string subcommand;
    std::string algorithm = "ed25519";
    bool algorithm_set = false;
    std::string signature_file, output = "-", input = "-";
    bool input_set = false, output_set = false, json = false;
    std::vector<std::string> identities, trusted_signers;
};

// Encrypted archive commands (archive create|list|extract|range).
struct ArchiveArgs {
    std::string subcommand;
    std::string input = "-", output = "-";
    bool input_set = false, output_set = false;
    std::vector<std::string> identities, recipients, recipient_files, entries;
    std::string password_file, format, profile_name;
    bool passphrase = false, armor = false, json = false;
    bool format_set = false, profile_set = false, scrypt_limit_set = false;
    bool allow_legacy = false, allow_plugins = false, require_pq = false;
    bool offset_set = false, length_set = false, verify_all = false;
    std::uint64_t offset = 0, length = 0;
    unsigned scrypt_limit = 0;
    unsigned threads = 1;
    bool threads_set = false;
    Policy policy;
};

struct Args {
    std::string command, input = "-", output = "-", password_file, to_passphrase_file, help_topic;
    std::vector<std::string> identities, recipients, recipient_files, input_list;
    Policy policy;
    bool armor = false, passphrase = false, legacy = false, json = false;
    bool output_set = false, input_set = false, stream = false, generate = false;
    bool profile_set = false, scrypt_limit_set = false;
    bool to_passphrase = false, dry_run = false, inventory = false, verify_all = false;
    bool offset_set = false, length_set = false;
    std::uint64_t offset = 0, length = 0;
    unsigned scrypt_limit = 0;
    unsigned threads = 1; // opt-in parallel payload chunk workers (1 = sequential)
    bool threads_set = false;
    std::string profile_name;
    std::string format; // "bloom" (default) or "native" (explicit opt-in)
    bool format_set = false;
    std::string native_suite; // keygen --format native: xwing (default) or mlkem768-p256
    bool native_suite_set = false;
    KeyringArgs keyring;
    SignArgs sign;
    ArchiveArgs archive;
};

// Opt-in bounded parallel payload processing helpers (library ParallelOptions).
// threads == 1 keeps the original sequential entry points; threads 2..64 uses
// the bounded worker pool. Key wrap/unwrap and scrypt remain single-threaded.
void age_encrypt_stream(std::istream& in, std::ostream& out, std::span<const std::string> recipients,
                        const Policy& policy, unsigned threads) {
    if (threads > 1) encrypt(in, out, recipients, policy, ParallelOptions{threads});
    else encrypt(in, out, recipients, policy);
}
void age_encrypt_passphrase_stream(std::istream& in, std::ostream& out, std::string_view password,
                                   const Policy& policy, unsigned threads) {
    if (threads > 1) encrypt_passphrase(in, out, password, policy, ParallelOptions{threads});
    else encrypt_passphrase(in, out, password, policy);
}
void age_decrypt_stream(std::istream& in, std::ostream& out, std::span<const std::string> identities,
                        std::string_view password, const Policy& policy, unsigned threads) {
    if (threads > 1) decrypt(in, out, identities, password, policy, ParallelOptions{threads});
    else decrypt(in, out, identities, password, policy);
}
void native_encrypt_stream(std::istream& in, std::ostream& out, std::span<const std::string> recipients,
                           const NativePolicy& policy, unsigned threads) {
    if (threads > 1) encrypt_native(in, out, recipients, policy, ParallelOptions{threads});
    else encrypt_native(in, out, recipients, policy);
}
void native_decrypt_stream(std::istream& in, std::ostream& out, std::span<const std::string> identities,
                           const NativePolicy& policy, unsigned threads) {
    if (threads > 1) decrypt_native(in, out, identities, policy, ParallelOptions{threads});
    else decrypt_native(in, out, identities, policy);
}

// Native v1 helpers (format identifier bloom-seal/format/v1). The native
// format is entirely opt-in: the default output and the default input parser
// remain age v1.
constexpr std::string_view kNativeMagic = "bloom-seal/format/v1\n";
constexpr std::string_view kNativeMagicPrefix = "bloom-seal/format/";

std::string_view trim_ascii(std::string_view s);

std::string_view trim_for_native(std::string_view s) { return trim_ascii(s); }
bool looks_like_native_identity(std::string_view text) {
    static constexpr std::string_view prefix = "bloomseal-sk";
    if (text.size() < prefix.size()) return false;
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(text[i])) != static_cast<unsigned char>(prefix[i])) return false;
    }
    return true;
}
bool looks_like_native_recipient(std::string_view text) {
    // Only the native v1 HRPs (bloomseal-xw*, bloomseal-p256*); the wire
    // format's canonical recipients also start with bloomseal- (pq, legacy,
    // tag, tagpq, plugin-<name>) and must never be sent to the native parser.
    static constexpr std::string_view prefixes[] = {"bloomseal-xw", "bloomseal-p256"};
    for (const auto prefix : prefixes) {
        if (text.size() < prefix.size()) continue;
        bool match = true;
        for (std::size_t i = 0; i < prefix.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(text[i])) != static_cast<unsigned char>(prefix[i])) { match = false; break; }
        }
        if (match) return true;
    }
    return false;
}
bool looks_like_native_any(std::string_view text) { return looks_like_native_recipient(trim_for_native(text)); }
// Maps native errors onto the existing CLI exit-code hierarchy: policy
// refusals stay PolicyError (exit 4), authentication/payload/trailing failures
// and decryption-stage structural failures are DecryptError (exit 3), inspect
// and encryption failures are ordinary errors (exit 1).
[[noreturn]] void rethrow_native_error(const NativeError& e, bool decrypt_context) {
    switch (e.error_class) {
    case NativeErrorClass::policy_rejected:
        throw PolicyError(e.what());
    case NativeErrorClass::authentication_failed:
    case NativeErrorClass::invalid_payload_layout:
    case NativeErrorClass::trailing_data:
        throw DecryptError(e.what());
    case NativeErrorClass::invalid_range:
        throw Error(e.what());
    default:
        if (decrypt_context) throw DecryptError(e.what());
        throw Error(e.what());
    }
}
template <class F>
void native_call(F&& fn, bool decrypt_context) {
    try {
        fn();
    } catch (const NativeError& e) {
        rethrow_native_error(e, decrypt_context);
    }
}
NativePolicy native_policy_for(const Policy& policy) {
    // Immutable profile defaults: compatibility (both hybrid suites, 1 MiB
    // header, 256 recipients, 4096 unwrap attempts), hybrid_only (256 KiB, 64
    // recipients, 1024 attempts), legacy_decrypt_only (no native encryption).
    return make_native_policy(policy.profile);
}
struct NativeIdSplit {
    std::vector<std::string> native_ids;
    std::vector<std::string> age_ids;
};
NativeIdSplit split_identities(const std::vector<std::string>& ids) {
    NativeIdSplit out;
    for (const auto& id : ids) {
        const std::string_view t = trim_for_native(id);
        if (is_native_identity(t) || looks_like_native_identity(t)) out.native_ids.emplace_back(t);
        else out.age_ids.push_back(id);
    }
    return out;
}
struct RawPrefix {
    std::string prefix;
};
RawPrefix peek_raw_prefix(std::istream& in, std::size_t n) {
    RawPrefix out;
    out.prefix.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        const int c = in.peek();
        if (c == std::char_traits<char>::eof()) break;
        out.prefix.push_back(static_cast<char>(in.get()));
    }
    return out;
}

const char* kMainHelp = R"HELP(bloom-seal 0.1 | Cryptographic protection built to evolve

Usage:
  bloom-seal <COMMAND> [OPTIONS] [INPUT]
  bloom-seal help [COMMAND]

Commands:
  keygen       Generate a new identity (hybrid ML-KEM-768/X25519 by default;
               --format native generates a native v1 identity)
  recipient    Print the recipient string for an identity
  encrypt      Encrypt INPUT (or stdin) to recipients or a passphrase
  decrypt      Decrypt INPUT (or stdin); publishes only after full verification
  verify       Check ciphertext authenticity without writing plaintext
  inspect      Show unverified recipient metadata
  rekey        Decrypt and re-encrypt to new recipients (alias: migrate)
  range        Authenticated random-access read of selected payload chunks
  keyring      Manage the local keyring (identities, recipients, backup, rotation)
  sign-keygen  Generate a detached-signature key (experimental)
  sign         Create a detached signature over a file (experimental)
  verify-signature  Verify a detached signature against explicit trusted signers
  archive      Encrypted archive container: create, list, extract, range (experimental)
  completions  Print shell completions: bash, zsh or fish
  help         Show help, or detailed help for one COMMAND
  version      Print the version

Common options:
  -i, --identity FILE    Identity file (repeatable): bloom-seal identity, SSH,
                         plugin or passphrase-encrypted identity file
  -o, --output FILE      Output file, or '-' for stdout (default)
  -a, --armor            Write ASCII armor on encryption (auto-detected on read)
  -p, --passphrase       Use a passphrase prompted on the terminal (echo off)
      --passphrase-file F  Read a one-line passphrase from file F
      --allow-legacy     Permit classical recipients on encryption (X25519, SSH,
                         classic P-256 tag, non-PQ plugins); refuses mixing with
                         post-quantum recipients
      --allow-plugins    Permit plugin subprocess execution (explicit opt-in)
      --require-pq       Require hybrid post-quantum recipient stanzas
      --profile NAME     Immutable policy profile: compatibility (default),
                         hybrid-only, or legacy-decrypt-only (decrypt only;
                         all encryption is refused)
      --scrypt-max-log-n N  Lower (or, for compatibility, raise) the accepted
                         scrypt work factor limit, 1..20. Memory at r=8 is about
                         2^(N+10) bytes: 16 = 64 MiB, 18 = 256 MiB, 20 = 1 GiB.
                         Profile caps: hybrid-only 16, legacy-decrypt-only 18,
                         compatibility 20 (default 18). Values above the cap are
                         a usage error; effective limits can only be tightened.
      --format FMT       bloom (default) or native. bloom is the wire-compatible
                         bloom-seal v1 format; native is the opt-in native format
                         v1 (native encryption requires --format native and
                         native recipients). Default output stays bloom-seal v1.
      --threads N        Opt-in bounded parallel payload chunk workers for
                         encrypt, decrypt, verify, rekey/migrate and archive
                         create/list/extract: integer 1..64 (default 1 =
                         sequential). Output bytes, chunk order, nonces,
                         authentication, partial-stream boundaries and
                         transactional publication are unchanged; key wrap,
                         scrypt and random-access readers stay single-threaded.
  -h, --help             Show help; COMMAND --help shows command help
      --version          Print the version

Encryption options (encrypt, rekey, migrate):
  -r, --recipient R        Recipient string (repeatable)
  -R, --recipients-file F  Read recipients from a file (repeatable)
      --to-passphrase      rekey/migrate only: encrypt the new ciphertext to a
                           passphrase prompted twice on the terminal
      --to-passphrase-file F  rekey/migrate only: read the new passphrase from F
      --dry-run            rekey/migrate only: authenticate the source and
                           validate the target, but write no output
      --inventory          rekey/migrate only: authenticate and report sources
                           and targets for one or more inputs, writing no output
      --generate-passphrase  encrypt only, implies -p: generate a random
                          passphrase with the system CSPRNG, show it on the
                          terminal, and require it to be retyped to confirm
Decryption option:
      --stream            decrypt only, stdout only: emit authenticated prefix
                          plaintext before the whole ciphertext is verified
Random-access options (range, archive range):
      --offset N          Plaintext (or entry) start offset (default 0)
      --length N          Byte count (default: to the authenticated end)
      --verify-all        Authenticate every payload chunk; write no plaintext
      --json              Print authenticated status metadata instead
Signature commands (experimental, separate from encryption):
  sign-keygen [--algorithm ed25519|ml-dsa-65|ml-dsa-87] [-o IDENTITY]
  sign -i SIGNING_KEY [-o SIGFILE] [INPUT]
  verify-signature --signature SIGFILE --trusted-signer FILE [...] [--json] [INPUT]
  Verify requires explicit trusted signer public keys; ciphertext authentication
  is NOT sender identity and verifying a signature does not decrypt the payload.
Archive commands (experimental container; bloom-seal v1 default, --format native opt-in):
  archive create  -r R ... | -i ID | -p ... [-o ARCHIVE] DIR
  archive list    [--json] [ARCHIVE]
  archive extract -o DEST [--entry PATH ...] [--json] [ARCHIVE]
  archive range   --entry PATH [--offset N] [--length N] [--json] [ARCHIVE]
Key generation:
      --legacy            keygen only: generate a legacy X25519 identity

Exit codes:
  0  success
  1  runtime or I/O failure (including broken pipes and disk-full errors)
  2  command-line usage error (nothing is read or written)
  3  authentication or decryption failure (wrong identity/passphrase,
     tampered, truncated or malformed ciphertext; streaming prefix failures)
  4  policy refusal (classical opt-in, --require-pq, --profile refusal, mixed
     routes, unknown stanzas under hybrid-only, scrypt limit, keychain consent)

Output, staging and redirection:
  * Without -o, output is written to stdout after a successful run. Redirect
    or pipe it as usual:
        bloom-seal encrypt -r "$RECIPIENT" < report.pdf > report.bloom
        bloom-seal decrypt -i identity.txt report.bloom | tar -x
  * Diagnostics, warnings and errors go to stderr. Passphrase prompts are read
    from the controlling terminal (/dev/tty), never stdin, so data pipelines
    are never mixed with secrets.
  * -o FILE never overwrites anything (existing files and symlinks included).
    Output is staged in a private mode-0600 temporary file in the destination
    directory and published with an atomic no-clobber hard link, then the
    directory is synced. On failure or SIGINT/SIGTERM/SIGHUP/SIGQUIT the
    temporary file is removed and nothing is published. Windows uses
    CreateHardLinkW without replacement and a private DACL for stdout staging.
  * decrypt stages all plaintext privately until authentication succeeds.
    --stream opts out of that transaction: authenticated prefix plaintext goes
    to stdout before the final chunk is verified, and a later failure cannot
    retract it (exit code 3).
  * Secrets are never accepted in argv. Use -p for a terminal prompt (echo off,
    typed twice when encrypting), --generate-passphrase, or --passphrase-file.
    --generate-passphrase writes the generated passphrase only to the terminal.

Examples:
  bloom-seal keygen -o identity.txt
  bloom-seal recipient -i identity.txt > recipients.txt
  bloom-seal encrypt -R recipients.txt -o report.bloom report.pdf
  bloom-seal encrypt -p -a -o secret.bloom notes.txt
  bloom-seal encrypt --generate-passphrase -o secret.bloom notes.txt
  bloom-seal decrypt -i identity.txt -o report.pdf report.bloom
  bloom-seal decrypt --stream -i identity.txt report.bloom | tar -x
  bloom-seal range -i identity.txt --offset 65536 --length 1000 report.bloom
  bloom-seal range -i identity.txt --verify-all report.bloom
  bloom-seal rekey -i old.txt -R new.txt -o migrated.bloom old.bloom
  bloom-seal rekey -i old.txt --to-passphrase -o protected.bloom old.bloom
  bloom-seal migrate -i old.txt -R new.txt --dry-run old.bloom
  bloom-seal encrypt --profile hybrid-only -R pq-recipients.txt -o report.bloom report.pdf
  bloom-seal keyring init --keyring team.bloom
  bloom-seal sign-keygen -o signing.key
  bloom-seal sign -i signing.key -o report.pdf.bsig report.pdf
  bloom-seal verify-signature --signature report.pdf.bsig --trusted-signer signers.txt report.pdf
  bloom-seal archive create -r "$RECIPIENT" -o docs.bloom docs/
  bloom-seal archive list -i identity.txt docs.bloom
  bloom-seal archive extract -i identity.txt -o restored --entry docs/readme.txt docs.bloom
  bloom-seal archive range -i identity.txt --entry docs/readme.txt --offset 0 --length 100 docs.bloom
  bloom-seal completions bash > /etc/bash_completion.d/bloom-seal
  bloom-seal help encrypt
  bloom-seal help keyring
  bloom-seal help archive
)HELP";

const char* command_help(std::string_view topic) {
    if (topic == "keygen") return R"HELP(Usage: bloom-seal keygen [-o IDENTITY] [--legacy]
       bloom-seal keygen --format native [--native-suite xwing|mlkem768-p256] [-o IDENTITY]

Generates a new identity. The default is a hybrid ML-KEM-768/X25519 (X-Wing)
identity; --legacy generates a classical X25519 identity instead. --format
bloom (the default) writes a wire-compatible identity; --format native writes
a bloom-seal native v1 identity.

Options:
  -o, --output FILE  Write the identity file here (mode 0600) instead of stdout.
                     Existing paths are never overwritten.
      --legacy       Generate a legacy X25519 identity (classical encryption
                     still needs --allow-legacy when encrypting to it).
      --format bloom   Generate a default-format identity (same as omitting it).
      --format native  Generate a bloom-seal native v1 identity instead.
      --native-suite S With --format native: xwing (default, suite 0x0001) or
                     mlkem768-p256 (suite 0x0002). Native recipients/identities
                     use Bech32m strings (bloomseal-xw1... / BLOOMSEAL-SK-XW1...)
                     that are not interchangeable with bloom-seal recipient or
                     identity strings (bloomseal-pq1... / BLOOMSEAL-SECRET-KEY-PQ-1...).

The public key (and, for native, its 128-bit fingerprint) is also printed to
stderr. Keep the identity private.
)HELP";
    if (topic == "recipient") return R"HELP(Usage: bloom-seal recipient -i IDENTITY

Prints the recipient string for each identity in IDENTITY (one per line):
bloomseal-pq1... (hybrid) or bloomseal-legacy1... (X25519) for default-format
identities, and native recipient strings (bloomseal-xw1... /
bloomseal-p2561...) for native-format identities. Works with default-format
identities, native identities (BLOOMSEAL-SK-...), SSH private keys and
passphrase-encrypted identity files. Plugin identities have no derivable
recipient string.
)HELP";
    if (topic == "encrypt") return R"HELP(Usage:
  bloom-seal encrypt -r RECIPIENT [-r ...] [-R FILE] [-i IDENTITY ...] [-a] [-o OUT] [INPUT]
  bloom-seal encrypt -p [-a] [-o OUT] [INPUT]
  bloom-seal encrypt --generate-passphrase [-a] [-o OUT] [INPUT]

Encrypts INPUT (or stdin when INPUT is omitted or '-') to the given recipients,
or to a passphrase. Output goes to stdout unless -o is given.

Options:
  -r, --recipient R        Recipient string (repeatable): bloomseal-pq1...
                           (hybrid), bloomseal-legacy1... (legacy, needs
                           --allow-legacy), SSH, tagged hardware recipients
                           (bloomseal-tagpq1... / bloomseal-tag1...), or plugin
                           recipients (bloomseal-plugin-<name>1...)
  -R, --recipients-file F  Read recipients from a file, one per line (repeatable)
  -i, --identity FILE      Encrypt to the recipients derived from IDENTITY
                           (repeatable; native/SSH/encrypted identity files)
  -p, --passphrase         Prompt for a passphrase on the terminal (echo off,
                           asked twice). Cannot be combined with keys.
      --passphrase-file F  Read the passphrase from the first line of F
      --generate-passphrase  Generate a 128-bit passphrase, print it on the
                           terminal and ask for it to be retyped; implies -p
  -a, --armor              Write ASCII-armored output
      --allow-legacy       Permit classical recipients (X25519, SSH, classic
                           P-256 tag, non-PQ plugins); cannot be mixed with PQ
      --allow-plugins      Permit plugin recipients (runs bloom-seal-plugin-<name>)
      --require-pq         Refuse recipient profiles that are not hybrid PQ
      --profile NAME       compatibility (default), hybrid-only or
                           legacy-decrypt-only (refuses all encryption)
      --scrypt-max-log-n N Scrypt work factor limit (default 18; hybrid-only
                           cap 16; compatibility can be raised to 20)
  -o, --output FILE        Output file or '-' (default); never overwrites
      --format bloom       Write the default wire-compatible bloom-seal v1 format
                           (same as omitting --format)
      --format native      Write the opt-in bloom-seal native format v1 instead
                           (recipients must be native bloomseal-xw1... /
                           bloomseal-p2561... strings, no passphrase, no armor;
                           one suite per file)
      --threads N          Opt-in bounded parallel payload chunk workers, 1..64
                           (default 1 = sequential). Ciphertext is byte-identical
                           to the sequential path for the same random bytes;
                           key wrapping stays single-threaded.

Exit codes: 0 ok, 1 I/O or runtime failure, 2 usage, 4 policy refusal.
Without -o the ciphertext is staged privately and only written to stdout after
encryption completes. With -o FILE the output is staged in the destination
directory and published with an atomic no-clobber hard link.
)HELP";
    if (topic == "decrypt") return R"HELP(Usage:
  bloom-seal decrypt -i IDENTITY [-i ...] [-o OUT] [INPUT]
  bloom-seal decrypt -p [-o OUT] [INPUT]
  bloom-seal decrypt --stream -i IDENTITY [-i ...] [INPUT]

Decrypts INPUT (or stdin) after authenticating the header and every payload
chunk. By default nothing is published unless the entire input verifies.

Options:
  -i, --identity FILE      Identity file (repeatable; passphrase-encrypted
                           identity files prompt on the terminal)
  -p, --passphrase         Prompt for a passphrase on the terminal (echo off)
      --passphrase-file F  Read the passphrase from the first line of F
      --allow-plugins      Permit plugin identities (runs bloom-seal-plugin-<name>)
      --require-pq         Reject headers that are not entirely hybrid PQ
      --profile NAME       compatibility (default), hybrid-only (rejects any
                           unknown/grease/plugin/scrypt/classical stanza) or
                           legacy-decrypt-only
      --scrypt-max-log-n N Scrypt work factor limit (default 18; profile caps)
      --stream             stdout only: write each authenticated plaintext
                           chunk as soon as it verifies, before the final chunk
                           and end-of-file checks. A later failure leaves the
                           already-written prefix on stdout (exit code 3).
      --threads N          Opt-in bounded parallel payload chunk workers, 1..64
                           (default 1 = sequential). Authenticated chunks are
                           still released strictly in stream order with the same
                           failure boundary as the sequential path. Native v1
                           inputs use the parallel path only when seekable
                           (files); pipes/stdin use the sequential reader.
  -o, --output FILE        Output file or '-' (default); never overwrites

Input format is auto-detected from the first bytes and never cross-parsed:
bloom-seal v1 binary, bloom-seal v1 ASCII armor, or bloom-seal native v1
(native magic cannot be parsed as the default format and vice versa). Native
decryption needs a native identity and is always transactional; --stream and
passphrases apply only to the default bloom-seal format.
Exit codes: 0 ok, 1 I/O or runtime failure, 2 usage, 3 authentication or
decryption failure, 4 policy refusal (for example --require-pq).
)HELP";
    if (topic == "verify") return R"HELP(Usage:
  bloom-seal verify -i IDENTITY [-i ...] [INPUT]
  bloom-seal verify -p [INPUT]

Decrypts and authenticates the complete input without writing plaintext, then
prints a confirmation on stderr. This proves possession of a matching identity
and integrity of the ciphertext; it is not a sender signature.

Options: -i/--identity, -p/--passphrase, --passphrase-file, --allow-plugins,
--require-pq, --profile NAME, --scrypt-max-log-n N, --format bloom|native,
--threads N (1..64; opt-in bounded parallel payload authentication, default 1)
(input format is auto-detected from the first bytes; --format native only
accepts bloom-seal native v1 input).
Exit codes: 0 ok, 1 I/O or runtime failure, 2 usage, 3 authentication failure,
4 policy refusal.
)HELP";
    if (topic == "inspect") return R"HELP(Usage: bloom-seal inspect [--json] [INPUT]

Prints unverified recipient metadata from a bloom-seal v1 or bloom-seal native
v1 header (auto-detected from the first bytes). Inspection is syntactic only: it
does not authenticate the header and makes no security judgment beyond
counting recognized recipient types.

Options:
      --json       Print a single JSON object
      --format F   bloom or native (optional; the input format is auto-detected,
                   and --format native never parses bloom-format input)

Inspection is syntactic only: it never authenticates the header and never
applies decryption policy. Use verify or decrypt for authenticated checks.
)HELP";
    if (topic == "rekey" || topic == "migrate") return R"HELP(Usage: bloom-seal rekey -i OLD -r NEW [-a] [-o OUT] [INPUT]
       bloom-seal rekey -p -R NEW [-a] [-o OUT] [INPUT]
       bloom-seal rekey -i OLD --to-passphrase [-a] [-o OUT] [INPUT]
       bloom-seal rekey -i OLD -R NEW --inventory INPUT...
       bloom-seal rekey -i OLD -R NEW --dry-run INPUT...
       bloom-seal migrate ...                      (alias of rekey)

Decrypts and fully authenticates INPUT with the old identity or source
passphrase, then re-encrypts the plaintext to FRESH file keys, salts, ephemeral
shares and payload nonces for the new recipients or a new passphrase. The
source ciphertext is never modified, deleted or revoked: old copies stay
decryptable with the old credential and must be handled separately. The
produced ciphertext is staged privately; passphrase and private-key targets are
decrypted and compared with the plaintext before publication (public-recipient
targets are checked structurally because no target private key is available).

Source options (exactly one):
  -i, --identity FILE      Old identity file (repeatable): native, SSH, plugin
                           with --allow-plugins, or encrypted identity file
  -p, --passphrase         Prompt for the source passphrase on the terminal
      --passphrase-file F  Read the source passphrase from the first line of F
Target options (exactly one):
  -r, --recipient R        New recipient (repeatable)
  -R, --recipients-file F  New recipients from a file (repeatable)
      --to-passphrase      Encrypt the new ciphertext to a passphrase prompted
                           twice on the terminal (never mixed with -r/-R)
      --to-passphrase-file F  Read the new passphrase from the first line of F
      --format bloom       Re-encrypt to the default wire-compatible bloom-seal
                           v1 format (same as omitting --format)
      --format native      Re-encrypt to the bloom-seal native v1 format (native
                           recipients only; no passphrase, no armor). Default
                           target remains bloom-seal v1. The source format is
                           auto-detected from the first bytes, so
                           bloom->native, native->bloom and native->native are
                           explicit fresh re-encryptions; old copies are never
                           revoked.
Other options:
  -a, --armor              Write ASCII-armored output (never for --inventory/--dry-run)
  -o, --output FILE        Output file or '-' (default); never overwrites, never
                           the input file; not allowed with --inventory/--dry-run
      --allow-legacy       Permit classical new recipients (cannot mix with PQ)
      --allow-plugins      Permit plugin recipients/identities
      --require-pq         Require new recipients to be hybrid PQ
      --profile NAME       Policy profile for the new ciphertext
                           (legacy-decrypt-only refuses re-encryption)
      --scrypt-max-log-n N Scrypt work factor limit for the new ciphertext
      --threads N          Opt-in bounded parallel payload chunk workers for
                           source decryption and target encryption, 1..64
                           (default 1 = sequential)
      --dry-run            Fully authenticate INPUT and validate the target
                           (including fresh encryption for recipient targets),
                           then report what would happen without writing output;
                           a target passphrase is not prompted for or derived
      --inventory          Fully authenticate one or more INPUT files and report
                           the authenticated source classification and target
                           plan without writing output or running target plugins
      --json               With --inventory/--dry-run: print a JSON array

The source is authenticated under compatibility rules (full header MAC and
payload verification; plugins still need --allow-plugins); source deprecation
warnings and inventory classification are emitted only after full verification.
The new recipients/target are evaluated under --profile and the policy flags.
Multiple INPUT files are accepted only with --inventory or --dry-run; '-'
(stdin) is accepted only for a single INPUT. Plaintext is staged in a private
temporary file and never written to the output; nothing is published if
decryption, re-encryption, verification or publication fails.

Exit codes: 0 ok, 1 I/O or runtime failure, 2 usage, 3 authentication or
decryption failure, 4 policy refusal.
)HELP";
    if (topic == "range") return R"HELP(Usage:
  bloom-seal range -i IDENTITY [--offset N] [--length N] [-o OUT] [INPUT]
  bloom-seal range -p [--offset N] [--length N] [INPUT]
  bloom-seal range -i IDENTITY --verify-all [INPUT]
  bloom-seal range -i IDENTITY [--offset N] [--length N] [--verify-all] --json [INPUT]

Authenticated random-access read of a bloom-seal v1 payload (STREAM 64 KiB chunks).
Opening the reader authenticates the header MAC and the FINAL payload chunk and
uses that authenticated final chunk to determine the total plaintext size;
selected chunks are authenticated only when read. Trailing data appended to
the ciphertext and truncation change the final chunk layout and fail.

Partial vs whole verification: a partial range read verifies only the header,
the final chunk and the chunks overlapping the requested range. Unread chunks
are NOT verified; a partial read is never equivalent to decrypt/verify or
--verify-all. The --json output reports "partial" and "whole_file_verified"
explicitly and stderr notes when a read was partial. Reading the full plaintext
range (offset 0 to size) or --verify-all authenticates every chunk.

Input may be binary or ASCII-armored (auto-detected; armored input is dearmored
to a private temporary file so chunks remain seekable). Input is read from a
seekable file or spooled from stdin into a private temporary file. Memory use
is bounded: at most one 64 KiB ciphertext chunk plus the requested output range
is buffered (copy_range streams chunk by chunk).

Options:
  -i, --identity FILE      Identity file (repeatable)
  -p, --passphrase         Prompt for the passphrase on the terminal
      --passphrase-file F  Read the passphrase from the first line of F
      --offset N           Plaintext start offset in bytes (default 0)
      --length N           Plaintext byte count (default: from offset to end)
      --verify-all         Authenticate every payload chunk; no plaintext output
      --json               Print one JSON object with payload status metadata
                           and range fields; cannot be combined with -o
  -o, --output FILE        Plaintext output file or '-' (default); never overwrites
      --allow-plugins      Permit plugin identities
      --require-pq         Require hybrid post-quantum header stanzas
      --profile NAME       compatibility (default), hybrid-only or legacy-decrypt-only
      --scrypt-max-log-n N Scrypt work factor limit
      --format bloom|native  Input format (optional; auto-detected from the
                           first bytes; default reads report format
                           bloom-seal-v1, native reads bloom-seal-native-v1, and
                           both always label partial reads)

Exit codes: 0 ok, 1 I/O/runtime failure (including out-of-range offsets),
2 usage, 3 authentication/decryption failure (tampered or truncated payload
chunk, bad header MAC, wrong identity/passphrase, malformed input/armor),
4 policy refusal.
)HELP";
    if (topic == "keyring") return R"HELP(Usage: bloom-seal keyring <SUBCOMMAND> [OPTIONS]

Manages a local keyring file. Encrypted keyring files, backups and exports are
ordinary passphrase-encrypted files (one scrypt stanza, ChaCha20-Poly1305
payload, the standard wire-compatible envelope) produced by this program;
no custom encrypted keyring format is defined. The plaintext inside is a
commented identity bundle: `# name: LABEL` comments, bloom-seal identity lines,
unencrypted SSH private key PEM blocks, and public recipient lines.

Subcommands:
  init       Create an empty keyring (refuses an existing file)
  list       List entries: name, type, recipient, fingerprint, protection
  import     Add identities/recipients from files or -r RECIPIENT
  remove     Remove one entry by --name
  export     Export identities (passphrase-encrypted file by default) or
             recipients (--format recipients)
  recipients Same as export --format recipients
  backup     Write the complete keyring as a passphrase/recovery-code encrypted
             file (round-trip verified before publication)
  restore    Create a new keyring from a backup file
  rotate     Add a freshly generated replacement identity for an existing
             native identity; the old entry is kept unless --retire-old
  rekey      Decrypt INPUT with the keyring identities and re-encrypt it to
             --to NAME entries and/or -r/-R recipients

Keyring access options (all commands):
  --keyring FILE           Keyring file (required, never '-')
  --provider password|keychain  Where the keyring passphrase lives
                           (default: password = prompted on the terminal)
      --passphrase-file F  Password-provider passphrase from the first line of
                           F (existing keyring password, or the new keyring
                           password for init/restore)
      --consent-keychain   Required explicit consent for any OS keychain access
      --keychain-account N Keychain item account (default: default)
      --keychain-path PATH macOS only: explicit keychain file to use instead
                           of the default user keychain (for isolation/tests)
  No command uses the network or telemetry. Hardware/tagged providers are only
  reached through plugins, which require --allow-plugins on the commands that
  run them (decrypt/verify/rekey).

Per-command options:
  list:    --json
  import:  FILE...  -r/--recipient R  --name NAME (single imported entry only)
  remove:  --name NAME
  export:  -o/--output FILE  --format encrypted|plain|recipients  --name NAME...
           [--armor] [--generate-recovery-code | --backup-passphrase-file F]
           policy flags for --format recipients: --profile NAME, --allow-legacy,
           --allow-plugins, --require-pq, --json
  recipients: --name NAME... --json -o/--output FILE and the same policy flags
  backup:  -o/--output FILE  [--armor]
           [--generate-recovery-code | --backup-passphrase-file F]
  restore: BACKUP  --backup-passphrase-file F (backup/recovery code) plus
           keyring access options for the new keyring
  rotate:  --name OLD  [--new-name NEW] [--kind hybrid|legacy] [--retire-old]
  rekey:   INPUT  -o/--output FILE  --to NAME...  [-r R] [-R FILE]
           [-a] [--profile NAME] [--allow-legacy] [--allow-plugins]
           [--require-pq] [--dry-run]

Fingerprints are stable public identifiers: the first 16 bytes (32 hex digits)
of SHA-256("bloom-seal-fingerprint-v1" || 0x00 || canonical recipient), or of
the canonical BLOOMSEAL-PLUGIN-... identity for plugin identities (which have
no derivable recipient). They are not a wire format or an authentication
mechanism.

Per-recipient policy: every entry is tagged hybrid-pq, classical (deprecated),
or plugin-unknown from its public recipient. Exporting recipients and rekeying
enforce --profile on those tags: classical recipients need --allow-legacy under
compatibility and are refused under hybrid-only; plugin recipients/identities
need --allow-plugins and are conservatively refused by hybrid-only.

Passwords are never accepted in argv. --generate-recovery-code prints a
128-bit recovery code once on the terminal and asks for it to be retyped;
backups/exports encrypted with it are restored with --backup-passphrase-file.

Exit codes: 0 ok, 1 runtime/I/O failure (missing keychain item, existing
output, corrupt content after decryption), 2 usage error, 3 authentication
failure (wrong keyring/backup/recovery passphrase, tampered keyring or backup),
4 policy refusal (including missing --consent-keychain).
)HELP";
    if (topic == "completions") return R"HELP(Usage: bloom-seal completions bash|zsh|fish

Prints a completion script for the chosen shell to stdout.

  bash:  eval "$(bloom-seal completions bash)"
         or install as /etc/bash_completion.d/bloom-seal
  zsh:   bloom-seal completions zsh > "${fpath[1]}/_bloom-seal"
  fish:  bloom-seal completions fish > ~/.config/fish/completions/bloom-seal.fish

No network access is used; scripts are generated locally from the built-in
command and option tables.
)HELP";
    if (topic == "sign-keygen") return R"HELP(Usage: bloom-seal sign-keygen [--algorithm ed25519|ml-dsa-65|ml-dsa-87] [-o IDENTITY]

Generates a signing key pair for detached signatures (bloom-seal/signature/v1).
Signing keys are separate from bloom-seal/native encryption keys and use
different Bech32m text encodings (bloomseal-sig-... public keys,
BLOOMSEAL-SIG-...-SK1... identities). Signing keys are experimental.

Options:
  --algorithm ALG   ed25519 (default, RFC 8032), ml-dsa-65 or ml-dsa-87
                    (FIPS 204 pure ML-DSA, empty context; requires an OpenSSL
                    provider that supports ML-DSA and fails cleanly otherwise)
  -o, --output FILE Write the signing identity here (mode 0600) instead of
                    stdout. Existing paths are never overwritten.

The file contains the public key, algorithm, fingerprint (key id) and the secret
signing identity. The public key, algorithm and fingerprint are echoed to stderr.
)HELP";
    if (topic == "sign") return R"HELP(Usage: bloom-seal sign -i SIGNING_KEY [-o SIGFILE] [INPUT]

Creates a detached binary signature (bloom-seal/signature/v1) over the exact bytes
of INPUT (or stdin). The payload is streamed through SHA-256; memory use is
bounded. Signing a ciphertext signs the ciphertext file bytes; it is separate from
encryption and never changes the bloom-seal/native wire format. Signatures are
experimental.

Options:
  -i, --identity FILE  Signing identity file from sign-keygen (required; exactly
                       one identity; comments and blank lines are ignored)
  -o, --output FILE    Signature file (default stdout); existing files are never
                       overwritten

The signed message is domain-separated:
  "bloom-seal/sig/v1/<alg>" || 0x00 || u16be(alg_id) || key_id(16) ||
  u64be(payload_len) || SHA-256(payload)
INPUT must be a regular file (or stdin); directories and other non-regular files
are rejected with exit 1 and nothing is published.
Exit codes: 0 ok, 1 I/O/runtime failure (including unavailable ML-DSA provider),
2 usage.
)HELP";
    if (topic == "verify-signature") return R"HELP(Usage:
  bloom-seal verify-signature --signature SIGFILE --trusted-signer FILE
                              [--trusted-signer FILE ...] [--json] [INPUT]

Verifies a detached signature over INPUT (or stdin) against EXPLICIT trusted
signing public keys. There is no default trust: at least one --trusted-signer file
is required and the signer's key id must match a trusted key. Output names the
trusted signer key id, algorithm, payload size and payload SHA-256 (or JSON with
--json). Signatures are experimental.

This verifies that the holder of a trusted signing key signed the EXACT payload
bytes. It does not decrypt or validate the payload, and ciphertext authentication
(decrypt/verify) is NOT sender identity.

Options:
  --signature FILE       Detached signature file (regular file, not '-')
  --trusted-signer FILE  Trust store file with one signing public key
                         (bloomseal-sig-...1...) per line; blank lines and lines
                         starting with '#' are ignored (repeatable). Plain text
                         without a UTF-8 BOM; inline comments are not accepted.
                         Invalid Ed25519 keys (non-canonical, off-curve or
                         small-order) and wrong-length ML-DSA keys are rejected.
  --json                 Print a JSON verification report to stdout

Signature files are canonical and fixed-size per algorithm (Ed25519 148 bytes,
ML-DSA-65 3393, ML-DSA-87 4711); trailing data, truncation, unknown algorithms,
malformed encodings and untrusted signers are rejected. The payload and
signature inputs must be regular files (or stdin); directories and other
non-regular files are rejected with exit 1.
Exit codes: 0 verified, 1 I/O or trust-file/provider error, 2 usage, 3 signature
verification failure (untrusted signer, bad signature, payload mismatch,
malformed signature file).
)HELP";
    if (topic == "archive") return R"HELP(Usage:
  bloom-seal archive create [-r R ...] [-R FILE] [-i IDENTITY] [-p | --passphrase-file F]
                            [-a] [--format bloom|native] [--profile NAME] [-o ARCHIVE] DIR
  bloom-seal archive list [-i IDENTITY ...] [-p | --passphrase-file F] [--json] [ARCHIVE]
  bloom-seal archive extract [-i IDENTITY ...] [-p | --passphrase-file F] -o DEST
                             [--entry PATH ...] [--json] [ARCHIVE]
  bloom-seal archive range [-i IDENTITY ...] [-p | --passphrase-file F] --entry PATH
                           [--offset N] [--length N] [--verify-all] [--json] [-o OUT] [ARCHIVE]

Encrypted archive container (bloom-seal/archive/v1). The archive is a canonical
plaintext container (header + manifest + concatenated entry bytes) encrypted as
one ordinary bloom-seal file: wire-compatible bloom-seal v1 by default
(--format bloom), or the native v1 format with --format native. File names,
directories, modes, sizes and SHA-256 hashes are encrypted inside the
ciphertext; no new cipher or envelope is added and no compression is used.
Archive containers are experimental.

  create   Archive the directory DIR (regular files and directories only;
           symlinks, hard-linked files, devices, FIFOs and sockets are
           rejected). Recipients, passphrase options, --armor, --format and
           --threads (1..64, opt-in bounded parallel outer-file payload
           chunk workers; create/list/extract only; default 1 = sequential)
           work like encrypt/decrypt.
  list     Fully decrypt and authenticate the archive stream, validate the
           manifest and print its claims (type, mode, size, SHA-256, path) or
           JSON with --json. list does NOT read or hash entry contents: the
           SHA-256 values shown are authenticated manifest claims that extract
           and full-entry range verify against the actual bytes (JSON reports
           "entry_hashes_verified":false).
  extract  Fully decrypt and authenticate, then transactionally extract into the
           existing directory DEST. --entry PATH (repeatable) selects an exact
           file or a directory subtree; without --entry all entries are
           extracted and every file hash is verified. Existing destination
           paths are never overwritten and symlinks are never followed; staged
           output is verified before publication and rolled back on failure.
           Mode bits are restored with group/other write cleared (max 0755),
           independent of the process umask; setuid/setgid/sticky are never
           stored or applied. Implicit parent directories (not listed in the
           manifest, or explicit directories not selected) are created 0755.
  range    Authenticated random access to an entry through the existing
           bloom/native random-access reader: --offset/--length are relative to
           the entry (--length defaults to the entry end). Status reports
           partial reads honestly: whole_file_verified is true only when every
           outer chunk was authenticated; entry_sha256_verified is true only
           when the full entry was read and matched the manifest. --verify-all
           authenticates every outer chunk and writes no data; it does NOT
           parse the archive header or manifest (JSON reports
           scope "ciphertext-only", archive_header_parsed false and
           manifest_authenticated false). --json prints status only (no payload).

Archive paths are validated: relative UTF-8 only, no '..', '.', empty
components, absolute/UNC/drive paths, backslashes, colons, control characters,
trailing dots/spaces, Windows reserved device names (including COM/LPT
superscript digits), duplicates, ASCII case collisions or file/directory
conflicts. File-name, explicit-directory and implicit-parent-directory
case/normalization collisions on case-insensitive filesystems are rejected at
extraction (exact-name/inode verification of every directory component); they
are not all rejected by manifest validation (ASCII folding only). Limits: 65536
entries, 16 MiB manifest, 4096-byte paths, depth 64, 64 GiB per entry, 256 GiB
total. The caller-supplied source DIR and destination DEST may be symlinks
(followed, like other commands); entries inside them are never followed.

Exit codes: 0 ok, 1 runtime/I/O/source/destination/no-clobber error, 2 usage,
3 authentication, decryption or archive verification failure (malformed
manifest, unsafe path, limit exceeded, entry hash mismatch, unknown --entry),
4 policy refusal.
)HELP";
    return nullptr;
}

// Runs a decryption-stage operation and maps ordinary library errors to the
// decryption/authentication exit category while preserving policy errors.
template <class F>
void decrypt_call(F&& fn, const std::ostream* output = nullptr) {
    try {
        fn();
    } catch (const AuthenticationError&) {
        throw;
    } catch (const PolicyError&) {
        throw;
    } catch (const Error& e) {
        // A failed output stream (disk full, file-size limit) is an I/O error,
        // not an authentication or input-format failure.
        if (output != nullptr && !output->good()) throw;
        throw DecryptError(e.what());
    }
}

const char* kBashCompletion = R"BASH(# bash completion for bloom-seal 0.1
# Install: eval "$(bloom-seal completions bash)"
# or:      bloom-seal completions bash > /etc/bash_completion.d/bloom-seal
_bloom_seal() {
    local cur prev cmd idx
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev=""
    if [ "$COMP_CWORD" -gt 0 ]; then prev="${COMP_WORDS[COMP_CWORD-1]}"; fi
    cmd=""
    idx=1
    while [ "$idx" -lt "$COMP_CWORD" ]; do
        case "${COMP_WORDS[$idx]}" in
            keygen|recipient|encrypt|decrypt|verify|inspect|rekey|migrate|range|keyring|sign-keygen|sign|verify-signature|archive|completions|help|version)
                cmd="${COMP_WORDS[$idx]}"; break ;;
            -e|--encrypt) cmd="encrypt"; break ;;
            -d|--decrypt) cmd="decrypt"; break ;;
        esac
        idx=$((idx + 1))
    done
    if [ -z "$cmd" ]; then
        if [ "$COMP_CWORD" -eq 1 ]; then
            COMPREPLY=( $(compgen -W "keygen recipient encrypt decrypt verify inspect rekey migrate range keyring sign-keygen sign verify-signature archive completions help version --help --version" -- "$cur") )
        else
            COMPREPLY=( $(compgen -W "keygen recipient encrypt decrypt verify inspect rekey migrate range keyring sign-keygen sign verify-signature archive completions help version" -- "$cur") )
        fi
        return 0
    fi
    case "$cmd" in
        help)
            COMPREPLY=( $(compgen -W "keygen recipient encrypt decrypt verify inspect rekey migrate range keyring sign-keygen sign verify-signature archive completions help" -- "$cur") ); return 0 ;;
        keyring)
            COMPREPLY=( $(compgen -W "init list import remove export recipients backup restore rotate rekey --keyring --provider --consent-keychain --keychain-account --keychain-path --passphrase-file --backup-passphrase-file --generate-recovery-code --format --name --new-name --kind --retire-old --to --output --armor --json --profile --allow-legacy --allow-plugins --require-pq --dry-run -h --help" -- "$cur") ); return 0 ;;
        completions)
            COMPREPLY=( $(compgen -W "bash zsh fish" -- "$cur") ); return 0 ;;
        keygen)
            COMPREPLY=( $(compgen -W "-o --output --legacy --format --native-suite -h --help" -- "$cur") ) ;;
        recipient)
            COMPREPLY=( $(compgen -W "-i --identity -h --help" -- "$cur") ) ;;
        encrypt)
            COMPREPLY=( $(compgen -W "-r --recipient -R --recipients-file -i --identity -o --output -a --armor -p --passphrase --passphrase-file --generate-passphrase --allow-legacy --allow-plugins --require-pq --profile --scrypt-max-log-n --format --threads -h --help" -- "$cur") ) ;;
        decrypt)
            COMPREPLY=( $(compgen -W "-i --identity -o --output -p --passphrase --passphrase-file --allow-plugins --require-pq --profile --scrypt-max-log-n --format --stream --threads -h --help" -- "$cur") ) ;;
        verify)
            COMPREPLY=( $(compgen -W "-i --identity -p --passphrase --passphrase-file --allow-plugins --require-pq --profile --scrypt-max-log-n --format --threads -h --help" -- "$cur") ) ;;
        inspect)
            COMPREPLY=( $(compgen -W "--json --format -h --help" -- "$cur") ) ;;
        rekey|migrate)
            COMPREPLY=( $(compgen -W "-i --identity -r --recipient -R --recipients-file -p --passphrase --passphrase-file --to-passphrase --to-passphrase-file --dry-run --inventory --json -a --armor --allow-legacy --allow-plugins --require-pq --profile --scrypt-max-log-n --format --threads -o --output -h --help" -- "$cur") ) ;;
        range)
            COMPREPLY=( $(compgen -W "-i --identity -p --passphrase --passphrase-file --offset --length --verify-all --json -o --output --allow-plugins --require-pq --profile --scrypt-max-log-n --format -h --help" -- "$cur") ) ;;
        sign-keygen)
            COMPREPLY=( $(compgen -W "--algorithm -o --output -h --help" -- "$cur") ) ;;
        sign)
            COMPREPLY=( $(compgen -W "-i --identity -o --output -h --help" -- "$cur") ) ;;
        verify-signature)
            COMPREPLY=( $(compgen -W "--signature --trusted-signer --json -h --help" -- "$cur") ) ;;
        archive)
            COMPREPLY=( $(compgen -W "create list extract range -r --recipient -R --recipients-file -i --identity -o --output -a --armor -p --passphrase --passphrase-file --format --profile --scrypt-max-log-n --allow-legacy --allow-plugins --require-pq --json --entry --offset --length --verify-all --threads -h --help" -- "$cur") ) ;;
        *)
            return 0 ;;
    esac
    case "$prev" in
        -i|--identity|-o|--output|--passphrase-file|--to-passphrase-file|--backup-passphrase-file|-R|--recipients-file|-r|--recipient|--format|--profile|--scrypt-max-log-n|--keyring|--provider|--keychain-account|--keychain-path|--name|--new-name|--kind|--to|--offset|--length|--threads|--algorithm|--signature|--trusted-signer|--entry) return 0 ;;
    esac
    return 0
}
complete -o default -F _bloom_seal bloom-seal
)BASH";

const char* kZshCompletion = R"ZSH(#compdef bloom-seal
# zsh completion for bloom-seal 0.1
# Install: bloom-seal completions zsh > "${fpath[1]}/_bloom-seal"
_bloom_seal() {
  local curcontext="$curcontext" state line
  local -a commands
  commands=(
    'keygen:Generate a new identity'
    'recipient:Print the recipient for an identity'
    'encrypt:Encrypt input to recipients or a passphrase'
    'decrypt:Decrypt and verify ciphertext'
    'verify:Check ciphertext authenticity'
    'inspect:Show unverified recipient metadata'
    'rekey:Decrypt and re-encrypt to new recipients'
    'migrate:Alias for rekey'
    'range:Authenticated random-access read of payload chunks'
    'keyring:Manage the local keyring'
    'sign-keygen:Generate a detached-signature key (experimental)'
    'sign:Create a detached signature over a file (experimental)'
    'verify-signature:Verify a detached signature against explicit trusted signers'
    'archive:Encrypted archive container (experimental)'
    'completions:Print shell completions'
    'help:Show help'
    'version:Print the version'
  )
  _arguments -C \
    '-h[Show help]' \
    '--help[Show help]' \
    '--version[Print the version]' \
    '1:command:->command' \
    '*::arg:->args'
  case "$state" in
    command)
      _describe -t commands 'bloom-seal command' commands
      ;;
    args)
      case "${words[1]}" in
        keygen)
          _arguments '-o[Output identity file]:output:_files' '--output[Output identity file]:output:_files' '--legacy[Generate a legacy X25519 identity]' '--format[Identity format]:format:(bloom native)' '--native-suite[Native suite]:suite:(xwing mlkem768-p256)' '-h[Show help]' '--help[Show help]'
          ;;
        recipient)
          _arguments '-i[Identity file]:identity file:_files' '*--identity[Identity file]:identity file:_files' '-h[Show help]' '--help[Show help]'
          ;;
        encrypt)
          _arguments '-r[Recipient string]:recipient:' '*--recipient[Recipient string]:recipient:' '-R[Recipients file]:recipients file:_files' '*--recipients-file[Recipients file]:recipients file:_files' '-i[Identity file]:identity file:_files' '*--identity[Identity file]:identity file:_files' '-o[Output file]:output:_files' '--output[Output file]:output:_files' '-a[Write ASCII armor]' '--armor[Write ASCII armor]' '-p[Use a passphrase prompted on the terminal]' '--passphrase[Use a passphrase prompted on the terminal]' '--passphrase-file[Read passphrase from a file]:passphrase file:_files' '--generate-passphrase[Generate and confirm a random passphrase]' '--allow-legacy[Permit classical recipients on encryption]' '--allow-plugins[Permit plugin subprocesses]' '--require-pq[Require hybrid post-quantum recipient stanzas]' '--profile[Security policy profile]:profile:(compatibility hybrid-only legacy-decrypt-only)' '--scrypt-max-log-n[Scrypt work factor limit]:log n:' '--format[Output format]:format:(bloom native)' '--threads[Opt-in bounded parallel payload chunk workers]:threads:' '-h[Show help]' '--help[Show help]' '*:input:_files'
          ;;
        decrypt)
          _arguments '-i[Identity file]:identity file:_files' '*--identity[Identity file]:identity file:_files' '-o[Output file]:output:_files' '--output[Output file]:output:_files' '-p[Use a passphrase prompted on the terminal]' '--passphrase[Use a passphrase prompted on the terminal]' '--passphrase-file[Read passphrase from a file]:passphrase file:_files' '--allow-plugins[Permit plugin subprocesses]' '--require-pq[Require hybrid post-quantum recipient stanzas]' '--profile[Security policy profile]:profile:(compatibility hybrid-only legacy-decrypt-only)' '--scrypt-max-log-n[Scrypt work factor limit]:log n:' '--format[Input format]:format:(bloom native)' '--stream[Emit authenticated prefix plaintext before full verification]' '--threads[Opt-in bounded parallel payload chunk workers]:threads:' '-h[Show help]' '--help[Show help]' '*:input:_files'
          ;;
        verify)
          _arguments '-i[Identity file]:identity file:_files' '*--identity[Identity file]:identity file:_files' '-p[Use a passphrase prompted on the terminal]' '--passphrase[Use a passphrase prompted on the terminal]' '--passphrase-file[Read passphrase from a file]:passphrase file:_files' '--allow-plugins[Permit plugin subprocesses]' '--require-pq[Require hybrid post-quantum recipient stanzas]' '--profile[Security policy profile]:profile:(compatibility hybrid-only legacy-decrypt-only)' '--scrypt-max-log-n[Scrypt work factor limit]:log n:' '--format[Input format]:format:(bloom native)' '--threads[Opt-in bounded parallel payload chunk workers]:threads:' '-h[Show help]' '--help[Show help]' '*:input:_files'
          ;;
        inspect)
          _arguments '--json[Print JSON output]' '--format[Input format]:format:(bloom native)' '-h[Show help]' '--help[Show help]' '*:input:_files'
          ;;
        rekey|migrate)
          _arguments '-i[Old identity file]:identity file:_files' '*--identity[Old identity file]:identity file:_files' '-p[Prompt for the source passphrase]' '--passphrase[Prompt for the source passphrase]' '--passphrase-file[Read the source passphrase from a file]:passphrase file:_files' '-r[New recipient string]:recipient:' '*--recipient[New recipient string]:recipient:' '-R[New recipients file]:recipients file:_files' '*--recipients-file[New recipients file]:recipients file:_files' '--to-passphrase[Encrypt to a new prompted passphrase]' '--to-passphrase-file[Read the new passphrase from a file]:passphrase file:_files' '--dry-run[Authenticate and validate without writing output]' '--inventory[Authenticate and report inputs without writing output]' '--json[Print JSON output with --inventory or --dry-run]' '-a[Write ASCII armor]' '--armor[Write ASCII armor]' '--allow-legacy[Permit classical recipients on encryption]' '--allow-plugins[Permit plugin subprocesses]' '--require-pq[Require hybrid post-quantum recipient stanzas]' '--profile[Security policy profile]:profile:(compatibility hybrid-only legacy-decrypt-only)' '--scrypt-max-log-n[Scrypt work factor limit]:log n:' '--format[Output format]:format:(bloom native)' '-o[Output file]:output:_files' '--output[Output file]:output:_files' '--threads[Opt-in bounded parallel payload chunk workers]:threads:' '-h[Show help]' '--help[Show help]' '*:input:_files'
          ;;
        range)
          _arguments '-i[Identity file]:identity file:_files' '*--identity[Identity file]:identity file:_files' '-p[Use a passphrase prompted on the terminal]' '--passphrase[Use a passphrase prompted on the terminal]' '--passphrase-file[Read passphrase from a file]:passphrase file:_files' '--offset[Plaintext start offset]:offset:' '--length[Plaintext byte count]:length:' '--verify-all[Authenticate every payload chunk]' '--json[Print JSON status metadata]' '-o[Output file]:output:_files' '--output[Output file]:output:_files' '--allow-plugins[Permit plugin subprocesses]' '--require-pq[Require hybrid post-quantum recipient stanzas]' '--profile[Security policy profile]:profile:(compatibility hybrid-only legacy-decrypt-only)' '--scrypt-max-log-n[Scrypt work factor limit]:log n:' '--format[Input format]:format:(bloom native)' '-h[Show help]' '--help[Show help]' '*:input:_files'
          ;;
        keyring)
          _arguments '1:subcommand:(init list import remove export recipients backup restore rotate rekey)' '--keyring[Keyring file]:keyring file:_files' '--provider[Passphrase provider]:provider:(password keychain)' '--consent-keychain[Consent to OS keychain access]' '--keychain-account[Keychain account]:account:' '--keychain-path[Explicit keychain file]:keychain file:_files' '--passphrase-file[Keyring passphrase file]:passphrase file:_files' '--backup-passphrase-file[Backup passphrase file]:passphrase file:_files' '--generate-recovery-code[Generate and confirm a recovery code]' '--format[Export format]:format:(encrypted plain recipients)' '--name[Entry name]:name:' '--new-name[New entry name]:name:' '--kind[Rotation kind]:kind:(hybrid legacy)' '--retire-old[Remove the old identity after rotation]' '--to[Target keyring entry]:name:' '--dry-run[Authenticate and validate without writing output]' '-o[Output file]:output:_files' '--output[Output file]:output:_files' '-a[Write ASCII armor]' '--armor[Write ASCII armor]' '--json[Print JSON output]' '--profile[Security policy profile]:profile:(compatibility hybrid-only legacy-decrypt-only)' '--allow-legacy[Permit classical recipients]' '--allow-plugins[Permit plugin subprocesses]' '--require-pq[Require hybrid post-quantum recipients]' '-r[Recipient string]:recipient:' '--recipient[Recipient string]:recipient:' '-R[Recipients file]:recipients file:_files' '--recipients-file[Recipients file]:recipients file:_files' '-h[Show help]' '--help[Show help]' '*:file:_files'
          ;;
        sign-keygen)
          _arguments '--algorithm[Signature algorithm]:algorithm:(ed25519 ml-dsa-65 ml-dsa-87)' '-o[Output identity file]:output:_files' '--output[Output identity file]:output:_files' '-h[Show help]' '--help[Show help]'
          ;;
        sign)
          _arguments '-i[Signing identity file]:identity file:_files' '--identity[Signing identity file]:identity file:_files' '-o[Output signature file]:output:_files' '--output[Output signature file]:output:_files' '-h[Show help]' '--help[Show help]' '*:input:_files'
          ;;
        verify-signature)
          _arguments '--signature[Detached signature file]:signature file:_files' '*--trusted-signer[Trusted signer public key file]:trust file:_files' '--json[Print JSON verification report]' '-h[Show help]' '--help[Show help]' '*:input:_files'
          ;;
        archive)
          _arguments '1:subcommand:(create list extract range)' '-r[Recipient string]:recipient:' '*--recipient[Recipient string]:recipient:' '-R[Recipients file]:recipients file:_files' '*--recipients-file[Recipients file]:recipients file:_files' '-i[Identity file]:identity file:_files' '*--identity[Identity file]:identity file:_files' '-o[Output file or extract destination]:output:_files' '--output[Output file or extract destination]:output:_files' '-a[Write ASCII armor]' '--armor[Write ASCII armor]' '-p[Use a passphrase prompted on the terminal]' '--passphrase[Use a passphrase prompted on the terminal]' '--passphrase-file[Read passphrase from a file]:passphrase file:_files' '--format[Format]:format:(bloom native)' '--profile[Security policy profile]:profile:(compatibility hybrid-only legacy-decrypt-only)' '--scrypt-max-log-n[Scrypt work factor limit]:log n:' '--allow-legacy[Permit classical recipients]' '--allow-plugins[Permit plugin subprocesses]' '--require-pq[Require hybrid post-quantum recipients]' '--json[Print JSON status]' '*--entry[Archive entry path]:entry:' '--offset[Entry start offset]:offset:' '--length[Byte count]:length:' '--verify-all[Authenticate every payload chunk]' '--threads[Opt-in bounded parallel payload chunk workers]:threads:' '-h[Show help]' '--help[Show help]' '*:input:_files'
          ;;
        help)
          _describe -t commands 'bloom-seal command' commands
          ;;
        completions)
          _values 'shell' bash zsh fish
          ;;
      esac
      ;;
  esac
}
if [ "$funcstack[1]" = "_bloom_seal" ]; then
  _bloom_seal "$@"
fi
)ZSH";

const char* kFishCompletion = R"FISH(# fish completion for bloom-seal 0.1
# Install: bloom-seal completions fish > ~/.config/fish/completions/bloom-seal.fish
function __bloom_seal_needs_command
    set -l tokens (commandline -opc)
    set -e tokens[1]
    for t in $tokens
        switch $t
            case '-*'
            case '*'
                return 1
        end
    end
    return 0
end
function __bloom_seal_using_command
    set -l tokens (commandline -opc)
    set -e tokens[1]
    for t in $tokens
        switch $t
            case '-*'
            case $argv[1]
                return 0
            case '*'
                return 1
        end
    end
    return 1
end

complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a keygen -d 'Generate a new identity'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a recipient -d 'Print the recipient for an identity'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a encrypt -d 'Encrypt input to recipients or a passphrase'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a decrypt -d 'Decrypt and verify ciphertext'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a verify -d 'Check ciphertext authenticity'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a inspect -d 'Show unverified recipient metadata'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a rekey -d 'Decrypt and re-encrypt to new recipients'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a migrate -d 'Alias for rekey'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a range -d 'Authenticated random-access read of payload chunks'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a keyring -d 'Manage the local keyring'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a sign-keygen -d 'Generate a detached-signature key'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a sign -d 'Create a detached signature'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a verify-signature -d 'Verify a detached signature against trusted signers'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a archive -d 'Encrypted archive container'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a completions -d 'Print shell completions'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a help -d 'Show help'
complete -c bloom-seal -n '__bloom_seal_needs_command' -f -a version -d 'Print the version'
complete -c bloom-seal -n '__bloom_seal_needs_command' -s h -l help -d 'Show help'
complete -c bloom-seal -n '__bloom_seal_needs_command' -l version -d 'Print the version'

complete -c bloom-seal -n '__bloom_seal_using_command keygen' -s o -l output -r -F -d 'Output identity file'
complete -c bloom-seal -n '__bloom_seal_using_command keygen' -l legacy -d 'Generate a legacy X25519 identity'
complete -c bloom-seal -n '__bloom_seal_using_command keygen' -l format -r -a 'bloom native' -d 'Identity format'
complete -c bloom-seal -n '__bloom_seal_using_command keygen' -l native-suite -r -a 'xwing mlkem768-p256' -d 'Native suite'
complete -c bloom-seal -n '__bloom_seal_using_command recipient' -s i -l identity -r -F -d 'Identity file'

complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -s r -l recipient -r -d 'Recipient string'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -s R -l recipients-file -r -F -d 'Recipients file'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -s i -l identity -r -F -d 'Identity file'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -s o -l output -r -F -d 'Output file or -'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -s a -l armor -d 'Write ASCII armor'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -s p -l passphrase -d 'Prompt for a passphrase on the terminal'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -l passphrase-file -r -F -d 'Read passphrase from a file'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -l generate-passphrase -d 'Generate and confirm a random passphrase'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -l allow-legacy -d 'Permit classical recipients'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -l allow-plugins -d 'Permit plugin subprocesses'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -l require-pq -d 'Require hybrid post-quantum recipients'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -l profile -r -a 'compatibility hybrid-only legacy-decrypt-only' -d 'Security policy profile'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -l scrypt-max-log-n -r -d 'Scrypt work factor limit'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -l format -r -a 'bloom native' -d 'Output format'
complete -c bloom-seal -n '__bloom_seal_using_command encrypt' -l threads -r -d 'Opt-in bounded parallel payload chunk workers (1-64)'

complete -c bloom-seal -n '__bloom_seal_using_command decrypt' -s i -l identity -r -F -d 'Identity file'
complete -c bloom-seal -n '__bloom_seal_using_command decrypt' -s o -l output -r -F -d 'Output file or -'
complete -c bloom-seal -n '__bloom_seal_using_command decrypt' -s p -l passphrase -d 'Prompt for a passphrase on the terminal'
complete -c bloom-seal -n '__bloom_seal_using_command decrypt' -l passphrase-file -r -F -d 'Read passphrase from a file'
complete -c bloom-seal -n '__bloom_seal_using_command decrypt' -l allow-plugins -d 'Permit plugin subprocesses'
complete -c bloom-seal -n '__bloom_seal_using_command decrypt' -l require-pq -d 'Require hybrid post-quantum recipients'
complete -c bloom-seal -n '__bloom_seal_using_command decrypt' -l profile -r -a 'compatibility hybrid-only legacy-decrypt-only' -d 'Security policy profile'
complete -c bloom-seal -n '__bloom_seal_using_command decrypt' -l scrypt-max-log-n -r -d 'Scrypt work factor limit'
complete -c bloom-seal -n '__bloom_seal_using_command decrypt' -l format -r -a 'bloom native' -d 'Input format'
complete -c bloom-seal -n '__bloom_seal_using_command decrypt' -l threads -r -d 'Opt-in bounded parallel payload chunk workers (1-64)'
complete -c bloom-seal -n '__bloom_seal_using_command decrypt' -l stream -d 'Emit authenticated prefix plaintext before full verification'

complete -c bloom-seal -n '__bloom_seal_using_command verify' -s i -l identity -r -F -d 'Identity file'
complete -c bloom-seal -n '__bloom_seal_using_command verify' -s p -l passphrase -d 'Prompt for a passphrase on the terminal'
complete -c bloom-seal -n '__bloom_seal_using_command verify' -l passphrase-file -r -F -d 'Read passphrase from a file'
complete -c bloom-seal -n '__bloom_seal_using_command verify' -l allow-plugins -d 'Permit plugin subprocesses'
complete -c bloom-seal -n '__bloom_seal_using_command verify' -l require-pq -d 'Require hybrid post-quantum recipients'
complete -c bloom-seal -n '__bloom_seal_using_command verify' -l profile -r -a 'compatibility hybrid-only legacy-decrypt-only' -d 'Security policy profile'
complete -c bloom-seal -n '__bloom_seal_using_command verify' -l scrypt-max-log-n -r -d 'Scrypt work factor limit'
complete -c bloom-seal -n '__bloom_seal_using_command verify' -l format -r -a 'bloom native' -d 'Input format'
complete -c bloom-seal -n '__bloom_seal_using_command verify' -l threads -r -d 'Opt-in bounded parallel payload chunk workers (1-64)'

complete -c bloom-seal -n '__bloom_seal_using_command inspect' -l json -d 'Print JSON output'
complete -c bloom-seal -n '__bloom_seal_using_command inspect' -l format -r -a 'bloom native' -d 'Input format'

complete -c bloom-seal -n '__bloom_seal_using_command rekey' -s i -l identity -r -F -d 'Old identity file'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -s p -l passphrase -d 'Prompt for the source passphrase'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -l passphrase-file -r -F -d 'Read the source passphrase from a file'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -s r -l recipient -r -d 'New recipient string'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -s R -l recipients-file -r -F -d 'New recipients file'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -l to-passphrase -d 'Encrypt to a new prompted passphrase'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -l to-passphrase-file -r -F -d 'Read the new passphrase from a file'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -l dry-run -d 'Authenticate and validate without writing output'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -l inventory -d 'Authenticate and report inputs without writing output'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -l json -d 'Print JSON output with --inventory or --dry-run'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -s o -l output -r -F -d 'Output file or -'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -s a -l armor -d 'Write ASCII armor'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -l allow-legacy -d 'Permit classical recipients'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -l allow-plugins -d 'Permit plugin subprocesses'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -l require-pq -d 'Require hybrid post-quantum recipients'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -l profile -r -a 'compatibility hybrid-only legacy-decrypt-only' -d 'Security policy profile'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -l scrypt-max-log-n -r -d 'Scrypt work factor limit'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -l format -r -a 'bloom native' -d 'Output format'
complete -c bloom-seal -n '__bloom_seal_using_command rekey' -l threads -r -d 'Opt-in bounded parallel payload chunk workers (1-64)'

complete -c bloom-seal -n '__bloom_seal_using_command range' -s i -l identity -r -F -d 'Identity file'
complete -c bloom-seal -n '__bloom_seal_using_command range' -s p -l passphrase -d 'Prompt for a passphrase on the terminal'
complete -c bloom-seal -n '__bloom_seal_using_command range' -l passphrase-file -r -F -d 'Read passphrase from a file'
complete -c bloom-seal -n '__bloom_seal_using_command range' -l offset -r -d 'Plaintext start offset'
complete -c bloom-seal -n '__bloom_seal_using_command range' -l length -r -d 'Plaintext byte count'
complete -c bloom-seal -n '__bloom_seal_using_command range' -l verify-all -d 'Authenticate every payload chunk'
complete -c bloom-seal -n '__bloom_seal_using_command range' -l json -d 'Print JSON status metadata'
complete -c bloom-seal -n '__bloom_seal_using_command range' -s o -l output -r -F -d 'Output file or -'
complete -c bloom-seal -n '__bloom_seal_using_command range' -l allow-plugins -d 'Permit plugin subprocesses'
complete -c bloom-seal -n '__bloom_seal_using_command range' -l require-pq -d 'Require hybrid post-quantum recipients'
complete -c bloom-seal -n '__bloom_seal_using_command range' -l profile -r -a 'compatibility hybrid-only legacy-decrypt-only' -d 'Security policy profile'
complete -c bloom-seal -n '__bloom_seal_using_command range' -l scrypt-max-log-n -r -d 'Scrypt work factor limit'
complete -c bloom-seal -n '__bloom_seal_using_command range' -l format -r -a 'bloom native' -d 'Input format'

complete -c bloom-seal -n '__bloom_seal_using_command completions' -f -a 'bash zsh fish' -d 'Shell'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -f -a 'init list import remove export recipients backup restore rotate rekey' -d 'Keyring subcommand'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l keyring -r -F -d 'Keyring file'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l provider -r -a 'password keychain' -d 'Passphrase provider'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l consent-keychain -d 'Consent to OS keychain access'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l keychain-account -r -d 'Keychain account'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l keychain-path -r -F -d 'Explicit keychain file'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l passphrase-file -r -F -d 'Keyring passphrase file'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l backup-passphrase-file -r -F -d 'Backup passphrase file'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l generate-recovery-code -d 'Generate and confirm a recovery code'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l format -r -a 'encrypted plain recipients' -d 'Export format'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l name -r -d 'Entry name'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l new-name -r -d 'New entry name'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l kind -r -a 'hybrid legacy' -d 'Rotation kind'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l retire-old -d 'Remove the old identity after rotation'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l to -r -d 'Target keyring entry'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l dry-run -d 'Authenticate and validate without writing output'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -s o -l output -r -F -d 'Output file'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -s a -l armor -d 'Write ASCII armor'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l json -d 'Print JSON output'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l profile -r -a 'compatibility hybrid-only legacy-decrypt-only' -d 'Security policy profile'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l allow-legacy -d 'Permit classical recipients'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l allow-plugins -d 'Permit plugin subprocesses'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -l require-pq -d 'Require hybrid post-quantum recipients'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -s r -l recipient -r -d 'Recipient string'
complete -c bloom-seal -n '__bloom_seal_using_command keyring' -s R -l recipients-file -r -F -d 'Recipients file'
complete -c bloom-seal -n '__bloom_seal_using_command sign-keygen' -l algorithm -r -a 'ed25519 ml-dsa-65 ml-dsa-87' -d 'Signature algorithm'
complete -c bloom-seal -n '__bloom_seal_using_command sign-keygen' -s o -l output -r -F -d 'Output identity file'
complete -c bloom-seal -n '__bloom_seal_using_command sign' -s i -l identity -r -F -d 'Signing identity file'
complete -c bloom-seal -n '__bloom_seal_using_command sign' -s o -l output -r -F -d 'Output signature file'
complete -c bloom-seal -n '__bloom_seal_using_command verify-signature' -l signature -r -F -d 'Detached signature file'
complete -c bloom-seal -n '__bloom_seal_using_command verify-signature' -l trusted-signer -r -F -d 'Trusted signer public key file'
complete -c bloom-seal -n '__bloom_seal_using_command verify-signature' -l json -d 'Print JSON verification report'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -f -a 'create list extract range' -d 'Archive subcommand'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -s r -l recipient -r -d 'Recipient string'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -s R -l recipients-file -r -F -d 'Recipients file'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -s i -l identity -r -F -d 'Identity file'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -s o -l output -r -F -d 'Output file or extract destination'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -s a -l armor -d 'Write ASCII armor'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -s p -l passphrase -d 'Prompt for a passphrase on the terminal'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -l passphrase-file -r -F -d 'Read passphrase from a file'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -l format -r -a 'bloom native' -d 'Format'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -l threads -r -d 'Opt-in bounded parallel payload chunk workers (1-64)'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -l json -d 'Print JSON status'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -l entry -r -d 'Archive entry path'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -l offset -r -d 'Entry start offset'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -l length -r -d 'Byte count'
complete -c bloom-seal -n '__bloom_seal_using_command archive' -l verify-all -d 'Authenticate every payload chunk'
complete -c bloom-seal -n '__bloom_seal_using_command help' -f -a 'keygen recipient encrypt decrypt verify inspect rekey migrate range keyring sign-keygen sign verify-signature archive completions help' -d 'Command'
)FISH";

const char* completion_script(std::string_view shell) {
    if (shell == "bash") return kBashCompletion;
    if (shell == "zsh") return kZshCompletion;
    if (shell == "fish") return kFishCompletion;
    return nullptr;
}


void parse_keyring_args(int argc, char** argv, Args& a) {
    KeyringArgs& k = a.keyring;
    if (argc < 3) throw UsageError("keyring requires a subcommand; run 'bloom-seal help keyring'");
    const std::string sub = argv[2];
    if (sub == "--help" || sub == "-h") { a.command = "help"; a.help_topic = "keyring"; return; }
    static constexpr std::array<std::string_view, 10> subcommands{
        "init", "list", "import", "remove", "export", "recipients", "backup", "restore", "rotate", "rekey"};
    if (std::find(subcommands.begin(), subcommands.end(), std::string_view(sub)) == subcommands.end())
        throw UsageError("unknown keyring subcommand; run 'bloom-seal help keyring'");
    for (int i = 3; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--") break;
        if (arg == "-h" || arg == "--help") { a.command = "help"; a.help_topic = "keyring"; return; }
    }
    k.subcommand = sub;
    auto is = [&](std::initializer_list<std::string_view> allowed) {
        return std::find(allowed.begin(), allowed.end(), std::string_view(sub)) != allowed.end();
    };
    bool positional = false, provider_set = false, format_set = false, kind_set = false;
    for (int i = 3; i < argc; ++i) {
        const std::string s = argv[i];
        if (!positional && s == "--") { positional = true; continue; }
        if (!positional && s.size() > 1 && s[0] == '-') {
            std::string name = s;
            std::optional<std::string> inline_value;
            if (s.starts_with("--")) {
                const auto eq = s.find('=');
                if (eq != std::string::npos) { name = s.substr(0, eq); inline_value = s.substr(eq + 1); }
            }
            auto unknown_option = [&]() -> UsageError {
                if (name.starts_with("--") && name.size() <= 40) {
                    const bool safe = std::all_of(name.begin() + 2, name.end(), [](unsigned char c) {
                        return std::isalnum(c) != 0 || c == '-' || c == '_';
                    });
                    if (safe) return UsageError("unknown option '" + name + "'");
                }
                return UsageError("unknown option; short options cannot be combined or given values with '='");
            };
            auto value = [&](const char* opt) -> std::string {
                if (inline_value.has_value()) return *inline_value;
                if (i + 1 >= argc) throw UsageError(std::string("missing value for ") + opt);
                return argv[++i];
            };
            auto no_value = [&](const char* opt) {
                if (inline_value.has_value()) throw UsageError(std::string("option ") + opt + " does not take a value");
            };
            auto require_sub = [&](std::initializer_list<std::string_view> allowed, const char* opt) {
                if (!is(allowed)) throw UsageError(std::string(opt) + " is not applicable to 'keyring " + sub + "'");
            };
            auto set_once = [&](std::string& slot, const char* opt) {
                if (!slot.empty()) throw UsageError(std::string("duplicate ") + opt + " option");
                slot = value(opt);
                if (slot.empty()) throw UsageError(std::string(opt) + " requires a non-empty value");
            };
            // Never echo values of mistyped secret options.
            if (name == "--passphrase" || name == "--password" || name == "--pass" || name == "-p") {
                if (inline_value.has_value()) {
                    throw UsageError("passphrases are never accepted in argv; use --passphrase-file FILE or --backup-passphrase-file FILE");
                }
                throw unknown_option();
            }
            if (name == "--keyring") {
                set_once(k.keyring_path, "--keyring");
            } else if (name == "--provider") {
                if (provider_set) throw UsageError("duplicate --provider option");
                const std::string v = value("--provider");
                if (v != "password" && v != "keychain") throw UsageError("unsupported keyring provider; expected password or keychain");
                k.provider = v;
                provider_set = true;
            } else if (name == "--consent-keychain") {
                no_value("--consent-keychain");
                k.consent_keychain = true;
            } else if (name == "--keychain-account") {
                set_once(k.keychain_account, "--keychain-account");
                k.keychain_account_set = true;
            } else if (name == "--keychain-path") {
                set_once(k.keychain_path, "--keychain-path");
            } else if (name == "--passphrase-file") {
                set_once(k.passphrase_file, "--passphrase-file");
            } else if (name == "--backup-passphrase-file") {
                require_sub({"export", "backup", "restore"}, "--backup-passphrase-file");
                set_once(k.backup_passphrase_file, "--backup-passphrase-file");
            } else if (name == "--generate-recovery-code") {
                no_value("--generate-recovery-code");
                require_sub({"export", "backup"}, "--generate-recovery-code");
                k.generate_recovery_code = true;
            } else if (name == "-o" || name == "--output") {
                require_sub({"export", "backup", "rekey", "recipients"}, "-o/--output");
                if (k.output_set) throw UsageError("duplicate --output option");
                k.output = value("-o/--output");
                if (k.output.empty()) throw UsageError("--output requires a non-empty path");
                k.output_set = true;
            } else if (name == "-a" || name == "--armor") {
                no_value("-a/--armor");
                require_sub({"export", "backup", "rekey"}, "-a/--armor");
                k.armor = true;
            } else if (name == "--format") {
                require_sub({"export"}, "--format");
                if (format_set) throw UsageError("duplicate --format option");
                const std::string v = value("--format");
                if (v != "encrypted" && v != "plain" && v != "recipients")
                    throw UsageError("unsupported keyring export format; expected encrypted, plain or recipients");
                k.format = v;
                format_set = true;
            } else if (name == "--name") {
                require_sub({"import", "remove", "export", "recipients", "rotate"}, "--name");
                const std::string v = value("--name");
                if (v.empty()) throw UsageError("--name requires a non-empty value");
                if (is({"export", "recipients"})) {
                    k.names.push_back(v);
                } else {
                    if (!k.name.empty()) throw UsageError("duplicate --name option");
                    if (!keyring::valid_name(v)) throw UsageError("invalid --name value; use 1-64 characters of letters, digits, '.', '_' or '-'");
                    k.name = v;
                }
            } else if (name == "--new-name") {
                require_sub({"rotate"}, "--new-name");
                set_once(k.new_name, "--new-name");
                if (!keyring::valid_name(k.new_name)) throw UsageError("invalid --new-name value; use 1-64 characters of letters, digits, '.', '_' or '-'");
            } else if (name == "--kind") {
                require_sub({"rotate"}, "--kind");
                if (kind_set) throw UsageError("duplicate --kind option");
                const std::string v = value("--kind");
                if (v != "hybrid" && v != "legacy") throw UsageError("unsupported rotation kind; expected hybrid or legacy");
                k.kind = v;
                kind_set = true;
            } else if (name == "--retire-old") {
                no_value("--retire-old");
                require_sub({"rotate"}, "--retire-old");
                k.retire_old = true;
            } else if (name == "--to") {
                require_sub({"rekey"}, "--to");
                const std::string v = value("--to");
                if (v.empty()) throw UsageError("--to requires a non-empty value");
                k.to_names.push_back(v);
            } else if (name == "-r" || name == "--recipient") {
                require_sub({"import", "rekey"}, "-r/--recipient");
                const std::string v = value("-r/--recipient");
                if (v.empty()) throw UsageError("-r/--recipient requires a non-empty value");
                k.recipients.push_back(v);
            } else if (name == "-R" || name == "--recipients-file") {
                require_sub({"rekey"}, "-R/--recipients-file");
                const std::string v = value("-R/--recipients-file");
                if (v.empty()) throw UsageError("-R/--recipients-file requires a non-empty value");
                k.recipient_files.push_back(v);
            } else if (name == "--json") {
                no_value("--json");
                require_sub({"list", "export", "recipients"}, "--json");
                k.json = true;
            } else if (name == "--profile") {
                require_sub({"export", "recipients", "rekey"}, "--profile");
                set_once(k.profile_name, "--profile");
            } else if (name == "--allow-legacy") {
                no_value("--allow-legacy");
                require_sub({"export", "recipients", "rekey"}, "--allow-legacy");
                k.allow_legacy = true;
            } else if (name == "--allow-plugins") {
                no_value("--allow-plugins");
                require_sub({"export", "recipients", "rekey"}, "--allow-plugins");
                k.allow_plugins = true;
            } else if (name == "--require-pq") {
                no_value("--require-pq");
                require_sub({"export", "recipients", "rekey"}, "--require-pq");
                k.require_pq = true;
            } else if (name == "--dry-run") {
                no_value("--dry-run");
                require_sub({"rekey"}, "--dry-run");
                k.dry_run = true;
            } else {
                throw unknown_option();
            }
            continue;
        }
        k.inputs.push_back(s);
    }
    // Cross-option validation happens before any file, terminal or keychain work.
    if (!k.keychain_account_set) k.keychain_account = "default";
    if (k.keyring_path.empty()) throw UsageError("--keyring FILE is required");
    if (k.keyring_path == "-") throw UsageError("--keyring must name a file, not '-'");
    if (k.provider == "keychain") {
        if (!k.passphrase_file.empty()) throw UsageError("--passphrase-file is only valid with --provider password");
    } else {
        if (k.consent_keychain) throw UsageError("--consent-keychain requires --provider keychain");
        if (k.keychain_account_set) throw UsageError("--keychain-account requires --provider keychain");
        if (!k.keychain_path.empty()) throw UsageError("--keychain-path requires --provider keychain");
    }
    if (k.generate_recovery_code && !k.backup_passphrase_file.empty())
        throw UsageError("--generate-recovery-code cannot be combined with --backup-passphrase-file");
    const std::string format = k.format.empty() ? "encrypted" : k.format;
    if (is({"export"})) {
        const bool policy_flags = !k.profile_name.empty() || k.allow_legacy || k.allow_plugins || k.require_pq;
        if (format == "recipients") {
            if (k.armor) throw UsageError("--armor is not valid with --format recipients");
            if (k.generate_recovery_code || !k.backup_passphrase_file.empty())
                throw UsageError("passphrase options are not valid with --format recipients");
        } else {
            if (!k.output_set || k.output == "-")
                throw UsageError("-o FILE is required for keyring export --format " + format + " (stdout is not allowed)");
            if (k.json) throw UsageError("--json is only valid with --format recipients");
            if (policy_flags) throw UsageError("policy options are only valid with keyring recipients or --format recipients");
        }
    }
    if (is({"recipients"})) {
        if (k.armor) throw UsageError("--armor is not applicable to 'keyring recipients'");
        if (k.generate_recovery_code || !k.backup_passphrase_file.empty())
            throw UsageError("passphrase options are not applicable to 'keyring recipients'");
    }
    if (is({"backup"})) {
        if (!k.output_set || k.output == "-") throw UsageError("-o FILE is required for keyring backup (stdout is not allowed)");
    }
    if (is({"init", "list", "remove", "export", "recipients", "backup", "rotate"}) && !k.inputs.empty())
        throw UsageError("unexpected positional input for 'keyring " + sub + "'");
    if (is({"restore"}) && k.inputs.size() != 1) throw UsageError("keyring restore requires exactly one BACKUP file");
    if (is({"rekey"}) && k.inputs.size() != 1) throw UsageError("keyring rekey requires exactly one INPUT file");
    if (is({"import"}) && k.inputs.empty() && k.recipients.empty()) throw UsageError("keyring import requires a file or -r RECIPIENT");
    if (is({"import"}) && !k.name.empty() && k.inputs.size() + k.recipients.size() > 1)
        throw UsageError("--name can only be used with a single imported entry");
    if (is({"remove", "rotate"}) && k.name.empty()) throw UsageError("--name is required for 'keyring " + sub + "'");
    if (is({"rekey"}) && k.to_names.empty() && k.recipients.empty() && k.recipient_files.empty())
        throw UsageError("keyring rekey requires --to NAME or recipients (-r/-R)");
    if (is({"rekey"}) && k.dry_run && k.output_set)
        throw UsageError("--output is not applicable to 'keyring rekey --dry-run'");
    if (is({"rekey"}) && k.dry_run && k.armor)
        throw UsageError("--armor is not applicable to 'keyring rekey --dry-run'");
    Profile profile = Profile::compatibility;
    if (!k.profile_name.empty()) profile = profile_from_name(k.profile_name);
    Policy policy = make_policy(profile);
    policy.allow_legacy_encryption = k.allow_legacy;
    policy.allow_plugins = k.allow_plugins;
    policy.require_pq = k.require_pq || profile == Profile::hybrid_only;
    if (profile == Profile::legacy_decrypt_only && k.require_pq)
        throw UsageError("conflicting security policy: --require-pq cannot be combined with --profile legacy-decrypt-only");
    k.policy = policy;
}

std::uint64_t parse_u64_option(const std::string& raw, const char* name) {
    if (raw.empty() || raw.size() > 20)
        throw UsageError(std::string(name) + " must be a non-negative 64-bit decimal integer");
    std::uint64_t parsed = 0;
    for (char c : raw) {
        if (c < '0' || c > '9')
            throw UsageError(std::string(name) + " must be a non-negative 64-bit decimal integer");
        const auto d = static_cast<std::uint64_t>(c - '0');
        if (parsed > (std::numeric_limits<std::uint64_t>::max() - d) / 10)
            throw UsageError(std::string(name) + " must be a non-negative 64-bit decimal integer");
        parsed = parsed * 10 + d;
    }
    return parsed;
}

// Opt-in worker count for --threads: decimal integer 1..64 (1 = sequential).
unsigned parse_threads_option(const std::string& raw) {
    if (raw.empty() || raw.size() > 2)
        throw UsageError("--threads must be an integer between 1 and 64");
    unsigned n = 0;
    for (char c : raw) {
        if (c < '0' || c > '9') throw UsageError("--threads must be an integer between 1 and 64");
        n = n * 10 + static_cast<unsigned>(c - '0');
    }
    if (n < 1 || n > 64) throw UsageError("--threads must be an integer between 1 and 64");
    return n;
}

// Dedicated parser for sign-keygen, sign and verify-signature. Keeps the
// existing encryption/key commands untouched: no new option is accepted by them.
void parse_sign_args(int argc, char** argv, Args& a) {
    SignArgs& s = a.sign;
    const std::string cmd = argv[1];
    s.subcommand = cmd;
    bool positional = false, command_help = false;
    for (int i = 2; i < argc; ++i) {
        const std::string raw = argv[i];
        if (!positional && raw == "--") { positional = true; continue; }
        if (!positional && raw.size() > 1 && raw[0] == '-') {
            if (raw == "-h" || raw == "--help") { command_help = true; continue; }
            std::string name = raw;
            std::optional<std::string> inline_value;
            if (raw.starts_with("--")) {
                const auto eq = raw.find('=');
                if (eq != std::string::npos) {
                    name = raw.substr(0, eq);
                    inline_value = raw.substr(eq + 1);
                }
            }
            auto unknown_option = [&]() -> UsageError {
                if (name.starts_with("--") && name.size() <= 40) {
                    const bool safe = std::all_of(name.begin() + 2, name.end(), [](unsigned char c) {
                        return std::isalnum(c) != 0 || c == '-' || c == '_';
                    });
                    if (safe) return UsageError("unknown option '" + name + "'");
                }
                return UsageError("unknown option; short options cannot be combined or given values with '='");
            };
            auto value = [&](const char* opt) -> std::string {
                if (inline_value.has_value()) return *inline_value;
                if (i + 1 >= argc) throw UsageError(std::string("missing value for ") + opt);
                return argv[++i];
            };
            auto no_value = [&](const char* opt) {
                if (inline_value.has_value()) throw UsageError(std::string("option ") + opt + " does not take a value");
            };
            if (name == "-i" || name == "--identity") {
                if (cmd != "sign") throw UsageError("-i/--identity is only valid with sign");
                const std::string v = value("-i/--identity");
                if (v.empty()) throw UsageError("-i/--identity requires a non-empty path");
                s.identities.push_back(v);
            } else if (name == "-o" || name == "--output") {
                if (cmd == "verify-signature") throw UsageError("-o/--output is not applicable to 'verify-signature'");
                if (s.output_set) throw UsageError("duplicate --output option");
                s.output = value("-o/--output");
                if (s.output.empty()) throw UsageError("--output requires a non-empty path");
                s.output_set = true;
            } else if (name == "--algorithm") {
                if (cmd != "sign-keygen") throw UsageError("--algorithm is only valid with sign-keygen");
                if (s.algorithm_set) throw UsageError("duplicate --algorithm option");
                const std::string v = value("--algorithm");
                if (v != "ed25519" && v != "ml-dsa-65" && v != "ml-dsa-87")
                    throw UsageError("unsupported --algorithm value; expected ed25519, ml-dsa-65 or ml-dsa-87");
                s.algorithm = v;
                s.algorithm_set = true;
            } else if (name == "--signature") {
                if (cmd != "verify-signature") throw UsageError("--signature is only valid with verify-signature");
                if (!s.signature_file.empty()) throw UsageError("duplicate --signature option");
                s.signature_file = value("--signature");
                if (s.signature_file.empty()) throw UsageError("--signature requires a non-empty path");
                if (s.signature_file == "-") throw UsageError("--signature must name a file, not '-'");
            } else if (name == "--trusted-signer") {
                if (cmd != "verify-signature") throw UsageError("--trusted-signer is only valid with verify-signature");
                const std::string v = value("--trusted-signer");
                if (v.empty()) throw UsageError("--trusted-signer requires a non-empty path");
                s.trusted_signers.push_back(v);
            } else if (name == "--json") {
                if (cmd != "verify-signature") throw UsageError("--json is only valid with verify-signature");
                no_value("--json");
                s.json = true;
            } else {
                throw unknown_option();
            }
            continue;
        }
        if (s.input_set) throw UsageError("too many positional arguments (only one INPUT is accepted)");
        s.input = raw;
        s.input_set = true;
    }
    if (command_help) {
        a.command = "help";
        a.help_topic = cmd;
        return;
    }
    if (cmd == "sign-keygen") {
        if (s.input_set) throw UsageError("unexpected positional input for 'sign-keygen'");
        if (!s.identities.empty()) throw UsageError("-i/--identity is not applicable to 'sign-keygen'");
        return;
    }
    if (cmd == "sign") {
        if (s.identities.size() != 1) throw UsageError("sign requires exactly one -i/--identity signing key file");
        return;
    }
    // verify-signature
    if (s.signature_file.empty()) throw UsageError("verify-signature requires --signature FILE");
    if (s.trusted_signers.empty())
        throw UsageError("verify-signature requires at least one explicit --trusted-signer FILE (no signer is trusted by default)");
}

// Dedicated parser for `archive create|list|extract|range`.
void parse_archive_args(int argc, char** argv, Args& a) {
    ArchiveArgs& ar = a.archive;
    if (argc < 3) throw UsageError("archive requires a subcommand: create, list, extract or range; run 'bloom-seal help archive'");
    const std::string sub = argv[2];
    if (sub == "-h" || sub == "--help") { a.command = "help"; a.help_topic = "archive"; return; }
    if (sub != "create" && sub != "list" && sub != "extract" && sub != "range")
        throw UsageError("unknown archive subcommand; run 'bloom-seal help archive'");
    ar.subcommand = sub;
    const bool create = sub == "create", list = sub == "list", extract = sub == "extract", range_cmd = sub == "range";
    bool positional = false, command_help = false;
    for (int i = 3; i < argc; ++i) {
        const std::string raw = argv[i];
        if (!positional && raw == "--") { positional = true; continue; }
        if (!positional && raw.size() > 1 && raw[0] == '-') {
            if (raw == "-h" || raw == "--help") { command_help = true; continue; }
            std::string name = raw;
            std::optional<std::string> inline_value;
            if (raw.starts_with("--")) {
                const auto eq = raw.find('=');
                if (eq != std::string::npos) {
                    name = raw.substr(0, eq);
                    inline_value = raw.substr(eq + 1);
                }
            }
            auto unknown_option = [&]() -> UsageError {
                if (name.starts_with("--") && name.size() <= 40) {
                    const bool safe = std::all_of(name.begin() + 2, name.end(), [](unsigned char c) {
                        return std::isalnum(c) != 0 || c == '-' || c == '_';
                    });
                    if (safe) return UsageError("unknown option '" + name + "'");
                }
                return UsageError("unknown option; short options cannot be combined or given values with '='");
            };
            auto value = [&](const char* opt) -> std::string {
                if (inline_value.has_value()) return *inline_value;
                if (i + 1 >= argc) throw UsageError(std::string("missing value for ") + opt);
                return argv[++i];
            };
            auto no_value = [&](const char* opt) {
                if (inline_value.has_value()) throw UsageError(std::string("option ") + opt + " does not take a value");
            };
            auto only = [&](std::initializer_list<std::string_view> allowed, const char* opt) {
                if (std::find(allowed.begin(), allowed.end(), std::string_view(sub)) == allowed.end())
                    throw UsageError(std::string(opt) + " is not applicable to 'archive " + sub + "'");
            };
            if (name == "--passphrase" || name == "--password" || name == "--pass") {
                if (inline_value.has_value())
                    throw UsageError("passphrases are never accepted in argv; use -p (secure prompt) or --passphrase-file FILE");
                if (name != "--passphrase") throw unknown_option();
                ar.passphrase = true;
            } else if (name == "-p") {
                if (inline_value.has_value())
                    throw UsageError("passphrases are never accepted in argv; use -p (secure prompt) or --passphrase-file FILE");
                ar.passphrase = true;
            } else if (name == "--passphrase-file") {
                if (!ar.password_file.empty()) throw UsageError("duplicate --passphrase-file option");
                ar.password_file = value("--passphrase-file");
                if (ar.password_file.empty()) throw UsageError("--passphrase-file requires a non-empty path");
                ar.passphrase = true;
            } else if (name == "-i" || name == "--identity") {
                const std::string v = value("-i/--identity");
                if (v.empty()) throw UsageError("-i/--identity requires a non-empty path");
                ar.identities.push_back(v);
            } else if (name == "-r" || name == "--recipient") {
                only({"create"}, "-r/--recipient");
                const std::string v = value("-r/--recipient");
                if (v.empty()) throw UsageError("-r/--recipient requires a non-empty value");
                ar.recipients.push_back(v);
            } else if (name == "-R" || name == "--recipients-file") {
                only({"create"}, "-R/--recipients-file");
                const std::string v = value("-R/--recipients-file");
                if (v.empty()) throw UsageError("-R/--recipients-file requires a non-empty path");
                ar.recipient_files.push_back(v);
            } else if (name == "-o" || name == "--output") {
                only({"create", "extract", "range"}, "-o/--output");
                if (ar.output_set) throw UsageError("duplicate --output option");
                ar.output = value("-o/--output");
                if (ar.output.empty()) throw UsageError("--output requires a non-empty path");
                if (extract && ar.output == "-") throw UsageError("archive extract requires -o DEST naming a directory");
                ar.output_set = true;
            } else if (name == "-a" || name == "--armor") {
                only({"create"}, "-a/--armor");
                no_value("-a/--armor");
                ar.armor = true;
            } else if (name == "--json") {
                only({"list", "extract", "range"}, "--json");
                no_value("--json");
                ar.json = true;
            } else if (name == "--format") {
                if (ar.format_set) throw UsageError("duplicate --format option");
                const std::string v = value("--format");
                if (v != "bloom" && v != "native") throw UsageError("unsupported --format value; expected bloom or native");
                ar.format = v;
                ar.format_set = true;
            } else if (name == "--profile") {
                if (ar.profile_set) throw UsageError("duplicate --profile option");
                ar.profile_name = value("--profile");
                ar.profile_set = true;
            } else if (name == "--scrypt-max-log-n") {
                if (ar.scrypt_limit_set) throw UsageError("duplicate --scrypt-max-log-n option");
                const std::string v = value("--scrypt-max-log-n");
                bool ok = !v.empty() && v.size() <= 2;
                for (char c : v) if (c < '0' || c > '9') ok = false;
                const unsigned n = ok ? static_cast<unsigned>(std::strtoul(v.c_str(), nullptr, 10)) : 0;
                if (!ok || n < 1 || n > 20) throw UsageError("--scrypt-max-log-n must be an integer between 1 and 20");
                ar.scrypt_limit = n;
                ar.scrypt_limit_set = true;
            } else if (name == "--allow-legacy") {
                only({"create"}, "--allow-legacy");
                no_value("--allow-legacy");
                ar.allow_legacy = true;
            } else if (name == "--allow-plugins") {
                no_value("--allow-plugins");
                ar.allow_plugins = true;
            } else if (name == "--require-pq") {
                no_value("--require-pq");
                ar.require_pq = true;
            } else if (name == "--entry") {
                only({"extract", "range"}, "--entry");
                const std::string v = value("--entry");
                if (v.empty()) throw UsageError("--entry requires a non-empty path");
                ar.entries.push_back(v);
            } else if (name == "--offset" || name == "--length") {
                only({"range"}, name.c_str());
                const bool is_offset = name == "--offset";
                if (is_offset ? ar.offset_set : ar.length_set) throw UsageError("duplicate " + name + " option");
                const std::uint64_t parsed = parse_u64_option(value(name.c_str()), name.c_str());
                if (is_offset) { ar.offset = parsed; ar.offset_set = true; }
                else { ar.length = parsed; ar.length_set = true; }
            } else if (name == "--verify-all") {
                only({"range"}, "--verify-all");
                no_value("--verify-all");
                ar.verify_all = true;
            } else if (name == "--threads") {
                only({"create", "list", "extract"}, "--threads");
                if (ar.threads_set) throw UsageError("duplicate --threads option");
                ar.threads = parse_threads_option(value("--threads"));
                ar.threads_set = true;
            } else {
                throw unknown_option();
            }
            continue;
        }
        if (ar.input_set) throw UsageError("too many positional arguments (only one INPUT is accepted)");
        ar.input = raw;
        ar.input_set = true;
    }
    if (command_help) {
        a.command = "help";
        a.help_topic = "archive";
        return;
    }
    // Resolve policy before the remaining validation (same rules as other commands).
    {
        Profile prof = Profile::compatibility;
        if (ar.profile_set) prof = profile_from_name(ar.profile_name);
        Policy p = make_policy(prof);
        p.allow_legacy_encryption = ar.allow_legacy;
        p.allow_plugins = ar.allow_plugins;
        p.require_pq = ar.require_pq || prof == Profile::hybrid_only;
        if (prof == Profile::legacy_decrypt_only && ar.require_pq)
            throw UsageError("conflicting security policy: --require-pq cannot be combined with --profile legacy-decrypt-only");
        if (ar.scrypt_limit_set) {
            const unsigned cap = profile_scrypt_cap(prof);
            if (ar.scrypt_limit > cap)
                throw UsageError("--scrypt-max-log-n exceeds the profile limit (max " + std::to_string(cap) + ")");
            p.scrypt_max_log_n = ar.scrypt_limit;
        }
        ar.policy = p;
    }
    const bool native_out = ar.format_set && ar.format == "native";
    if (create) {
        if (!ar.input_set) throw UsageError("archive create requires a source directory");
        if (ar.input == "-") throw UsageError("archive create requires a directory path, not '-'");
        if (ar.json) throw UsageError("--json is not valid with archive create");
        if (!ar.entries.empty() || ar.offset_set || ar.length_set || ar.verify_all)
            throw UsageError("--entry, --offset, --length and --verify-all are not valid with archive create");
        if (ar.passphrase && (!ar.recipients.empty() || !ar.recipient_files.empty() || !ar.identities.empty()))
            throw UsageError("passphrase cannot be mixed with keys");
        if (!ar.passphrase && ar.recipients.empty() && ar.recipient_files.empty() && ar.identities.empty())
            throw UsageError("no recipients specified");
        if (native_out) {
            if (ar.armor) throw UsageError("--armor is not applicable to the native format (ASCII armor is not defined for native v1)");
            if (ar.passphrase) throw UsageError("passphrase encryption is not defined for the native format; use native recipients with -r/-i or --format bloom");
            if (ar.allow_legacy) throw UsageError("classical recipients are not supported by the native format");
            if (ar.allow_plugins) throw UsageError("--allow-plugins is not applicable to the native format");
            if (ar.scrypt_limit_set) throw UsageError("--scrypt-max-log-n is not applicable to the native format");
        }
        return;
    }
    if (ar.armor) throw UsageError("--armor is only valid with archive create");
    if (!ar.recipients.empty() || !ar.recipient_files.empty())
        throw UsageError("--recipient/--recipients-file are only valid with archive create");
    if (ar.allow_legacy) throw UsageError("--allow-legacy is only valid with archive create");
    if (list) {
        if (ar.output_set) throw UsageError("--output is not applicable to 'archive list'");
        if (!ar.entries.empty() || ar.offset_set || ar.length_set || ar.verify_all)
            throw UsageError("--entry, --offset, --length and --verify-all are not valid with archive list");
    }
    if (extract) {
        if (!ar.output_set) throw UsageError("archive extract requires -o DEST (an existing directory)");
        if (ar.offset_set || ar.length_set || ar.verify_all)
            throw UsageError("--offset, --length and --verify-all are not valid with archive extract");
    }
    if (range_cmd) {
        if (ar.verify_all) {
            if (ar.offset_set || ar.length_set || !ar.entries.empty())
                throw UsageError("--verify-all cannot be combined with --entry, --offset or --length");
            if (ar.output_set) throw UsageError("--output is not applicable to archive range --verify-all");
        } else {
            if (ar.entries.empty()) throw UsageError("archive range requires --entry PATH (or --verify-all)");
            if (ar.entries.size() > 1) throw UsageError("archive range accepts exactly one --entry PATH");
        }
        if (ar.json && ar.output_set) throw UsageError("--output is not applicable to archive range --json");
    }
    if (ar.passphrase && !ar.identities.empty()) throw UsageError("passphrase cannot be mixed with keys");
    if (!ar.passphrase && ar.identities.empty()) throw UsageError("identity or passphrase required");
    if (native_out && ar.passphrase)
        throw UsageError("the native format has no passphrase decryption; use -i with a native identity");
}

void print_help(const std::string& topic, const StdState& stdio) {
    if (stdio.stdout_closed) throw Error("standard output is closed");
    if (topic.empty()) {
        write_stdout(kMainHelp);
        return;
    }
    if (topic == "help" || topic == "version") {
        if (topic == "help") { write_stdout(kMainHelp); return; }
        write_stdout("bloom-seal 0.1 (" OPENSSL_VERSION_TEXT ")\n");
        return;
    }
    const char* text = command_help(topic);
    if (text == nullptr) throw UsageError("unknown help topic; run 'bloom-seal --help' for the list of commands");
    write_stdout(text);
}

Args parse(int argc, char** argv) {
    Args a;
    if (argc < 2) { a.command = "help"; return a; }
    const std::string first = argv[1];
    if (first == "--help" || first == "-h") {
        if (argc != 2) throw UsageError("unexpected argument after --help");
        a.command = "help";
        return a;
    }
    if (first == "help") {
        a.command = "help";
        if (argc > 3) throw UsageError("too many arguments for help");
        if (argc == 3) {
            const std::string topic = argv[2];
            if (topic == "--help" || topic == "-h") return a;
            a.help_topic = topic;
        }
        return a;
    }
    if (first == "--version" || first == "version" || first == "-V") {
        if (argc != 2) throw UsageError("unexpected argument after --version");
        a.command = "version";
        return a;
    }
    if (first == "keyring") {
        a.command = "keyring";
        parse_keyring_args(argc, argv, a);
        return a;
    }
    if (first == "archive") {
        a.command = "archive";
        parse_archive_args(argc, argv, a);
        return a;
    }
    if (first == "sign-keygen" || first == "sign" || first == "verify-signature") {
        a.command = first;
        parse_sign_args(argc, argv, a);
        return a;
    }
    std::string cmd;
    if (first == "keygen") cmd = "keygen";
    else if (first == "recipient") cmd = "recipient";
    else if (first == "encrypt" || first == "-e" || first == "--encrypt") cmd = "encrypt";
    else if (first == "decrypt" || first == "-d" || first == "--decrypt") cmd = "decrypt";
    else if (first == "verify") cmd = "verify";
    else if (first == "inspect") cmd = "inspect";
    else if (first == "rekey") cmd = "rekey";
    else if (first == "migrate") cmd = "migrate";
    else if (first == "range") cmd = "range";
    else if (first == "completions") cmd = "completions";
    else throw UsageError("unknown command; see 'bloom-seal --help' for usage");
    a.command = cmd;

    bool positional = false, command_help = false;
    for (int i = 2; i < argc; ++i) {
        const std::string s = argv[i];
        if (!positional && s == "--") { positional = true; continue; }
        if (!positional && s.size() > 1 && s[0] == '-') {
            if (s == "-h" || s == "--help") { command_help = true; continue; }
            std::string name = s;
            std::optional<std::string> inline_value;
            if (s.starts_with("--")) {
                const auto eq = s.find('=');
                if (eq != std::string::npos) {
                    name = s.substr(0, eq);
                    inline_value = s.substr(eq + 1);
                }
            }
            auto unknown_option = [&]() -> UsageError {
                if (name.starts_with("--") && name.size() <= 40) {
                    const bool safe = std::all_of(name.begin() + 2, name.end(), [](unsigned char c) {
                        return std::isalnum(c) != 0 || c == '-' || c == '_';
                    });
                    if (safe) return UsageError("unknown option '" + name + "'");
                }
                return UsageError("unknown option; short options cannot be combined or given values with '='");
            };
            auto value = [&](const char* opt) -> std::string {
                if (inline_value.has_value()) return *inline_value;
                if (i + 1 >= argc) throw UsageError(std::string("missing value for ") + opt);
                return argv[++i];
            };
            auto no_value = [&](const char* opt) {
                if (inline_value.has_value()) throw UsageError(std::string("option ") + opt + " does not take a value");
            };
            // Never echo values of mistyped secret options.
            if (name == "--passphrase" || name == "--password" || name == "--pass") {
                if (inline_value.has_value()) {
                    throw UsageError("passphrases are never accepted in argv; use -p (secure prompt) or --passphrase-file FILE");
                }
                if (name != "--passphrase") throw unknown_option();
                a.passphrase = true;
            } else if (name == "-r" || name == "--recipient") {
                a.recipients.push_back(value("-r/--recipient"));
            } else if (name == "-R" || name == "--recipients-file") {
                a.recipient_files.push_back(value("-R/--recipients-file"));
            } else if (name == "-i" || name == "--identity") {
                a.identities.push_back(value("-i/--identity"));
            } else if (name == "-o" || name == "--output") {
                if (a.output_set) throw UsageError("duplicate --output option");
                a.output = value("-o/--output");
                if (a.output.empty()) throw UsageError("--output requires a non-empty path");
                a.output_set = true;
            } else if (name == "-a" || name == "--armor") {
                no_value("-a/--armor");
                a.armor = true;
            } else if (name == "-p") {
                if (inline_value.has_value()) {
                    throw UsageError("passphrases are never accepted in argv; use -p (secure prompt) or --passphrase-file FILE");
                }
                a.passphrase = true;
            } else if (name == "--passphrase-file") {
                if (!a.password_file.empty()) throw UsageError("duplicate --passphrase-file option");
                a.password_file = value("--passphrase-file");
                if (a.password_file.empty()) throw UsageError("--passphrase-file requires a non-empty path");
                a.passphrase = true;
            } else if (name == "--generate-passphrase") {
                no_value("--generate-passphrase");
                a.generate = true;
                a.passphrase = true;
            } else if (name == "--to-passphrase") {
                no_value("--to-passphrase");
                a.to_passphrase = true;
            } else if (name == "--to-passphrase-file") {
                if (!a.to_passphrase_file.empty()) throw UsageError("duplicate --to-passphrase-file option");
                a.to_passphrase_file = value("--to-passphrase-file");
                if (a.to_passphrase_file.empty()) throw UsageError("--to-passphrase-file requires a non-empty path");
                a.to_passphrase = true;
            } else if (name == "--dry-run") {
                no_value("--dry-run");
                a.dry_run = true;
            } else if (name == "--inventory") {
                no_value("--inventory");
                a.inventory = true;
            } else if (name == "--verify-all") {
                no_value("--verify-all");
                a.verify_all = true;
            } else if (name == "--offset" || name == "--length") {
                const bool is_offset = name == "--offset";
                if (is_offset ? a.offset_set : a.length_set)
                    throw UsageError("duplicate " + name + " option");
                const std::string raw = value(name.c_str());
                if (raw.empty() || raw.size() > 20)
                    throw UsageError(name + " must be a non-negative 64-bit decimal integer");
                std::uint64_t parsed = 0;
                for (char c : raw) {
                    if (c < '0' || c > '9')
                        throw UsageError(name + " must be a non-negative 64-bit decimal integer");
                    const auto d = static_cast<std::uint64_t>(c - '0');
                    if (parsed > (std::numeric_limits<std::uint64_t>::max() - d) / 10)
                        throw UsageError(name + " must be a non-negative 64-bit decimal integer");
                    parsed = parsed * 10 + d;
                }
                if (is_offset) { a.offset = parsed; a.offset_set = true; }
                else { a.length = parsed; a.length_set = true; }
            } else if (name == "--legacy") {
                no_value("--legacy");
                a.legacy = true;
            } else if (name == "--allow-legacy") {
                no_value("--allow-legacy");
                a.policy.allow_legacy_encryption = true;
            } else if (name == "--allow-plugins") {
                no_value("--allow-plugins");
                a.policy.allow_plugins = true;
            } else if (name == "--require-pq") {
                no_value("--require-pq");
                a.policy.require_pq = true;
            } else if (name == "--json") {
                no_value("--json");
                a.json = true;
            } else if (name == "--profile") {
                if (a.profile_set) throw UsageError("duplicate --profile option");
                a.profile_name = value("--profile");
                a.profile_set = true;
            } else if (name == "--scrypt-max-log-n") {
                if (a.scrypt_limit_set) throw UsageError("duplicate --scrypt-max-log-n option");
                const std::string v = value("--scrypt-max-log-n");
                bool ok = !v.empty() && v.size() <= 2;
                for (char c : v) if (c < '0' || c > '9') ok = false;
                const unsigned n = ok ? static_cast<unsigned>(std::strtoul(v.c_str(), nullptr, 10)) : 0;
                if (!ok || n < 1 || n > 20) throw UsageError("--scrypt-max-log-n must be an integer between 1 and 20");
                a.scrypt_limit = n;
                a.scrypt_limit_set = true;
            } else if (name == "--stream") {
                no_value("--stream");
                a.stream = true;
            } else if (name == "--format") {
                if (a.format_set) throw UsageError("duplicate --format option");
                const std::string format = value("--format");
                const bool format_cmd = cmd == "encrypt" || cmd == "decrypt" || cmd == "verify" || cmd == "inspect" ||
                                        cmd == "keygen" || cmd == "rekey" || cmd == "migrate" || cmd == "range";
                if (format == "native") {
                    if (!format_cmd) throw UsageError("--format native is not applicable to '" + cmd + "'");
                } else if (format == "bloom") {
                    if (!format_cmd) throw UsageError("--format bloom is not applicable to '" + cmd + "'");
                } else {
                    throw UsageError("unsupported --format value; expected bloom or native");
                }
                a.format = format;
                a.format_set = true;
            } else if (name == "--native-suite") {
                if (a.native_suite_set) throw UsageError("duplicate --native-suite option");
                const std::string suite = value("--native-suite");
                if (suite != "xwing" && suite != "mlkem768-p256")
                    throw UsageError("unsupported --native-suite value; expected xwing or mlkem768-p256");
                a.native_suite = suite;
                a.native_suite_set = true;
            } else if (name == "--threads") {
                if (a.threads_set) throw UsageError("duplicate --threads option");
                a.threads = parse_threads_option(value("--threads"));
                a.threads_set = true;
            } else {
                throw unknown_option();
            }
            continue;
        }
        if (a.input_set && cmd != "rekey" && cmd != "migrate")
            throw UsageError("too many positional arguments (only one INPUT is accepted)");
        a.input = s;
        a.input_set = true;
        a.input_list.push_back(s);
    }
    if (command_help) {
        a.command = "help";
        a.help_topic = cmd;
        return a;
    }
    // Command-line validation happens before any file, terminal or network work.
    const bool enc = cmd == "encrypt", dec = cmd == "decrypt", verify = cmd == "verify",
               inspect_cmd = cmd == "inspect", keygen = cmd == "keygen", recipient = cmd == "recipient",
               rekey = cmd == "rekey" || cmd == "migrate", range_cmd = cmd == "range",
               completions = cmd == "completions";
    // Resolve --profile / --scrypt-max-log-n into the effective Policy before
    // any other validation or I/O. Profiles can only tighten explicit fields.
    {
        const bool policy_cmd = enc || dec || verify || inspect_cmd || rekey || range_cmd;
        if (a.profile_set && !policy_cmd) {
            if (completions) throw UsageError("completions accepts only a shell name");
            throw UsageError("--profile is not applicable to '" + cmd + "'");
        }
        if (a.scrypt_limit_set && !(enc || dec || verify || rekey || range_cmd)) {
            if (completions) throw UsageError("completions accepts only a shell name");
            throw UsageError("--scrypt-max-log-n is not applicable to '" + cmd + "'");
        }
        const bool require_pq_flag = a.policy.require_pq;
        if (a.profile_set) {
            const Profile prof = profile_from_name(a.profile_name);
            Policy p = make_policy(prof);
            p.allow_legacy_encryption = a.policy.allow_legacy_encryption;
            p.allow_plugins = a.policy.allow_plugins;
            p.require_pq = require_pq_flag || prof == Profile::hybrid_only;
            if (prof == Profile::legacy_decrypt_only && require_pq_flag)
                throw UsageError("conflicting security policy: --require-pq cannot be combined with --profile legacy-decrypt-only");
            a.policy = p;
        }
        if (a.scrypt_limit_set) {
            const unsigned cap = profile_scrypt_cap(a.policy.profile);
            if (a.scrypt_limit > cap)
                throw UsageError("--scrypt-max-log-n exceeds the profile limit (max " + std::to_string(cap) + ")");
            a.policy.scrypt_max_log_n = a.scrypt_limit;
        }
    }
    if (completions) {
        if (!a.input_set) throw UsageError("completions requires a shell name: bash, zsh or fish");
        if (completion_script(a.input) == nullptr) throw UsageError("unsupported shell; expected bash, zsh or fish");
        if (a.armor || a.passphrase || a.legacy || a.json || a.output_set || !a.recipients.empty() ||
            !a.recipient_files.empty() || !a.identities.empty() || a.policy.allow_legacy_encryption ||
            a.policy.allow_plugins || a.policy.require_pq || a.stream || a.generate || a.to_passphrase ||
            !a.to_passphrase_file.empty() || a.dry_run || a.inventory || a.verify_all || a.offset_set || a.length_set ||
            a.format_set || a.native_suite_set || a.threads_set) {
            throw UsageError("completions accepts only a shell name");
        }
        return a;
    }
    if (a.native_suite_set) {
        if (!keygen) throw UsageError("--native-suite is only valid with keygen");
        if (!a.format_set || a.format != "native") throw UsageError("--native-suite requires --format native");
    }
    if (keygen && a.format_set && a.format == "native" && a.legacy)
        throw UsageError("--legacy is not applicable to the native format");
    if (a.threads_set && !(enc || dec || verify || rekey)) {
        throw UsageError("--threads is only valid with encrypt, decrypt, verify, rekey or migrate");
    }
    if (!(enc || rekey) && (a.armor || !a.recipients.empty() || !a.recipient_files.empty() || a.policy.allow_legacy_encryption)) {
        const char* which = a.armor ? "--armor"
                          : !a.recipients.empty() ? "--recipient"
                          : !a.recipient_files.empty() ? "--recipients-file"
                          : "--allow-legacy";
        throw UsageError(std::string(which) + " is only valid with encrypt, rekey or migrate");
    }
    if (!keygen && a.legacy) throw UsageError("--legacy is only valid with keygen");
    if (!rekey && (a.to_passphrase || !a.to_passphrase_file.empty() || a.dry_run || a.inventory)) {
        const char* which = a.to_passphrase ? "--to-passphrase"
                          : !a.to_passphrase_file.empty() ? "--to-passphrase-file"
                          : a.dry_run ? "--dry-run" : "--inventory";
        throw UsageError(std::string(which) + " is only valid with rekey or migrate");
    }
    if (!range_cmd && (a.verify_all || a.offset_set || a.length_set)) {
        const char* which = a.verify_all ? "--verify-all" : a.offset_set ? "--offset" : "--length";
        throw UsageError(std::string(which) + " is only valid with range");
    }
    if (!inspect_cmd && !range_cmd && !(rekey && (a.dry_run || a.inventory)) && a.json)
        throw UsageError("--json is only valid with inspect, range or rekey --inventory/--dry-run");
    if (!(enc || dec || verify || rekey || range_cmd) && a.passphrase)
        throw UsageError("passphrase options are only valid with encrypt, decrypt, verify, rekey or range");
    if (a.generate && !enc) throw UsageError("--generate-passphrase is only valid with encrypt");
    if (a.generate && !a.password_file.empty()) throw UsageError("--generate-passphrase cannot be combined with --passphrase-file");
    if (!(enc || dec || rekey || verify || recipient || range_cmd) && !a.identities.empty()) {
        throw UsageError("--identity is not applicable to '" + cmd + "'");
    }
    if ((keygen || inspect_cmd) && a.policy.allow_plugins) throw UsageError("--allow-plugins is not applicable to '" + cmd + "'");
    if (keygen && a.policy.require_pq) throw UsageError("--require-pq is not applicable to keygen");
    if (a.policy.require_pq && a.legacy) throw UsageError("conflicting security policy: --require-pq cannot be combined with --legacy");
    if ((verify || inspect_cmd || recipient) && a.output_set) throw UsageError("--output is not applicable to '" + cmd + "'");
    if ((keygen || recipient) && a.input_set) throw UsageError("unexpected positional input for '" + cmd + "'");
    if (a.stream) {
        if (!dec) throw UsageError("--stream is only valid with decrypt");
        if (a.output_set && a.output != "-") throw UsageError("--stream is only valid when writing plaintext to stdout");
    }
    if (!rekey && a.passphrase && (!a.recipients.empty() || !a.recipient_files.empty() || !a.identities.empty())) {
        throw UsageError("passphrase cannot be mixed with keys");
    }
    if (recipient && a.identities.empty()) throw UsageError("identity required");
    if (enc && !a.passphrase && a.recipients.empty() && a.recipient_files.empty() && a.identities.empty()) {
        throw UsageError("no recipients specified");
    }
    if ((dec || verify) && !a.passphrase && a.identities.empty()) throw UsageError("identity or passphrase required");
    if (rekey) {
        if (a.passphrase && !a.identities.empty()) throw UsageError("passphrase cannot be mixed with keys");
        if (!a.passphrase && a.identities.empty()) throw UsageError("old identity required");
        if (a.to_passphrase && (!a.recipients.empty() || !a.recipient_files.empty()))
            throw UsageError("target passphrase cannot be mixed with new recipients");
        if (!a.to_passphrase && a.recipients.empty() && a.recipient_files.empty())
            throw UsageError("new recipients required");
        if (a.dry_run && a.inventory) throw UsageError("--dry-run and --inventory cannot be combined");
        if (a.output_set && (a.dry_run || a.inventory))
            throw UsageError("--output is not applicable to rekey --dry-run or --inventory");
        if (a.json && !(a.dry_run || a.inventory))
            throw UsageError("--json is only valid with inspect, range or rekey --inventory/--dry-run");
        if (a.input_list.size() > 1 && !(a.dry_run || a.inventory))
            throw UsageError("multiple INPUT files require --dry-run or --inventory");
        if (a.input_list.size() > 1 &&
            std::find(a.input_list.begin(), a.input_list.end(), std::string("-")) != a.input_list.end())
            throw UsageError("stdin ('-') cannot be combined with other INPUT files");
    }
    if (range_cmd) {
        if (a.verify_all && (a.offset_set || a.length_set))
            throw UsageError("--verify-all cannot be combined with --offset or --length");
        if (a.verify_all && a.output_set) throw UsageError("--output is not applicable to range --verify-all");
        if (a.json && a.output_set) throw UsageError("--output is not applicable to range --json");
        if (a.passphrase && !a.identities.empty()) throw UsageError("passphrase cannot be mixed with keys");
        if (!a.passphrase && a.identities.empty()) throw UsageError("identity or passphrase required");
    }
    return a;
}

// ---------------------------------------------------------------------------
// Input parsing helpers (recipients, identities, passphrase files, prompts).
// ---------------------------------------------------------------------------
std::string_view trim_ascii(std::string_view s) {
    auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; };
    while (!s.empty() && space(s.front())) s.remove_prefix(1);
    while (!s.empty() && space(s.back())) s.remove_suffix(1);
    return s;
}
bool has_prefix_ci(std::string_view text, std::string_view lower_prefix) {
    if (text.size() < lower_prefix.size()) return false;
    for (std::size_t i = 0; i < lower_prefix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(text[i])) != static_cast<unsigned char>(lower_prefix[i])) return false;
    }
    return true;
}
// Plugin identities share the canonical bloomseal-plugin- prefix with plugin
// recipients; the decoded Bech32 HRP (trailing '-') decides which one it is.
bool is_plugin_identity_text(std::string_view text) {
    try {
        detail::Decoded d = detail::unbech32(trim_ascii(text));
        return plugin::is_identity_hrp(d.hrp);
    } catch (...) {
        return false;
    }
}
bool valid_utf8(std::string_view s) {
    std::size_t i = 0;
    while (i < s.size()) {
        auto c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) { ++i; continue; }
        int n = 0; unsigned cp = 0;
        if ((c & 0xE0) == 0xC0) { n = 1; cp = c & 0x1F; }
        else if ((c & 0xF0) == 0xE0) { n = 2; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { n = 3; cp = c & 0x07; }
        else return false;
        if (i + static_cast<std::size_t>(n) >= s.size()) return false;
        for (int k = 1; k <= n; ++k) {
            auto cc = static_cast<unsigned char>(s[i + static_cast<std::size_t>(k)]);
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3F);
        }
        if ((n == 1 && cp < 0x80) || (n == 2 && cp < 0x800) || (n == 3 && cp < 0x10000) || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        i += static_cast<std::size_t>(n) + 1;
    }
    return true;
}
// Validates a path-based input before it is opened: directories are never
// accepted as payload/key inputs (even though some platforms let ifstream open
// them and read EOF), and on POSIX only regular files, FIFOs and character
// devices (for example /dev/stdin or process-substitution paths) are allowed.
void require_input_path(const std::string& path, const char* what) {
#ifdef _WIN32
    const DWORD attrs = ::GetFileAttributesW(widen(path).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES)
        throw Error(std::string("cannot open ") + what + " file: " + win_error_text(::GetLastError()));
    std::error_code ec;
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) || std::filesystem::is_directory(fs_path(path), ec))
        throw Error(std::string(what) + " is a directory, not an input file: " + path);
#else
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0)
        throw Error(std::string("cannot open ") + what + " file: " + std::strerror(errno));
    if (S_ISDIR(st.st_mode))
        throw Error(std::string(what) + " is a directory, not an input file: " + path);
    if (!(S_ISREG(st.st_mode) || S_ISFIFO(st.st_mode) || S_ISCHR(st.st_mode)))
        throw Error(std::string(what) + " is not a regular file, pipe or character device: " + path);
#endif
}
std::string read_file(const std::string& path, std::size_t max, const char* what) {
#ifdef _WIN32
    const DWORD attrs = ::GetFileAttributesW(widen(path).c_str());
    std::error_code ec;
    if ((attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY)) ||
        std::filesystem::is_directory(fs_path(path), ec))
        throw Error(std::string(what) + ": path is a directory: " + path);
#else
    struct stat st {};
    if (::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode))
        throw Error(std::string(what) + ": path is a directory: " + path);
#endif
    std::ifstream f(fs_path(path), std::ios::binary);
    require(f.good(), what);
    std::string data;
    data.reserve(4096);
    std::array<char, 65536> buf{};
    struct BufCleanser {
        std::array<char, 65536>& b;
        ~BufCleanser() { OPENSSL_cleanse(b.data(), b.size()); }
    } cleanse_buf{buf};
    while (f) {
        f.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const auto n = f.gcount();
        require(data.size() + static_cast<std::size_t>(n) <= max, "key file too large");
        data.append(buf.data(), static_cast<std::size_t>(n));
    }
    require(f.eof() && !f.bad(), "key file read failed");
    return data;
}
std::vector<std::string> split_lines(std::string_view text) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start <= text.size()) {
        const auto nl = text.find('\n', start);
        const auto end = nl == std::string_view::npos ? text.size() : nl;
        std::string_view line = text.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        out.emplace_back(line);
        if (nl == std::string_view::npos) break;
        start = nl + 1;
    }
    return out;
}
// Minimal strict standard-base64 decoder used only to classify SSH key lines.
int b64val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
bool b64_decode_std(std::string_view s, std::string& out) {
    if (s.empty() || s.size() % 4 != 0) return false;
    out.clear();
    out.reserve(s.size() / 4 * 3);
    for (std::size_t i = 0; i < s.size(); i += 4) {
        int a = b64val(s[i]), b = b64val(s[i + 1]);
        if (a < 0 || b < 0) return false;
        const bool last = i + 4 == s.size();
        char c = s[i + 2], d = s[i + 3];
        out.push_back(static_cast<char>((a << 2) | (b >> 4)));
        if (c == '=') {
            if (!last || d != '=' || (b & 15) != 0) return false;
        } else {
            int cv = b64val(c);
            if (cv < 0) return false;
            out.push_back(static_cast<char>(((b & 15) << 4) | (cv >> 2)));
            if (d == '=') { if (!last || (cv & 3) != 0) return false; }
            else {
                int dv = b64val(d);
                if (dv < 0) return false;
                out.push_back(static_cast<char>(((cv & 3) << 6) | dv));
            }
        }
    }
    return true;
}
bool ssh_line_unsupported(std::string_view line, std::string& type_out) {
    line = trim_ascii(line);
    auto sp = line.find_first_of(" \t");
    if (sp == std::string_view::npos) return false;
    std::string_view type = line.substr(0, sp), rest = line.substr(sp);
    while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) rest.remove_prefix(1);
    auto sp2 = rest.find_first_of(" \t");
    std::string_view token = rest.substr(0, sp2);
    if (type.size() < 4 || token.empty()) return false;
    std::string blob;
    if (!b64_decode_std(token, blob)) return false;
    std::string_view b(blob);
    std::size_t pos = 0;
    auto rd32 = [&](std::uint32_t& v) {
        if (b.size() - pos < 4) return false;
        v = (static_cast<std::uint32_t>(static_cast<unsigned char>(b[pos])) << 24) |
            (static_cast<std::uint32_t>(static_cast<unsigned char>(b[pos + 1])) << 16) |
            (static_cast<std::uint32_t>(static_cast<unsigned char>(b[pos + 2])) << 8) |
            static_cast<unsigned char>(b[pos + 3]);
        pos += 4;
        return true;
    };
    std::uint32_t len = 0;
    if (!rd32(len) || len > b.size() - pos) return false;
    std::string_view inner = b.substr(pos, len);
    pos += len;
    if (inner != type) return false;
    if (inner == "ssh-ed25519") return false;
    if (inner == "ssh-rsa") {
        auto mpint = [&](std::string_view& v) {
            std::uint32_t l = 0;
            if (!rd32(l) || l > b.size() - pos) return false;
            v = b.substr(pos, l);
            pos += l;
            return true;
        };
        std::string_view e, n;
        if (!mpint(e) || !mpint(n) || pos != b.size()) return false;
        std::size_t i = 0;
        while (i < n.size() && n[i] == '\0') ++i;
        if (i == n.size()) return false;
        std::size_t bits = (n.size() - i - 1) * 8;
        unsigned char top = static_cast<unsigned char>(n[i]);
        int extra = 0;
        while (top) { ++extra; top >>= 1; }
        bits += static_cast<std::size_t>(extra);
        if (bits < 2048) { type_out = std::string(inner); return true; }
        return false;
    }
    type_out = std::string(inner);
    return true;
}
std::vector<std::string> load_recipients(const std::vector<std::string>& paths) {
    std::vector<std::string> result;
    for (const auto& path : paths) {
        require(path != "-", "key file from stdin not supported");
        std::string data = read_file(path, 16u << 20, "cannot open recipient file");
        std::size_t start = 0, line_no = 0;
        bool any = false;
        while (start <= data.size()) {
            const auto nl = data.find('\n', start);
            const auto end = nl == std::string::npos ? data.size() : nl;
            std::string_view line(data.data() + start, end - start);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            ++line_no;
            if (!line.empty() && line.front() != '#') {
                require(valid_utf8(line), "recipient file is not valid UTF-8");
                require(line.size() <= 8192, "recipient file line is too long");
                require(!line.starts_with("AGE-") && !has_prefix_ci(line, "bloomseal-secret-key-") &&
                            !has_prefix_ci(line, "age-secret-key-") && !is_plugin_identity_text(line),
                        "apparent identity found in recipients file");
                std::string unsupported_type;
                if (ssh_line_unsupported(line, unsupported_type)) {
                    std::cerr << "bloom-seal: warning: ignoring unsupported SSH key of type \""
                              << detail::sanitize_terminal_text(unsupported_type, 128)
                              << "\" in recipient file at line " << line_no << "\n";
                } else {
                    result.emplace_back(line);
                    any = true;
                }
            }
            if (nl == std::string::npos) break;
            start = nl + 1;
        }
        require(any, "no recipients found in recipient file");
    }
    return result;
}

std::string prompt_line_checked(std::string_view label, bool allow_empty = false) {
    std::string value, error;
    const auto status = detail::prompt_terminal(label, false, value, error);
    switch (status) {
    case detail::PromptStatus::ok:
        if (!allow_empty && value.empty()) { active_wipe(value); throw Error("empty or unavailable passphrase"); }
        return value;
    case detail::PromptStatus::no_terminal:
        throw Error("no terminal; use --passphrase-file or a terminal");
    case detail::PromptStatus::too_long:
        throw Error("passphrase too long");
    case detail::PromptStatus::eof:
        throw Error("empty or unavailable passphrase");
    case detail::PromptStatus::timeout:
        throw Error("terminal prompt timed out");
    case detail::PromptStatus::error:
        throw Error(error.empty() ? "terminal input failed" : error);
    }
    throw Error("terminal input failed");
}

std::string generate_and_confirm_passphrase() {
    std::string generated = detail::generate_passphrase();
    try {
        std::string message = "Generated passphrase: " + generated + "\nStore it now; it cannot be recovered.\n";
        WipeString wipe_message{message};
        std::string error;
        if (detail::write_terminal(message, error) != detail::PromptStatus::ok) {
            throw Error("no terminal; --generate-passphrase needs a terminal to display the passphrase securely");
        }
        std::string confirmation = prompt_line_checked("Retype generated passphrase to confirm: ", true);
        WipeString wipe_confirmation{confirmation};
        if (!constant_time_equal(generated, confirmation)) throw Error("generated passphrase confirmation does not match");
        return generated;
    } catch (...) {
        active_wipe(generated);
        throw;
    }
}

std::string password_from_file(const std::string& path) {
    if (path == "-") throw Error("passphrase file cannot be '-' (stdin carries input data); use -p or a regular file");
    require_input_path(path, "passphrase");
    std::ifstream f(fs_path(path), std::ios::binary);
    std::string s;
    s.reserve(4096);
    try {
        require(f.good(), "cannot open passphrase file");
        char c;
        while (f.get(c) && c != '\n') {
            require(s.size() < 4096, "passphrase too long");
            s += c;
        }
        require(!f.bad(), "passphrase read failed");
        if (s.ends_with('\r')) s.pop_back();
        require(f.peek() == EOF, "passphrase file must contain one line");
        require(!s.empty(), "empty passphrase");
        return s;
    } catch (...) {
        active_wipe(s);
        throw;
    }
}

std::string prompt_secret(const std::string& label) { return prompt_line_checked(label); }

void parse_identity_lines(std::string_view text, std::vector<std::string>& out) {
    std::size_t found = 0;
    auto lines = split_lines(text);
    for (std::size_t i = 0; i < lines.size(); ++i) {
        std::string& line = lines[i];
        if (line.empty() || line.front() == '#') continue;
        require(valid_utf8(line), "identity file is not valid UTF-8");
        require(line.size() <= 65536, "identity file line is too long");
        if (line.starts_with("-----BEGIN ")) {
            // SSH private key PEM block inside a (possibly commented) bundle,
            // for example a plain keyring export. Whole-file PEM input is
            // already handled by load_identities() before this function.
            std::string pem = line + "\n";
            bool closed = false;
            std::size_t j = i + 1;
            for (; j < lines.size(); ++j) {
                require(pem.size() + lines[j].size() + 1 <= (1u << 20), "PEM block in identity file too large");
                pem += lines[j];
                pem += "\n";
                if (lines[j].starts_with("-----END ")) { closed = true; break; }
            }
            require(closed, "unterminated PEM block in identity file");
            try {
                (void)derive_recipient(pem); // validates the key and rejects encrypted keys
            } catch (...) {
                active_wipe(pem);
                throw;
            }
            out.push_back(std::move(pem));
            ++found;
            i = j;
            continue;
        }
        if (looks_like_native_identity(line)) {
            const std::string_view t = trim_for_native(line);
            (void)derive_native_recipient(t); // validate Bech32m checksum and length eagerly
            out.emplace_back(t);
            ++found;
            continue;
        }
        if (looks_like_native_any(line)) throw Error("apparent native recipient found in identities file");
        if (is_plugin_identity_text(line)) {
            out.push_back(std::move(line));
            ++found;
            continue;
        }
        // Canonical BLOOMSEAL-SECRET-KEY-* and legacy AGE-SECRET-KEY-* identities.
        if (has_prefix_ci(line, "bloomseal-secret-key-") || has_prefix_ci(line, "age-secret-key-")) {
            (void)derive_recipient(line); // validate checksum and length eagerly
            out.push_back(std::move(line));
            ++found;
            continue;
        }
        if (has_prefix_ci(line, "bloomseal-") || has_prefix_ci(line, "age1")) {
            throw Error("apparent recipient found in identities file");
        }
        throw Error("unknown identity type in identity file");
    }
    require(found > 0, "no identities found in identity file");
}

// Loads identity strings for the library: native/plugin identity lines, whole
// SSH private key PEM blocks, and passphrase-encrypted age identity files
// (detected by content and decrypted after a secure terminal prompt).
std::vector<std::string> load_identities(const std::vector<std::string>& paths, const Policy& policy) {
    std::vector<std::string> result;
    constexpr std::string_view armor_header = "-----BEGIN AGE ENCRYPTED FILE-----";
    for (const auto& path : paths) {
        require(path != "-", "key file from stdin not supported");
        std::string data = read_file(path, 16u << 20, "cannot open key file");
        WipeString wipe_data{data};
        std::string_view head(data.data(), std::min(data.size(), std::size_t(1024) + armor_header.size()));
        std::string_view trimmed = trim_ascii(head);
        const bool armored = trimmed.starts_with(armor_header);
        const bool binary = data.starts_with("age-encryption.org/");
        if (armored || binary) {
            std::string pass = prompt_secret("Enter passphrase for identity file \"" + path + "\": ");
            WipeString wipe{pass};
            TempFile plain;
            // Local passphrase-encrypted identity files are credential containers,
            // not the data being protected: unlock them under compatibility rules
            // (still bounded by the hard scrypt cap) even when the data policy is
            // hybrid-only or requires post-quantum recipients.
            Policy inner_policy = make_policy(Profile::compatibility);
            inner_policy.allow_plugins = policy.allow_plugins;
            try {
                decrypt_call([&] {
                    if (armored) {
                        std::istringstream cipher(data);
                        TempFile bin;
                        decrypt_call([&] { dearmor(cipher, bin.stream); }, &bin.stream);
                        bin.rewind();
                        decrypt(bin.stream, plain.stream, {}, pass, inner_policy);
                    } else {
                        std::istringstream cipher(data);
                        decrypt(cipher, plain.stream, {}, pass, inner_policy);
                    }
                });
            } catch (const AuthenticationError& e) {
                throw DecryptError(std::string("failed to decrypt identity file: ") + e.what());
            } catch (const DecryptError& e) {
                throw DecryptError(std::string("failed to decrypt identity file: ") + e.what());
            } catch (const PolicyError& e) {
                throw Error(std::string("failed to decrypt identity file: ") + e.what());
            }
            plain.rewind();
            std::string contents;
            std::array<char, 65536> buf{};
            while (plain.stream) {
                plain.stream.read(buf.data(), static_cast<std::streamsize>(buf.size()));
                const auto n = plain.stream.gcount();
                require(contents.size() + static_cast<std::size_t>(n) <= (16u << 20), "identity file too long");
                contents.append(buf.data(), static_cast<std::size_t>(n));
            }
            require(plain.stream.eof() && !plain.stream.bad(), "identity file read failed");
            OPENSSL_cleanse(buf.data(), buf.size());
            try { parse_identity_lines(contents, result); } catch (...) { active_wipe(contents); throw; }
            active_wipe(contents);
            continue;
        }
        if (trimmed.starts_with("-----BEGIN")) {
            // SSH private key PEM block, parsed by the library. Copy so the
            // wiping guard can cleanse this file buffer; callers wipe result.
            result.push_back(data);
            continue;
        }
        parse_identity_lines(data, result);
    }
    return result;
}

std::string json_string(std::string_view s) {
    std::string r = "\"";
    for (unsigned char c : s) {
        switch (c) {
        case '"': r += "\\\""; break;
        case '\\': r += "\\\\"; break;
        case '\n': r += "\\n"; break;
        case '\r': r += "\\r"; break;
        case '\t': r += "\\t"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                r += buf;
            } else {
                r += static_cast<char>(c);
            }
        }
    }
    return r + '"';
}

// ---------------------------------------------------------------------------
// Armor/header replay helpers and deprecation warnings.
// ---------------------------------------------------------------------------
class ReplayStream {
    ReplayBuf buffer_;
    std::istream stream_;
public:
    ReplayStream(std::string prefix, std::streambuf* source) : buffer_(std::move(prefix), source), stream_(&buffer_) {}
    ReplayStream(const ReplayStream&) = delete;
    ReplayStream& operator=(const ReplayStream&) = delete;
    std::istream& stream() { return stream_; }
};

struct ArmorPrefix {
    std::string prefix;
    bool armored = false;
};

// Peeks up to 1024 bytes of leading ASCII whitespace plus the armor marker.
// The consumed bytes are returned in prefix and must be replayed before reading.
ArmorPrefix peek_armor_prefix(std::istream& in) {
    constexpr std::string_view armor_header = "-----BEGIN AGE ENCRYPTED FILE-----";
    auto ascii_space = [](unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; };
    ArmorPrefix out;
    out.prefix.reserve(1024 + armor_header.size());
    std::size_t ws = 0;
    while (ws < 1024) {
        const int c = in.peek();
        if (c == std::char_traits<char>::eof() || !ascii_space(static_cast<unsigned char>(c))) break;
        out.prefix.push_back(static_cast<char>(in.get()));
        ++ws;
    }
    bool too_much_whitespace = false;
    if (ws == 1024) {
        const int c = in.peek();
        too_much_whitespace = c != std::char_traits<char>::eof() && ascii_space(static_cast<unsigned char>(c));
    }
    if (!too_much_whitespace) {
        for (std::size_t i = 0; i < armor_header.size(); ++i) {
            const int c = in.peek();
            if (c == std::char_traits<char>::eof()) break;
            out.prefix.push_back(static_cast<char>(in.get()));
        }
    }
    out.armored = !too_much_whitespace && out.prefix.size() >= ws + armor_header.size() &&
                  std::string_view(out.prefix).substr(ws, armor_header.size()) == armor_header;
    return out;
}

std::string armor_string(const std::string& binary) {
    std::istringstream in(binary);
    std::ostringstream out;
    armor(in, out);
    return out.str();
}

std::string dearmor_string(const std::string& armored) {
    std::istringstream in(armored);
    std::ostringstream out;
    dearmor(in, out);
    return out.str();
}

struct HeaderPrefix {
    std::string prefix;
    bool complete = false;
};

// Reads a bounded binary age v1 header prefix from `in` until the MAC line
// ("--- ...\n") is complete or the policy header limit is reached. Used only to
// print deprecation warnings from the unauthenticated header; the prefix is
// always replayed so decryption sees the identical byte stream.
HeaderPrefix peek_header_prefix(std::istream& in, std::size_t limit) {
    constexpr std::string_view magic = "age-encryption.org/v1\n";
    HeaderPrefix out;
    out.prefix.reserve(std::min<std::size_t>(limit + 1, 8192));
    for (char expected : magic) {
        const int got = in.peek();
        if (got == std::char_traits<char>::eof() || got != static_cast<unsigned char>(expected)) return out;
        out.prefix.push_back(static_cast<char>(in.get()));
    }
    std::size_t line_start = out.prefix.size();
    while (out.prefix.size() <= limit) {
        const int got = in.get();
        if (got == std::char_traits<char>::eof()) break;
        out.prefix.push_back(static_cast<char>(got));
        if (got == '\n') {
            if (out.prefix.size() - line_start >= 4 && out.prefix.compare(line_start, 4, "--- ") == 0) {
                out.complete = true;
                break;
            }
            line_start = out.prefix.size();
        }
    }
    return out;
}

void print_source_deprecation_warning(const HeaderInfo& info); // defined with migration helpers

// Peeks the header prefix and replaces `in` with a stream replaying it. No
// warning is emitted here: deprecation warnings are emitted only after the
// caller has authenticated the ciphertext (never from an unauthenticated header).
struct HeaderReplayState {
    std::unique_ptr<ReplayStream> replay;
    std::string header_text;
    bool complete = false;
};
HeaderReplayState peek_header_replay(std::istream*& in, const Policy& policy) {
    const PolicyLimits limits = resolve_policy(policy);
    HeaderPrefix hp = peek_header_prefix(*in, limits.max_header_bytes);
    HeaderReplayState state;
    state.header_text = hp.prefix;
    state.complete = hp.complete;
    state.replay = std::make_unique<ReplayStream>(std::move(hp.prefix), in->rdbuf());
    in = &state.replay->stream();
    return state;
}
void emit_authenticated_header_warning(const HeaderReplayState& state, const Policy& policy) {
    if (!state.complete) return;
    try {
        std::istringstream header_only(state.header_text);
        print_source_deprecation_warning(inspect(header_only, policy));
    } catch (const std::exception&) {
        // Ignore; the decrypt call already succeeded and validated the header.
    }
}

// Prints explicit deprecation warnings for classical recipient types that the
// policy would accept. Refused classical recipients are reported by the library
// PolicyError instead of a warning.
void warn_deprecated_recipients(const std::vector<std::string>& recipients, const Policy& policy) {
    const PolicyLimits limits = resolve_policy(policy);
    if (!limits.encryption_allowed) return;
    std::vector<std::string> seen;
    for (const auto& r : recipients) {
        // `encrypt -i` may pass plugin identities (BLOOMSEAL-PLUGIN-... or the
        // legacy AGE-PLUGIN-... form) as recipients; they are handled by the
        // plugin add-identity path and carry no static label. Identity strings
        // and PEM keys carry no static recipient label either.
        if (r.starts_with("-----BEGIN") || is_plugin_identity_text(r) ||
            has_prefix_ci(r, "bloomseal-secret-key-") || has_prefix_ci(r, "age-secret-key-") ||
            has_prefix_ci(r, "age-") || has_prefix_ci(r, "bloomseal-sk-")) continue;
        const RecipientInfo info = describe_recipient(r);
        if (!info.deprecated) continue;
        if (!(limits.allow_legacy_encryption && !limits.require_pq)) continue;
        if (std::find(seen.begin(), seen.end(), info.kind) != seen.end()) continue;
        seen.push_back(info.kind);
        std::cerr << "bloom-seal: warning: " << info.kind
                  << " is a deprecated classical recipient type; classical encryption requires --allow-legacy and may be removed in a future release\n";
    }
}

// ---------------------------------------------------------------------------
// Local keyring commands (age passphrase-encrypted identity bundles).
// ---------------------------------------------------------------------------
class CleanseGuard {
    std::string& value_;
public:
    explicit CleanseGuard(std::string& value) : value_(value) {}
    ~CleanseGuard() { if (!value_.empty()) OPENSSL_cleanse(value_.data(), value_.size()); }
    CleanseGuard(const CleanseGuard&) = delete;
    CleanseGuard& operator=(const CleanseGuard&) = delete;
};

// Cross-process exclusive lock for keyring mutation transactions
// (init/import/remove/rotate/restore). POSIX locks the keyring directory with
// flock(2) so the lock spans the complete read-modify-replace transaction and
// leaves no sidecar file; Windows uses an exclusive LockFileEx on
// "<keyring>.lock". Held for the full transaction so concurrent mutations are
// serialized instead of silently losing updates.
class KeyringLock {
#ifdef _WIN32
    HANDLE handle_ = INVALID_HANDLE_VALUE;
public:
    explicit KeyringLock(const std::string& keyring_path) {
        require(!keyring_path.empty() && keyring_path != "-", "keyring path must name a file");
        const std::string lock_path = keyring_path + ".lock";
        handle_ = ::CreateFileW(widen(lock_path).c_str(), GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                OPEN_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
        require(handle_ != INVALID_HANDLE_VALUE, "cannot open keyring lock file: " + win_error_text(::GetLastError()));
        OVERLAPPED overlap{};
        if (!::LockFileEx(handle_, LOCKFILE_EXCLUSIVE_LOCK, 0, MAXDWORD, MAXDWORD, &overlap)) {
            const DWORD err = ::GetLastError();
            ::CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
            throw Error("cannot lock keyring: " + win_error_text(err));
        }
    }
    ~KeyringLock() {
        if (handle_ != INVALID_HANDLE_VALUE) {
            OVERLAPPED overlap{};
            (void)::UnlockFileEx(handle_, 0, MAXDWORD, MAXDWORD, &overlap);
            (void)::CloseHandle(handle_);
        }
    }
#else
    int fd_ = -1;
public:
    explicit KeyringLock(const std::string& keyring_path) {
        require(!keyring_path.empty() && keyring_path != "-", "keyring path must name a file");
        const std::string dir = directory_of(keyring_path);
        int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_DIRECTORY
        flags |= O_DIRECTORY;
#endif
        fd_ = ::open(dir.c_str(), flags);
        if (fd_ < 0) throw Error("cannot open keyring directory for locking: " + std::string(std::strerror(errno)));
        while (::flock(fd_, LOCK_EX) != 0) {
            if (errno == EINTR) continue;
            const int e = errno;
            ::close(fd_);
            fd_ = -1;
            throw Error("cannot lock keyring: " + std::string(std::strerror(e)));
        }
    }
    ~KeyringLock() {
        if (fd_ >= 0) {
            (void)::flock(fd_, LOCK_UN);
            (void)::close(fd_);
        }
    }
#endif
public:
    KeyringLock(const KeyringLock&) = delete;
    KeyringLock& operator=(const KeyringLock&) = delete;
};

struct KeyringSession {
    keyring::Bundle bundle;
    std::string secret; // active provider passphrase used to re-encrypt on rewrite
    keychain::Config keychain;
    bool keychain_created = false;
    ~KeyringSession() { if (!secret.empty()) OPENSSL_cleanse(secret.data(), secret.size()); }
};

keychain::Config keychain_config(const KeyringArgs& k) {
    keychain::Config config;
    config.account = k.keychain_account;
    config.path = k.keychain_path;
    config.consented = k.consent_keychain;
    return config;
}

std::string generate_and_confirm_recovery_code() {
    std::string generated = detail::generate_passphrase();
    try {
        std::string message = "Generated recovery code: " + generated + "\nStore it now; it cannot be recovered or shown again.\n";
        WipeString wipe_message{message};
        std::string error;
        if (detail::write_terminal(message, error) != detail::PromptStatus::ok) {
            throw Error("no terminal; --generate-recovery-code needs a terminal to display the code securely");
        }
        std::string confirmation = prompt_line_checked("Retype generated recovery code to confirm: ", true);
        WipeString wipe_confirmation{confirmation};
        if (!constant_time_equal(generated, confirmation)) throw Error("generated recovery code confirmation does not match");
        return generated;
    } catch (...) {
        active_wipe(generated);
        throw;
    }
}

// Keyring passphrase for a new keyring (init/restore) or a freshly created
// keychain item. For --provider keychain a random 128-bit passphrase is stored
// in the OS keychain (requires explicit consent in the config).
std::string new_keyring_secret(const KeyringArgs& k, const keychain::Config& config, bool& keychain_created) {
    keychain_created = false;
    if (k.provider == "keychain") {
        std::string secret = detail::generate_passphrase();
        try {
            keychain::add(config, secret);
        } catch (...) {
            active_wipe(secret);
            throw;
        }
        keychain_created = true;
        return secret;
    }
    if (!k.passphrase_file.empty()) return password_from_file(k.passphrase_file);
    std::string first = prompt_secret("New keyring passphrase: ");
    WipeString wipe_first{first};
    std::string second = prompt_secret("Confirm keyring passphrase: ");
    WipeString wipe_second{second};
    require(constant_time_equal(first, second), "passphrases differ");
    // Copy into an unguarded result before the guards wipe the prompt buffers:
    // returning `first` directly could let NRVO alias the return object with the
    // guarded local, which the destructor would then cleanse.
    std::string result = first;
    return result;
}

std::string existing_keyring_secret(const KeyringArgs& k, const keychain::Config& config) {
    if (k.provider == "keychain") return keychain::get(config);
    if (!k.passphrase_file.empty()) return password_from_file(k.passphrase_file);
    return prompt_secret("Enter keyring passphrase: ");
}

std::unique_ptr<KeyringSession> open_keyring_session(const KeyringArgs& k) {
    if (k.keyring_path.empty() || k.keyring_path == "-") throw Error("keyring path must name a file");
    std::string data = read_file(k.keyring_path, 16u << 20, "cannot open keyring file");
    auto session = std::make_unique<KeyringSession>();
    session->keychain = keychain_config(k);
    session->secret = existing_keyring_secret(k, session->keychain);
    try {
        session->bundle = keyring::decrypt_bundle(data, session->secret);
    } catch (const PolicyError&) {
        throw;
    } catch (const DecryptError&) {
        throw;
    } catch (const Error& e) {
        // AuthenticationError (wrong passphrase) and malformed/corrupted keyring
        // content are both decryption-category failures (exit 3).
        throw DecryptError(std::string("cannot unlock keyring: ") + e.what());
    }
    keyring::assign_missing_names(session->bundle);
    return session;
}

// Encrypts the bundle as a standard age passphrase file and verifies the
// round-trip by decrypting and comparing the canonical serialization before
// anything is published.
std::string seal_bundle_verified(const keyring::Bundle& bundle, std::string_view secret, bool verify = true) {
    keyring::validate_bundle(bundle);
    std::string sealed = keyring::encrypt_bundle(bundle, secret);
    if (!verify) return sealed;
    keyring::Bundle check = keyring::decrypt_bundle(sealed, secret);
    keyring::assign_missing_names(check);
    std::string expected = keyring::serialize_bundle(bundle);
    WipeString wipe_expected{expected};
    std::string actual = keyring::serialize_bundle(check);
    WipeString wipe_actual{actual};
    for (auto& e : check.entries) {
        if (!e.material.empty()) {
            active_wipe(e.material);
            e.material.clear();
        }
    }
    if (expected != actual) throw Error("keyring encryption round-trip verification failed");
    return sealed;
}

void write_public_file(const std::string& path, const std::string& data) {
    check_output_destination(path, "");
    TempFile out(path);
    out.stream.write(data.data(), static_cast<std::streamsize>(data.size()));
    out.publish(path);
}

void write_keyring_replace(const std::string& path, const std::string& data) {
    check_replace_destination(path);
    TempFile out(path);
    out.stream.write(data.data(), static_cast<std::streamsize>(data.size()));
    out.replace(path);
}

std::optional<std::size_t> find_entry_index(const keyring::Bundle& bundle, std::string_view name) {
    for (std::size_t i = 0; i < bundle.entries.size(); ++i) {
        if (bundle.entries[i].name == name) return i;
    }
    return std::nullopt;
}

std::vector<const keyring::Entry*> select_entries(const keyring::Bundle& bundle, const std::vector<std::string>& names) {
    if (names.empty()) {
        std::vector<const keyring::Entry*> all;
        for (const auto& e : bundle.entries) all.push_back(&e);
        return all;
    }
    std::set<std::string> wanted;
    for (const auto& n : names) {
        if (!find_entry_index(bundle, n).has_value()) throw Error("no keyring entry named '" + n + "'");
        wanted.insert(n);
    }
    std::vector<const keyring::Entry*> selected;
    for (const auto& e : bundle.entries) {
        if (wanted.count(e.name) != 0) selected.push_back(&e);
    }
    return selected;
}

std::string keyring_list_text(const keyring::Bundle& bundle) {
    std::string out;
    for (const auto& e : bundle.entries) {
        out += "Name: " + e.name + "\n";
        out += "Entry: " + std::string(e.has_private ? "identity" : "recipient") + " (" + std::string(keyring::kind_name(e.kind)) + ")\n";
        out += "Recipient: " + (e.recipient.empty() ? std::string("(none)") : e.recipient) + "\n";
        out += "Fingerprint: " + e.fingerprint + "\n";
        out += "Protection: " + std::string(keyring::protection_name(e.protection)) + "\n";
        out += "Deprecated: " + std::string(e.protection == keyring::Protection::classical ? "yes" : "no") + "\n\n";
    }
    return out;
}

std::string keyring_list_json(const keyring::Bundle& bundle) {
    std::string out = "[";
    for (std::size_t i = 0; i < bundle.entries.size(); ++i) {
        const auto& e = bundle.entries[i];
        if (i) out += ",";
        out += "{\"name\":" + json_string(e.name) + ",\"entry\":" + json_string(e.has_private ? "identity" : "recipient") +
               ",\"type\":" + json_string(keyring::kind_name(e.kind)) + ",\"recipient\":" + json_string(e.recipient) +
               ",\"fingerprint\":" + json_string(e.fingerprint) + ",\"protection\":" + json_string(keyring::protection_name(e.protection)) +
               ",\"deprecated\":" + (e.protection == keyring::Protection::classical ? "true" : "false") + "}";
    }
    out += "]\n";
    return out;
}

// Reads an import file: plain identity/recipient bundle text, SSH private key
// PEM, or a passphrase-encrypted age identity file (prompted on the terminal).
std::vector<keyring::Entry> parse_import_file(const std::string& path) {
    if (path == "-") throw Error("keyring import does not read stdin; pass a file path");
    std::string data = read_file(path, 16u << 20, "cannot open import file");
    WipeString wipe_data{data};
    std::string_view head(data.data(), std::min(data.size(), std::size_t(1024) + 64));
    constexpr std::string_view armor_header = "-----BEGIN AGE ENCRYPTED FILE-----";
    const std::string_view trimmed = trim_ascii(head);
    const bool armored = trimmed.starts_with(armor_header);
    const bool binary = data.starts_with("age-encryption.org/");
    if (armored || binary) {
        std::string pass = prompt_secret("Enter passphrase for identity file \"" + path + "\": ");
        WipeString wipe_pass{pass};
        std::string ciphertext;
        try {
            if (armored) {
                decrypt_call([&] { ciphertext = dearmor_string(data); });
            } else {
                ciphertext = data;
            }
            keyring::Bundle parsed = keyring::decrypt_bundle(ciphertext, pass);
            return std::move(parsed.entries);
        } catch (const PolicyError&) {
            throw;
        } catch (const DecryptError& e) {
            throw DecryptError(std::string("failed to decrypt identity file: ") + e.what());
        } catch (const Error& e) {
            throw DecryptError(std::string("failed to decrypt identity file: ") + e.what());
        }
    }
    keyring::Bundle parsed = keyring::parse_bundle(data);
    return std::move(parsed.entries);
}

void keyring_init(const KeyringArgs& k) {
    KeyringLock lock(k.keyring_path);
    check_output_destination(k.keyring_path, "");
    auto session = std::make_unique<KeyringSession>();
    session->keychain = keychain_config(k);
    session->secret = new_keyring_secret(k, session->keychain, session->keychain_created);
    try {
        std::string sealed = seal_bundle_verified(session->bundle, session->secret);
        TempFile out(k.keyring_path);
        out.stream.write(sealed.data(), static_cast<std::streamsize>(sealed.size()));
        out.publish(k.keyring_path);
    } catch (...) {
        // Roll back a keychain item created by this failed init so a retry can
        // create the item again.
        if (session->keychain_created) {
            try { keychain::remove(session->keychain); } catch (...) {}
        }
        throw;
    }
    std::cerr << "Initialized keyring " << k.keyring_path << " (provider: " << k.provider << ").\n";
}

void keyring_list(const KeyringArgs& k, const StdState& stdio) {
    if (stdio.stdout_closed) throw Error("standard output is closed");
    auto session = open_keyring_session(k);
    write_stdout(k.json ? keyring_list_json(session->bundle) : keyring_list_text(session->bundle));
}

void keyring_import(const KeyringArgs& k) {
    KeyringLock lock(k.keyring_path);
    check_replace_destination(k.keyring_path);
    auto session = open_keyring_session(k);
    std::vector<keyring::Entry> incoming;
    for (const auto& path : k.inputs) {
        auto entries = parse_import_file(path);
        for (auto& e : entries) incoming.push_back(std::move(e));
    }
    for (const auto& r : k.recipients) incoming.push_back(keyring::make_recipient_entry(r, {}));
    require(!incoming.empty(), "no entries to import");
    if (!k.name.empty()) {
        require(incoming.size() == 1, "--name can only be applied to a single imported entry");
        incoming[0].name = k.name;
        incoming[0].explicit_name = true;
    }
    std::string summary;
    for (auto& e : incoming) {
        for (const auto& existing : session->bundle.entries) {
            if (existing.fingerprint == e.fingerprint)
                throw Error("keyring already contains this identity or recipient (entry '" + existing.name + "')");
        }
        if (e.explicit_name) {
            if (find_entry_index(session->bundle, e.name).has_value())
                throw Error("keyring already has an entry named '" + e.name + "'");
        } else {
            const std::string base(keyring::kind_name(e.kind));
            for (std::size_t n = 1;; ++n) {
                std::string candidate = base + "-" + std::to_string(n);
                if (!find_entry_index(session->bundle, candidate).has_value()) {
                    e.name = std::move(candidate);
                    break;
                }
            }
        }
        summary += "Added '" + e.name + "' (" + std::string(keyring::kind_name(e.kind)) + ", fingerprint " + e.fingerprint + ")";
        if (!e.recipient.empty()) summary += " recipient " + e.recipient;
        summary += "\n";
        session->bundle.entries.push_back(std::move(e));
    }
    keyring::validate_bundle(session->bundle);
    std::string sealed = seal_bundle_verified(session->bundle, session->secret, false);
    write_keyring_replace(k.keyring_path, sealed);
    std::cerr << summary;
}

void keyring_remove(const KeyringArgs& k) {
    KeyringLock lock(k.keyring_path);
    check_replace_destination(k.keyring_path);
    auto session = open_keyring_session(k);
    auto idx = find_entry_index(session->bundle, k.name);
    require(idx.has_value(), "no keyring entry named '" + k.name + "'");
    session->bundle.entries.erase(session->bundle.entries.begin() + static_cast<std::ptrdiff_t>(*idx));
    keyring::validate_bundle(session->bundle);
    std::string sealed = seal_bundle_verified(session->bundle, session->secret, false);
    write_keyring_replace(k.keyring_path, sealed);
    std::cerr << "Removed '" << k.name << "' from keyring " << k.keyring_path << ".\n";
}

std::string output_passphrase(const KeyringArgs& k, const char* label, const char* confirm_label) {
    if (k.generate_recovery_code) return generate_and_confirm_recovery_code();
    if (!k.backup_passphrase_file.empty()) return password_from_file(k.backup_passphrase_file);
    std::string first = prompt_secret(label);
    WipeString wipe_first{first};
    std::string second = prompt_secret(confirm_label);
    WipeString wipe_second{second};
    require(constant_time_equal(first, second), "passphrases differ");
    std::string result = first;
    return result;
}

void keyring_export(const KeyringArgs& k, const StdState& stdio, bool recipients_only) {
    const std::string format = recipients_only ? std::string("recipients") : (k.format.empty() ? std::string("encrypted") : k.format);
    if (format == "recipients") {
        const PolicyLimits limits = resolve_policy(k.policy);
        if (!limits.encryption_allowed) throw PolicyError("legacy-decrypt-only profile permits decryption only");
        if ((!k.output_set || k.output == "-") && stdio.stdout_closed) throw Error("standard output is closed");
        if (k.output_set && k.output != "-") check_output_destination(k.output, k.keyring_path);
        auto session = open_keyring_session(k);
        auto selected = select_entries(session->bundle, k.names);
        std::vector<std::pair<const keyring::Entry*, RecipientInfo>> chosen;
        std::vector<std::string> skipped_plugin;
        for (const auto* e : selected) {
            if (e->recipient.empty()) {
                if (!k.names.empty()) throw Error("keyring entry '" + e->name + "' is a plugin identity with no derivable recipient");
                skipped_plugin.push_back(e->name);
                continue;
            }
            RecipientInfo info = describe_recipient(e->recipient);
            if (info.kind == "plugin") {
                if (!limits.allow_plugins) throw PolicyError("plugins are disabled; enable them explicitly to use plugin recipients");
                if (limits.require_pq)
                    throw PolicyError("plugin recipients have unknown protection class and cannot satisfy hybrid-only policy without plugin labels");
            } else if (!info.post_quantum) {
                if (!(limits.allow_legacy_encryption && !limits.require_pq))
                    throw PolicyError("classical encryption requires explicit opt-in");
            }
            chosen.emplace_back(e, std::move(info));
        }
        for (const auto& name : skipped_plugin) {
            std::cerr << "bloom-seal: warning: skipping plugin identity '" << name
                      << "' (no derivable recipient; import the plugin recipient string as a recipient entry)\n";
        }
        require(!chosen.empty(), "no recipients to export");
        std::vector<std::string> kinds_warned;
        for (const auto& c : chosen) {
            if (!c.second.deprecated) continue;
            if (std::find(kinds_warned.begin(), kinds_warned.end(), c.second.kind) != kinds_warned.end()) continue;
            kinds_warned.push_back(c.second.kind);
            std::cerr << "bloom-seal: warning: " << c.second.kind
                      << " is a deprecated classical recipient type; classical encryption requires --allow-legacy and may be removed in a future release\n";
        }
        std::string out;
        if (k.json) {
            out = "[";
            for (std::size_t i = 0; i < chosen.size(); ++i) {
                const auto& c = chosen[i];
                if (i) out += ",";
                const std::string protection = c.second.kind == "plugin" ? "plugin-unknown"
                                             : (c.second.post_quantum ? "hybrid-pq" : "classical");
                out += "{\"name\":" + json_string(c.first->name) + ",\"recipient\":" + json_string(c.second.recipient) +
                       ",\"type\":" + json_string(c.second.kind) +
                       ",\"post_quantum\":" + (c.second.post_quantum ? "true" : "false") +
                       ",\"deprecated\":" + (c.second.deprecated ? "true" : "false") +
                       ",\"protection\":" + json_string(protection) + "}";
            }
            out += "]\n";
        } else {
            for (const auto& c : chosen) out += c.second.recipient + "\n";
        }
        if (k.output_set && k.output != "-") write_public_file(k.output, out);
        else write_stdout(out);
        return;
    }
    // encrypted / plain identity export (identities only; requires -o FILE).
    check_output_destination(k.output, k.keyring_path);
    auto session = open_keyring_session(k);
    auto selected = select_entries(session->bundle, k.names);
    keyring::Bundle out_bundle;
    for (const auto* e : selected) {
        if (!e->has_private) {
            if (!k.names.empty()) throw Error("keyring entry '" + e->name + "' is a recipient, not an identity; use --format recipients");
            continue;
        }
        out_bundle.entries.push_back(keyring::clone_entry(*e));
    }
    require(!out_bundle.entries.empty(), "no identities to export (recipient-only entries are exported with --format recipients)");
    keyring::validate_bundle(out_bundle);
    if (format == "plain") {
        std::string text = keyring::serialize_bundle(out_bundle);
        WipeString wipe_text{text};
        write_public_file(k.output, text);
        std::cerr << "bloom-seal: warning: unencrypted identity export written to " << k.output
                  << " (mode 0600); protect it and delete it when no longer needed\n";
        return;
    }
    std::string pass = output_passphrase(k, "Export passphrase: ", "Confirm export passphrase: ");
    WipeString wipe_pass{pass};
    std::string sealed = seal_bundle_verified(out_bundle, pass);
    if (k.armor) sealed = armor_string(sealed);
    write_public_file(k.output, sealed);
    std::cerr << "Exported " << out_bundle.entries.size() << " identities to " << k.output << " (passphrase-encrypted).\n";
}

void keyring_backup(const KeyringArgs& k) {
    check_output_destination(k.output, k.keyring_path);
    auto session = open_keyring_session(k);
    keyring::Bundle out_bundle;
    for (const auto& e : session->bundle.entries) out_bundle.entries.push_back(keyring::clone_entry(e));
    keyring::validate_bundle(out_bundle);
    std::string pass = output_passphrase(k, "Backup passphrase: ", "Confirm backup passphrase: ");
    WipeString wipe_pass{pass};
    std::string sealed = seal_bundle_verified(out_bundle, pass);
    if (k.armor) sealed = armor_string(sealed);
    write_public_file(k.output, sealed);
    std::cerr << "Backed up " << out_bundle.entries.size() << " keyring entries to " << k.output
              << " (passphrase-encrypted, round-trip verified).\n";
}

void keyring_restore(const KeyringArgs& k) {
    KeyringLock lock(k.keyring_path);
    const std::string& backup_path = k.inputs[0];
    if (backup_path == "-") throw Error("keyring restore requires a file path, not '-'");
    check_output_destination(k.keyring_path, backup_path);
    std::string data = read_file(backup_path, 16u << 20, "cannot open backup file");
    std::string backup_pass;
    if (!k.backup_passphrase_file.empty()) backup_pass = password_from_file(k.backup_passphrase_file);
    else backup_pass = prompt_secret("Backup passphrase or recovery code: ");
    WipeString wipe_backup{backup_pass};
    std::string binary;
    {
        std::string_view head(data.data(), std::min(data.size(), std::size_t(1024) + 64));
        constexpr std::string_view armor_header = "-----BEGIN AGE ENCRYPTED FILE-----";
        if (trim_ascii(head).starts_with(armor_header)) {
            try {
                binary = dearmor_string(data);
            } catch (const std::exception& e) {
                throw DecryptError(std::string("cannot read backup: ") + e.what());
            }
        } else {
            binary = data;
        }
    }
    keyring::Bundle bundle;
    try {
        bundle = keyring::decrypt_bundle(binary, backup_pass);
    } catch (const PolicyError&) {
        throw;
    } catch (const DecryptError&) {
        throw;
    } catch (const Error& e) {
        throw DecryptError(std::string("cannot unlock backup: ") + e.what());
    }
    keyring::assign_missing_names(bundle);
    auto session = std::make_unique<KeyringSession>();
    session->keychain = keychain_config(k);
    session->secret = new_keyring_secret(k, session->keychain, session->keychain_created);
    try {
        std::string sealed = seal_bundle_verified(bundle, session->secret);
        TempFile out(k.keyring_path);
        out.stream.write(sealed.data(), static_cast<std::streamsize>(sealed.size()));
        out.publish(k.keyring_path);
    } catch (...) {
        if (session->keychain_created) {
            try { keychain::remove(session->keychain); } catch (...) {}
        }
        throw;
    }
    std::cerr << "Restored " << bundle.entries.size() << " entries into new keyring " << k.keyring_path << ".\n";
}

void keyring_rotate(const KeyringArgs& k) {
    KeyringLock lock(k.keyring_path);
    check_replace_destination(k.keyring_path);
    auto session = open_keyring_session(k);
    auto idx = find_entry_index(session->bundle, k.name);
    require(idx.has_value(), "no keyring entry named '" + k.name + "'");
    {
        const keyring::Entry& old = session->bundle.entries[*idx];
        require(old.has_private && (old.kind == keyring::EntryKind::native_hybrid || old.kind == keyring::EntryKind::native_legacy),
                "only bloom-seal identities can be rotated; import a new identity and re-encrypt explicitly for SSH or plugin identities");
    }
    const bool legacy = k.kind == "legacy";
    if (legacy) {
        std::cerr << "bloom-seal: warning: --kind legacy creates a deprecated classical X25519 identity; hybrid is the default\n";
    }
    std::string new_name;
    if (!k.new_name.empty()) {
        require(k.new_name != k.name, "--new-name must differ from --name");
        require(!find_entry_index(session->bundle, k.new_name).has_value(), "keyring already has an entry named '" + k.new_name + "'");
        new_name = k.new_name;
    } else {
        for (std::size_t n = 1;; ++n) {
            std::string candidate = k.name + (n == 1 ? "-next" : "-next" + std::to_string(n));
            if (!find_entry_index(session->bundle, candidate).has_value()) {
                new_name = std::move(candidate);
                break;
            }
        }
    }
    auto pair = generate_identity(legacy ? RecipientKind::legacy_x25519 : RecipientKind::hybrid_pq);
    keyring::Entry fresh = keyring::make_identity_entry(pair.identity, new_name);
    const std::string fresh_recipient = fresh.recipient;
    const std::string fresh_fingerprint = fresh.fingerprint;
    session->bundle.entries.push_back(std::move(fresh));
    if (k.retire_old) {
        auto old_idx = find_entry_index(session->bundle, k.name);
        require(old_idx.has_value(), "internal rotation error");
        session->bundle.entries.erase(session->bundle.entries.begin() + static_cast<std::ptrdiff_t>(*old_idx));
    }
    keyring::validate_bundle(session->bundle);
    std::string sealed = seal_bundle_verified(session->bundle, session->secret, false);
    write_keyring_replace(k.keyring_path, sealed);
    std::cerr << "Rotated '" << k.name << "' to new identity '" << new_name << "'\n"
              << "New recipient: " << fresh_recipient << "\n"
              << "New fingerprint: " << fresh_fingerprint << "\n";
    if (k.retire_old) {
        std::cerr << "bloom-seal: warning: old identity '" << k.name << "' was removed from the keyring; ciphertext encrypted to it can no longer be decrypted from this keyring. Re-encrypt existing files with 'keyring rekey' first; old ciphertext copies are never revoked.\n";
    } else {
        std::cerr << "Old identity '" << k.name << "' was kept in the keyring so existing ciphertext remains decryptable; remove it explicitly with 'keyring remove --name " << k.name << "' after re-encrypting.\n";
    }
}

// ---------------------------------------------------------------------------
// Migration/rekey helpers: authenticated source processing, target policy,
// fresh output verification and reporting.
// ---------------------------------------------------------------------------
Policy compatibility_read_policy(const Policy& policy) {
    Policy read_policy = make_policy(Profile::compatibility);
    read_policy.allow_plugins = policy.allow_plugins;
    read_policy.scrypt_max_log_n = policy.scrypt_max_log_n;
    return read_policy;
}

void print_source_deprecation_warning(const HeaderInfo& info) {
    if (info.deprecated_recipient_types.empty()) return;
    std::string types;
    for (const auto& t : info.deprecated_recipient_types) {
        if (!types.empty()) types += ", ";
        types += t;
    }
    std::cerr << "bloom-seal: warning: ciphertext uses deprecated classical recipient type(s): " << types << "\n";
}

std::string join_strings(const std::vector<std::string>& values) {
    std::string out;
    for (const auto& v : values) {
        if (!out.empty()) out += ", ";
        out += v;
    }
    return out;
}

struct TargetSummary {
    bool passphrase = false;
    std::vector<RecipientInfo> recipients;
    bool plugins_present = false;
    std::string format = "bloom-seal-v1";
};

// Static target evaluation for native rekey/migrate targets. Never encrypts;
// checks the profile, recipient count and that every recipient is a native
// recipient string (no mixing with age recipients or identities).
TargetSummary native_target_summary(const std::vector<std::string>& recipients, const Policy& policy) {
    const NativePolicy np = native_policy_for(policy);
    if (!np.allow_encryption) throw PolicyError("legacy-decrypt-only profile permits decryption only");
    if (recipients.empty() || recipients.size() > std::min<std::size_t>(512, np.max_recipients))
        throw Error("invalid recipient count");
    TargetSummary out;
    out.format = "bloom-seal-native-v1";
    for (const auto& r : recipients) {
        const std::string_view t = trim_for_native(r);
        if (is_native_identity(t))
            throw UsageError("a native identity string cannot be passed as a recipient; use -i or the recipient string");
        if (!is_native_recipient(t))
            throw UsageError("--format native requires native recipients (bloomseal-xw1... or bloomseal-p2561...); bloom and other recipient strings are not valid");
        RecipientInfo info;
        info.recipient = std::string(t);
        info.kind = describe_native_recipient(t).suite == NativeSuite::xwing_chacha20poly1305 ? "native-xwing" : "native-mlkem768-p256";
        info.post_quantum = true;
        info.deprecated = false;
        out.recipients.push_back(std::move(info));
    }
    return out;
}

void verify_native_ciphertext_structure(TempFile& cipher, const NativePolicy& np) {
    cipher.rewind();
    NativeHeaderInfo info;
    native_call([&] { info = inspect_native(cipher.stream, np); }, false);
    require(info.recipient_count >= 1 && info.header_bytes > 0, "produced ciphertext structural verification failed");
    cipher.rewind();
}

// Static target policy evaluation used by --inventory and before prompting or
// encrypting in --dry-run / real rekey. It never runs plugins and never
// derives scrypt: plugin labels are only known when the plugin runs.
TargetSummary check_target_policy_static(const std::vector<std::string>& recipients, bool passphrase,
                                         const Policy& policy) {
    const PolicyLimits limits = resolve_policy(policy);
    if (!limits.encryption_allowed) throw PolicyError("legacy-decrypt-only profile permits decryption only");
    TargetSummary out;
    out.passphrase = passphrase;
    if (passphrase) {
        if (limits.require_pq) throw PolicyError("passphrase profile cannot satisfy hybrid-only policy");
        // The emitted passphrase work factor is the fixed default 2^18.
        if (18u > limits.scrypt_max_log_n) throw PolicyError("scrypt work factor exceeds policy limit");
        return out;
    }
    if (recipients.empty() || recipients.size() > limits.max_recipients) throw Error("invalid recipient count");
    bool saw_pq = false, saw_classical = false;
    for (const auto& r : recipients) {
        RecipientInfo info = describe_recipient(r);
        if (info.kind == "plugin") {
            if (!limits.allow_plugins)
                throw PolicyError("plugins are disabled; enable them explicitly to use plugin recipients");
            // Match encrypt()/wrap_file_key(): strict PQ policies refuse opaque
            // plugin recipients before any subprocess could run (also makes
            // --inventory/--dry-run consistent with real encryption).
            if (limits.require_pq)
                throw PolicyError("plugin-provided recipient stanzas cannot satisfy hybrid-only policy: declared labels are not trusted");
            out.plugins_present = true;
        } else {
            if (info.deprecated && !(limits.allow_legacy_encryption && !limits.require_pq))
                throw PolicyError("classical encryption requires explicit opt-in");
            if (limits.require_pq && !info.post_quantum)
                throw PolicyError("classical encryption requires explicit opt-in");
            if (info.post_quantum) saw_pq = true;
            else saw_classical = true;
        }
        out.recipients.push_back(std::move(info));
    }
    if (saw_pq && saw_classical)
        throw PolicyError("incompatible recipients: can't mix post-quantum and classic recipients");
    if (saw_pq && out.plugins_present)
        throw PolicyError("incompatible recipients: can't mix post-quantum and classic recipients");
    return out;
}

std::string recipients_json(const std::vector<RecipientInfo>& infos) {
    std::string out = "[";
    for (std::size_t i = 0; i < infos.size(); ++i) {
        if (i) out += ',';
        out += "{\"kind\":" + json_string(infos[i].kind)
             + ",\"post_quantum\":" + (infos[i].post_quantum ? "true" : "false")
             + ",\"deprecated\":" + (infos[i].deprecated ? "true" : "false") + "}";
    }
    return out + "]";
}

std::string target_summary_json(const TargetSummary& target) {
    std::string out = "{\"format\":" + json_string(target.format) + ",\"type\":";
    out += target.passphrase ? "\"passphrase\"" : "\"recipients\"";
    out += ",\"passphrase\":"; out += target.passphrase ? "true" : "false";
    out += ",\"recipient_count\":" + std::to_string(target.recipients.size());
    out += ",\"recipients\":" + recipients_json(target.recipients);
    out += ",\"plugins_present\":"; out += target.plugins_present ? "true" : "false";
    if (target.passphrase) out += ",\"scrypt_log_n\":18";
    return out + "}";
}

// Decrypts freshly produced binary ciphertext and compares the plaintext
// byte-for-byte with `plain`. Used when the target credential is available
// (passphrase target, or keyring target entries with private identities).
void verify_ciphertext_roundtrip(TempFile& cipher, TempFile& plain, std::uint64_t plain_size,
                                 const std::vector<std::string>& identities, std::string_view password,
                                 const Policy& policy) {
    cipher.rewind();
    plain.rewind();
    CompareBuffer cmp(plain.stream, plain_size);
    std::ostream sink(&cmp);
    try {
        decrypt(cipher.stream, sink, identities, password, compatibility_read_policy(policy));
    } catch (const std::exception& e) {
        throw Error(std::string("produced ciphertext round-trip verification failed: ") + e.what());
    }
    require(sink.good() && cmp.ok(), "produced ciphertext round-trip verification failed: plaintext mismatch");
}

// Structural validation for outputs whose target private key is unavailable:
// parses the freshly produced header and checks shape (cannot authenticate the
// payload without a matching identity; documented limitation).
void verify_ciphertext_structure(TempFile& cipher) {
    cipher.rewind();
    const HeaderInfo info = inspect(cipher.stream, make_policy(Profile::compatibility));
    require(!info.recipient_types.empty() && info.header_bytes > 0,
            "produced ciphertext structural verification failed");
    cipher.rewind();
}

// Armors `binary_cipher` into `out`, then dearmors the produced armor and
// compares it byte-for-byte with the binary ciphertext before publication.
void armor_and_verify(TempFile& binary_cipher, TempFile& out, std::uint64_t cipher_size) {
    binary_cipher.rewind();
    armor(binary_cipher.stream, out.stream);
    out.rewind();
    binary_cipher.rewind();
    CompareBuffer cmp(binary_cipher.stream, cipher_size);
    std::ostream sink(&cmp);
    dearmor(out.stream, sink);
    require(sink.good() && cmp.ok(), "produced armored ciphertext verification failed");
}

struct SourceResult {
    HeaderInfo info;
    bool classified = false;
    bool native = false;
    NativeHeaderInfo native_info;
    std::uint64_t plaintext_size = 0;
    std::unique_ptr<TempFile> plain; // present only when requested
};

// Opens an input (file or stdin), fully authenticates and decrypts the source
// under compatibility rules, and only after successful full verification
// classifies the authenticated header and prints deprecation warnings. Source
// policy judgments never rely on an unauthenticated header. Native inputs are
// detected by their magic/prefix only and are never passed to the age parser;
// age inputs never reach the native parser.
SourceResult authenticate_source(const std::string& path, const StdState& stdio,
                                 const std::vector<std::string>& all_ids, std::string_view pass,
                                 const Policy& policy, bool keep_plaintext, unsigned threads = 1) {
    std::ifstream input_file;
    std::unique_ptr<TempFile> spool;
    std::istream* in = nullptr;
    if (path != "-") {
        require_input_path(path, "input");
        input_file.open(fs_path(path), std::ios::binary);
        require(input_file.good(), "cannot open input file");
        in = &input_file;
    } else {
        if (stdio.stdin_closed) throw Error("standard input is closed");
        spool = std::make_unique<TempFile>();
        std::array<char, 65536> buf{};
        while (std::cin) {
            std::cin.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            const auto n = std::cin.gcount();
            if (n > 0) {
                spool->stream.write(buf.data(), n);
                require(spool->stream.good(), "temporary file write failed");
            }
        }
        OPENSSL_cleanse(buf.data(), buf.size());
        require(std::cin.eof() && !std::cin.bad(), "input read failed");
        spool->rewind();
        in = &spool->stream;
    }
    in->clear();
    in->seekg(0, std::ios::beg);
    require(in->good(), "input is not seekable");
    char raw[25] = {};
    in->read(raw, sizeof(raw));
    const auto raw_n = in->gcount();
    in->clear();
    in->seekg(0, std::ios::beg);
    require(in->good(), "input is not seekable");
    const std::string_view raw_view(raw, static_cast<std::size_t>(raw_n > 0 ? raw_n : 0));
    const bool native_magic = raw_view.starts_with(kNativeMagic);
    const bool native_like = raw_view.starts_with(kNativeMagicPrefix);
    if (native_magic || native_like) {
        const NativeIdSplit split = split_identities(all_ids);
        if (!pass.empty()) throw UsageError("the native format has no passphrase decryption; use -i with a native identity");
        if (split.native_ids.empty()) throw DecryptError("no native identity available for bloom-seal native format");
        const NativePolicy np = native_policy_for(policy);
        NativeHeaderInfo hinfo;
        native_call([&] { hinfo = inspect_native(*in, np); }, true);
        in->clear();
        in->seekg(0, std::ios::beg);
        require(in->good(), "input is not seekable");
        SourceResult result;
        result.native = true;
        result.native_info = hinfo;
        result.classified = true;
        if (keep_plaintext) {
            result.plain = std::make_unique<TempFile>();
            native_call([&] { native_decrypt_stream(*in, result.plain->stream, split.native_ids, np, threads); }, true);
            result.plaintext_size = result.plain->size();
            result.plain->rewind();
        } else {
            CountingBuffer counter;
            std::ostream sink(&counter);
            native_call([&] { native_decrypt_stream(*in, sink, split.native_ids, np, threads); }, true);
            result.plaintext_size = counter.count();
        }
        return result;
    }
    const NativeIdSplit split = split_identities(all_ids);
    const std::vector<std::string>& ids = split.age_ids;
    if (ids.empty() && pass.empty())
        throw DecryptError("no identity available for the bloom format (native identities cannot decrypt bloom files)");
    ArmorPrefix armor_prefix = peek_armor_prefix(*in);
    auto armor_replay = std::make_unique<ReplayStream>(std::move(armor_prefix.prefix), in->rdbuf());
    in = &armor_replay->stream();
    std::unique_ptr<TempFile> binary;
    if (armor_prefix.armored) {
        binary = std::make_unique<TempFile>();
        decrypt_call([&] { dearmor(*in, binary->stream); }, &binary->stream);
        binary->rewind();
        in = &binary->stream;
    }
    const Policy read_policy = compatibility_read_policy(policy);
    const PolicyLimits limits = resolve_policy(read_policy);
    HeaderPrefix hp = peek_header_prefix(*in, limits.max_header_bytes);
    const std::string header_text = hp.prefix;
    const bool header_complete = hp.complete;
    auto header_replay = std::make_unique<ReplayStream>(std::move(hp.prefix), in->rdbuf());
    in = &header_replay->stream();
    SourceResult result;
    if (keep_plaintext) {
        result.plain = std::make_unique<TempFile>();
        decrypt_call([&] { age_decrypt_stream(*in, result.plain->stream, ids, pass, read_policy, threads); }, &result.plain->stream);
        result.plaintext_size = result.plain->size();
        result.plain->rewind();
    } else {
        CountingBuffer counter;
        std::ostream sink(&counter);
        decrypt_call([&] { age_decrypt_stream(*in, sink, ids, pass, read_policy, threads); });
        result.plaintext_size = counter.count();
    }
    // The decrypt call above authenticated the header MAC and every payload
    // chunk. Only now is it safe to classify the saved header bytes.
    if (header_complete) {
        std::istringstream header_only(header_text);
        result.info = inspect(header_only, read_policy);
        result.classified = true;
        print_source_deprecation_warning(result.info);
    }
    return result;
}

void run_rekey(const Args& a, const StdState& stdio) {
    const bool report_mode = a.inventory || a.dry_run;
    if (stdio.stdout_closed) throw Error("standard output is closed");
    if (!report_mode && a.output != "-") {
        const std::string input = a.input_list.empty() ? std::string("-") : a.input_list.front();
        check_output_destination(a.output, input);
    }
    const std::string target_format = a.format_set ? a.format : "bloom";
    const bool target_native = target_format == "native";
    std::vector<std::string> ids;
    if (!a.identities.empty()) ids = load_identities(a.identities, a.policy);
    WipeStrings wipe_ids{ids};
    std::string source_pass;
    WipeString wipe_source_pass{source_pass};
    if (a.passphrase) {
        if (!a.password_file.empty()) source_pass = password_from_file(a.password_file);
        else source_pass = prompt_secret("Passphrase: ");
    }
    const bool target_passphrase = a.to_passphrase;
    if (target_native) {
        if (target_passphrase) throw UsageError("passphrase targets are not defined for the native format; use native recipients");
        if (a.armor) throw UsageError("--armor is not applicable to the native format (ASCII armor is not defined for native v1)");
        if (a.policy.allow_legacy_encryption) throw UsageError("classical recipients are not supported by the native format");
        if (a.policy.allow_plugins) throw UsageError("--allow-plugins is not applicable to the native format");
        if (a.scrypt_limit_set) throw UsageError("--scrypt-max-log-n is not applicable to the native format");
    }
    std::vector<std::string> recipients;
    if (!target_passphrase) {
        recipients = load_recipients(a.recipient_files);
        recipients.insert(recipients.end(), a.recipients.begin(), a.recipients.end());
        require(!recipients.empty(), "new recipients required");
    }
    const NativePolicy native_policy = native_policy_for(a.policy);
    if (target_native) (void)native_target_summary(recipients, a.policy); // validate target before touching the source
    if (report_mode) {
        std::vector<std::string> inputs = a.input_list;
        if (inputs.empty()) inputs.push_back("-");
        const bool keep_plain = a.dry_run && !target_passphrase;
        std::vector<std::string> json_items;
        std::string text;
        for (const auto& path : inputs) {
            SourceResult src = authenticate_source(path, stdio, ids, source_pass, a.policy, keep_plain, a.threads);
            TargetSummary target;
            if (target_passphrase) {
                target = check_target_policy_static({}, true, a.policy);
            } else if (target_native) {
                target = native_target_summary(recipients, a.policy);
                if (a.dry_run) {
                    require(src.plain != nullptr, "internal error: dry-run plaintext missing");
                    src.plain->rewind();
                    NullBuffer discard;
                    std::ostream sink(&discard);
                    native_call([&] { native_encrypt_stream(src.plain->stream, sink, recipients, native_policy, a.threads); }, false);
                }
            } else {
                target = check_target_policy_static(recipients, false, a.policy);
                warn_deprecated_recipients(recipients, a.policy);
                if (a.dry_run) {
                    // Validate the complete target path (wrapping, policy, labels,
                    // plugins) with a fresh file key, discarding the ciphertext.
                    require(src.plain != nullptr, "internal error: dry-run plaintext missing");
                    src.plain->rewind();
                    NullBuffer discard;
                    std::ostream sink(&discard);
                    age_encrypt_stream(src.plain->stream, sink, recipients, a.policy, a.threads);
                }
            }
            const HeaderInfo& info = src.info;
            if (a.json) {
                std::ostringstream item;
                item << "{\"input\":" << json_string(path)
                     << ",\"mode\":" << json_string(a.inventory ? "inventory" : "dry-run")
                     << ",\"authenticated\":true"
                     << ",\"source_classified\":" << (src.classified ? "true" : "false");
                if (src.native) {
                    item << ",\"source\":{\"format\":\"bloom-seal-native-v1\",\"suite\":" << json_string(src.native_info.suite_name)
                         << ",\"suite_id\":" << src.native_info.suite_id
                         << ",\"recipient_count\":" << src.native_info.recipient_count
                         << ",\"ext_len\":" << src.native_info.ext_len
                         << ",\"header_len\":" << src.native_info.header_len
                         << ",\"header_bytes\":" << src.native_info.header_bytes
                         << ",\"all_hybrid_pq\":true}";
                } else {
                    item << ",\"source\":{\"recipient_types\":[";
                    for (std::size_t i = 0; i < info.recipient_types.size(); ++i) {
                        if (i) item << ',';
                        item << json_string(info.recipient_types[i]);
                    }
                    item << "],\"unknown_recipient_types\":[";
                    for (std::size_t i = 0; i < info.unknown_recipient_types.size(); ++i) {
                        if (i) item << ',';
                        item << json_string(info.unknown_recipient_types[i]);
                    }
                    item << "],\"deprecated_recipient_types\":[";
                    for (std::size_t i = 0; i < info.deprecated_recipient_types.size(); ++i) {
                        if (i) item << ',';
                        item << json_string(info.deprecated_recipient_types[i]);
                    }
                    item << "],\"all_hybrid_pq\":" << (info.all_hybrid_pq ? "true" : "false")
                         << ",\"header_bytes\":" << info.header_bytes << "}";
                }
                item << ",\"plaintext_size\":" << src.plaintext_size
                     << ",\"target\":" << target_summary_json(target)
                     << ",\"would_encrypt\":true,\"output_written\":false}";
                json_items.push_back(item.str());
            } else {
                text += std::string(a.inventory ? "inventory" : "dry-run") + ": " + path
                      + ": authenticated " + std::to_string(src.plaintext_size) + " bytes";
                if (src.native) {
                    text += "; source: bloom-seal native v1, suite " + src.native_info.suite_name
                          + ", recipients " + std::to_string(src.native_info.recipient_count)
                          + ", header bytes " + std::to_string(src.native_info.header_bytes)
                          + "; all_hybrid_pq: true";
                } else {
                    text += "; source recipient types: [" + join_strings(info.recipient_types) + "]"
                          + "; deprecated: [" + join_strings(info.deprecated_recipient_types) + "]"
                          + "; unknown: [" + join_strings(info.unknown_recipient_types) + "]"
                          + "; all_hybrid_pq: " + (info.all_hybrid_pq ? "true" : "false");
                }
                text += "; target: " + (target_passphrase
                            ? std::string("passphrase (policy valid; passphrase not requested in dry-run)")
                            : (std::to_string(target.recipients.size()) + " recipient(s)"))
                      + (a.dry_run && !target_passphrase ? "; fresh re-encryption validated" : "")
                      + "; no output written\n";
            }
        }
        if (a.json) {
            std::string out = "[";
            for (std::size_t i = 0; i < json_items.size(); ++i) {
                if (i) out += ',';
                out += json_items[i];
            }
            out += "]\n";
            write_stdout(out);
        } else {
            write_stdout(text);
        }
        return;
    }
    const std::string input = a.input_list.empty() ? std::string("-") : a.input_list.front();
    SourceResult src = authenticate_source(input, stdio, ids, source_pass, a.policy, true, a.threads);
    require(src.plain != nullptr, "internal error: plaintext missing");
    std::string new_pass;
    WipeString wipe_new_pass{new_pass};
    if (target_passphrase) {
        check_target_policy_static({}, true, a.policy);
        if (!a.to_passphrase_file.empty()) {
            new_pass = password_from_file(a.to_passphrase_file);
        } else {
            new_pass = prompt_secret("New passphrase: ");
            std::string confirmation = prompt_secret("Confirm new passphrase: ");
            WipeString wipe_confirmation{confirmation};
            require(constant_time_equal(new_pass, confirmation), "passphrases differ");
        }
    } else if (!target_native) {
        warn_deprecated_recipients(recipients, a.policy);
    }
    const std::string dest = a.output;
    const std::string staging = dest == "-" ? std::string() : dest;
    auto encrypt_into = [&](std::ostream& out) {
        src.plain->rewind();
        if (target_passphrase) age_encrypt_passphrase_stream(src.plain->stream, out, new_pass, a.policy, a.threads);
        else if (target_native) native_call([&] { native_encrypt_stream(src.plain->stream, out, recipients, native_policy, a.threads); }, false);
        else age_encrypt_stream(src.plain->stream, out, recipients, a.policy, a.threads);
    };
    if (a.armor) {
        TempFile cipher;
        encrypt_into(cipher.stream);
        const std::uint64_t cipher_size = cipher.size();
        if (target_passphrase) {
            verify_ciphertext_roundtrip(cipher, *src.plain, src.plaintext_size, {}, new_pass, a.policy);
        } else {
            verify_ciphertext_structure(cipher);
        }
        cipher.rewind();
        TempFile out(staging);
        armor_and_verify(cipher, out, cipher_size);
        out.publish(dest);
    } else {
        TempFile out(staging);
        encrypt_into(out.stream);
        if (target_passphrase) {
            verify_ciphertext_roundtrip(out, *src.plain, src.plaintext_size, {}, new_pass, a.policy);
        } else if (target_native) {
            verify_native_ciphertext_structure(out, native_policy);
        } else {
            verify_ciphertext_structure(out);
        }
        out.publish(dest);
    }
    std::cerr << "Rekeyed " << input << " to "
              << (target_passphrase ? std::string("a new passphrase") : (std::to_string(recipients.size()) + " recipient(s)"))
              << " with fresh keys and nonces";
    if (target_passphrase) {
        std::cerr << " (round-trip verified)";
    } else {
        std::cerr << " (fresh ciphertext structurally verified; no target private key is available for round-trip decryption)";
    }
    std::cerr << ". The source ciphertext was not modified or revoked; old copies remain decryptable with the old credential.\n";
}

// ---------------------------------------------------------------------------
// Random-access range reader command.
// ---------------------------------------------------------------------------
template <class Reader, class Call>
void run_range_with_reader(const Args& a, Reader& reader, const char* format_name, Call&& call) {
    const std::uint64_t size = reader.size();
    std::uint64_t offset = 0, length = 0;
    if (a.verify_all) {
        call([&] { reader.verify_all(); });
    } else {
        offset = a.offset;
        length = a.length_set ? a.length : (offset <= size ? size - offset : 0);
        require(offset <= size && length <= size - offset, "read range exceeds authenticated plaintext size");
        if (a.json) {
            CountingBuffer counter;
            std::ostream sink(&counter);
            call([&] { reader.copy_range(offset, length, sink); }, &sink);
            require(counter.count() == length, "range verification failed");
        } else {
            TempFile out(a.output == "-" ? "" : a.output);
            call([&] { reader.copy_range(offset, length, out.stream); }, &out.stream);
            out.publish(a.output);
        }
    }
    const RandomAccessInfo status = reader.status();
    const bool whole = status.whole_file_verified;
    if (a.json) {
        std::ostringstream os;
        os << "{\"format\":" << json_string(format_name) << ",\"authenticated\":true,\"final_chunk_authenticated\":"
           << (status.final_chunk_authenticated ? "true" : "false")
           << ",\"whole_file_verified\":" << (whole ? "true" : "false")
           << ",\"partial\":" << (whole ? "false" : "true")
           << ",\"verify_all\":" << (a.verify_all ? "true" : "false")
           << ",\"plaintext_size\":" << status.plaintext_size
           << ",\"chunk_size\":" << status.chunk_size
           << ",\"chunk_count\":" << status.chunk_count
           << ",\"authenticated_chunks\":" << status.authenticated_chunks
           << ",\"offset\":" << offset << ",\"length\":" << length
           << ",\"plaintext_written\":false}\n";
        write_stdout(os.str());
        if (!whole) {
            std::cerr << "bloom-seal: note: partial authenticated read: only the final chunk and the requested range were verified; the whole file was NOT verified\n";
        }
    } else if (a.verify_all) {
        require(whole, "whole-file verification failed");
        std::cerr << "Range verification succeeded: all " << status.chunk_count << " payload chunk(s) authenticated ("
                  << status.plaintext_size << " plaintext bytes); the whole file was verified (not a sender signature).\n";
    } else if (!whole) {
        std::cerr << "bloom-seal: note: partial authenticated read: only the final chunk and the requested range were verified; the whole file was NOT verified\n";
    }
}

void run_range(const Args& a, const StdState& stdio) {
    if (stdio.stdout_closed) throw Error("standard output is closed");
    if (!a.json && !a.verify_all && a.output != "-") {
        check_output_destination(a.output, a.input == "-" ? std::string() : a.input);
    }
    std::vector<std::string> ids;
    if (!a.identities.empty()) ids = load_identities(a.identities, a.policy);
    WipeStrings wipe_ids{ids};
    NativeIdSplit id_split = split_identities(ids);
    std::ifstream input_file;
    std::istream* in = &std::cin;
    std::unique_ptr<TempFile> spool;
    if (a.input != "-") {
        require_input_path(a.input, "input");
        input_file.open(fs_path(a.input), std::ios::binary);
        require(input_file.good(), "cannot open input file");
        in = &input_file;
    } else {
        if (stdio.stdin_closed) throw Error("standard input is closed");
        spool = std::make_unique<TempFile>();
        std::array<char, 65536> buf{};
        while (*in) {
            in->read(buf.data(), static_cast<std::streamsize>(buf.size()));
            const auto n = in->gcount();
            if (n > 0) {
                spool->stream.write(buf.data(), n);
                require(spool->stream.good(), "temporary file write failed");
            }
        }
        OPENSSL_cleanse(buf.data(), buf.size());
        require(in->eof() && !in->bad(), "input read failed");
        spool->rewind();
        in = &spool->stream;
    }
    // Format identification uses the first bytes of the seekable input only.
    in->clear();
    in->seekg(0, std::ios::beg);
    require(in->good(), "input is not seekable");
    char raw[25] = {};
    in->read(raw, sizeof(raw));
    const auto raw_n = in->gcount();
    in->clear();
    in->seekg(0, std::ios::beg);
    require(in->good(), "input is not seekable");
    const std::string_view raw_view(raw, static_cast<std::size_t>(raw_n > 0 ? raw_n : 0));
    const bool native_magic = raw_view.starts_with(kNativeMagic);
    const bool native_like = raw_view.starts_with(kNativeMagicPrefix);
    const bool force_native = a.format_set && a.format == "native";
    const bool force_bloom = a.format_set && a.format == "bloom";
    if (native_magic || native_like || force_native) {
        if (force_bloom && (native_magic || native_like))
            throw UsageError("input is a bloom-seal native format file; --format bloom does not parse native files (omit --format or use --format native)");
        if (a.passphrase) throw UsageError("the native format has no passphrase decryption; use -i with a native identity");
        if (id_split.native_ids.empty()) throw DecryptError("no native identity available for bloom-seal native format");
        std::unique_ptr<NativeRandomAccessReader> reader;
        native_call([&] {
            reader = std::make_unique<NativeRandomAccessReader>(*in, id_split.native_ids, native_policy_for(a.policy));
        }, true);
        auto native_range_call = [](auto&& fn, auto&&...) { native_call(std::forward<decltype(fn)>(fn), true); };
        run_range_with_reader(a, *reader, "bloom-seal-native-v1", native_range_call);
        return;
    }
    std::string pass;
    WipeString wipe_pass{pass};
    if (a.passphrase) {
        if (!a.password_file.empty()) pass = password_from_file(a.password_file);
        else pass = prompt_secret("Passphrase: ");
    }
    ids = id_split.age_ids;
    std::unique_ptr<TempFile> binary;
    {
        ArmorPrefix armor_prefix = peek_armor_prefix(*in);
        if (armor_prefix.armored) {
            ReplayStream replay(std::move(armor_prefix.prefix), in->rdbuf());
            binary = std::make_unique<TempFile>();
            decrypt_call([&] { dearmor(replay.stream(), binary->stream); }, &binary->stream);
            binary->rewind();
            in = &binary->stream;
        } else if (spool) {
            spool->rewind();
            in = &spool->stream;
        } else {
            in->clear();
            in->seekg(0, std::ios::beg);
            require(in->good(), "input is not seekable");
        }
    }
    if (ids.empty() && !a.passphrase) throw DecryptError("no identity available for the bloom format (native identities cannot decrypt bloom files)");
    // Peek the header for a post-authentication deprecation warning; the
    // seekable stream is rewound so the reader sees the identical bytes.
    in->clear();
    const std::streampos start_pos = in->tellg();
    require(start_pos >= 0, "input is not seekable");
    const HeaderPrefix header_hint = peek_header_prefix(*in, resolve_policy(a.policy).max_header_bytes);
    in->clear();
    in->seekg(start_pos, std::ios::beg);
    require(in->good(), "input is not seekable");
    std::unique_ptr<RandomAccessReader> reader;
    decrypt_call([&] {
        reader = std::make_unique<RandomAccessReader>(*in, ids, pass, a.policy);
    });
    if (header_hint.complete) {
        try {
            std::istringstream header_only(header_hint.prefix);
            print_source_deprecation_warning(inspect(header_only, a.policy));
        } catch (const std::exception&) {
        }
    }
    auto age_range_call = [](auto&& fn, auto&&... args) {
        decrypt_call(std::forward<decltype(fn)>(fn), std::forward<decltype(args)>(args)...);
    };
    run_range_with_reader(a, *reader, "bloom-seal-v1", age_range_call);
}

// ---------------------------------------------------------------------------
// Detached signatures: sign-keygen / sign / verify-signature.
// ---------------------------------------------------------------------------
std::string load_signing_identity_file(const std::string& path) {
    std::string text = read_file(path, 65536, "signing key file is not readable");
    WipeString wipe_text{text};
    std::string identity;
    int count = 0;
    for (const auto& line : split_lines(text)) {
        const std::string_view t = trim_ascii(line);
        if (t.empty() || t.front() == '#') continue;
        ++count;
        if (count > 1) throw Error("signing key file contains more than one identity");
        identity = std::string(t);
    }
    if (count == 0) throw Error("signing key file contains no signing identity");
    if (!is_signing_identity(identity))
        throw Error("signing key file does not contain a valid bloomseal-sig-*-sk signing identity");
    return identity;
}

std::vector<std::string> load_trusted_signers(const std::vector<std::string>& paths) {
    std::vector<std::string> keys;
    std::set<std::string> seen; // canonical public-key texts
    for (const auto& path : paths) {
        const std::string text = read_file(path, 1024 * 1024, "trusted signer file is not readable");
        std::vector<std::string> file_keys;
        try {
            // Shared parser (src/sig): one public key per line, blank/# lines ignored,
            // duplicates collapsed, Ed25519 canonical/on-curve/small-order checks.
            file_keys = sig::parse_trust_store_text(text);
        } catch (const Error&) {
            throw Error("trusted signer file '" + path + "' contains a line that is not a valid bloomseal-sig-... public key");
        }
        for (auto& key : file_keys) {
            if (seen.insert(key).second) keys.push_back(std::move(key));
        }
    }
    if (keys.empty()) throw Error("trusted signer file contains no trusted public keys");
    return keys;
}

// Rejects directories, FIFOs, sockets and devices for path-based payload/signature
// inputs before they are opened (P9-01). Streaming stdin ('-') remains allowed;
// symlinks to regular files are followed like other commands.
void require_regular_file(const std::string& path, const char* what) {
#ifdef _WIN32
    const DWORD attrs = ::GetFileAttributesW(widen(path).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        const DWORD err = ::GetLastError();
        throw Error(std::string("cannot access ") + what + ": " + win_error_text(err));
    }
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) throw Error(std::string(what) + " is not a regular file: " + path);
#else
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) throw Error(std::string("cannot access ") + what + ": " + std::strerror(errno));
    if (!S_ISREG(st.st_mode)) throw Error(std::string(what) + " is not a regular file: " + path);
#endif
}

void run_sign_keygen(const Args& a, const StdState& stdio) {
    const SignArgs& s = a.sign;
    const std::string& dest = s.output;
    if (dest != "-") check_output_destination(dest, "");
    else if (stdio.stdout_closed) throw Error("standard output is closed");
    const SignatureAlgorithm alg = s.algorithm == "ml-dsa-65"   ? SignatureAlgorithm::ml_dsa_65
                                  : s.algorithm == "ml-dsa-87" ? SignatureAlgorithm::ml_dsa_87
                                                               : SignatureAlgorithm::ed25519;
    SigningKeyPair pair = generate_signing_key(alg);
    TempFile out(dest == "-" ? "" : dest);
    out.stream << "# public key: " << pair.public_key << "\n# algorithm: " << signature_algorithm_name(pair.algorithm)
               << "\n# fingerprint: " << pair.fingerprint << "\n" << pair.identity << "\n";
    out.publish(dest);
    std::cerr << "Public key: " << pair.public_key << "\nAlgorithm: " << signature_algorithm_name(pair.algorithm)
              << "\nFingerprint: " << pair.fingerprint << "\n";
}

void run_sign(const Args& a, const StdState& stdio) {
    const SignArgs& s = a.sign;
    const std::string input_desc = s.input == "-" ? std::string() : s.input;
    if (s.output != "-") check_output_destination(s.output, input_desc);
    else if (stdio.stdout_closed) throw Error("standard output is closed");
    std::string identity = load_signing_identity_file(s.identities[0]);
    WipeString wipe_identity{identity};
    std::ifstream input_file;
    std::istream* in = &std::cin;
    if (s.input != "-") {
        require_regular_file(s.input, "input");
        input_file.open(fs_path(s.input), std::ios::binary);
        require(input_file.good(), "cannot open input file");
        in = &input_file;
    } else if (stdio.stdin_closed) {
        throw Error("standard input is closed");
    }
    TempFile out(s.output == "-" ? "" : s.output);
    sign_detached(*in, out.stream, identity);
    out.publish(s.output);
}

void run_verify_signature(const Args& a, const StdState& stdio) {
    const SignArgs& s = a.sign;
    if (stdio.stdout_closed) throw Error("standard output is closed");
    const std::vector<std::string> trusted = load_trusted_signers(s.trusted_signers);
    require_regular_file(s.signature_file, "signature file");
    std::ifstream sig_file(fs_path(s.signature_file), std::ios::binary);
    require(sig_file.good(), "cannot open signature file");
    std::ifstream payload_file;
    std::istream* payload = &std::cin;
    if (s.input != "-") {
        require_regular_file(s.input, "input");
        payload_file.open(fs_path(s.input), std::ios::binary);
        require(payload_file.good(), "cannot open input file");
        payload = &payload_file;
    } else if (stdio.stdin_closed) {
        throw Error("standard input is closed");
    }
    SignatureVerification v;
    try {
        v = verify_detached(*payload, sig_file, trusted);
    } catch (const SignatureError& e) {
        throw DecryptError(e.what());
    }
    std::ostringstream os;
    if (s.json) {
        os << "{\"verified\":true,\"algorithm\":" << json_string(signature_algorithm_name(v.algorithm))
           << ",\"signer_key_id\":" << json_string(v.key_id)
           << ",\"signer_public_key\":" << json_string(v.trusted_public_key)
           << ",\"payload_size\":" << v.payload_size << ",\"payload_sha256\":" << json_string(v.payload_sha256)
           << ",\"trusted\":true}\n";
    } else {
        os << "Signature verified (detached, bloom-seal/signature/v1)\n"
           << "  Trusted signer key id: " << v.key_id << "\n"
           << "  Algorithm: " << signature_algorithm_name(v.algorithm) << "\n"
           << "  Payload bytes: " << v.payload_size << "\n"
           << "  Payload SHA-256: " << v.payload_sha256 << "\n";
    }
    write_stdout(os.str());
}

// ---------------------------------------------------------------------------
// Encrypted archives: archive create / list / extract / range.
// ---------------------------------------------------------------------------
struct ArchivePlain {
    std::unique_ptr<TempFile> plain;
    std::string cipher_format;
};

ArchivePlain decrypt_archive_to_plain(const ArchiveArgs& ar, const StdState& stdio) {
    std::vector<std::string> ids;
    if (!ar.identities.empty()) ids = load_identities(ar.identities, ar.policy);
    WipeStrings wipe_ids{ids};
    NativeIdSplit id_split = split_identities(ids);
    std::ifstream input_file;
    std::istream* in = &std::cin;
    if (ar.input != "-") {
        require_input_path(ar.input, "input");
        input_file.open(fs_path(ar.input), std::ios::binary);
        require(input_file.good(), "cannot open input file");
        in = &input_file;
    } else if (stdio.stdin_closed) {
        throw Error("standard input is closed");
    }
    RawPrefix raw_prefix = peek_raw_prefix(*in, 25);
    const std::string_view raw_view = raw_prefix.prefix;
    const bool native_magic = raw_view.starts_with(kNativeMagic);
    const bool native_like = raw_view.starts_with(kNativeMagicPrefix);
    auto replay = std::make_unique<ReplayStream>(std::move(raw_prefix.prefix), in->rdbuf());
    in = &replay->stream();
    const bool force_native = ar.format_set && ar.format == "native";
    const bool force_bloom = ar.format_set && ar.format == "bloom";
    ArchivePlain out;
    out.plain = std::make_unique<TempFile>();
    if (native_magic || native_like || force_native) {
        if (force_bloom && (native_magic || native_like))
            throw UsageError("input is a bloom-seal native format file; --format bloom does not parse native files (omit --format or use --format native)");
        if (ar.passphrase) throw UsageError("the native format has no passphrase decryption; use -i with a native identity");
        if (id_split.native_ids.empty()) throw DecryptError("no native identity available for bloom-seal native format");
        native_call([&] { native_decrypt_stream(*in, out.plain->stream, id_split.native_ids, native_policy_for(ar.policy), ar.threads); }, true);
        out.cipher_format = "bloom-seal-native-v1";
    } else {
        ArmorPrefix armor_prefix = peek_armor_prefix(*in);
        std::unique_ptr<TempFile> binary;
        auto armor_replay = std::make_unique<ReplayStream>(std::move(armor_prefix.prefix), in->rdbuf());
        if (armor_prefix.armored) {
            binary = std::make_unique<TempFile>();
            decrypt_call([&] { dearmor(armor_replay->stream(), binary->stream); }, &binary->stream);
            binary->rewind();
            in = &binary->stream;
        } else {
            in = &armor_replay->stream();
        }
        std::string pass;
        WipeString wipe_pass{pass};
        if (ar.passphrase) {
            if (!ar.password_file.empty()) pass = password_from_file(ar.password_file);
            else pass = prompt_secret("Passphrase: ");
        }
        if (id_split.age_ids.empty() && !ar.passphrase)
            throw DecryptError("no identity available for the bloom format (native identities cannot decrypt bloom files)");
        decrypt_call([&] { age_decrypt_stream(*in, out.plain->stream, id_split.age_ids, pass, ar.policy, ar.threads); });
        out.cipher_format = "bloom-seal-v1";
    }
    out.plain->rewind();
    return out;
}

void run_archive_create(const Args& a, const StdState& stdio) {
    const ArchiveArgs& ar = a.archive;
    const std::string staging = ar.output == "-" ? std::string() : ar.output;
    if (ar.output != "-") check_output_destination(ar.output, "");
    else if (stdio.stdout_closed) throw Error("standard output is closed");
    {
        std::error_code ec;
        const bool is_dir = std::filesystem::is_directory(fs_path(ar.input), ec);
        if (ec || !is_dir) throw Error("archive create source is not an accessible directory: " + ar.input);
    }
    const bool to_native = ar.format_set && ar.format == "native";
    std::vector<std::string> ids;
    if (!ar.identities.empty()) ids = load_identities(ar.identities, ar.policy);
    WipeStrings wipe_ids{ids};
    NativeIdSplit id_split = split_identities(ids);

    // Validate recipients / passphrase before scanning the source tree.
    std::vector<std::string> native_recipients, age_recipients;
    std::string pass;
    WipeString wipe_pass{pass};
    if (to_native) {
        native_recipients = load_recipients(ar.recipient_files);
        native_recipients.insert(native_recipients.end(), ar.recipients.begin(), ar.recipients.end());
        for (const auto& id : ids) {
            const std::string_view t = trim_for_native(id);
            if (!is_native_identity(t))
                throw UsageError("--format native accepts only native identities and recipients; bloom identities are not valid");
            native_recipients.push_back(derive_native_recipient(t));
        }
        require(!native_recipients.empty(), "no recipients specified");
        for (const auto& r : native_recipients) {
            const std::string_view t = trim_for_native(r);
            if (is_native_identity(t))
                throw UsageError("a native identity string cannot be passed as a recipient; use -i or the recipient string");
            if (!is_native_recipient(t))
                throw UsageError("--format native requires native recipients (bloomseal-xw1... or bloomseal-p2561...); bloom and other recipient strings are not valid");
        }
    } else {
        for (const auto& id : ids) {
            const std::string_view t = trim_for_native(id);
            if (is_native_identity(t) || looks_like_native_identity(t))
                throw UsageError("native identities require --format native for encryption; bloom encryption accepts only bloom identities and recipients");
        }
        if (ar.passphrase) {
            if (!ar.password_file.empty()) pass = password_from_file(ar.password_file);
            else {
                pass = prompt_secret("Passphrase: ");
                std::string confirmation = prompt_secret("Confirm passphrase: ");
                WipeString wipe_confirmation{confirmation};
                require(constant_time_equal(pass, confirmation), "passphrases differ");
            }
        }
        age_recipients = load_recipients(ar.recipient_files);
        age_recipients.insert(age_recipients.end(), ar.recipients.begin(), ar.recipients.end());
        for (const auto& id : id_split.age_ids) {
            const std::string_view t = trim_ascii(id);
            if (is_plugin_identity_text(t)) age_recipients.emplace_back(t);
            else age_recipients.push_back(derive_recipient(id));
        }
        require(ar.passphrase || !age_recipients.empty(), "no recipients specified");
        if (!ar.passphrase) warn_deprecated_recipients(age_recipients, ar.policy);
    }

    // Build the canonical archive plaintext in an anonymous private temp file.
    ArchiveManifest manifest;
    TempFile plain;
    try {
        manifest = write_archive_plain(plain.stream, ar.input, ArchivePolicy{});
    } catch (const ArchiveError& e) {
        throw Error(e.what());
    }
    plain.rewind();

    if (to_native) {
        TempFile out(staging);
        native_call([&] { native_encrypt_stream(plain.stream, out.stream, native_recipients, native_policy_for(ar.policy), ar.threads); }, false);
        out.publish(ar.output);
    } else {
        TempFile out(staging);
        auto process = [&](std::ostream& dst) {
            if (ar.passphrase) age_encrypt_passphrase_stream(plain.stream, dst, pass, ar.policy, ar.threads);
            else age_encrypt_stream(plain.stream, dst, age_recipients, ar.policy, ar.threads);
        };
        if (ar.armor) {
            TempFile binary;
            process(binary.stream);
            binary.rewind();
            armor(binary.stream, out.stream);
        } else {
            process(out.stream);
        }
        out.publish(ar.output);
    }
    std::cerr << "Archived " << manifest.entries.size() << (manifest.entries.size() == 1 ? " entry" : " entries") << " ("
              << manifest.total_file_bytes << " file bytes) as " << (to_native ? "bloom-seal native v1" : "bloom-seal v1") << ".\n";
}

void run_archive_list(const Args& a, const StdState& stdio) {
    const ArchiveArgs& ar = a.archive;
    if (stdio.stdout_closed) throw Error("standard output is closed");
    ArchivePlain ap = decrypt_archive_to_plain(ar, stdio);
    ArchiveManifest manifest;
    try {
        manifest = read_archive_manifest(ap.plain->stream, ArchivePolicy{});
    } catch (const ArchiveError& e) {
        throw DecryptError(e.what());
    }
    std::ostringstream os;
    if (ar.json) {
        os << "{\"format\":\"bloom-seal-archive-v1\",\"cipher_format\":" << json_string(ap.cipher_format)
           << ",\"whole_file_verified\":true,\"entry_hashes_verified\":false,\"entry_count\":" << manifest.entries.size()
           << ",\"total_file_bytes\":" << manifest.total_file_bytes << ",\"manifest_bytes\":" << manifest.manifest_bytes
           << ",\"entries\":[";
        for (std::size_t i = 0; i < manifest.entries.size(); ++i) {
            const auto& e = manifest.entries[i];
            if (i) os << ',';
            char mode[8];
            std::snprintf(mode, sizeof(mode), "%04o", static_cast<unsigned>(e.mode));
            os << "{\"path\":" << json_string(e.path)
               << ",\"type\":" << (e.type == ArchiveEntryType::file ? "\"file\"" : "\"directory\"")
               << ",\"mode\":" << json_string(mode) << ",\"size\":" << e.size << ",\"sha256\":" << json_string(e.sha256) << "}";
        }
        os << "]}\n";
    } else {
        char mode[8];
        for (const auto& e : manifest.entries) {
            std::snprintf(mode, sizeof(mode), "%04o", static_cast<unsigned>(e.mode));
            os << (e.type == ArchiveEntryType::file ? "file " : "dir  ") << mode << ' ' << e.size << ' '
               << (e.type == ArchiveEntryType::file ? e.sha256 : std::string("-")) << ' ' << e.path << "\n";
        }
    }
    write_stdout(os.str());
}

void run_archive_extract(const Args& a, const StdState& stdio) {
    const ArchiveArgs& ar = a.archive;
    if (ar.json && stdio.stdout_closed) throw Error("standard output is closed");
    {
        std::error_code ec;
        const bool is_dir = std::filesystem::is_directory(fs_path(ar.output), ec);
        if (ec || !is_dir) throw Error("archive extract destination must be an existing directory: " + ar.output);
    }
    ArchivePlain ap = decrypt_archive_to_plain(ar, stdio);
    ArchiveManifest manifest;
    try {
        manifest = read_archive_manifest(ap.plain->stream, ArchivePolicy{});
    } catch (const ArchiveError& e) {
        throw DecryptError(e.what());
    }
    ArchiveExtractResult res;
    {
#ifndef _WIN32
        // Cancellation is deferred to the extraction transaction boundary: a
        // fatal signal either arrives before staging starts or after commit.
        FatalSignalBlock block;
#endif
        try {
            res = extract_archive(ap.plain->stream, ar.output, manifest, ar.entries, ArchivePolicy{});
        } catch (const ArchiveError& e) {
            throw DecryptError(e.what());
        }
    }
    if (ar.json) {
        std::ostringstream os;
        os << "{\"format\":\"bloom-seal-archive-v1\",\"cipher_format\":" << json_string(ap.cipher_format)
           << ",\"whole_file_verified\":true,\"extracted_entries\":" << res.extracted.size()
           << ",\"total_entries\":" << res.total_entries << ",\"verified_entries\":" << res.verified_entries
           << ",\"entries\":[";
        // res.extracted is a subsequence of manifest.entries in canonical order, so a
        // single forward cursor resolves every entry in O(n) instead of O(n^2).
        std::size_t cursor = 0;
        for (std::size_t i = 0; i < res.extracted.size(); ++i) {
            const std::string& path = res.extracted[i];
            while (cursor < manifest.entries.size() && manifest.entries[cursor].path != path) ++cursor;
            const ArchiveEntry* e = cursor < manifest.entries.size() ? &manifest.entries[cursor] : nullptr;
            const bool is_dir = e != nullptr && e->type == ArchiveEntryType::directory;
            if (i) os << ',';
            os << "{\"path\":" << json_string(path) << ",\"type\":" << (is_dir ? "\"directory\"" : "\"file\"")
               << ",\"size\":" << (e != nullptr ? e->size : 0)
               << ",\"sha256_verified\":" << (is_dir ? "false" : "true") << "}";
        }
        os << "]}\n";
        write_stdout(os.str());
    }
    std::cerr << "Extracted " << res.extracted.size() << " of " << res.total_entries << " entries (" << res.verified_entries
              << " file hash(es) verified against the authenticated manifest) into " << ar.output << ".\n";
}

class HashingBuffer : public std::streambuf {
    std::streambuf* dst_;
    archive::Sha256Accumulator& hash_;
    std::uint64_t count_ = 0;

protected:
    int overflow(int c) override {
        if (c == std::char_traits<char>::eof()) return 0;
        const char ch = static_cast<char>(c);
        hash_.update(&ch, 1);
        ++count_;
        return dst_->sputc(ch) == std::char_traits<char>::eof() ? std::char_traits<char>::eof() : c;
    }
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        const std::streamsize w = dst_->sputn(s, n);
        if (w > 0) {
            hash_.update(s, static_cast<std::size_t>(w));
            count_ += static_cast<std::uint64_t>(w);
        }
        return w;
    }

public:
    HashingBuffer(std::streambuf* dst, archive::Sha256Accumulator& hash) : dst_(dst), hash_(hash) {}
    std::uint64_t count() const { return count_; }
};

template <class Reader, class Call>
void run_archive_range_with_reader(const ArchiveArgs& ar, Reader& reader, const char* cipher_format, Call&& call) {
    const ArchivePolicy policy{};
    if (ar.verify_all) {
        call([&] { reader.verify_all(); });
        const RandomAccessInfo st = reader.status();
        require(st.whole_file_verified, "whole-file verification failed");
        if (ar.json) {
            std::ostringstream os;
            // --verify-all authenticates the outer ciphertext only: no archive header
            // or manifest was parsed, so the JSON must not suggest archive validation.
            os << "{\"format\":\"bloom-seal-archive-v1\",\"cipher_format\":" << json_string(cipher_format)
               << ",\"scope\":\"ciphertext-only\",\"archive_header_parsed\":false,\"manifest_authenticated\":false"
               << ",\"authenticated\":true,\"whole_file_verified\":true,\"partial\":false,\"verify_all\":true"
               << ",\"plaintext_size\":" << st.plaintext_size << ",\"chunk_size\":" << st.chunk_size
               << ",\"chunk_count\":" << st.chunk_count << ",\"authenticated_chunks\":" << st.authenticated_chunks
               << ",\"plaintext_written\":false}\n";
            write_stdout(os.str());
        } else {
            std::cerr << "Archive verification succeeded: all " << st.chunk_count << " outer payload chunk(s) authenticated ("
                      << st.plaintext_size << " plaintext bytes); the whole ciphertext was verified. The archive manifest was not parsed and entry hashes were not checked; this is not a sender signature.\n";
        }
        return;
    }
    if (reader.size() < archive::header_size) throw DecryptError("invalid archive: plaintext is too short for an archive header");
    std::string header_bytes;
    call([&] { header_bytes = reader.read(0, archive::header_size); });
    ArchiveHeader header;
    try {
        header = parse_archive_header(
            archive::View(reinterpret_cast<const detail::Byte*>(header_bytes.data()), header_bytes.size()));
    } catch (const ArchiveError& e) {
        throw DecryptError(e.what());
    }
    if (header.manifest_len > policy.max_manifest_bytes)
        throw DecryptError("archive manifest length exceeds the configured limit");
    if (reader.size() - archive::header_size < header.manifest_len)
        throw DecryptError("invalid archive: plaintext is truncated inside the manifest");
    std::string manifest_raw;
    call([&] { manifest_raw = reader.read(archive::header_size, header.manifest_len); });
    ArchiveManifest manifest;
    try {
        manifest = parse_archive_manifest_bytes(
            archive::View(reinterpret_cast<const detail::Byte*>(manifest_raw.data()), manifest_raw.size()), policy);
    } catch (const ArchiveError& e) {
        throw DecryptError(e.what());
    }
    if (reader.size() != manifest.plaintext_size)
        throw DecryptError("invalid archive: authenticated plaintext size does not match the manifest");
    const ArchiveEntry* entry = nullptr;
    for (const auto& e : manifest.entries) {
        if (e.path == ar.entries[0]) {
            entry = &e;
            break;
        }
    }
    if (entry == nullptr) throw DecryptError("selected entry not found in archive: " + ar.entries[0]);
    if (entry->type != ArchiveEntryType::file)
        throw DecryptError("selected archive entry is a directory, not a regular file: " + entry->path);
    const std::uint64_t offset = ar.offset;
    const std::uint64_t length = ar.length_set ? ar.length : (offset <= entry->size ? entry->size - offset : 0);
    if (offset > entry->size || length > entry->size - offset) throw Error("read range exceeds archived entry size");
    const std::uint64_t absolute = manifest.data_offset + entry->data_offset + offset;
    const bool full_entry = offset == 0 && length == entry->size;
    archive::Sha256Accumulator hash;
    bool entry_verified = false;
    if (ar.json) {
        CountingBuffer counter;
        HashingBuffer hb(&counter, hash);
        std::ostream sink(&hb);
        call([&] { reader.copy_range(absolute, length, sink); }, &sink);
        sink.flush();
        require(hb.count() == length, "range verification failed");
        if (full_entry) {
            if (hash.finish_hex() != entry->sha256)
                throw DecryptError("archive entry content hash mismatch: " + entry->path);
            entry_verified = true;
        }
    } else {
        TempFile out(ar.output == "-" ? "" : ar.output);
        HashingBuffer hb(out.stream.rdbuf(), hash);
        std::ostream sink(&hb);
        call([&] { reader.copy_range(absolute, length, sink); }, &sink);
        sink.flush();
        if (!sink.good()) throw Error("output write failed");
        require(hb.count() == length, "range verification failed");
        if (full_entry) {
            if (hash.finish_hex() != entry->sha256)
                throw DecryptError("archive entry content hash mismatch: " + entry->path);
            entry_verified = true;
        }
        out.publish(ar.output);
    }
    const RandomAccessInfo st = reader.status();
    const bool whole = st.whole_file_verified;
    if (ar.json) {
        std::ostringstream os;
        os << "{\"format\":\"bloom-seal-archive-v1\",\"cipher_format\":" << json_string(cipher_format)
           << ",\"entry\":" << json_string(entry->path) << ",\"entry_size\":" << entry->size
           << ",\"offset\":" << offset << ",\"length\":" << length
           << ",\"authenticated\":true,\"manifest_authenticated\":true"
           << ",\"entry_sha256_verified\":" << (entry_verified ? "true" : "false")
           << ",\"whole_file_verified\":" << (whole ? "true" : "false")
           << ",\"partial\":" << (whole ? "false" : "true") << ",\"verify_all\":false"
           << ",\"plaintext_size\":" << st.plaintext_size << ",\"chunk_size\":" << st.chunk_size
           << ",\"chunk_count\":" << st.chunk_count << ",\"authenticated_chunks\":" << st.authenticated_chunks
           << ",\"plaintext_written\":false}\n";
        write_stdout(os.str());
    } else if (!whole) {
        std::cerr << "bloom-seal: note: partial authenticated read: only the final chunk, the archive manifest and the requested range were authenticated; the whole archive was NOT verified";
        if (entry_verified) std::cerr << " (full entry SHA-256 matches the authenticated manifest)";
        else std::cerr << " (partial entry range: entry SHA-256 NOT verified)";
        std::cerr << "\n";
    } else if (!entry_verified) {
        std::cerr << "bloom-seal: note: partial entry range: the whole ciphertext was verified but the entry SHA-256 was NOT checked (partial range)\n";
    }
}

void run_archive_range(const Args& a, const StdState& stdio) {
    const ArchiveArgs& ar = a.archive;
    if (stdio.stdout_closed) throw Error("standard output is closed");
    if (!ar.json && !ar.verify_all && ar.output != "-") check_output_destination(ar.output, ar.input == "-" ? std::string() : ar.input);
    std::vector<std::string> ids;
    if (!ar.identities.empty()) ids = load_identities(ar.identities, ar.policy);
    WipeStrings wipe_ids{ids};
    NativeIdSplit id_split = split_identities(ids);
    std::ifstream input_file;
    std::istream* in = &std::cin;
    std::unique_ptr<TempFile> spool;
    if (ar.input != "-") {
        require_input_path(ar.input, "input");
        input_file.open(fs_path(ar.input), std::ios::binary);
        require(input_file.good(), "cannot open input file");
        in = &input_file;
    } else {
        if (stdio.stdin_closed) throw Error("standard input is closed");
        spool = std::make_unique<TempFile>();
        std::array<char, 65536> buf{};
        while (*in) {
            in->read(buf.data(), static_cast<std::streamsize>(buf.size()));
            const auto n = in->gcount();
            if (n > 0) {
                spool->stream.write(buf.data(), n);
                require(spool->stream.good(), "temporary file write failed");
            }
        }
        OPENSSL_cleanse(buf.data(), buf.size());
        require(in->eof() && !in->bad(), "input read failed");
        spool->rewind();
        in = &spool->stream;
    }
    in->clear();
    in->seekg(0, std::ios::beg);
    require(in->good(), "input is not seekable");
    char raw[25] = {};
    in->read(raw, sizeof(raw));
    const auto raw_n = in->gcount();
    in->clear();
    in->seekg(0, std::ios::beg);
    require(in->good(), "input is not seekable");
    const std::string_view raw_view(raw, static_cast<std::size_t>(raw_n > 0 ? raw_n : 0));
    const bool native_magic = raw_view.starts_with(kNativeMagic);
    const bool native_like = raw_view.starts_with(kNativeMagicPrefix);
    const bool force_native = ar.format_set && ar.format == "native";
    const bool force_bloom = ar.format_set && ar.format == "bloom";
    if (native_magic || native_like || force_native) {
        if (force_bloom && (native_magic || native_like))
            throw UsageError("input is a bloom-seal native format file; --format bloom does not parse native files (omit --format or use --format native)");
        if (ar.passphrase) throw UsageError("the native format has no passphrase decryption; use -i with a native identity");
        if (id_split.native_ids.empty()) throw DecryptError("no native identity available for bloom-seal native format");
        std::unique_ptr<NativeRandomAccessReader> reader;
        native_call([&] {
            reader = std::make_unique<NativeRandomAccessReader>(*in, id_split.native_ids, native_policy_for(ar.policy));
        }, true);
        auto native_range_call = [](auto&& fn, auto&&...) { native_call(std::forward<decltype(fn)>(fn), true); };
        run_archive_range_with_reader(ar, *reader, "bloom-seal-native-v1", native_range_call);
        return;
    }
    std::string pass;
    WipeString wipe_pass{pass};
    if (ar.passphrase) {
        if (!ar.password_file.empty()) pass = password_from_file(ar.password_file);
        else pass = prompt_secret("Passphrase: ");
    }
    ids = id_split.age_ids;
    std::unique_ptr<TempFile> binary;
    {
        ArmorPrefix armor_prefix = peek_armor_prefix(*in);
        if (armor_prefix.armored) {
            ReplayStream replay(std::move(armor_prefix.prefix), in->rdbuf());
            binary = std::make_unique<TempFile>();
            decrypt_call([&] { dearmor(replay.stream(), binary->stream); }, &binary->stream);
            binary->rewind();
            in = &binary->stream;
        } else if (spool) {
            spool->rewind();
            in = &spool->stream;
        } else {
            in->clear();
            in->seekg(0, std::ios::beg);
            require(in->good(), "input is not seekable");
        }
    }
    if (ids.empty() && !ar.passphrase)
        throw DecryptError("no identity available for the bloom format (native identities cannot decrypt bloom files)");
    std::unique_ptr<RandomAccessReader> reader;
    decrypt_call([&] { reader = std::make_unique<RandomAccessReader>(*in, ids, pass, ar.policy); });
    auto age_range_call = [](auto&& fn, auto&&... args) {
        decrypt_call(std::forward<decltype(fn)>(fn), std::forward<decltype(args)>(args)...);
    };
    run_archive_range_with_reader(ar, *reader, "bloom-seal-v1", age_range_call);
}

void run_archive(const Args& a, const StdState& stdio) {
    const std::string& sub = a.archive.subcommand;
    if (sub == "create") run_archive_create(a, stdio);
    else if (sub == "list") run_archive_list(a, stdio);
    else if (sub == "extract") run_archive_extract(a, stdio);
    else if (sub == "range") run_archive_range(a, stdio);
    else throw UsageError("unknown archive subcommand");
}

void keyring_rekey(const KeyringArgs& k, const StdState& stdio) {
    const std::string& input_path = k.inputs[0];
    if (input_path == "-") throw Error("keyring rekey requires an input file path, not '-'");
    const bool dry_run = k.dry_run;
    const bool to_stdout = !k.output_set || k.output == "-";
    if (!dry_run) {
        if (!to_stdout) check_output_destination(k.output, input_path);
        else if (stdio.stdout_closed) throw Error("standard output is closed");
    }
    auto session = open_keyring_session(k);
    std::vector<std::string> ids;
    for (const auto& e : session->bundle.entries) {
        if (e.has_private) ids.push_back(e.material);
    }
    WipeStrings wipe_ids{ids};
    std::vector<std::string> recipients;
    std::vector<std::string> verify_ids; // private target entries that can decrypt the produced ciphertext
    for (const auto& target : k.to_names) {
        auto idx = find_entry_index(session->bundle, target);
        require(idx.has_value(), "no keyring entry named '" + target + "'");
        const keyring::Entry& e = session->bundle.entries[*idx];
        require(!e.recipient.empty(), "keyring entry '" + target + "' has no derivable recipient (plugin identities cannot be rekey targets)");
        recipients.push_back(e.recipient);
        if (e.has_private && !is_plugin_identity_text(e.material)) verify_ids.push_back(e.material);
    }
    auto external = load_recipients(k.recipient_files);
    recipients.insert(recipients.end(), external.begin(), external.end());
    recipients.insert(recipients.end(), k.recipients.begin(), k.recipients.end());
    require(!recipients.empty(), "keyring rekey requires --to NAME or recipients (-r/-R)");
    WipeStrings wipe_verify_ids{verify_ids};
    // Source decryption uses compatibility rules (plus explicit plugin consent)
    // and full authentication. Target policy and warnings are evaluated only
    // after the source has been authenticated.
    SourceResult src = authenticate_source(input_path, stdio, ids, {}, k.policy, true);
    require(src.plain != nullptr, "internal error: plaintext missing");
    check_target_policy_static(recipients, false, k.policy);
    warn_deprecated_recipients(recipients, k.policy);
    if (dry_run) {
        src.plain->rewind();
        NullBuffer discard;
        std::ostream sink(&discard);
        encrypt(src.plain->stream, sink, recipients, k.policy);
        std::cerr << "Dry run: authenticated " << input_path << " (" << src.plaintext_size
                  << " bytes); target: " << recipients.size()
                  << " recipient(s), fresh encryption validated; no output written.\n";
        return;
    }
    const std::string dest = to_stdout ? std::string("-") : k.output;
    const std::string staging = to_stdout ? std::string() : k.output;
    auto encrypt_into = [&](std::ostream& out) {
        src.plain->rewind();
        encrypt(src.plain->stream, out, recipients, k.policy);
    };
    if (k.armor) {
        TempFile cipher;
        encrypt_into(cipher.stream);
        const std::uint64_t cipher_size = cipher.size();
        if (!verify_ids.empty()) {
            verify_ciphertext_roundtrip(cipher, *src.plain, src.plaintext_size, verify_ids, {}, k.policy);
        } else {
            verify_ciphertext_structure(cipher);
        }
        cipher.rewind();
        TempFile out(staging);
        armor_and_verify(cipher, out, cipher_size);
        out.publish(dest);
    } else {
        TempFile out(staging);
        encrypt_into(out.stream);
        if (!verify_ids.empty()) {
            verify_ciphertext_roundtrip(out, *src.plain, src.plaintext_size, verify_ids, {}, k.policy);
        } else {
            verify_ciphertext_structure(out);
        }
        out.publish(dest);
    }
    std::cerr << "Rekeyed " << input_path << " to " << recipients.size() << " recipient(s) with fresh keys and nonces";
    if (!verify_ids.empty()) {
        std::cerr << " (round-trip verified with a private target keyring identity)";
    } else {
        std::cerr << " (fresh ciphertext structurally verified; no private target keyring identity was available for round-trip decryption)";
    }
    std::cerr << ". The source ciphertext was not modified or revoked; old copies remain decryptable with the old credential.\n";
}

void run_keyring(const KeyringArgs& k, const StdState& stdio) {
    const std::string& sub = k.subcommand;
    if (sub == "init") keyring_init(k);
    else if (sub == "list") keyring_list(k, stdio);
    else if (sub == "import") keyring_import(k);
    else if (sub == "remove") keyring_remove(k);
    else if (sub == "backup") keyring_backup(k);
    else if (sub == "restore") keyring_restore(k);
    else if (sub == "rotate") keyring_rotate(k);
    else if (sub == "rekey") keyring_rekey(k, stdio);
    else if (sub == "export") keyring_export(k, stdio, false);
    else if (sub == "recipients") keyring_export(k, stdio, true);
    else throw UsageError("unknown keyring subcommand");
}

} // namespace

int main(int argc, char** argv) {
    try {
        StdState stdio;
        try {
            stdio = init_standard_fds();
#ifndef _WIN32
            // Bulk stdin reads through fd 0 instead of libc++'s per-character
            // stdio-synchronised std::cin buffer (see FastStdinBuf above).
            std::cin.rdbuf(&g_fast_stdin);
#endif
            install_fatal_handlers();
        } catch (const std::exception& e) {
            std::cerr << "bloom-seal: startup failed: " << e.what() << "\n";
            return 1;
        }
        Args a = parse(argc, argv);
        if (a.command == "help") { print_help(a.help_topic, stdio); return 0; }
        if (a.command == "version") {
            if (stdio.stdout_closed) throw Error("standard output is closed");
            write_stdout("bloom-seal 0.1 (" OPENSSL_VERSION_TEXT ")\n");
            return 0;
        }
        if (a.command == "completions") {
            if (stdio.stdout_closed) throw Error("standard output is closed");
            write_stdout(completion_script(a.input));
            return 0;
        }
        if (a.command == "keyring") {
            run_keyring(a.keyring, stdio);
            return 0;
        }
        if (a.command == "rekey" || a.command == "migrate") {
            run_rekey(a, stdio);
            return 0;
        }
        if (a.command == "range") {
            run_range(a, stdio);
            return 0;
        }
        if (a.command == "sign-keygen") {
            run_sign_keygen(a, stdio);
            return 0;
        }
        if (a.command == "sign") {
            run_sign(a, stdio);
            return 0;
        }
        if (a.command == "verify-signature") {
            run_verify_signature(a, stdio);
            return 0;
        }
        if (a.command == "archive") {
            run_archive(a, stdio);
            return 0;
        }
        const bool enc = a.command == "encrypt", dec = a.command == "decrypt", verify = a.command == "verify",
                   inspect_cmd = a.command == "inspect", keygen = a.command == "keygen", recipient = a.command == "recipient";
        const bool produces_output = enc || dec || keygen;
        // Validate the destination before prompting, reading keys or encrypting.
        if (produces_output && a.output != "-") {
            check_output_destination(a.output, keygen ? std::string() : a.input);
        }
        if (produces_output && a.output == "-" && stdio.stdout_closed) throw Error("standard output is closed");

        if (keygen) {
            if (a.format_set && a.format == "native") {
                const NativeSuite suite = a.native_suite == "mlkem768-p256"
                    ? NativeSuite::mlkem768_p256_chacha20poly1305 : NativeSuite::xwing_chacha20poly1305;
                NativeKeyPair pair = generate_native_identity(suite);
                TempFile out(a.output == "-" ? "" : a.output);
                out.stream << "# public key: " << pair.recipient << "\n# fingerprint: " << pair.fingerprint << "\n"
                           << pair.identity << "\n";
                out.publish(a.output);
                std::cerr << "Public key: " << pair.recipient << "\nFingerprint: " << pair.fingerprint << "\n";
                return 0;
            }
            auto pair = generate_identity(a.legacy ? RecipientKind::legacy_x25519 : RecipientKind::hybrid_pq);
            TempFile out(a.output == "-" ? "" : a.output);
            out.stream << "# public key: " << pair.recipient << "\n" << pair.identity << "\n";
            out.publish(a.output);
            std::cerr << "Public key: " << pair.recipient << "\n";
            return 0;
        }
        if (recipient) {
            if (stdio.stdout_closed) throw Error("standard output is closed");
            std::vector<std::string> ids = load_identities(a.identities, a.policy);
            WipeStrings wipe{ids};
            require(!ids.empty(), "identity required");
            std::string text;
            for (auto& id : ids) {
                const std::string_view t = trim_for_native(id);
                if (is_native_identity(t) || looks_like_native_identity(t)) text += derive_native_recipient(t);
                else text += derive_recipient(id);
                text += '\n';
            }
            write_stdout(text);
            return 0;
        }
        std::vector<std::string> all_ids;
        if (!a.identities.empty()) all_ids = load_identities(a.identities, a.policy);
        WipeStrings wipe_ids{all_ids};
        NativeIdSplit id_split = split_identities(all_ids);
        std::vector<std::string> ids = id_split.age_ids; // the age parser only ever sees age identities
        std::ifstream input_file;
        std::istream* source = &std::cin;
        if (a.input != "-") {
            require_input_path(a.input, "input");
            input_file.open(fs_path(a.input), std::ios::binary);
            require(input_file.good(), "cannot open input file");
            source = &input_file;
        } else if (stdio.stdin_closed) {
            throw Error("standard input is closed");
        }
        // Format identification uses the first bytes only (§14.2): native magic,
        // bloom-seal version prefix, or (with an explicit --format) native. A
        // file has exactly one format and is never passed to both parsers.
        RawPrefix raw_prefix = peek_raw_prefix(*source, 25);
        const std::string_view raw_view = raw_prefix.prefix;
        const bool native_magic = raw_view.starts_with(kNativeMagic);
        const bool native_like = raw_view.starts_with(kNativeMagicPrefix);
        auto raw_replay = std::make_unique<ReplayStream>(std::move(raw_prefix.prefix), source->rdbuf());
        std::istream* in = &raw_replay->stream();
        const bool force_native = a.format_set && a.format == "native";
        const bool force_bloom = a.format_set && a.format == "bloom";
        const bool input_is_native = native_magic || native_like || force_native;
        const NativePolicy native_policy = native_policy_for(a.policy);

        if (input_is_native) {
            if (force_bloom && (native_magic || native_like))
                throw UsageError("input is a bloom-seal native format file; --format bloom does not parse native files (omit --format or use --format native)");
            if (enc) {
                if (a.armor) throw UsageError("--armor is not applicable to the native format (ASCII armor is not defined for native v1)");
                if (a.passphrase) throw UsageError("passphrase encryption is not defined for the native format; use native recipients with -r/-i or --format bloom");
                if (a.policy.allow_legacy_encryption || a.legacy) throw UsageError("classical recipients are not supported by the native format");
                if (a.policy.allow_plugins) throw UsageError("--allow-plugins is not applicable to the native format");
                if (a.scrypt_limit_set) throw UsageError("--scrypt-max-log-n is not applicable to the native format");
                auto recipients = load_recipients(a.recipient_files);
                recipients.insert(recipients.end(), a.recipients.begin(), a.recipients.end());
                for (const auto& id : all_ids) {
                    const std::string_view t = trim_for_native(id);
                    if (!is_native_identity(t))
                        throw UsageError("--format native accepts only native identities and recipients; bloom identities are not valid");
                    recipients.push_back(derive_native_recipient(t));
                }
                require(!recipients.empty(), "no recipients specified");
                for (const auto& r : recipients) {
                    const std::string_view t = trim_for_native(r);
                    if (is_native_identity(t))
                        throw UsageError("a native identity string cannot be passed as a recipient; use -i or the recipient string");
                    if (!is_native_recipient(t))
                        throw UsageError("--format native requires native recipients (bloomseal-xw1... or bloomseal-p2561...); bloom and other recipient strings are not valid");
                }
                TempFile out(a.output == "-" ? "" : a.output);
                native_call([&] { native_encrypt_stream(*in, out.stream, recipients, native_policy, a.threads); }, false);
                out.publish(a.output);
                return 0;
            }
            if (inspect_cmd) {
                if (stdio.stdout_closed) throw Error("standard output is closed");
                NativeHeaderInfo info;
                native_call([&] { info = inspect_native(*in, native_policy); }, false);
                std::ostringstream os;
                if (a.json) {
                    os << "{\"format\":\"bloom-seal-native-v1\",\"authenticated\":false,\"suite_id\":" << info.suite_id
                       << ",\"suite\":" << json_string(info.suite_name) << ",\"recipient_count\":" << info.recipient_count
                       << ",\"ext_len\":" << info.ext_len << ",\"header_len\":" << info.header_len
                       << ",\"header_bytes\":" << info.header_bytes << ",\"has_noncritical_extensions\":"
                       << (info.has_noncritical_extensions ? "true" : "false") << "}\n";
                } else {
                    char suite_buf[16];
                    std::snprintf(suite_buf, sizeof(suite_buf), "0x%04x", static_cast<unsigned>(info.suite_id));
                    os << "Format: bloom-seal native v1 (unverified header)\nSuite: " << info.suite_name << " (" << suite_buf << ")\n"
                       << "Recipients: " << info.recipient_count << "\nExtension bytes: " << info.ext_len
                       << "\nHeader bytes: " << info.header_bytes << "\n";
                }
                write_stdout(os.str());
                return 0;
            }
            if (a.passphrase) throw UsageError("the native format has no passphrase decryption; use -i with a native identity");
            if (a.stream) throw UsageError("--stream is not supported for the native format; native decryption is transactional");
            const std::vector<std::string>& native_ids = id_split.native_ids;
            if (native_ids.empty()) throw DecryptError("no native identity available for bloom-seal native format");
            if (verify) {
                // Authenticates into a discarding sink without staging plaintext.
                native_call([&] { verify_native(*in, native_ids, native_policy, ParallelOptions{a.threads}); }, true);
                std::cerr << "Ciphertext authentication succeeded (not a sender signature).\n";
                return 0;
            }
            TempFile out(a.output == "-" ? "" : a.output);
            native_call([&] { native_decrypt_stream(*in, out.stream, native_ids, native_policy, a.threads); }, true);
            out.publish(a.output);
            return 0;
        }

        // Armor is auto-detected after optional leading whitespace, matching age.
        ArmorPrefix armor_prefix = peek_armor_prefix(*in);
        const bool armored = armor_prefix.armored;
        auto armor_replay = std::make_unique<ReplayStream>(std::move(armor_prefix.prefix), in->rdbuf());
        in = &armor_replay->stream();

        std::string pass;
        WipeString wipe_pass{pass};
        if (a.passphrase) {
            if (a.generate) {
                pass = generate_and_confirm_passphrase();
            } else if (!a.password_file.empty()) {
                pass = password_from_file(a.password_file);
            } else if (enc) {
                pass = prompt_secret("Passphrase: ");
                std::string confirmation = prompt_secret("Confirm passphrase: ");
                WipeString wipe_confirmation{confirmation};
                require(constant_time_equal(pass, confirmation), "passphrases differ");
            } else {
                pass = prompt_secret("Passphrase: ");
            }
        }
        if (enc) {
            for (const auto& id : all_ids) {
                const std::string_view t = trim_for_native(id);
                if (is_native_identity(t) || looks_like_native_identity(t))
                    throw UsageError("native identities require --format native for encryption; bloom encryption accepts only bloom identities and recipients");
            }
            auto recipients = load_recipients(a.recipient_files);
            recipients.insert(recipients.end(), a.recipients.begin(), a.recipients.end());
            // With encrypt, identities may be used as recipients (age -e -i):
            // native and SSH identities derive their recipient; plugin identities
            // are passed to the plugin protocol as add-identity.
            for (const auto& id : ids) {
                std::string_view t = trim_ascii(id);
                if (is_plugin_identity_text(t)) recipients.emplace_back(t);
                else recipients.push_back(derive_recipient(id));
            }
            require(a.passphrase || !recipients.empty(), "no recipients specified");
            if (!a.passphrase) warn_deprecated_recipients(recipients, a.policy);
            TempFile out(a.output == "-" ? "" : a.output);
            auto process = [&](std::ostream& dst) {
                if (a.passphrase) age_encrypt_passphrase_stream(*in, dst, pass, a.policy, a.threads);
                else age_encrypt_stream(*in, dst, recipients, a.policy, a.threads);
            };
            if (a.armor) {
                TempFile binary;
                process(binary.stream);
                binary.rewind();
                armor(binary.stream, out.stream);
            } else {
                process(out.stream);
            }
            out.publish(a.output);
            return 0;
        }
        std::unique_ptr<TempFile> binary;
        if (armored) {
            binary = std::make_unique<TempFile>();
            decrypt_call([&] { dearmor(*in, binary->stream); }, &binary->stream);
            binary->rewind();
            in = &binary->stream;
        }
        if (inspect_cmd) {
            if (stdio.stdout_closed) throw Error("standard output is closed");
            const auto h = inspect(*in, a.policy);
            std::ostringstream os;
            if (a.json) {
                os << "{\"format\":\"bloom-seal-v1\",\"authenticated\":false,\"header_bytes\":" << h.header_bytes
                   << ",\"all_hybrid_pq\":" << (h.all_hybrid_pq ? "true" : "false") << ",\"recipient_types\":[";
                for (std::size_t i = 0; i < h.recipient_types.size(); ++i) {
                    if (i) os << ',';
                    os << json_string(h.recipient_types[i]);
                }
                os << "],\"unknown_recipient_types\":[";
                for (std::size_t i = 0; i < h.unknown_recipient_types.size(); ++i) {
                    if (i) os << ',';
                    os << json_string(h.unknown_recipient_types[i]);
                }
                os << "],\"deprecated_recipient_types\":[";
                for (std::size_t i = 0; i < h.deprecated_recipient_types.size(); ++i) {
                    if (i) os << ',';
                    os << json_string(h.deprecated_recipient_types[i]);
                }
                os << "]}\n";
            } else {
                os << "Format: bloom-seal v1 (unverified header)\nHeader bytes: " << h.header_bytes << "\nRecipient stanzas:\n";
                for (auto& s : h.recipient_types) os << "  " << s << "\n";
            }
            write_stdout(os.str());
            return 0;
        }
        if (ids.empty() && !a.passphrase) {
            if (!all_ids.empty()) throw DecryptError("no identity available for the bloom format (native identities cannot decrypt bloom files)");
            throw Error("identity or passphrase required");
        }
        auto header_peek = peek_header_replay(in, a.policy);
        if (verify) {
            NullBuffer b;
            std::ostream sink(&b);
            decrypt_call([&] { age_decrypt_stream(*in, sink, ids, pass, a.policy, a.threads); });
            emit_authenticated_header_warning(header_peek, a.policy);
            std::cerr << "Ciphertext authentication succeeded (not a sender signature).\n";
            return 0;
        }
        if (a.stream) {
            // Opt-in, non-transactional streaming: authenticated chunks are
            // written to stdout as they verify, before the final chunk and EOF
            // are authenticated. Header/MAC/policy failures happen before any
            // plaintext is written; a later failure leaves a verified prefix.
            std::cerr << "bloom-seal: warning: --stream writes authenticated plaintext before the whole ciphertext is verified; a later failure cannot retract it\n";
            FdBuffer direct_buffer(1);
            std::ostream direct(&direct_buffer);
            bool failed = false;
            std::string failure;
            try {
                age_decrypt_stream(*in, direct, ids, pass, a.policy, a.threads);
            } catch (const PolicyError&) {
                throw;
            } catch (const std::exception& e) {
                failed = true;
                failure = e.what();
            }
            direct.flush();
            if (direct_buffer.error() != 0) {
                throw Error(std::string("stdout write failed: ") + std::strerror(direct_buffer.error()));
            }
            if (!direct.good()) throw Error("stdout write failed");
            if (failed) {
                throw DecryptError("streaming decrypt failed before full verification; plaintext already written may be incomplete or forged: " + failure);
            }
            emit_authenticated_header_warning(header_peek, a.policy);
            return 0;
        }
        TempFile out(a.output == "-" ? "" : a.output);
        decrypt_call([&] { age_decrypt_stream(*in, out.stream, ids, pass, a.policy, a.threads); }, &out.stream);
        emit_authenticated_header_warning(header_peek, a.policy);
        out.publish(a.output);
        return 0;
    } catch (const UsageError& e) {
        std::cerr << "bloom-seal: usage error: " << e.what() << "\nTry 'bloom-seal --help' for usage.\n";
        return 2;
    } catch (const DecryptError& e) {
        std::cerr << "bloom-seal: " << e.what() << "\n";
        return 3;
    } catch (const AuthenticationError& e) {
        std::cerr << "bloom-seal: " << e.what() << "\n";
        return 3;
    } catch (const PolicyError& e) {
        std::cerr << "bloom-seal: " << e.what() << "\n";
        return 4;
    } catch (const Error& e) {
        std::cerr << "bloom-seal: " << e.what() << "\n";
        return 1;
    } catch (const std::bad_alloc&) {
        std::cerr << "bloom-seal: out of memory\n";
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "bloom-seal: " << e.what() << "\n";
        return 1;
    }
}
