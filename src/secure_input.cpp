#include "secure_input.hpp"
#include <bloom/seal/seal.hpp>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstring>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <atomic>
#include <climits>
#include <iterator>
#include <vector>
#else
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <sys/select.h>
#include <sys/time.h>
#include <termios.h>
#include <unistd.h>
#include <atomic>
#endif

namespace bloom::seal::detail {
namespace {
static_assert(std::atomic<bool>::is_always_lock_free, "terminal prompt state must be lock-free for signal handlers");
constexpr std::size_t kMaxPromptBytes = 4096;
constexpr std::array<char, 32> kPassphraseAlphabet{
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P',
    'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', '2', '3', '4', '5', '6', '7',
};
void wipe_string(std::string& s) {
    if (!s.empty()) OPENSSL_cleanse(s.data(), s.size());
    s.clear();
}
} // namespace

std::string generate_passphrase() {
    std::array<unsigned char, 16> bytes{};
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
        OPENSSL_cleanse(bytes.data(), bytes.size());
        throw Error("secure random generation failed");
    }
    std::string out;
    out.reserve(26);
    unsigned acc = 0;
    int bits = 0;
    for (unsigned char b : bytes) {
        acc = (acc << 8) | b;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back(kPassphraseAlphabet[(acc >> bits) & 31U]);
        }
    }
    if (bits > 0) out.push_back(kPassphraseAlphabet[(acc << (5 - bits)) & 31U]);
    OPENSSL_cleanse(bytes.data(), bytes.size());
    OPENSSL_cleanse(&acc, sizeof acc);
    return out;
}

#if defined(_WIN32)

namespace {
std::atomic<bool> g_console_active{false};
HANDLE g_console_in = INVALID_HANDLE_VALUE;
DWORD g_console_original_mode = 0;

std::string win_error_text(DWORD code) {
    return "Windows error " + std::to_string(static_cast<unsigned long>(code));
}

bool utf8_to_wide(std::string_view in, std::wstring& out) {
    out.clear();
    if (in.empty()) return true;
    if (in.size() > static_cast<std::size_t>(INT_MAX)) return false;
    const int n = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, in.data(), static_cast<int>(in.size()), nullptr, 0);
    if (n <= 0) return false;
    out.resize(static_cast<std::size_t>(n));
    return ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, in.data(), static_cast<int>(in.size()), out.data(), n) == n;
}

bool wide_to_utf8(std::wstring_view in, std::string& out) {
    out.clear();
    if (in.empty()) return true;
    if (in.size() > static_cast<std::size_t>(INT_MAX)) return false;
    const int n = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, in.data(), static_cast<int>(in.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return false;
    out.resize(static_cast<std::size_t>(n));
    return ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, in.data(), static_cast<int>(in.size()), out.data(), n, nullptr, nullptr) == n;
}

HANDLE open_console(DWORD access, const wchar_t* name) {
    return ::CreateFileW(name, access, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
}

BOOL WINAPI console_ctrl_handler(DWORD type) {
    if (g_console_active.load(std::memory_order_acquire) && g_console_in != INVALID_HANDLE_VALUE) {
        (void)::SetConsoleMode(g_console_in, g_console_original_mode);
    }
    (void)type;
    return FALSE; // let the default handler terminate the process
}

bool write_console(HANDLE out, std::wstring_view text) {
    while (!text.empty()) {
        DWORD written = 0;
        const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(text.size(), 16384));
        if (!::WriteConsoleW(out, text.data(), chunk, &written, nullptr) || written == 0) return false;
        text.remove_prefix(written);
    }
    return true;
}
} // namespace

PromptStatus write_terminal(std::string_view text, std::string& error) {
    error.clear();
    HANDLE out = open_console(GENERIC_WRITE, L"CONOUT$");
    if (out == INVALID_HANDLE_VALUE) return PromptStatus::no_terminal;
    std::wstring wide;
    bool ok = utf8_to_wide(text, wide) && write_console(out, wide);
    const DWORD last = ok ? 0 : ::GetLastError();
    ::CloseHandle(out);
    if (!ok) {
        error = "terminal write failed: " + win_error_text(last);
        return PromptStatus::error;
    }
    return PromptStatus::ok;
}

PromptStatus prompt_terminal(std::string_view label, bool echo, std::string& out, std::string& error,
                             int timeout_ms) {
    out.clear();
    error.clear();
    HANDLE in = open_console(GENERIC_READ | GENERIC_WRITE, L"CONIN$");
    if (in == INVALID_HANDLE_VALUE) return PromptStatus::no_terminal;
    HANDLE console_out = open_console(GENERIC_WRITE, L"CONOUT$");
    if (console_out == INVALID_HANDLE_VALUE) {
        ::CloseHandle(in);
        return PromptStatus::no_terminal;
    }
    DWORD original_mode = 0;
    if (!::GetConsoleMode(in, &original_mode)) {
        ::CloseHandle(console_out);
        ::CloseHandle(in);
        return PromptStatus::no_terminal;
    }
    bool mode_changed = false;
    if (!echo) {
        const DWORD mode = original_mode & ~ENABLE_ECHO_INPUT;
        if (!::SetConsoleMode(in, mode)) {
            error = "cannot disable terminal echo: " + win_error_text(::GetLastError());
            ::CloseHandle(console_out);
            ::CloseHandle(in);
            return PromptStatus::error;
        }
        mode_changed = true;
    }
    g_console_in = in;
    g_console_original_mode = original_mode;
    g_console_active.store(true, std::memory_order_release);
    (void)::SetConsoleCtrlHandler(console_ctrl_handler, TRUE);

    PromptStatus status = PromptStatus::ok;
    std::wstring wide_label;
    if (!utf8_to_wide(label, wide_label) || !write_console(console_out, wide_label)) {
        error = "terminal write failed: " + win_error_text(::GetLastError());
        status = PromptStatus::error;
    }
    std::wstring line;
    if (status == PromptStatus::ok) {
        const ULONGLONG deadline = timeout_ms >= 0 ? ::GetTickCount64() + static_cast<ULONGLONG>(timeout_ms) : 0;
        bool complete = false;
        while (!complete) {
            if (timeout_ms >= 0) {
                const ULONGLONG now = ::GetTickCount64();
                if (now >= deadline) {
                    status = PromptStatus::timeout;
                    break;
                }
                const DWORD wait = static_cast<DWORD>(std::min<ULONGLONG>(deadline - now, 0x7fffffffULL));
                const DWORD waited = ::WaitForSingleObject(in, wait);
                if (waited == WAIT_TIMEOUT) {
                    status = PromptStatus::timeout;
                    break;
                }
                if (waited == WAIT_FAILED) {
                    error = "terminal wait failed: " + win_error_text(::GetLastError());
                    status = PromptStatus::error;
                    break;
                }
            }
            std::array<wchar_t, 256> buf{};
            DWORD got = 0;
            if (!::ReadConsoleW(in, buf.data(), static_cast<DWORD>(buf.size() - 1), &got, nullptr)) {
                error = "terminal read failed: " + win_error_text(::GetLastError());
                status = PromptStatus::error;
                break;
            }
            if (got == 0) {
                status = PromptStatus::eof;
                break;
            }
            for (DWORD i = 0; i < got; ++i) {
                const wchar_t c = buf[i];
                if (c == L'\r' || c == L'\n') {
                    complete = true;
                    break;
                }
                if (line.size() >= kMaxPromptBytes) {
                    status = PromptStatus::too_long;
                    complete = true;
                    break;
                }
                line.push_back(c);
            }
        }
        if (status == PromptStatus::ok) {
            std::string utf8;
            if (!wide_to_utf8(line, utf8)) {
                error = "terminal input is not valid UTF-8";
                status = PromptStatus::error;
            } else if (utf8.size() > kMaxPromptBytes) {
                status = PromptStatus::too_long;
            } else {
                out.swap(utf8);
                wipe_string(utf8);
            }
        }
        if (!echo && status != PromptStatus::too_long) {
            const wchar_t newline[] = L"\n";
            (void)write_console(console_out, newline);
        }
        if (!line.empty()) OPENSSL_cleanse(line.data(), line.size() * sizeof(wchar_t));
    }
    (void)::SetConsoleCtrlHandler(console_ctrl_handler, FALSE);
    g_console_active.store(false, std::memory_order_release);
    if (mode_changed) (void)::SetConsoleMode(in, original_mode);
    g_console_in = INVALID_HANDLE_VALUE;
    ::CloseHandle(console_out);
    ::CloseHandle(in);
    if (status != PromptStatus::ok) wipe_string(out);
    return status;
}

#else // POSIX

namespace {
constexpr std::array<int, 4> kHandledSignals{SIGINT, SIGTERM, SIGHUP, SIGQUIT};
std::atomic<bool> g_tty_active{false};
int g_tty_fd = -1;
struct termios g_tty_original {};
bool g_tty_echo_changed = false;
std::array<struct sigaction, 4> g_previous_actions{};

// Async-signal-safe: restores the terminal, chains to a previously installed
// simple handler (for example the CLI's temporary-file cleanup handler), and
// then dies from the original signal.
extern "C" void prompt_signal_handler(int sig) {
    if (g_tty_active.load(std::memory_order_relaxed) && g_tty_fd >= 0) {
        (void)::tcsetattr(g_tty_fd, TCSANOW, &g_tty_original);
    }
    for (std::size_t i = 0; i < kHandledSignals.size(); ++i) {
        if (kHandledSignals[i] != sig) continue;
        const struct sigaction& prev = g_previous_actions[i];
        if (prev.sa_handler != SIG_DFL && prev.sa_handler != SIG_IGN && (prev.sa_flags & SA_SIGINFO) == 0) {
            prev.sa_handler(sig);
        }
        break;
    }
    struct sigaction dfl {};
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    (void)::sigaction(sig, &dfl, nullptr);
    (void)::raise(sig);
    // The signal is blocked while this handler runs; unblocking it now
    // delivers the pending default action so the process dies by signal.
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, sig);
    (void)::sigprocmask(SIG_UNBLOCK, &unblock, nullptr);
    ::_exit(128 + sig);
}

bool write_all_fd(int fd, std::string_view data, int& saved_errno) {
    std::size_t written = 0;
    while (written < data.size()) {
        const ssize_t w = ::write(fd, data.data() + written, data.size() - written);
        if (w < 0) {
            if (errno == EINTR) continue;
            saved_errno = errno;
            return false;
        }
        if (w == 0) {
            saved_errno = EIO;
            return false;
        }
        written += static_cast<std::size_t>(w);
    }
    return true;
}
} // namespace

PromptStatus write_terminal(std::string_view text, std::string& error) {
    error.clear();
    const int fd = ::open("/dev/tty", O_RDWR | O_CLOEXEC);
    if (fd < 0) return PromptStatus::no_terminal;
    int saved = 0;
    const bool ok = write_all_fd(fd, text, saved);
    const int saved_close = errno;
    ::close(fd);
    errno = saved_close;
    if (!ok) {
        error = std::string("terminal write failed: ") + std::strerror(saved);
        return PromptStatus::error;
    }
    return PromptStatus::ok;
}

PromptStatus prompt_terminal(std::string_view label, bool echo, std::string& out, std::string& error,
                             int timeout_ms) {
    out.clear();
    error.clear();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms >= 0 ? timeout_ms : 0);
    const int fd = ::open("/dev/tty", O_RDWR | O_CLOEXEC);
    if (fd < 0) return PromptStatus::no_terminal;
    struct termios original {};
    if (::tcgetattr(fd, &original) != 0) {
        const int e = errno;
        ::close(fd);
        if (e == ENOTTY || e == ENXIO || e == ENOENT) return PromptStatus::no_terminal;
        error = std::string("terminal setup failed: ") + std::strerror(e);
        return PromptStatus::error;
    }
    sigset_t sigs;
    sigemptyset(&sigs);
    for (int s : kHandledSignals) sigaddset(&sigs, s);
    sigset_t old_mask;
    (void)::sigprocmask(SIG_BLOCK, &sigs, &old_mask);

    struct sigaction action {};
    action.sa_handler = prompt_signal_handler;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;
    bool handlers_installed = true;
    for (std::size_t i = 0; i < kHandledSignals.size(); ++i) {
        if (::sigaction(kHandledSignals[i], nullptr, &g_previous_actions[i]) != 0 ||
            ::sigaction(kHandledSignals[i], &action, nullptr) != 0) {
            for (std::size_t j = 0; j <= i; ++j) (void)::sigaction(kHandledSignals[j], &g_previous_actions[j], nullptr);
            handlers_installed = false;
            break;
        }
    }
    if (!handlers_installed) {
        (void)::sigprocmask(SIG_SETMASK, &old_mask, nullptr);
        ::close(fd);
        error = "cannot install terminal signal handlers";
        return PromptStatus::error;
    }
    bool changed = false;
    if (!echo) {
        struct termios t = original;
        t.c_lflag &= static_cast<tcflag_t>(~(ECHO | ECHONL));
        if (::tcsetattr(fd, TCSAFLUSH, &t) != 0) {
            const int e = errno;
            for (std::size_t i = 0; i < kHandledSignals.size(); ++i) (void)::sigaction(kHandledSignals[i], &g_previous_actions[i], nullptr);
            (void)::sigprocmask(SIG_SETMASK, &old_mask, nullptr);
            ::close(fd);
            error = std::string("cannot disable terminal echo: ") + std::strerror(e);
            return PromptStatus::error;
        }
        changed = true;
    }
    g_tty_fd = fd;
    g_tty_original = original;
    g_tty_echo_changed = changed;
    g_tty_active.store(true, std::memory_order_release);
    (void)::sigprocmask(SIG_SETMASK, &old_mask, nullptr);

    PromptStatus status = PromptStatus::ok;
    int saved = 0;
    if (!write_all_fd(fd, label, saved)) {
        error = std::string("terminal write failed: ") + std::strerror(saved);
        status = PromptStatus::error;
    } else {
        std::string line;
        line.reserve(64);
        int read_errno = 0;
        for (;;) {
            if (timeout_ms >= 0) {
                const auto now = std::chrono::steady_clock::now();
                if (now >= deadline) {
                    status = PromptStatus::timeout;
                    break;
                }
                const auto remain = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
                const int wait = remain <= 0 ? 1 : static_cast<int>(std::min<long long>(remain, INT_MAX));
#ifdef __APPLE__
                // macOS poll(2) reports POLLNVAL for a canonical-mode tty with
                // no pending input; select(2) provides the required wait.
                if (fd >= FD_SETSIZE) {
                    error = "terminal descriptor exceeds select(2) limit";
                    status = PromptStatus::error;
                    break;
                }
                fd_set readfds;
                FD_ZERO(&readfds);
                FD_SET(fd, &readfds);
                struct timeval tv{wait / 1000, (wait % 1000) * 1000};
                const int pr = ::select(fd + 1, &readfds, nullptr, nullptr, &tv);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    read_errno = errno;
                    status = PromptStatus::error;
                    break;
                }
                if (pr == 0) {
                    status = PromptStatus::timeout;
                    break;
                }
#else
                pollfd pfd{fd, POLLIN, 0};
                const int pr = ::poll(&pfd, 1, wait);
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    read_errno = errno;
                    status = PromptStatus::error;
                    break;
                }
                if (pr == 0) {
                    status = PromptStatus::timeout;
                    break;
                }
                if (pfd.revents & (POLLERR | POLLNVAL)) {
                    error = "terminal poll reported an error";
                    status = PromptStatus::error;
                    break;
                }
#endif
            }
            char c = 0;
            ssize_t n = 0;
            do {
                n = ::read(fd, &c, 1);
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                read_errno = errno;
                status = PromptStatus::error;
                break;
            }
            if (n == 0) {
                status = PromptStatus::eof;
                break;
            }
            if (c == '\n') break;
            if (line.size() >= kMaxPromptBytes) {
                status = PromptStatus::too_long;
                break;
            }
            line.push_back(c);
        }
        if (status == PromptStatus::error) {
            error = std::string("terminal read failed: ") + std::strerror(read_errno);
        } else if (status == PromptStatus::ok) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            out.swap(line);
        }
        wipe_string(line);
    }
    if (!echo) {
        int ignored = 0;
        (void)write_all_fd(fd, "\n", ignored);
    }

    sigset_t teardown_mask;
    (void)::sigprocmask(SIG_BLOCK, &sigs, &teardown_mask);
    g_tty_active.store(false, std::memory_order_release);
    if (g_tty_echo_changed) (void)::tcsetattr(fd, TCSAFLUSH, &g_tty_original);
    for (std::size_t i = 0; i < kHandledSignals.size(); ++i) (void)::sigaction(kHandledSignals[i], &g_previous_actions[i], nullptr);
    g_tty_fd = -1;
    (void)::sigprocmask(SIG_SETMASK, &teardown_mask, nullptr);
    ::close(fd);
    if (status != PromptStatus::ok) wipe_string(out);
    return status;
}

#endif
} // namespace bloom::seal::detail
