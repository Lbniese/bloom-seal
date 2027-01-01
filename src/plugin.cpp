#include "plugin.hpp"
#include "encoding.hpp"
#include "secure_input.hpp"
#include "terminal_sanitize.hpp"
#include <openssl/crypto.h>
#include <algorithm>
#include <string>
#include <string_view>
#include <utility>

namespace bloom::seal::plugin {
using detail::check;
namespace {
std::string lower_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

// Splits a decoded Bech32 HRP into (plugin name, is_identity) for the canonical
// bloom-seal encodings ("bloomseal-plugin-<name>" recipients and
// "bloomseal-plugin-<name>-" identities) and the silent legacy input aliases
// ("age1<name>" recipients and "age-plugin-<name>-" identities). Returns false
// when the HRP is not in the plugin namespace.
bool split_hrp(std::string_view hrp, std::string_view& name, bool& identity) noexcept {
    if (hrp.starts_with("bloomseal-plugin-")) {
        std::string_view rest = hrp.substr(17);
        if (rest.empty()) return false;
        if (rest.back() == '-') {
            if (rest.size() < 2) return false;
            identity = true;
            name = rest.substr(0, rest.size() - 1);
        } else {
            identity = false;
            name = rest;
        }
        return true;
    }
    if (hrp.starts_with("age-plugin-")) {
        std::string_view rest = hrp.substr(11);
        if (rest.size() < 2 || rest.back() != '-') return false;
        identity = true;
        name = rest.substr(0, rest.size() - 1);
        return true;
    }
    if (hrp.starts_with("age1") && hrp.size() > 4) {
        identity = false;
        name = hrp.substr(4);
        return true;
    }
    return false;
}
} // namespace

bool valid_name(std::string_view name) noexcept {
    if (name.empty() || name.size() > 256) return false;
    for (char c : name) {
        const auto u = static_cast<unsigned char>(c);
        const bool ok = (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') ||
                        c == '-' || c == '_' || c == '.' || c == '+';
        if (!ok) return false;
    }
    return true;
}

bool is_identity_hrp(std::string_view hrp) noexcept {
    std::string_view name;
    bool identity = false;
    return split_hrp(hrp, name, identity) && identity;
}

Parsed parse_recipient(std::string_view text) {
    detail::Decoded d = detail::unbech32(text);
    std::string_view name;
    bool identity = false;
    check(split_hrp(d.hrp, name, identity) && !identity, "not a plugin recipient");
    check(valid_name(name), "invalid plugin name");
    Parsed out;
    out.name = std::string(name);
    out.data.assign(View(d.data).begin(), View(d.data).end());
    return out;
}

Parsed parse_identity(std::string_view text) {
    detail::Decoded d = detail::unbech32(text);
    std::string_view name;
    bool identity = false;
    check(split_hrp(d.hrp, name, identity) && identity, "not a plugin identity");
    check(valid_name(name), "invalid plugin name");
    Parsed out;
    out.name = std::string(name);
    out.data.assign(View(d.data).begin(), View(d.data).end());
    return out;
}

std::string encode_recipient(std::string_view name, View data) {
    check(valid_name(name), "invalid plugin name");
    return detail::bech32("bloomseal-plugin-" + lower_ascii(name), data);
}

std::string encode_identity(std::string_view name, View data) {
    check(valid_name(name), "invalid plugin name");
    // Bech32 checksums are computed over the lowercase HRP, then encoded uppercase.
    return detail::bech32("bloomseal-plugin-" + lower_ascii(name) + "-", data, true);
}

namespace {
// The C2SP age-plugin stdio protocol keeps the legacy wire encodings in the
// add-recipient / add-identity commands so existing external plugins (for
// example age-plugin-batchpass) continue to recognize their own strings.
[[maybe_unused]] std::string encode_wire_recipient(std::string_view name, View data) {
    return detail::bech32("age1" + lower_ascii(name), data);
}
[[maybe_unused]] std::string encode_wire_identity(std::string_view name, View data) {
    return detail::bech32("age-plugin-" + lower_ascii(name) + "-", data, true);
}
} // namespace
} // namespace bloom::seal::plugin

#ifdef _WIN32

namespace bloom::seal::plugin {

// Native Windows plugin IPC is not implemented in this build. The plugin
// encoding and name validation stay available so the library, recipient
// parsing and unit tests behave consistently; any attempt to actually run a
// plugin fails explicitly instead of silently falling back.
Wrapped wrap(std::string_view name, std::string_view, bool, View) {
    const std::string plugin_name = lower_ascii(name);
    if (!valid_name(plugin_name)) throw Error("invalid plugin name");
    throw Error("plugin subprocesses are not supported on Windows in this build");
}

std::optional<Secret> unwrap(std::string_view name, std::string_view, std::span<const recipient::Stanza>) {
    const std::string plugin_name = lower_ascii(name);
    if (!valid_name(plugin_name)) throw Error("invalid plugin name");
    throw Error("plugin subprocesses are not supported on Windows in this build");
}

} // namespace bloom::seal::plugin

#else // POSIX

#include <array>
#include <cerrno>
#include <chrono>
#include <cctype>
#include <climits>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <poll.h>
#include <pthread.h>
#include <string>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <sys/wait.h>
#include <termios.h>
#include <thread>
#include <unistd.h>

extern char** environ;

namespace bloom::seal::plugin {
using detail::check;

namespace {
constexpr std::size_t max_line_bytes = 1 << 20;      // 1 MiB per protocol line
constexpr std::size_t max_body_bytes = 16 << 20;     // 16 MiB per stanza body
constexpr std::size_t max_stanzas = 4096;            // per state machine
constexpr std::size_t max_args = 256;
constexpr std::size_t max_stanza_type = 1024;

std::string lower(std::string_view s) { return lower_ascii(s); }

std::string find_plugin(const std::string& name) {
    const char* path_env = std::getenv("PATH");
    check(path_env != nullptr && *path_env != '\0', "plugin \"" + name + "\" not found: PATH is empty");
    // Primary executable name is bloom-seal-plugin-<name>; the legacy
    // age-plugin-<name> name is a silent compatibility fallback for existing
    // third-party plugins (for example age-plugin-batchpass).
    static constexpr std::array<const char*, 2> prefixes{"bloom-seal-plugin-", "age-plugin-"};
    for (const char* prefix : prefixes) {
        std::string_view paths(path_env);
        while (true) {
            auto pos = paths.find(':');
            std::string_view dir = paths.substr(0, pos);
            if (!dir.empty() && dir[0] == '/') {
                std::string candidate = std::string(dir) + "/" + prefix + name;
                struct stat st {};
                if (::stat(candidate.c_str(), &st) == 0 && S_ISREG(st.st_mode) && ::access(candidate.c_str(), X_OK) == 0) {
                    return candidate;
                }
            }
            if (pos == std::string_view::npos) break;
            paths.remove_prefix(pos + 1);
        }
    }
    throw Error("plugin \"" + name + "\" not found on PATH (expected bloom-seal-plugin-" + name + ")");
}

// Collision-free encoding of a plugin name for environment variable names:
// lowercase ASCII letters and digits map to themselves (uppercased); every
// other byte (including uppercase letters, '-', '_', '.', '+') maps to '_'
// followed by two uppercase hex digits. The encoding is injective: an
// underscore always starts an escape, so "a-b", "a_b", "a.b" and "aB" all get
// distinct suffixes (A_2DB, A_5FB, A_2EB, A_42).
std::string env_suffix(std::string_view plugin_name) {
    static constexpr char hex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(plugin_name.size() * 3);
    for (char c : plugin_name) {
        const auto u = static_cast<unsigned char>(c);
        if (u >= 'a' && u <= 'z') {
            out.push_back(static_cast<char>(u - 'a' + 'A'));
        } else if (u >= '0' && u <= '9') {
            out.push_back(static_cast<char>(u));
        } else {
            out.push_back('_');
            out.push_back(hex[u >> 4]);
            out.push_back(hex[u & 0x0f]);
        }
    }
    return out;
}

bool denied_plugin_env(std::string_view key) {
    // Dynamic-loader, shell-startup, interpreter and our own control variables
    // are never passed to a child plugin even if an allowlist names them.
    return key.starts_with("LD_") || key.starts_with("DYLD_") || key.starts_with("BLOOM_SEAL_") ||
           key == "GLIBC_TUNABLES" || key == "BASH_ENV" || key == "ENV" || key == "IFS" ||
           key == "SHELLOPTS" || key == "BASHOPTS" || key == "CDPATH" || key == "GLOBIGNORE" ||
           key == "PROMPT_COMMAND" || key == "PERL5OPT" || key == "PERL5LIB" || key == "PERL5PATH" ||
           key == "PYTHONPATH" || key == "PYTHONSTARTUP" || key == "PYTHONHOME" || key == "NODE_OPTIONS" ||
           key == "RUBYOPT" || key == "RUBYLIB" || key == "JAVA_TOOL_OPTIONS" || key == "_JAVA_OPTIONS";
}

// Per-plugin environment allowlist. Only benign locale/temp/home/agent
// variables are inherited by default. Anything else (including AGE_* secrets
// such as AGE_PASSPHRASE) must be explicitly allowlisted for that plugin:
//   * the reviewed reference plugin "batchpass" may receive AGE_PASSPHRASE;
//   * other plugins use BLOOM_SEAL_PLUGIN_ENV_<ENCODED_NAME>, a comma-
//     separated list of variable names to inherit from the caller's
//     environment. ENCODED_NAME uses the collision-free encoding above
//     (lowercase letters/digits kept, every other byte as _XX hex), so names
//     like "a-b" and "a_b" can never share an allowlist. The allowlist
//     variable itself is never passed through.
std::vector<std::string> plugin_environment(std::string_view plugin_name) {
    static constexpr std::array<const char*, 12> keep{
        "PATH", "HOME", "TMPDIR", "TMP", "TEMP", "USER", "LOGNAME",
        "LANG", "LC_ALL", "LC_CTYPE", "SSH_AUTH_SOCK", "XDG_RUNTIME_DIR",
    };
    std::vector<std::string> extras;
    if (plugin_name == "batchpass") extras.emplace_back("AGE_PASSPHRASE");
    const std::string config_name = "BLOOM_SEAL_PLUGIN_ENV_" + env_suffix(plugin_name);
    if (const char* list = std::getenv(config_name.c_str()); list != nullptr && *list != '\0') {
        std::string_view rest(list);
        while (!rest.empty()) {
            auto comma = rest.find(',');
            std::string_view item = rest.substr(0, comma);
            while (!item.empty() && (item.front() == ' ' || item.front() == '\t')) item.remove_prefix(1);
            while (!item.empty() && (item.back() == ' ' || item.back() == '\t')) item.remove_suffix(1);
            if (!item.empty()) {
                bool valid_name = !((item.front() >= '0' && item.front() <= '9'));
                for (char c : item) {
                    const auto u = static_cast<unsigned char>(c);
                    if (!((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || c == '_')) {
                        valid_name = false;
                    }
                }
                if (valid_name) extras.emplace_back(item);
            }
            if (comma == std::string_view::npos) break;
            rest.remove_prefix(comma + 1);
        }
    }
    auto extra_allowed = [&](std::string_view key) {
        for (const auto& e : extras) if (e == key) return true;
        return false;
    };
    std::vector<std::string> env;
    if (environ == nullptr) return env;
    for (char** e = environ; *e != nullptr; ++e) {
        std::string_view entry(*e);
        auto eq = entry.find('=');
        if (eq == std::string_view::npos) continue;
        std::string_view key = entry.substr(0, eq);
        if (denied_plugin_env(key)) continue;
        bool allowed = extra_allowed(key);
        for (const char* k : keep) {
            if (key == k) allowed = true;
        }
        if (allowed) env.emplace_back(entry);
    }
    return env;
}

int read_timeout_ms() {
    const char* v = std::getenv("BLOOM_SEAL_PLUGIN_TIMEOUT_MS");
    if (v != nullptr && *v != '\0') {
        char* end = nullptr;
        long value = std::strtol(v, &end, 10);
        if (end != nullptr && *end == '\0' && value >= 100 && value <= 3600000) return static_cast<int>(value);
    }
    return 120000;
}

ssize_t write_no_sigpipe(int fd, const void* data, std::size_t len) {
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGPIPE);
    const bool masked = pthread_sigmask(SIG_BLOCK, &set, &old) == 0;
    ssize_t w = ::write(fd, data, len);
    const int saved = errno;
    if (w < 0 && saved == EPIPE && masked) {
        sigset_t pending;
        if (::sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1) {
            int sig = 0;
            (void)::sigwait(&set, &sig);
        }
    }
    if (masked) pthread_sigmask(SIG_SETMASK, &old, nullptr);
    errno = saved;
    return w;
}

std::string sanitize(std::string_view text, std::size_t limit = 4096) {
    return detail::sanitize_terminal_text(text, limit);
}

// Upper bound for the descriptor table scanned when closing inherited fds in
// a child before execve. Precomputed in the parent because sysconf is not
// async-signal-safe after fork().
long inherited_fd_limit() noexcept {
    const long n = ::sysconf(_SC_OPEN_MAX);
    if (n < 0) return 1024;
    return n > 65536 ? 65536 : n;
}

// Close every descriptor above STDERR_FILENO in the forked child. Linux uses
// the async-signal-safe close_range(2) syscall when available; otherwise a
// bounded close loop is used. This prevents a plugin from reading unrelated
// caller file descriptors (for example the plaintext input file).
void close_inherited_fds(long max_fd) noexcept {
#if defined(__linux__) && defined(SYS_close_range)
    if (::syscall(SYS_close_range, 3u, ~0u, 0u) == 0) return;
#endif
    for (long fd = 3; fd < max_fd; ++fd) ::close(static_cast<int>(fd));
}

void wipe(std::string& s) {
    if (!s.empty()) OPENSSL_cleanse(s.data(), s.size());
    s.clear();
}

class Connection {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t max_response_bytes = 64u << 20;
    pid_t pid = -1;
    int in_fd = -1;
    int out_fd = -1;
    int timeout_ms = read_timeout_ms();
    Clock::time_point deadline = Clock::now();
    std::string name;
    std::string program_path;
    std::string buffer;
    std::size_t offset = 0;
    std::size_t stanzas_read = 0;
    std::size_t total_read = 0;

    // Shown in every interactive prompt so the user can see which plugin
    // executable is asking (name plus the resolved absolute PATH entry).
    std::string provenance() const {
        const auto slash = program_path.rfind('/');
        const std::string_view base = slash == std::string::npos
            ? std::string_view(program_path) : std::string_view(program_path).substr(slash + 1);
        return detail::sanitize_terminal_text(std::string(base) + " (" + program_path + ")");
    }

    static void set_nonblocking(int fd) {
        const int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    int remaining_ms() const noexcept {
        const auto now = Clock::now();
        if (now >= deadline) return 0;
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (ms <= 0) return 0;
        if (ms > 3600000) return 3600000;
        return static_cast<int>(ms);
    }

    Connection(const std::string& name, const std::string& protocol) {
        const std::string path = find_plugin(name);
        this->name = name;
        program_path = path;
        int in_pipe[2] = {-1, -1}, out_pipe[2] = {-1, -1};
        if (::pipe(in_pipe) != 0 || ::pipe(out_pipe) != 0) {
            if (in_pipe[0] >= 0) { ::close(in_pipe[0]); ::close(in_pipe[1]); }
            if (out_pipe[0] >= 0) { ::close(out_pipe[0]); ::close(out_pipe[1]); }
            throw Error("plugin pipe creation failed");
        }
        for (int fd : {in_pipe[0], in_pipe[1], out_pipe[0], out_pipe[1]}) {
            ::fcntl(fd, F_SETFD, FD_CLOEXEC);
        }
        std::vector<std::string> env = plugin_environment(name);
        std::vector<char*> envp;
        envp.reserve(env.size() + 1);
        for (auto& e : env) envp.push_back(e.data());
        envp.push_back(nullptr);
        const auto slash = path.rfind('/');
        std::string program = slash == std::string::npos ? path : path.substr(slash + 1);
        std::string flag = "--age-plugin=" + protocol; // C2SP age-plugin protocol flag
        std::array<char*, 3> argv{program.data(), flag.data(), nullptr};
        std::string workdir = "/";
        if (const char* tmp = std::getenv("TMPDIR"); tmp != nullptr && tmp[0] == '/') {
            struct stat st {};
            if (::stat(tmp, &st) == 0 && S_ISDIR(st.st_mode)) workdir = tmp;
        }
        const long fd_limit = inherited_fd_limit();
        const pid_t child = ::fork();
        if (child < 0) {
            for (int fd : {in_pipe[0], in_pipe[1], out_pipe[0], out_pipe[1]}) ::close(fd);
            throw Error("cannot start plugin \"" + name + "\"");
        }
        if (child == 0) {
            // Child: only async-signal-safe operations until execve.
            if (::dup2(in_pipe[0], STDIN_FILENO) != STDIN_FILENO ||
                ::dup2(out_pipe[1], STDOUT_FILENO) != STDOUT_FILENO)
                ::_exit(127);
            // dup2(fd, fd) does not clear FD_CLOEXEC; the stdio pipe ends were
            // marked close-on-exec in the parent, so clear it when no-op.
            if (in_pipe[0] == STDIN_FILENO) (void)::fcntl(STDIN_FILENO, F_SETFD, 0);
            if (out_pipe[1] == STDOUT_FILENO) (void)::fcntl(STDOUT_FILENO, F_SETFD, 0);
            for (int fd : {in_pipe[0], in_pipe[1], out_pipe[0], out_pipe[1]}) {
                // Skip the stdio endpoints themselves (0/1 are the protocol
                // pipes now); close every other pipe end, including a pipe fd
                // that landed on 2 because the parent had stderr closed.
                if (fd != STDIN_FILENO && fd != STDOUT_FILENO) ::close(fd);
            }
            // Never pass unrelated caller descriptors (for example an input
            // plaintext file opened without O_CLOEXEC) across execve.
            close_inherited_fds(fd_limit);
            if (::chdir(workdir.c_str()) != 0) { (void)::chdir("/"); }
            ::execve(path.c_str(), argv.data(), envp.data());
            ::_exit(127);
        }
        ::close(in_pipe[0]);
        ::close(out_pipe[1]);
        pid = child;
        in_fd = in_pipe[1];
        out_fd = out_pipe[0];
        // Nonblocking parent ends so no read/write can sleep past the absolute
        // execution deadline. The child keeps its own blocking pipe ends.
        set_nonblocking(in_fd);
        set_nonblocking(out_fd);
        deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    }

    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    ~Connection() { abort(); }

    void abort() noexcept {
        if (in_fd >= 0) { ::close(in_fd); in_fd = -1; }
        if (out_fd >= 0) { ::close(out_fd); out_fd = -1; }
        if (pid > 0) {
            ::kill(pid, SIGKILL);
            int status = 0;
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            pid = -1;
        }
    }

    void finish() noexcept {
        if (in_fd >= 0) { ::close(in_fd); in_fd = -1; }
        bool exited = wait_for(std::min(2000, remaining_ms()));
        if (!exited && pid > 0) {
            ::kill(pid, SIGINT);
            exited = wait_for(std::min(1000, remaining_ms()));
        }
        if (!exited && pid > 0) {
            ::kill(pid, SIGKILL);
            int status = 0;
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            pid = -1;
        }
        if (out_fd >= 0) { ::close(out_fd); out_fd = -1; }
    }

    bool wait_for(int ms) noexcept {
        if (pid <= 0) return true;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        for (;;) {
            int status = 0;
            pid_t r = ::waitpid(pid, &status, WNOHANG);
            if (r == pid) { pid = -1; return true; }
            if (r < 0 && errno != EINTR) { pid = -1; return true; }
            if (std::chrono::steady_clock::now() >= deadline) return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }

    void write_bytes(std::string_view data) {
        std::size_t sent = 0;
        while (sent < data.size()) {
            const int wait = remaining_ms();
            if (wait <= 0) throw Error("plugin write timed out (execution deadline exceeded)");
            pollfd p{in_fd, POLLOUT, 0};
            int r = ::poll(&p, 1, wait);
            if (r < 0) { if (errno == EINTR) continue; throw Error("plugin write failed"); }
            if (r == 0) throw Error("plugin write timed out (execution deadline exceeded)");
            if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) throw Error("plugin write failed");
            ssize_t w = write_no_sigpipe(in_fd, data.data() + sent, data.size() - sent);
            if (w < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                throw Error("plugin write failed");
            }
            if (w == 0) throw Error("plugin write failed");
            sent += static_cast<std::size_t>(w);
        }
    }

    // Returns nullopt only on a clean EOF at a stanza boundary. All waits share
    // one absolute deadline from Connection construction; the response is also
    // bounded in aggregate by max_response_bytes.
    std::optional<std::string> read_line(std::size_t limit) {
        for (;;) {
            if (Clock::now() >= deadline) throw Error("plugin read timed out (execution deadline exceeded)");
            auto nl = buffer.find('\n', offset);
            if (nl != std::string::npos) {
                std::string line = buffer.substr(offset, nl - offset);
                offset = nl + 1;
                if (offset > 4096) { buffer.erase(0, offset); offset = 0; }
                check(line.size() <= limit, "plugin protocol line exceeds limit");
                return line;
            }
            check(buffer.size() - offset <= limit, "plugin protocol line exceeds limit");
            const int wait = remaining_ms();
            if (wait <= 0) throw Error("plugin read timed out (execution deadline exceeded)");
            pollfd p{out_fd, POLLIN, 0};
            int r = ::poll(&p, 1, wait);
            if (r < 0) { if (errno == EINTR) continue; throw Error("plugin read failed"); }
            if (r == 0) throw Error("plugin read timed out (execution deadline exceeded)");
            if (p.revents & POLLNVAL) throw Error("plugin read failed");
            char tmp[4096];
            ssize_t n = ::read(out_fd, tmp, sizeof tmp);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                throw Error("plugin read failed");
            }
            if (n == 0) {
                if (buffer.size() == offset) return std::nullopt;
                throw Error("unterminated plugin protocol line");
            }
            total_read += static_cast<std::size_t>(n);
            check(total_read <= max_response_bytes, "plugin response exceeds limit");
            buffer.append(tmp, static_cast<std::size_t>(n));
            if (buffer.size() > max_line_bytes + 8192 && offset > 0) { buffer.erase(0, offset); offset = 0; }
        }
    }
};

std::vector<std::string> split_tokens(std::string_view s, std::size_t max_tokens) {
    std::vector<std::string> out;
    while (true) {
        auto pos = s.find(' ');
        auto v = s.substr(0, pos);
        check(!v.empty() && std::all_of(v.begin(), v.end(), [](unsigned char c) { return c >= 33 && c <= 126; }),
              "malformed plugin stanza argument");
        out.emplace_back(v);
        check(out.size() <= max_tokens, "too many plugin stanza arguments");
        if (pos == std::string_view::npos) break;
        s.remove_prefix(pos + 1);
    }
    return out;
}

recipient::Stanza read_stanza(Connection& conn) {
    check(conn.stanzas_read < max_stanzas, "too many plugin stanzas");
    ++conn.stanzas_read;
    auto line = conn.read_line(max_line_bytes);
    check(line.has_value(), "plugin closed stdout unexpectedly");
    check(line->starts_with("-> "), "malformed plugin stanza");
    auto parts = split_tokens(std::string_view(*line).substr(3), max_args);
    recipient::Stanza st;
    st.type = std::move(parts.front());
    check(st.type.size() <= max_stanza_type, "plugin stanza type too long");
    st.args.assign(std::make_move_iterator(parts.begin() + 1), std::make_move_iterator(parts.end()));
    std::string body;
    for (;;) {
        auto b = conn.read_line(64);
        check(b.has_value(), "unexpected EOF in plugin stanza body");
        check(b->size() <= 64, "plugin stanza line exceeds 64 columns");
        body += *b;
        check(body.size() <= max_body_bytes * 2, "plugin stanza body exceeds limit");
        if (b->size() < 64) break;
    }
    st.body = detail::unb64(body);
    check(st.body.size() <= max_body_bytes, "plugin stanza body exceeds limit");
    return st;
}

void write_stanza(Connection& conn, std::string_view type, const std::vector<std::string>& args = {}, View body = {}) {
    check(!type.empty() && type.size() <= max_stanza_type, "invalid plugin command");
    std::string frame = "-> ";
    frame += type;
    for (const auto& a : args) {
        check(!a.empty() && a.size() <= max_line_bytes &&
              std::all_of(a.begin(), a.end(), [](unsigned char c) { return c >= 33 && c <= 126; }),
              "invalid plugin command argument");
        frame += ' ';
        frame += a;
    }
    frame += '\n';
    const std::string encoded = detail::b64(body, false);
    for (std::size_t off = 0; off < encoded.size();) {
        std::size_t n = std::min<std::size_t>(64, encoded.size() - off);
        frame.append(encoded, off, n);
        frame += '\n';
        off += n;
    }
    if (encoded.empty() || encoded.size() % 64 == 0) frame += '\n';
    check(frame.size() <= max_body_bytes * 2, "plugin command too large");
    conn.write_bytes(frame);
}

std::string sanitize_message(View body) {
    return sanitize(std::string_view(reinterpret_cast<const char*>(body.data()), body.size()));
}

// Secure terminal prompt shared with the CLI: reads from the controlling
// terminal, disables echo for secrets, restores terminal state on signals,
// and enforces the plugin's remaining absolute execution deadline while
// waiting for user input. Returns false for non-ok prompt outcomes other than
// timeout; timeout throws so the caller aborts the plugin exchange cleanly.
bool prompt_line(Connection& conn, const std::string& label, bool echo, std::string& out) {
    out.clear();
    const int remaining = conn.remaining_ms();
    if (remaining <= 0) throw Error("plugin interactive prompt timed out (execution deadline exceeded)");
    std::string error;
    switch (detail::prompt_terminal(label, echo, out, error, remaining)) {
    case detail::PromptStatus::ok:
        return true;
    case detail::PromptStatus::timeout:
        out.clear();
        throw Error("plugin interactive prompt timed out (execution deadline exceeded)");
    case detail::PromptStatus::no_terminal:
    case detail::PromptStatus::too_long:
    case detail::PromptStatus::eof:
    case detail::PromptStatus::error:
        wipe(out);
        return false;
    }
    return false;
}

std::string trim_ascii(std::string s) {
    auto space = [](unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!s.empty() && space(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    while (!s.empty() && space(static_cast<unsigned char>(s.back()))) s.pop_back();
    return s;
}

// Handles the bi-directional UI commands shared by both state machines.
// Every prompt and message includes the plugin's provenance (executable name
// and resolved path). Returns false for commands unknown to the client.
bool handle_ui(Connection& conn, const recipient::Stanza& s) {
    const std::string who = conn.provenance();
    if (s.type == "msg") {
        check(s.args.empty(), "malformed msg command");
        std::string message = sanitize_message(s.body);
        std::cerr << who << ": " << message;
        if (message.empty() || message.back() != '\n') std::cerr << "\n";
        write_stanza(conn, "ok");
        return true;
    }
    if (s.type == "request-secret" || s.type == "request-public") {
        check(s.args.empty(), "malformed request command");
        const bool secret = s.type == "request-secret";
        std::string message = sanitize_message(s.body);
        std::string value;
        const std::string base = message.empty() ? std::string("Enter value") : message;
        const std::string label = "[" + who + "] " + base +
                                  (base.ends_with(' ') || base.ends_with('\n') ? "" : " ");
        if (!prompt_line(conn, label, !secret, value)) {
            write_stanza(conn, "fail");
            return true;
        }
        if (secret) {
            write_stanza(conn, "ok", {}, detail::bytes(value));
            wipe(value);
        } else {
            write_stanza(conn, "ok", {}, detail::bytes(value));
        }
        return true;
    }
    if (s.type == "confirm") {
        check(s.args.size() == 1 || s.args.size() == 2, "malformed confirm command");
        std::string yes, no = "no";
        try {
            Bytes y = detail::unb64(s.args[0]);
            yes.assign(y.begin(), y.end());
            if (s.args.size() == 2) {
                Bytes n = detail::unb64(s.args[1]);
                no.assign(n.begin(), n.end());
            }
        } catch (const Error&) {
            throw Error("malformed confirm command");
        }
        if (yes.empty()) yes = "yes";
        if (no.empty()) no = "no";
        const std::string message = sanitize_message(s.body);
        std::string label = "[" + who + "] " + message;
        if (!label.empty() && label.back() != ' ' && label.back() != '\n') label += " ";
        label += "[" + sanitize(yes) + "/" + sanitize(no) + "] ";
        std::string answer;
        if (!prompt_line(conn, label, true, answer)) {
            write_stanza(conn, "fail");
            return true;
        }
        std::string a = lower(trim_ascii(answer));
        std::string y = lower(yes), n = lower(no);
        if (a == "y" || a == "yes" || a == y) {
            write_stanza(conn, "ok", {"yes"});
        } else if (a == "n" || a == "no" || a == n) {
            write_stanza(conn, "ok", {"no"});
        } else {
            write_stanza(conn, "fail");
        }
        return true;
    }
    return false;
}

void maybe_write_grease(Connection& conn) {
    // Same practice as the reference client: occasionally send a random
    // unknown command to exercise plugin forward compatibility.
    Bytes r = crypto::random_bytes(1);
    if (r[0] % 3 == 0) return;
    Bytes idb = crypto::random_bytes(4);
    std::string type = "grease-";
    static constexpr char hex[] = "0123456789abcdef";
    for (detail::Byte b : idb) { type.push_back(hex[b >> 4]); type.push_back(hex[b & 15]); }
    std::vector<std::string> args;
    Bytes count = crypto::random_bytes(1);
    for (unsigned i = 0; i < count[0] % 3; ++i) {
        Bytes v = crypto::random_bytes(1);
        args.push_back(std::to_string(v[0] % 100));
    }
    Bytes len = crypto::random_bytes(1);
    Bytes body = crypto::random_bytes(len[0] % 64);
    write_stanza(conn, type, args, body);
}

void handle_error_command(Connection& conn, const recipient::Stanza& s, const std::string& name) {
    check(!s.args.empty(), "malformed error command");
    write_stanza(conn, "ok");
    std::string message = sanitize_message(s.body);
    const std::string provenance = conn.provenance();
    conn.finish();
    throw Error("plugin \"" + name + "\" (" + provenance + ") error: " + (message.empty() ? std::string("unknown error") : message));
}

} // namespace

Wrapped wrap(std::string_view name, std::string_view encoding, bool identity, View file_key) {
    const std::string plugin_name = lower(name);
    check(valid_name(plugin_name), "invalid plugin name");
    const Parsed parsed = identity ? parse_identity(encoding) : parse_recipient(encoding);
    check(parsed.name == plugin_name, "plugin name mismatch");
    const std::string wire_encoding = identity ? encode_wire_identity(parsed.name, parsed.data)
                                               : encode_wire_recipient(parsed.name, parsed.data);
    Connection conn(plugin_name, "recipient-v1");
    write_stanza(conn, identity ? "add-identity" : "add-recipient", {wire_encoding});
    maybe_write_grease(conn);
    write_stanza(conn, "wrap-file-key", {}, file_key);
    write_stanza(conn, "extension-labels");
    write_stanza(conn, "done");

    Wrapped out;
    bool labels_seen = false;
    std::size_t response_bytes = 0;
    for (;;) {
        recipient::Stanza s = read_stanza(conn);
        if (s.type == "recipient-stanza") {
            check(s.args.size() >= 2, "malformed recipient-stanza command");
            check(s.args[0] == "0", "unexpected recipient-stanza file index");
            recipient::Stanza st;
            st.type = std::move(s.args[1]);
            st.args.assign(std::make_move_iterator(s.args.begin() + 2), std::make_move_iterator(s.args.end()));
            st.body = std::move(s.body);
            check(!st.type.empty() && st.type.size() <= max_stanza_type, "malformed recipient stanza type");
            response_bytes += st.type.size() + st.body.size();
            for (const auto& a : st.args) response_bytes += a.size();
            check(response_bytes <= (32u << 20), "plugin recipient stanzas exceed limit");
            out.stanzas.push_back(std::move(st));
            check(out.stanzas.size() <= 256, "too many recipient stanzas from plugin");
            write_stanza(conn, "ok");
        } else if (s.type == "labels") {
            check(!labels_seen, "plugin sent repeated labels command");
            check(s.body.empty(), "malformed labels command");
            labels_seen = true;
            out.labels = s.args;
            std::sort(out.labels.begin(), out.labels.end());
            check(std::adjacent_find(out.labels.begin(), out.labels.end()) == out.labels.end(),
                  "plugin sent duplicate labels");
            write_stanza(conn, "ok");
        } else if (s.type == "error") {
            handle_error_command(conn, s, plugin_name);
        } else if (s.type == "done") {
            check(s.args.empty() && s.body.empty(), "malformed done command");
            break;
        } else if (handle_ui(conn, s)) {
            continue;
        } else {
            write_stanza(conn, "unsupported");
        }
    }
    conn.finish();
    check(!out.stanzas.empty(), "plugin returned no recipient stanzas");
    // A plugin-declared "postquantum" label is untrusted and is never allowed
    // to waive classical/opaque opt-in or satisfy a PQ-only policy.
    out.labels.erase(std::remove(out.labels.begin(), out.labels.end(), "postquantum"), out.labels.end());
    return out;
}

std::optional<Secret> unwrap(std::string_view name, std::string_view encoding,
                             std::span<const recipient::Stanza> stanzas) {
    const std::string plugin_name = lower(name);
    check(valid_name(plugin_name), "invalid plugin name");
    const Parsed parsed = parse_identity(encoding);
    check(parsed.name == plugin_name, "plugin name mismatch");
    Connection conn(plugin_name, "identity-v1");
    write_stanza(conn, "add-identity", {encode_wire_identity(parsed.name, parsed.data)});
    maybe_write_grease(conn);
    for (const auto& rs : stanzas) {
        std::vector<std::string> args;
        args.reserve(rs.args.size() + 2);
        args.push_back("0");
        args.push_back(rs.type);
        args.insert(args.end(), rs.args.begin(), rs.args.end());
        write_stanza(conn, "recipient-stanza", args, rs.body);
    }
    write_stanza(conn, "done");

    std::optional<Secret> file_key;
    for (;;) {
        recipient::Stanza s = read_stanza(conn);
        if (s.type == "file-key") {
            check(s.args.size() == 1 && s.args[0] == "0", "malformed file-key command");
            check(!file_key.has_value(), "plugin sent duplicate file-key command");
            check(s.body.size() == 16, "plugin returned an invalid file key length");
            file_key.emplace(s.body);
            write_stanza(conn, "ok");
        } else if (s.type == "error") {
            handle_error_command(conn, s, plugin_name);
        } else if (s.type == "done") {
            check(s.args.empty() && s.body.empty(), "malformed done command");
            break;
        } else if (handle_ui(conn, s)) {
            continue;
        } else {
            write_stanza(conn, "unsupported");
        }
    }
    conn.finish();
    return file_key;
}

} // namespace bloom::seal::plugin

#endif
