#include "keychain.hpp"
#include <openssl/crypto.h>
#include <cctype>
#include <string>
#include <vector>

#if defined(__APPLE__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <sys/stat.h>
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincred.h>
#else
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace bloom::seal::keychain {
namespace {

constexpr std::string_view service_name = "bloom-seal-keyring";

void require_consent(const Config& config) {
    if (!config.consented) {
        throw PolicyError("OS keychain access requires explicit consent (--consent-keychain)");
    }
}

void validate(const Config& config) {
    require_consent(config);
    const std::string& account = config.account;
    if (account.empty() || account.size() > 128) throw Error("invalid keychain account name");
    for (char c : account) {
        const auto u = static_cast<unsigned char>(c);
        if (!(std::isalnum(u) != 0) && c != '.' && c != '_' && c != '-') throw Error("invalid keychain account name");
    }
}

} // namespace

#if defined(__APPLE__)

namespace {
std::string os_error(OSStatus status) {
    std::string text = "OSStatus " + std::to_string(static_cast<long>(status));
    if (CFStringRef message = SecCopyErrorMessageString(status, nullptr)) {
        char buffer[256] = {};
        if (CFStringGetCString(message, buffer, sizeof(buffer), kCFStringEncodingUTF8)) {
            text += " (";
            text += buffer;
            text += ")";
        }
        CFRelease(message);
    }
    return text;
}

SecKeychainRef open_keychain(const Config& config) {
    if (config.path.empty()) return nullptr; // default keychain (requires explicit consent)
    struct stat st {};
    if (::stat(config.path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        throw Error("keychain file not found or not a regular file: " + config.path);
    }
    SecKeychainRef keychain = nullptr;
    const OSStatus status = SecKeychainOpen(config.path.c_str(), &keychain);
    if (status != errSecSuccess || keychain == nullptr) {
        if (keychain != nullptr) CFRelease(keychain);
        throw Error("cannot open keychain file: " + os_error(status));
    }
    return keychain;
}

struct KeychainRef {
    SecKeychainRef value = nullptr;
    ~KeychainRef() { if (value != nullptr) CFRelease(value); }
};
struct ItemRef {
    SecKeychainItemRef value = nullptr;
    ~ItemRef() { if (value != nullptr) CFRelease(value); }
};
} // namespace

bool available() { return true; }
std::string backend() { return "macos-keychain"; }

void add(const Config& config, std::string_view secret) {
    validate(config);
    if (secret.empty()) throw Error("empty keychain secret refused");
    KeychainRef keychain{open_keychain(config)};
    SecKeychainItemRef item = nullptr;
    const OSStatus status = SecKeychainAddGenericPassword(
        keychain.value, static_cast<UInt32>(service_name.size()), service_name.data(),
        static_cast<UInt32>(config.account.size()), config.account.data(),
        static_cast<UInt32>(secret.size()), secret.data(), &item);
    if (item != nullptr) CFRelease(item);
    if (status == errSecDuplicateItem) {
        throw Error("OS keychain already has an item for account \"" + config.account + "\"");
    }
    if (status != errSecSuccess) throw Error("cannot store key in OS keychain: " + os_error(status));
}

std::string get(const Config& config) {
    validate(config);
    KeychainRef keychain{open_keychain(config)};
    UInt32 length = 0;
    void* data = nullptr;
    ItemRef item;
    const OSStatus status = SecKeychainFindGenericPassword(
        keychain.value, static_cast<UInt32>(service_name.size()), service_name.data(),
        static_cast<UInt32>(config.account.size()), config.account.data(),
        &length, &data, &item.value);
    if (status == errSecItemNotFound) {
        throw Error("OS keychain item not found for account \"" + config.account + "\"");
    }
    if (status != errSecSuccess) throw Error("cannot read key from OS keychain: " + os_error(status));
    if (data == nullptr || length == 0) {
        if (data != nullptr) SecKeychainItemFreeContent(nullptr, data);
        throw Error("OS keychain item is empty for account \"" + config.account + "\"");
    }
    std::string secret(static_cast<const char*>(data), length);
    OPENSSL_cleanse(data, length);
    SecKeychainItemFreeContent(nullptr, data);
    return secret;
}

void remove(const Config& config) {
    validate(config);
    KeychainRef keychain{open_keychain(config)};
    ItemRef item;
    const OSStatus found = SecKeychainFindGenericPassword(
        keychain.value, static_cast<UInt32>(service_name.size()), service_name.data(),
        static_cast<UInt32>(config.account.size()), config.account.data(),
        nullptr, nullptr, &item.value);
    if (found == errSecItemNotFound) {
        throw Error("OS keychain item not found for account \"" + config.account + "\"");
    }
    if (found != errSecSuccess) throw Error("cannot read key from OS keychain: " + os_error(found));
    const OSStatus status = SecKeychainItemDelete(item.value);
    if (status != errSecSuccess) throw Error("cannot delete OS keychain item: " + os_error(status));
}
#pragma GCC diagnostic pop

#elif defined(_WIN32)

namespace {
std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) throw Error("invalid UTF-8 in keychain name");
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    (void)::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}
std::wstring target_name(const Config& config) {
    if (!config.path.empty()) throw Error("--keychain-path is only supported by the macOS keychain backend");
    return widen(std::string("bloom-seal/keyring/") + config.account);
}
std::string win_error(const char* what, DWORD code) {
    return std::string(what) + " (Windows error " + std::to_string(static_cast<unsigned long>(code)) + ")";
}
} // namespace

bool available() { return true; }
std::string backend() { return "windows-credential-manager"; }

void add(const Config& config, std::string_view secret) {
    validate(config);
    if (secret.empty()) throw Error("empty keychain secret refused");
    if (secret.size() > CRED_MAX_CREDENTIAL_BLOB_SIZE) throw Error("keychain secret too large");
    const std::wstring target = target_name(config);
    PCREDENTIALW existing = nullptr;
    if (::CredReadW(target.c_str(), CRED_TYPE_GENERIC, 0, &existing)) {
        ::CredFree(existing);
        throw Error("Windows Credential Manager already has an item for account \"" + config.account + "\"");
    }
    const std::wstring user = L"bloom-seal";
    CREDENTIALW cred{};
    cred.Flags = 0;
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = const_cast<LPWSTR>(target.c_str());
    cred.Comment = const_cast<LPWSTR>(L"bloom-seal keyring passphrase");
    cred.CredentialBlobSize = static_cast<DWORD>(secret.size());
    cred.CredentialBlob = reinterpret_cast<LPBYTE>(const_cast<char*>(secret.data()));
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
    cred.UserName = const_cast<LPWSTR>(user.c_str());
    if (!::CredWriteW(&cred, 0)) throw Error(win_error("cannot store key in Windows Credential Manager", ::GetLastError()));
}

std::string get(const Config& config) {
    validate(config);
    const std::wstring target = target_name(config);
    PCREDENTIALW cred = nullptr;
    if (!::CredReadW(target.c_str(), CRED_TYPE_GENERIC, 0, &cred)) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_NOT_FOUND) throw Error("Windows Credential Manager item not found for account \"" + config.account + "\"");
        throw Error(win_error("cannot read key from Windows Credential Manager", err));
    }
    std::string secret(reinterpret_cast<const char*>(cred->CredentialBlob), cred->CredentialBlobSize);
    if (cred->CredentialBlob != nullptr && cred->CredentialBlobSize > 0) {
        ::SecureZeroMemory(cred->CredentialBlob, cred->CredentialBlobSize);
    }
    ::CredFree(cred);
    return secret;
}

void remove(const Config& config) {
    validate(config);
    const std::wstring target = target_name(config);
    if (!::CredDeleteW(target.c_str(), CRED_TYPE_GENERIC, 0)) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_NOT_FOUND) throw Error("Windows Credential Manager item not found for account \"" + config.account + "\"");
        throw Error(win_error("cannot delete item from Windows Credential Manager", err));
    }
}

#else // POSIX non-Apple: libsecret secret-tool CLI (optional, untested here)

namespace {
std::string find_secret_tool() {
    const char* path_env = std::getenv("PATH");
    if (path_env == nullptr || *path_env == '\0') return {};
    std::string_view paths(path_env);
    while (true) {
        const auto pos = paths.find(':');
        const std::string_view dir = paths.substr(0, pos);
        if (!dir.empty() && dir[0] == '/') {
            std::string candidate = std::string(dir) + "/secret-tool";
            struct stat st {};
            if (::stat(candidate.c_str(), &st) == 0 && S_ISREG(st.st_mode) && ::access(candidate.c_str(), X_OK) == 0) {
                return candidate;
            }
        }
        if (pos == std::string_view::npos) break;
        paths.remove_prefix(pos + 1);
    }
    return {};
}

long inherited_fd_limit() noexcept {
    const long n = ::sysconf(_SC_OPEN_MAX);
    if (n < 0) return 1024;
    return n > 65536 ? 65536 : n;
}

void close_inherited_fds(long max_fd) noexcept {
#if defined(__linux__) && defined(SYS_close_range)
    if (::syscall(SYS_close_range, 3u, ~0u, 0u) == 0) return;
#endif
    for (long fd = 3; fd < max_fd; ++fd) ::close(static_cast<int>(fd));
}

ssize_t write_no_sigpipe(int fd, const char* data, std::size_t len) {
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGPIPE);
    const bool masked = ::pthread_sigmask(SIG_BLOCK, &set, &old) == 0;
    const ssize_t w = ::write(fd, data, len);
    const int saved = errno;
    if (w < 0 && saved == EPIPE && masked) {
        struct timespec zero {0, 0};
        sigset_t pending;
        if (::sigpending(&pending) == 0 && ::sigismember(&pending, SIGPIPE) == 1) {
            (void)::sigtimedwait(&set, nullptr, &zero);
        }
    }
    if (masked) ::pthread_sigmask(SIG_SETMASK, &old, nullptr);
    errno = saved;
    return w;
}

struct ToolResult {
    int status = -1; // exit code, or -1 when killed/failed to start
    std::string out;
    ToolResult() = default;
    ToolResult(const ToolResult&) = delete;
    ToolResult& operator=(const ToolResult&) = delete;
    ToolResult(ToolResult&& other) noexcept : status(other.status), out(std::move(other.out)) {
        other.status = -1;
        other.out.clear();
    }
    ToolResult& operator=(ToolResult&& other) noexcept {
        if (this != &other) {
            if (!out.empty()) OPENSSL_cleanse(out.data(), out.size());
            status = other.status;
            out = std::move(other.out);
            other.status = -1;
            other.out.clear();
        }
        return *this;
    }
    ~ToolResult() {
        if (!out.empty()) OPENSSL_cleanse(out.data(), out.size());
    }
};

ToolResult run_secret_tool(const std::vector<std::string>& args, std::string_view input) {
    ToolResult result;
    const std::string tool = find_secret_tool();
    if (tool.empty()) {
        throw Error("OS keychain backend unavailable: secret-tool (libsecret) was not found on absolute PATH entries; "
                    "install libsecret-tools and run inside a Secret Service session, or use --provider password");
    }
    int in_pipe[2] = {-1, -1}, out_pipe[2] = {-1, -1};
    if (::pipe(in_pipe) != 0 || ::pipe(out_pipe) != 0) {
        if (in_pipe[0] >= 0) { ::close(in_pipe[0]); ::close(in_pipe[1]); }
        if (out_pipe[0] >= 0) { ::close(out_pipe[0]); ::close(out_pipe[1]); }
        throw Error("cannot create pipes for secret-tool");
    }
    for (int fd : {in_pipe[0], in_pipe[1], out_pipe[0], out_pipe[1]}) ::fcntl(fd, F_SETFD, FD_CLOEXEC);
    std::vector<char*> argv;
    argv.reserve(args.size() + 2);
    argv.push_back(const_cast<char*>(tool.c_str()));
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    const long fd_limit = inherited_fd_limit();
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(in_pipe[0]); ::close(in_pipe[1]); ::close(out_pipe[0]); ::close(out_pipe[1]);
        throw Error("cannot start secret-tool");
    }
    if (pid == 0) {
        if (::dup2(in_pipe[0], STDIN_FILENO) != STDIN_FILENO ||
            ::dup2(out_pipe[1], STDOUT_FILENO) != STDOUT_FILENO)
            ::_exit(127);
        if (in_pipe[0] == STDIN_FILENO) (void)::fcntl(STDIN_FILENO, F_SETFD, 0);
        if (out_pipe[1] == STDOUT_FILENO) (void)::fcntl(STDOUT_FILENO, F_SETFD, 0);
        for (int fd : {in_pipe[0], in_pipe[1], out_pipe[0], out_pipe[1]}) {
            if (fd != STDIN_FILENO && fd != STDOUT_FILENO) ::close(fd);
        }
        close_inherited_fds(fd_limit);
        ::execv(tool.c_str(), argv.data());
        ::_exit(127);
    }
    ::close(in_pipe[0]);
    ::close(out_pipe[1]);
    std::size_t off = 0;
    while (off < input.size()) {
        const ssize_t w = write_no_sigpipe(in_pipe[1], input.data() + off, input.size() - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            break; // child closed stdin early; its exit status carries the error
        }
        off += static_cast<std::size_t>(w);
    }
    ::close(in_pipe[1]);
    // The secret is a few dozen bytes, so the output is read with a bounded
    // timeout rather than blocking forever on a stuck Secret Service.
    const auto deadline_ms = 30000;
    int elapsed = 0;
    bool timed_out = false;
    for (;;) {
        struct pollfd pfd { out_pipe[0], POLLIN, 0 };
        const int ready = ::poll(&pfd, 1, 1000);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ready == 0) {
            elapsed += 1000;
            if (elapsed >= deadline_ms) { timed_out = true; break; }
            continue;
        }
        char buffer[4096];
        const ssize_t r = ::read(out_pipe[0], buffer, sizeof(buffer));
        if (r > 0) {
            if (result.out.size() + static_cast<std::size_t>(r) > 64 * 1024) {
                result.out.clear();
                OPENSSL_cleanse(buffer, sizeof(buffer));
                ::close(out_pipe[0]);
                ::kill(pid, SIGKILL);
                int st = 0;
                while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
                throw Error("secret-tool returned an oversized response");
            }
            result.out.append(buffer, static_cast<std::size_t>(r));
            OPENSSL_cleanse(buffer, sizeof(buffer));
            continue;
        }
        if (r == 0 || (r < 0 && errno != EINTR)) break;
    }
    ::close(out_pipe[0]);
    if (timed_out) {
        ::kill(pid, SIGKILL);
        int st = 0;
        while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        throw Error("secret-tool timed out");
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) throw Error("waitpid for secret-tool failed");
    }
    if (WIFEXITED(status)) result.status = WEXITSTATUS(status);
    return result;
}

std::vector<std::string> attributes(const Config& config) {
    return {"service", std::string(service_name), "account", config.account};
}
} // namespace

bool available() { return !find_secret_tool().empty(); }
std::string backend() { return available() ? "secret-service" : "unavailable"; }

void add(const Config& config, std::string_view secret) {
    validate(config);
    if (!config.path.empty()) throw Error("--keychain-path is only supported by the macOS keychain backend");
    if (secret.empty()) throw Error("empty keychain secret refused");
    {
        auto lookup_args = std::vector<std::string>{"lookup"};
        const auto attrs = attributes(config);
        lookup_args.insert(lookup_args.end(), attrs.begin(), attrs.end());
        const ToolResult existing = run_secret_tool(lookup_args, {});
        if (existing.status == 0 && !existing.out.empty()) {
            throw Error("OS keychain already has an item for account \"" + config.account + "\"");
        }
    }
    auto store_args = std::vector<std::string>{"store", "--label=bloom-seal keyring passphrase"};
    const auto attrs = attributes(config);
    store_args.insert(store_args.end(), attrs.begin(), attrs.end());
    std::string payload(secret);
    payload.push_back('\n');
    const ToolResult stored = run_secret_tool(store_args, payload);
    OPENSSL_cleanse(payload.data(), payload.size());
    if (stored.status != 0) throw Error("cannot store key in Secret Service (secret-tool failed)");
}

std::string get(const Config& config) {
    validate(config);
    if (!config.path.empty()) throw Error("--keychain-path is only supported by the macOS keychain backend");
    auto lookup_args = std::vector<std::string>{"lookup"};
    const auto attrs = attributes(config);
    lookup_args.insert(lookup_args.end(), attrs.begin(), attrs.end());
    ToolResult found = run_secret_tool(lookup_args, {});
    if (found.status != 0 || found.out.empty()) {
        if (!found.out.empty()) OPENSSL_cleanse(found.out.data(), found.out.size());
        throw Error("OS keychain item not found for account \"" + config.account + "\"");
    }
    while (!found.out.empty() && (found.out.back() == '\n' || found.out.back() == '\r')) found.out.pop_back();
    if (found.out.empty()) throw Error("OS keychain item is empty for account \"" + config.account + "\"");
    std::string secret = std::move(found.out);
    found.out.clear();
    return secret;
}

void remove(const Config& config) {
    validate(config);
    if (!config.path.empty()) throw Error("--keychain-path is only supported by the macOS keychain backend");
    auto clear_args = std::vector<std::string>{"clear"};
    const auto attrs = attributes(config);
    clear_args.insert(clear_args.end(), attrs.begin(), attrs.end());
    const ToolResult cleared = run_secret_tool(clear_args, {});
    if (cleared.status != 0) throw Error("cannot delete item from Secret Service (secret-tool failed)");
}
#endif

} // namespace bloom::seal::keychain
