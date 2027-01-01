// Repeatable local benchmarks for bloom-seal 0.1 (not part of `make test` or
// ctest). Covers primitives (X-Wing, X25519, scrypt, AEAD, key schedule, native
// KEM wrap/unwrap), age and native v1 streaming / large payloads across
// buffer and file I/O modes (plus CLI stdin/stdout pipes when --cli is given),
// multi-recipient wrap/unwrap vs payload costs, authenticated random access
// (cold/warm, age/native/archive), rekey, signatures, archive create/extract,
// C ABI vs C++ overhead and opt-in parallel chunk scaling.
//
// Every sample runs in a freshly forked child: the child times only the work
// (std::chrono::steady_clock around the operation loop, excluding fork/exec),
// verifies the result (sizes/plaintext equality; a failed check aborts the
// benchmark), and writes its timing back; the parent collects peak RSS from
// wait4/getrusage(ru_maxrss). Statistics: mean/median/stddev/min/max and 95%
// percentile-bootstrap confidence intervals (10,000 resamples, fixed seed) for
// both sample seconds and per-sample rate.
//
// Usage: bloom-seal-bench [options]
//   --preset quick|default|full     (env BLOOM_SEAL_BENCH_PRESET; default)
//   --quick | --full                aliases for --preset
//   --suite NAME[,NAME...]          primitives,scrypt,streaming,native,
//                                   recipients,random,rekey,sign,archive,cabi,
//                                   parallel,cli (default: all)
//   --samples N / --warmup N        override sample / warmup counts
//   --size-mib LIST                 override streaming sizes (comma-separated)
//   --threads LIST                  override parallel worker counts (1,2,4,8)
//   --scrypt-log-n LIST             override scrypt work factors (e.g. 16,18)
//   --json FILE | -                 write the machine-readable report
//   --csv FILE                      write a CSV table (one row per scenario)
//   --cli PATH                      bloom-seal CLI for CLI pipe scenarios
//                                   (default: $BLOOM_SEAL_CLI or ./build/bloom-seal)
//   --temp-dir DIR                  directory for generated inputs (default TMPDIR)
//   --seed N                        plaintext generation seed (default 1)
//
// Exit codes: 0 ok, 1 runtime/verification failure, 2 usage error.
#include <bloom/seal/seal.hpp>
#include <bloom/seal/bloom_seal.h>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdarg>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "archive/archive.hpp"
#include "crypto/provider.hpp"
#include "native/native.hpp"
#include "parallel.hpp"
#include "recipient.hpp"

#ifndef _WIN32
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#include <sys/sysctl.h>
#endif
#endif

// Build metadata is injected as an unquoted token sequence by Make/CMake and
// stringified here (no spaces or quotes cross the compiler command line).
#ifndef BLOOM_SEAL_BENCH_BUILD_INFO
#define BLOOM_SEAL_BENCH_BUILD_INFO unknown
#endif
#define BLOOM_SEAL_BENCH_STRINGIFY_(...) #__VA_ARGS__
#define BLOOM_SEAL_BENCH_STRINGIFY(...) BLOOM_SEAL_BENCH_STRINGIFY_(__VA_ARGS__)

using namespace bloom::seal;
using Clock = std::chrono::steady_clock;
namespace fs = std::filesystem;

namespace {
constexpr std::uint64_t kChunk = 65536;
constexpr double kMiB = 1024.0 * 1024.0;

// ---------------------------------------------------------------------------
// Basic utilities
// ---------------------------------------------------------------------------
double seconds_since(Clock::time_point a, Clock::time_point b) {
    return std::chrono::duration<double>(b - a).count();
}

struct SplitMix64 {
    std::uint64_t s;
    explicit SplitMix64(std::uint64_t seed) : s(seed) {}
    std::uint64_t next() {
        std::uint64_t z = (s += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
};

void fill_deterministic(char* dst, std::size_t n, std::uint64_t& state) {
    std::size_t i = 0;
    while (i < n) {
        const std::uint64_t v = SplitMix64(state).next();
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        const std::size_t take = std::min<std::size_t>(8, n - i);
        std::memcpy(dst + i, &v, take);
        i += take;
    }
}

std::string read_text_file(const std::string& path, bool* ok = nullptr) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        if (ok) *ok = false;
        return {};
    }
    std::ostringstream ss;
    ss << f.rdbuf();
    if (ok) *ok = true;
    return ss.str();
}

std::string proc_self_exe() {
#if defined(__APPLE__)
    char buf[4096];
    std::uint32_t size = sizeof(buf);
    if (_NSGetExecutablePath(buf, &size) == 0) return std::string(buf);
    return {};
#elif defined(__linux__)
    return fs::read_symlink("/proc/self/exe").string();
#else
    return {};
#endif
}

std::string find_cli(const std::string& explicit_path) {
    if (!explicit_path.empty()) {
        std::error_code ec;
        if (fs::exists(explicit_path, ec)) return fs::absolute(explicit_path, ec).string();
        return {};
    }
    if (const char* env = std::getenv("BLOOM_SEAL_CLI")) {
        if (*env) {
            std::error_code ec;
            if (fs::exists(env, ec)) return fs::absolute(env, ec).string();
        }
    }
    std::error_code ec;
    if (fs::exists("./build/bloom-seal", ec)) return fs::absolute("./build/bloom-seal", ec).string();
    const std::string self = proc_self_exe();
    if (!self.empty()) {
        const fs::path sibling = fs::path(self).parent_path() / "bloom-seal";
        if (fs::exists(sibling, ec)) return sibling.string();
        const fs::path sibling2 = fs::path(self).parent_path().parent_path() / "bloom-seal";
        if (fs::exists(sibling2, ec)) return sibling2.string();
    }
    return {};
}

class TempDir {
public:
    explicit TempDir(const std::string& base) {
        std::string root = base;
        if (root.empty()) {
            const char* tmp = std::getenv("TMPDIR");
            root = (tmp != nullptr && *tmp != '\0') ? tmp : "/tmp";
        }
        while (root.size() > 1 && root.back() == '/') root.pop_back();
        std::string tmpl = root + "/bloom-seal-bench-XXXXXX";
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
#if !defined(_WIN32)
        if (::mkdtemp(buf.data()) == nullptr) throw std::runtime_error("mkdtemp failed in " + root);
        path_ = buf.data();
#else
        throw std::runtime_error("benchmarks are POSIX-only");
#endif
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path_, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    const std::string& path() const { return path_; }
    std::string file(const std::string& name) const { return path_ + "/" + name; }
private:
    std::string path_;
};

void write_plain_file(const std::string& path, std::uint64_t size, std::uint64_t seed) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot create " + path);
    std::vector<char> buf(1u << 20);
    std::uint64_t state = seed ^ 0x123456789abcdefULL;
    std::uint64_t left = size;
    while (left > 0) {
        const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(left, buf.size()));
        fill_deterministic(buf.data(), n, state);
        out.write(buf.data(), static_cast<std::streamsize>(n));
        if (!out) throw std::runtime_error("write failed for " + path);
        left -= n;
    }
}

void write_text_file(const std::string& path, const std::string& text, bool append = false) {
    std::ofstream out(path, std::ios::binary | (append ? std::ios::app : std::ios::trunc));
    if (!out) throw std::runtime_error("cannot create " + path);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    if (!out) throw std::runtime_error("write failed for " + path);
}

std::uint64_t file_size(const std::string& path) {
    std::error_code ec;
    const auto n = fs::file_size(path, ec);
    if (ec) throw std::runtime_error("cannot stat " + path);
    return n;
}

// ---------------------------------------------------------------------------
// I/O helper stream buffers
// ---------------------------------------------------------------------------
class NullBuffer : public std::streambuf {
public:
    std::size_t written() const { return written_; }
protected:
    std::streamsize xsputn(const char*, std::streamsize n) override {
        if (n > 0) written_ += static_cast<std::size_t>(n);
        return n;
    }
    int_type overflow(int_type c) override { return traits_type::not_eof(c); }
private:
    std::size_t written_ = 0;
};

// Non-owning memory input streambuf.
class MemInputBuf : public std::streambuf {
public:
    MemInputBuf(const char* data, std::size_t size) {
        char* p = const_cast<char*>(data);
        setg(p, p, p + size);
    }
};

// Appending memory output streambuf backed by a std::string.
class StringOutputBuf : public std::streambuf {
public:
    explicit StringOutputBuf(std::string& out, std::size_t reserve_hint = 0) : out_(out) {
        out_.clear();
        if (reserve_hint) out_.reserve(reserve_hint);
    }
protected:
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        if (n > 0) out_.append(s, static_cast<std::size_t>(n));
        return n;
    }
    int_type overflow(int_type c) override {
        if (!traits_type::eq_int_type(c, traits_type::eof())) out_.push_back(traits_type::to_char_type(c));
        return traits_type::not_eof(c);
    }
private:
    std::string& out_;
};

// ---------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------
double percentile_sorted(const std::vector<double>& s, double p) {
    if (s.empty()) return 0.0;
    if (s.size() == 1) return s[0];
    const double idx = p * static_cast<double>(s.size() - 1);
    const std::size_t lo = static_cast<std::size_t>(std::floor(idx));
    const std::size_t hi = std::min(s.size() - 1, lo + 1);
    const double frac = idx - static_cast<double>(lo);
    return s[lo] + (s[hi] - s[lo]) * frac;
}

struct Summary {
    double mean = 0, median = 0, stddev = 0, min = 0, max = 0;
    double ci95_mean_low = 0, ci95_mean_high = 0;
    double ci95_median_low = 0, ci95_median_high = 0;
};

// Bootstrap percentile CI over independent samples (deterministic RNG).
Summary summarize(const std::vector<double>& v, std::uint64_t bootstrap_seed) {
    Summary s;
    if (v.empty()) return s;
    const std::size_t n = v.size();
    double sum = 0;
    for (double x : v) sum += x;
    s.mean = sum / static_cast<double>(n);
    std::vector<double> sorted = v;
    std::sort(sorted.begin(), sorted.end());
    s.min = sorted.front();
    s.max = sorted.back();
    s.median = percentile_sorted(sorted, 0.5);
    double sq = 0;
    for (double x : v) sq += (x - s.mean) * (x - s.mean);
    s.stddev = n > 1 ? std::sqrt(sq / static_cast<double>(n - 1)) : 0.0;
    constexpr int kResamples = 10000;
    std::vector<double> boot_mean;
    std::vector<double> boot_median;
    boot_mean.reserve(kResamples);
    boot_median.reserve(kResamples);
    SplitMix64 rng(bootstrap_seed);
    std::vector<double> resample(n);
    for (int b = 0; b < kResamples; ++b) {
        double bs = 0;
        for (std::size_t i = 0; i < n; ++i) {
            const double x = v[static_cast<std::size_t>(rng.next() % n)];
            resample[i] = x;
            bs += x;
        }
        std::sort(resample.begin(), resample.end());
        boot_mean.push_back(bs / static_cast<double>(n));
        boot_median.push_back(percentile_sorted(resample, 0.5));
    }
    std::sort(boot_mean.begin(), boot_mean.end());
    std::sort(boot_median.begin(), boot_median.end());
    s.ci95_mean_low = percentile_sorted(boot_mean, 0.025);
    s.ci95_mean_high = percentile_sorted(boot_mean, 0.975);
    s.ci95_median_low = percentile_sorted(boot_median, 0.025);
    s.ci95_median_high = percentile_sorted(boot_median, 0.975);
    return s;
}

std::string fmt(const char* f, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, f);
    std::vsnprintf(buf, sizeof(buf), f, ap);
    va_end(ap);
    return std::string(buf);
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) out += fmt("\\u%04x", static_cast<unsigned>(c));
                else out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// Environment metadata
// ---------------------------------------------------------------------------
struct EnvInfo {
    std::string os_name, os_version, kernel, machine, hostname;
    std::string cpu_brand;
    long logical_cpus = 0, physical_cpus = 0, perf_cores = 0, eff_cores = 0;
    unsigned long long memory_bytes = 0;
    std::string compiler, compiler_version, cpp_standard;
    std::string build_info;
    std::string openssl_version, openssl_built_on, openssl_platform, openssl_cflags;
    std::string run_utc;
};

std::string sysctl_string(const char* name) {
#if defined(__APPLE__)
    std::size_t size = 0;
    if (sysctlbyname(name, nullptr, &size, nullptr, 0) != 0 || size == 0) return {};
    std::string out(size, '\0');
    if (sysctlbyname(name, out.data(), &size, nullptr, 0) != 0) return {};
    while (!out.empty() && out.back() == '\0') out.pop_back();
    return out;
#else
    (void)name;
    return {};
#endif
}

long sysctl_long(const char* name) {
#if defined(__APPLE__)
    long long v = 0;
    std::size_t size = sizeof(v);
    if (sysctlbyname(name, &v, &size, nullptr, 0) == 0) return static_cast<long>(v);
    return 0;
#else
    (void)name;
    return 0;
#endif
}

EnvInfo collect_env(const std::string& build_argv) {
    EnvInfo e;
    struct utsname u {};
    if (::uname(&u) == 0) {
        e.os_name = u.sysname;
        e.kernel = u.release;
        e.machine = u.machine;
    }
    char host[256] = {};
    if (::gethostname(host, sizeof(host) - 1) == 0) e.hostname = host;
    e.logical_cpus = ::sysconf(_SC_NPROCESSORS_ONLN);
    e.memory_bytes = static_cast<unsigned long long>(::sysconf(_SC_PHYS_PAGES)) *
                     static_cast<unsigned long long>(::sysconf(_SC_PAGE_SIZE));
#if defined(__APPLE__)
    const std::string product = sysctl_string("kern.osproductversion");
    const std::string build = sysctl_string("kern.osversion");
    e.os_name = "macOS " + product + " (" + build + ")";
    e.cpu_brand = sysctl_string("machdep.cpu.brand_string");
    e.physical_cpus = sysctl_long("hw.physicalcpu");
    e.perf_cores = sysctl_long("hw.perflevel0.physicalcpu");
    e.eff_cores = sysctl_long("hw.perflevel1.physicalcpu");
    const long long mem = sysctl_long("hw.memsize");
    if (mem > 0) e.memory_bytes = static_cast<unsigned long long>(mem);
#elif defined(__linux__)
    {
        const std::string rel = read_text_file("/etc/os-release");
        std::istringstream ss(rel);
        std::string line;
        while (std::getline(ss, line)) {
            if (line.rfind("PRETTY_NAME=", 0) == 0) {
                e.os_name = line.substr(12);
                if (e.os_name.size() >= 2 && e.os_name.front() == '"' && e.os_name.back() == '"')
                    e.os_name = e.os_name.substr(1, e.os_name.size() - 2);
            }
        }
        const std::string cpu = read_text_file("/proc/cpuinfo");
        std::istringstream cs(cpu);
        while (std::getline(cs, line)) {
            if (line.rfind("model name", 0) == 0) {
                const auto pos = line.find(':');
                if (pos != std::string::npos) e.cpu_brand = line.substr(pos + 1);
                while (!e.cpu_brand.empty() && e.cpu_brand.front() == ' ') e.cpu_brand.erase(e.cpu_brand.begin());
                break;
            }
        }
        e.physical_cpus = e.logical_cpus;
    }
#endif
    e.compiler =
#if defined(__clang__)
        "Clang";
#elif defined(__GNUC__)
        "GCC";
#else
        "unknown";
#endif
    e.compiler_version =
#if defined(__clang__)
        __clang_version__;
#elif defined(__GNUC__)
        __VERSION__;
#else
        "unknown";
#endif
    e.cpp_standard = fmt("%ld", static_cast<long>(__cplusplus));
    e.build_info = build_argv;
    e.openssl_version = OpenSSL_version(OPENSSL_VERSION);
    e.openssl_built_on = OpenSSL_version(OPENSSL_BUILT_ON);
    e.openssl_platform = OpenSSL_version(OPENSSL_PLATFORM);
    e.openssl_cflags = OpenSSL_version(OPENSSL_CFLAGS);
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
    gmtime_r(&now, &tm);
    char buf[40];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    e.run_utc = buf;
    return e;
}

// ---------------------------------------------------------------------------
// Sample execution: fork, in-child timing, wait4 peak RSS
// ---------------------------------------------------------------------------
struct WorkStats {
    std::uint64_t units = 1;
    std::uint64_t bytes = 0;             // plaintext/ciphertext bytes processed (rate numerator)
    std::uint64_t authenticated_bytes = 0;
};

struct ChildReport {
    double seconds = 0;
    std::uint64_t units = 0;
    std::uint64_t bytes = 0;
    std::uint64_t authenticated_bytes = 0;
};

struct Sample {
    double seconds = 0;
    double wall_seconds = 0;
    std::uint64_t units = 0;
    std::uint64_t bytes = 0;
    std::uint64_t authenticated_bytes = 0;
    std::uint64_t peak_rss_bytes = 0;
};

Sample run_sample(const std::function<WorkStats()>& work) {
#if !defined(_WIN32)
    int fds[2];
    if (::pipe(fds) != 0) throw std::runtime_error("pipe failed");
    const auto wall0 = Clock::now();
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        throw std::runtime_error("fork failed");
    }
    if (pid == 0) {
        ::close(fds[0]);
        try {
            const auto t0 = Clock::now();
            const WorkStats ws = work();
            const auto t1 = Clock::now();
            ChildReport rep;
            rep.seconds = seconds_since(t0, t1);
            rep.units = ws.units;
            rep.bytes = ws.bytes;
            rep.authenticated_bytes = ws.authenticated_bytes;
            const char* p = reinterpret_cast<const char*>(&rep);
            std::size_t left = sizeof(rep);
            while (left > 0) {
                const ssize_t n = ::write(fds[1], p, left);
                if (n <= 0) break;
                p += n;
                left -= static_cast<std::size_t>(n);
            }
            ::close(fds[1]);
            ::_exit(0);
        } catch (const std::exception& e) {
            std::fprintf(stderr, "bench child failed: %s\n", e.what());
            ::_exit(1);
        } catch (...) {
            std::fprintf(stderr, "bench child failed: unknown exception\n");
            ::_exit(1);
        }
    }
    ::close(fds[1]);
    ChildReport rep{};
    char* p = reinterpret_cast<char*>(&rep);
    std::size_t got = 0;
    while (got < sizeof(rep)) {
        const ssize_t n = ::read(fds[0], p + got, sizeof(rep) - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        got += static_cast<std::size_t>(n);
    }
    ::close(fds[0]);
    int status = 0;
    struct rusage ru {};
    pid_t w;
    do {
        w = ::wait4(pid, &status, 0, &ru);
    } while (w < 0 && errno == EINTR);
    const auto wall1 = Clock::now();
    if (w < 0) throw std::runtime_error("wait4 failed");
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        throw std::runtime_error("benchmark child failed (status " + std::to_string(status) + ")");
    }
    if (got != sizeof(rep)) throw std::runtime_error("benchmark child returned a short report");
#if defined(__APPLE__)
    const std::uint64_t rss = static_cast<std::uint64_t>(ru.ru_maxrss);
#else
    const std::uint64_t rss = static_cast<std::uint64_t>(ru.ru_maxrss) * 1024ULL;
#endif
    Sample s;
    s.seconds = rep.seconds;
    s.wall_seconds = seconds_since(wall0, wall1);
    s.units = rep.units;
    s.bytes = rep.bytes;
    s.authenticated_bytes = rep.authenticated_bytes;
    s.peak_rss_bytes = rss;
    return s;
#else
    (void)work;
    throw std::runtime_error("benchmarks are POSIX-only");
#endif
}

// ---------------------------------------------------------------------------
// Scenario model
// ---------------------------------------------------------------------------
struct Scenario {
    std::string id, suite, category, name, description, io_mode, unit;
    bool rate_is_bytes = true;         // MiB/s if true, ops/s otherwise
    std::string rate_unit;
    std::uint64_t input_bytes = 0;     // logical payload bytes per unit
    std::uint64_t authenticated_bytes_per_unit = 0;
    int samples = -1;                  // -1 -> config default
    int warmup = -1;
    std::string notes;
    std::function<WorkStats()> work;
    // For CLI pipe scenarios the parent measures wall time around fork/exec and
    // wait4 instead of in-child timing.
    bool parent_wall_timing = false;
    unsigned worker_threads = 1;
    bool skip = false;
    std::string skip_note;
    std::function<Sample()> custom;     // parent-level runner (CLI pipe scenarios)
};

struct Config {
    std::string preset = "default";
    int samples = -1;
    int warmup = -1;
    std::vector<std::string> suites;
    std::vector<std::uint64_t> stream_mib;
    std::vector<unsigned> threads{1, 2, 4, 8};
    std::vector<unsigned> scrypt_log_n;
    std::vector<unsigned> recipients;
    std::uint64_t seed = 1;
    std::string json_path, csv_path, cli_path, temp_dir, cli_bin;
    bool list_only = false;
    bool cli_explicit = false;
};

int default_samples(const Config& c) {
    if (c.samples > 0) return c.samples;
    if (c.preset == "quick") return 3;
    if (c.preset == "full") return 7;
    return 5;
}

// ---------------------------------------------------------------------------
// Parent-side precomputed state shared into forked children
// ---------------------------------------------------------------------------
struct KeyState {
    std::unique_ptr<KeyPair> age;              // hybrid X-Wing
    std::unique_ptr<KeyPair> age_legacy;       // legacy X25519
    std::unique_ptr<NativeKeyPair> native_xwing;
    std::unique_ptr<NativeKeyPair> native_p256;
    std::string age_key_file, native_key_file, native_p256_key_file;
};

struct DataState {
    std::string dir;
    std::map<std::uint64_t, std::string> plain_path;      // MiB -> plaintext file
    std::map<std::uint64_t, std::string> age_cipher_path; // MiB -> binary age file
    std::map<std::uint64_t, std::string> native_xw_path;  // MiB -> native xwing file
    std::map<std::uint64_t, std::string> native_p256_path;
    std::map<std::uint64_t, std::string> buf_plain;       // MiB -> bytes
    std::map<std::uint64_t, std::string> buf_age_ct;      // MiB -> age ciphertext bytes
    std::map<std::uint64_t, std::string> buf_native_xw_ct;
    std::map<std::uint64_t, std::string> buf_native_p256_ct;
    std::string out_stream_path;                          // scratch output (file->file)
    // Armor (on the largest size <= 64 MiB, default 64)
    std::uint64_t armor_mib = 0;
    std::string armored_buf;                              // armored bytes of buf_age_ct[armor_mib]
    // Multi-recipient
    std::vector<std::string> age_recipients;              // prefixes used by recipient scenarios
    std::vector<std::string> age_identities;
    std::vector<std::string> native_recipients;           // native xwing
    std::vector<std::string> native_identities;
    std::string recipients_plain_1mib;                    // deterministic 1 MiB plaintext
    std::map<unsigned, std::string> age_multi_ct_1mib;    // ciphertext bytes for N recipients
    std::map<unsigned, std::string> native_multi_ct_1mib;
    // Random access / archive
    std::uint64_t random_mib = 0;
    std::uint64_t armor_archive_mib = 0;
    std::uint64_t archive_mib = 0;                        // size of big file inside archive
    std::uint64_t archive_total_bytes = 0;
    std::string archive_dir;                              // source directory
    std::string archive_plain_path;                       // plaintext archive file
    std::string archive_age_path;                         // age-encrypted archive file
    std::vector<std::string> archive_dests;               // fresh extraction destinations
    // Signatures
    std::uint64_t sign_mib = 0;
    std::string sign_path;                                // payload file
    std::map<int, std::string> sign_sig;                  // alg id -> precomputed signature bytes
    std::map<int, std::string> sign_pub;                  // alg id -> signing public key string
    // C ABI comparison
    std::uint64_t cabi_mib = 0;
    std::string cabi_plain;
    std::string cabi_ct;                                  // ciphertext of the C ABI plaintext
    // Parallel scaling
    std::uint64_t parallel_mib = 0;
    std::string parallel_out_path;
    // Rekey
    std::uint64_t rekey_mib = 0;
    // CLI pipe scenarios
    std::uint64_t cli_mib = 0;
    std::string cli_bin;
    std::string cli_stderr_path;
};

// ---------------------------------------------------------------------------
// JSON/CSV/text output
// ---------------------------------------------------------------------------
struct ScenarioResult {
    const Scenario* sc = nullptr;
    std::vector<Sample> samples;
    int warmup = 0;
    double peak_rss_mib_baseline = 0;
    std::string skip_reason;       // non-empty -> not executed
};

struct Computed {
    Summary time_s, rate, latency_ms;
    double peak_rss_max_bytes = 0, peak_rss_mean_bytes = 0;
    double units_per_sample = 0;
    double bytes_per_sample = 0;
    double auth_bytes_per_sample = 0;
    bool ok = false;
};

Computed compute(const ScenarioResult& r) {
    Computed c;
    if (r.samples.empty()) return c;
    std::vector<double> secs, rates, lat;
    double sum_units = 0, sum_bytes = 0, sum_auth = 0, sum_rss = 0, max_rss = 0;
    for (const Sample& s : r.samples) {
        secs.push_back(s.seconds);
        const double rate = s.seconds > 0
            ? (r.sc->rate_is_bytes ? (static_cast<double>(s.bytes) / kMiB) / s.seconds
                                   : static_cast<double>(s.units) / s.seconds)
            : 0.0;
        rates.push_back(rate);
        lat.push_back(s.units > 0 ? (s.seconds * 1000.0) / static_cast<double>(s.units) : 0.0);
        sum_units += static_cast<double>(s.units);
        sum_bytes += static_cast<double>(s.bytes);
        sum_auth += static_cast<double>(s.authenticated_bytes);
        sum_rss += static_cast<double>(s.peak_rss_bytes);
        max_rss = std::max(max_rss, static_cast<double>(s.peak_rss_bytes));
    }
    // Fixed per-scenario seed keeps bootstrap CIs reproducible.
    std::uint64_t h = 0xcbf29ce484222325ULL;
    for (char ch : r.sc->id) h = (h ^ static_cast<unsigned char>(ch)) * 0x100000001b3ULL;
    c.time_s = summarize(secs, h ^ 0x11ULL);
    c.rate = summarize(rates, h ^ 0x22ULL);
    c.latency_ms = summarize(lat, h ^ 0x33ULL);
    const double n = static_cast<double>(r.samples.size());
    c.units_per_sample = sum_units / n;
    c.bytes_per_sample = sum_bytes / n;
    c.auth_bytes_per_sample = sum_auth / n;
    c.peak_rss_max_bytes = max_rss;
    c.peak_rss_mean_bytes = sum_rss / n;
    c.ok = true;
    return c;
}

void emit_json(std::ostream& os, const EnvInfo& env, const Config& cfg, const std::string& cli_version,
               const std::vector<ScenarioResult>& results, const std::string& baseline_note, double baseline_rss_mib) {
    os << "{\n";
    os << "  \"schema\": \"bloom-seal-bench/v1\",\n";
    os << "  \"product\": \"bloom-seal 0.1\",\n";
    os << "  \"preset\": \"" << json_escape(cfg.preset) << "\",\n";
    os << "  \"seed\": " << cfg.seed << ",\n";
    os << "  \"environment\": {\n";
    os << "    \"run_utc\": \"" << json_escape(env.run_utc) << "\",\n";
    os << "    \"os\": \"" << json_escape(env.os_name) << "\",\n";
    os << "    \"kernel\": \"" << json_escape(env.kernel) << "\",\n";
    os << "    \"machine\": \"" << json_escape(env.machine) << "\",\n";
    os << "    \"hostname\": \"" << json_escape(env.hostname) << "\",\n";
    os << "    \"cpu\": \"" << json_escape(env.cpu_brand) << "\",\n";
    os << "    \"logical_cpus\": " << env.logical_cpus << ",\n";
    os << "    \"physical_cpus\": " << env.physical_cpus << ",\n";
    os << "    \"performance_cores\": " << env.perf_cores << ",\n";
    os << "    \"efficiency_cores\": " << env.eff_cores << ",\n";
    os << "    \"memory_bytes\": " << env.memory_bytes << ",\n";
    os << "    \"compiler\": \"" << json_escape(env.compiler + " " + env.compiler_version) << "\",\n";
    os << "    \"cpp_standard\": " << env.cpp_standard << ",\n";
    os << "    \"build\": \"" << json_escape(env.build_info) << "\",\n";
    os << "    \"openssl_version\": \"" << json_escape(env.openssl_version) << "\",\n";
    os << "    \"openssl_built_on\": \"" << json_escape(env.openssl_built_on) << "\",\n";
    os << "    \"openssl_platform\": \"" << json_escape(env.openssl_platform) << "\",\n";
    os << "    \"openssl_cflags\": \"" << json_escape(env.openssl_cflags) << "\",\n";
    os << "    \"bloom_seal_version\": \"0.1\",\n";
    os << "    \"c_abi_version\": \"" << json_escape(bloom_seal_abi_version_string()) << "\",\n";
    os << "    \"cli_binary\": \"" << json_escape(cfg.cli_bin) << "\",\n";
    os << "    \"cli_version\": \"" << json_escape(cli_version) << "\",\n";
    os << "    \"chunk_size\": " << kChunk << ",\n";
    os << "    \"idle_child_peak_rss_mib\": " << fmt("%.3f", baseline_rss_mib) << "\n";
    os << "  },\n";
    os << "  \"methodology\": {\n";
    os << "    \"timing\": \"wall clock (std::chrono::steady_clock) inside a freshly forked child around the operation loop; fork/exec excluded except for CLI pipe scenarios (parent wall clock, includes process startup)\",\n";
    os << "    \"memory\": \"wait4/getrusage ru_maxrss of each sample child (macOS bytes; Linux KiB*1024); includes child process baseline shown as idle_child_peak_rss_mib\",\n";
    os << "    \"confidence_intervals\": \"95% percentile bootstrap (10,000 resamples with replacement, fixed per-scenario seed) of the mean and median over independent sample children\",\n";
    os << "    \"warmup\": \"warmup sample children are executed before timed samples and excluded from statistics\",\n";
    os << "    \"plaintext\": \"deterministic SplitMix64/xorshift-generated, incompressible, fixed seed; generated before timing\",\n";
    os << "    \"pinning\": \"none; no CPU affinity/priority pinning and no OS page-cache dropping; samples run sequentially in one process on an otherwise idle desktop host\",\n";
    os << "    \"caveats\": \"" << json_escape(baseline_note) << "\"\n";
    os << "  },\n";
    os << "  \"scenarios\": [\n";
    for (std::size_t i = 0; i < results.size(); ++i) {
        const ScenarioResult& r = results[i];
        const Scenario& sc = *r.sc;
        const Computed c = compute(r);
        os << "    {\n";
        os << "      \"id\": \"" << json_escape(sc.id) << "\",\n";
        os << "      \"suite\": \"" << json_escape(sc.suite) << "\",\n";
        os << "      \"category\": \"" << json_escape(sc.category) << "\",\n";
        os << "      \"name\": \"" << json_escape(sc.name) << "\",\n";
        os << "      \"description\": \"" << json_escape(sc.description) << "\",\n";
        os << "      \"io_mode\": \"" << json_escape(sc.io_mode) << "\",\n";
        os << "      \"unit\": \"" << json_escape(sc.unit) << "\",\n";
        os << "      \"rate_unit\": \"" << json_escape(sc.rate_unit) << "\",\n";
        os << "      \"input_bytes\": " << sc.input_bytes << ",\n";
        os << "      \"authenticated_bytes_per_unit\": " << sc.authenticated_bytes_per_unit << ",\n";
        os << "      \"worker_threads\": " << sc.worker_threads << ",\n";
        os << "      \"status\": \"" << (r.skip_reason.empty() ? "ok" : "skipped") << "\",\n";
        if (!r.skip_reason.empty()) os << "      \"skip_reason\": \"" << json_escape(r.skip_reason) << "\",\n";
        os << "      \"warmup_samples\": " << r.warmup << ",\n";
        os << "      \"samples\": [";
        for (std::size_t j = 0; j < r.samples.size(); ++j) {
            const Sample& s = r.samples[j];
            if (j) os << ", ";
            const double rate = s.seconds > 0
                ? (sc.rate_is_bytes ? (static_cast<double>(s.bytes) / kMiB) / s.seconds
                                    : static_cast<double>(s.units) / s.seconds)
                : 0.0;
            const double lat = s.units > 0 ? (s.seconds * 1000.0) / static_cast<double>(s.units) : 0.0;
            os << "{\"seconds\": " << fmt("%.9g", s.seconds)
               << ", \"wall_seconds\": " << fmt("%.9g", s.wall_seconds)
               << ", \"units\": " << s.units
               << ", \"bytes\": " << s.bytes
               << ", \"rate\": " << fmt("%.9g", rate)
               << ", \"latency_ms\": " << fmt("%.9g", lat)
               << ", \"peak_rss_bytes\": " << s.peak_rss_bytes << "}";
        }
        os << "],\n";
        if (c.ok) {
            auto sum = [&](const Summary& s, const char* key, bool last = false) {
                os << "        \"" << key << "\": {\"mean\": " << fmt("%.9g", s.mean)
                   << ", \"median\": " << fmt("%.9g", s.median)
                   << ", \"stddev\": " << fmt("%.9g", s.stddev)
                   << ", \"min\": " << fmt("%.9g", s.min)
                   << ", \"max\": " << fmt("%.9g", s.max)
                   << ", \"ci95_mean\": [" << fmt("%.9g", s.ci95_mean_low) << ", " << fmt("%.9g", s.ci95_mean_high) << "]"
                   << ", \"ci95_median\": [" << fmt("%.9g", s.ci95_median_low) << ", " << fmt("%.9g", s.ci95_median_high) << "]}"
                   << (last ? "\n" : ",\n");
            };
            os << "      \"stats\": {\n";
            os << "        \"n\": " << r.samples.size() << ",\n";
            sum(c.time_s, "seconds");
            sum(c.rate, "rate");
            sum(c.latency_ms, "latency_ms");
            os << "        \"units_per_sample\": " << fmt("%.9g", c.units_per_sample) << ",\n";
            os << "        \"bytes_per_sample\": " << fmt("%.9g", c.bytes_per_sample) << ",\n";
            os << "        \"authenticated_bytes_per_sample\": " << fmt("%.9g", c.auth_bytes_per_sample) << ",\n";
            os << "        \"peak_rss_bytes\": {\"max\": " << fmt("%.0f", c.peak_rss_max_bytes)
               << ", \"mean\": " << fmt("%.0f", c.peak_rss_mean_bytes)
               << ", \"max_mib\": " << fmt("%.4f", c.peak_rss_max_bytes / kMiB) << "}\n";
            os << "      },\n";
        }
        os << "      \"notes\": \"" << json_escape(sc.notes) << "\"\n";
        os << "    }" << (i + 1 == results.size() ? "\n" : ",\n");
    }
    os << "  ]\n";
    os << "}\n";
}

void emit_csv(std::ostream& os, const std::vector<ScenarioResult>& results) {
    os << "id,suite,category,name,io_mode,input_bytes,authenticated_bytes_per_unit,worker_threads,unit,rate_unit,"
          "samples,warmup,seconds_mean,seconds_median,seconds_stddev,seconds_min,seconds_max,"
          "seconds_ci95_mean_low,seconds_ci95_mean_high,seconds_ci95_median_low,seconds_ci95_median_high,"
          "rate_mean,rate_median,rate_stddev,rate_min,rate_max,rate_ci95_mean_low,rate_ci95_mean_high,"
          "rate_ci95_median_low,rate_ci95_median_high,latency_ms_mean,latency_ms_median,"
          "latency_ms_ci95_mean_low,latency_ms_ci95_mean_high,latency_ms_ci95_median_low,latency_ms_ci95_median_high,"
          "peak_rss_mib_max,status,notes\n";
    auto q = [](const std::string& s) {
        std::string o = "\"";
        for (char ch : s) {
            if (ch == '"') o += "\"\"";
            else o.push_back(ch);
        }
        o += "\"";
        return o;
    };
    for (const ScenarioResult& r : results) {
        const Scenario& sc = *r.sc;
        const Computed c = compute(r);
        os << q(sc.id) << "," << q(sc.suite) << "," << q(sc.category) << "," << q(sc.name) << "," << q(sc.io_mode) << ","
           << sc.input_bytes << "," << sc.authenticated_bytes_per_unit << "," << sc.worker_threads << "," << q(sc.unit) << ","
           << q(sc.rate_unit) << "," << r.samples.size() << "," << r.warmup << ",";
        if (c.ok) {
            auto nums = [&](const Summary& s) {
                os << fmt("%.9g", s.mean) << "," << fmt("%.9g", s.median) << "," << fmt("%.9g", s.stddev) << ","
                   << fmt("%.9g", s.min) << "," << fmt("%.9g", s.max) << ","
                   << fmt("%.9g", s.ci95_mean_low) << "," << fmt("%.9g", s.ci95_mean_high) << ","
                   << fmt("%.9g", s.ci95_median_low) << "," << fmt("%.9g", s.ci95_median_high);
            };
            nums(c.time_s);
            os << ",";
            nums(c.rate);
            os << ",";
            os << fmt("%.9g", c.latency_ms.mean) << "," << fmt("%.9g", c.latency_ms.median) << ","
               << fmt("%.9g", c.latency_ms.ci95_mean_low) << "," << fmt("%.9g", c.latency_ms.ci95_mean_high) << ","
               << fmt("%.9g", c.latency_ms.ci95_median_low) << "," << fmt("%.9g", c.latency_ms.ci95_median_high) << ",";
            os << fmt("%.4f", c.peak_rss_max_bytes / kMiB) << ",";
        } else {
            os << "0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,";
        }
        os << (r.skip_reason.empty() ? "ok" : "skipped") << "," << q(r.skip_reason.empty() ? sc.notes : r.skip_reason) << "\n";
    }
}

void emit_text(std::ostream& os, const EnvInfo& env, const Config& cfg, const std::vector<ScenarioResult>& results,
               double baseline_rss_mib) {
    os << "bloom-seal 0.1 benchmark (" << cfg.preset << " preset)\n";
    os << "Run (UTC): " << env.run_utc << "\n";
    os << "System: " << env.os_name << " " << env.kernel << " " << env.machine << " (" << env.hostname << ")\n";
    os << "CPU: " << env.cpu_brand << " (logical " << env.logical_cpus << ", physical " << env.physical_cpus;
    if (env.perf_cores || env.eff_cores) os << ", performance " << env.perf_cores << ", efficiency " << env.eff_cores;
    os << "), RAM " << fmt("%.1f", static_cast<double>(env.memory_bytes) / (1024.0 * 1024.0 * 1024.0)) << " GiB\n";
    os << "Compiler: " << env.compiler << " " << env.compiler_version << " (C++ " << env.cpp_standard << ")\n";
    os << "Build: " << env.build_info << "\n";
    os << "OpenSSL: " << env.openssl_version << " (" << env.openssl_platform << "; " << env.openssl_built_on << ")\n";
    os << "Product: bloom-seal 0.1, C ABI " << bloom_seal_abi_version_string()
       << ", chunk " << kChunk << " bytes, seed " << cfg.seed << "\n";
    os << "Idle child peak RSS: " << fmt("%.3f", baseline_rss_mib) << " MiB (included in per-sample RSS)\n\n";
    os << fmt("%-46s %4s %8s %10s %10s %12s %10s %8s\n", "scenario", "n", "median", "95% CI", "mean", "rate", "lat_ms", "RSS MiB");
    os << std::string(122, '-') << "\n";
    std::string last_group;
    for (const ScenarioResult& r : results) {
        const Scenario& sc = *r.sc;
        if (sc.suite != last_group) {
            os << "[" << sc.suite << "]\n";
            last_group = sc.suite;
        }
        if (!r.skip_reason.empty()) {
            os << fmt("%-46s SKIP %s\n", sc.id.c_str(), r.skip_reason.c_str());
            continue;
        }
        const Computed c = compute(r);
        const double peak = c.peak_rss_max_bytes / kMiB;
        const std::string ci = fmt("[%.3g, %.3g]", c.rate.ci95_median_low, c.rate.ci95_median_high);
        os << fmt("%-46s %4zu %10.4g %10s %10.4g %12.3f %10.4g %8.1f\n", sc.id.c_str(), r.samples.size(), c.rate.median,
                  ci.c_str(), c.rate.mean, c.rate.median, c.latency_ms.median, peak);
    }
    os << "\n";
    os << "Columns: rate median/mean in each scenario's rate_unit (MiB/s or ops/s); 95% CI is the percentile-bootstrap\n";
    os << "interval of the median rate; lat_ms is median latency per unit; RSS MiB is the maximum child peak RSS.\n";
    os << "Use --json/--csv for full statistics (seconds/rate/latency mean+median, stddev, min/max, CIs, raw samples).\n";
}

// ---------------------------------------------------------------------------
// Scenario builder helpers
// ---------------------------------------------------------------------------
struct Builder {
    Config cfg;
    EnvInfo env;
    KeyState keys;
    DataState data;
    std::vector<Scenario> scenarios;
    std::vector<ScenarioResult> results;
    std::vector<std::string> signing_identities; // indexed by SignatureAlgorithm - 1

    bool want_suite(const std::string& s) const {
        if (cfg.suites.empty()) return true;
        return std::find(cfg.suites.begin(), cfg.suites.end(), s) != cfg.suites.end();
    }
    void add(Scenario sc) {
        if (!want_suite(sc.suite)) return;
        if (sc.samples < 0) sc.samples = default_samples(cfg);
        if (sc.warmup < 0) sc.warmup = cfg.warmup > 0 ? cfg.warmup : 1;
        scenarios.push_back(std::move(sc));
    }
};

// ---------------------------------------------------------------------------
// Shared helpers for scenario construction
// ---------------------------------------------------------------------------
using ByteVec = std::vector<detail::Byte>;

std::vector<std::string> split_list(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == ',') {
            if (!cur.empty()) out.push_back(cur);
            cur.clear();
        } else if (c != ' ') {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

std::shared_ptr<ByteVec> to_bytes(detail::View v) {
    return std::make_shared<ByteVec>(v.begin(), v.end());
}

detail::View vw(const ByteVec& v) {
    static const detail::Byte zero = 0;
    return detail::View(v.empty() ? &zero : v.data(), v.size());
}

std::shared_ptr<ByteVec> age_public_bytes(const std::string& recipient) {
    detail::Decoded d = detail::unbech32(recipient);
    return to_bytes(d.data.view());
}

std::string encrypt_age_string(const std::string& plain, const std::vector<std::string>& recips) {
    MemInputBuf inb(plain.data(), plain.size());
    std::istream in(&inb);
    std::string out;
    StringOutputBuf ob(out, plain.size() + 4096);
    std::ostream os(&ob);
    encrypt(in, os, recips);
    return out;
}

std::string encrypt_native_string(const std::string& plain, const std::vector<std::string>& recips,
                                  NativeSuite suite) {
    (void)suite;
    MemInputBuf inb(plain.data(), plain.size());
    std::istream in(&inb);
    std::string out;
    StringOutputBuf ob(out, plain.size() + 4096);
    std::ostream os(&ob);
    encrypt_native(in, os, recips);
    return out;
}

void add_primitive(Builder& B, Scenario sc) {
    sc.suite = "primitives";
    sc.category = "primitive";
    B.add(std::move(sc));
}

void add_primitives(Builder& B) {
    if (!B.want_suite("primitives")) return;
    const auto& keys = *B.keys.age;
    const std::string hybrid_recipient = keys.recipient;
    const auto pk = age_public_bytes(keys.recipient);
    const auto sk = age_public_bytes(keys.identity); // bech32 body = raw 32-byte seed
    crypto::Encapsulation sample_enc = crypto::pq_encap(vw(*pk));
    const auto enc_vec = std::make_shared<ByteVec>(sample_enc.enc.begin(), sample_enc.enc.end());

    // age hybrid X-Wing: keygen, encap, decap.
    {
        Scenario sc;
        sc.id = "prim.age_xwing_keygen";
        sc.name = "age X-Wing keygen (generate_identity)";
        sc.description = "generate_identity(hybrid_pq): seed, SHAKE256 expansion, ML-KEM-768 + X25519 public key derivation, Bech32m encoding";
        sc.io_mode = "cpu"; sc.unit = "keygen"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
        const int ops = 200;
        sc.work = []() -> WorkStats {
            for (int i = 0; i < ops; ++i) {
                KeyPair k = generate_identity(RecipientKind::hybrid_pq);
                if (k.recipient.empty() || k.identity.empty()) throw std::runtime_error("keygen returned empty key");
            }
            return {static_cast<std::uint64_t>(ops), 0, 0};
        };
        sc.notes = "200 keygens per sample; ephemeral keys are wiped by KeyPair.";
        add_primitive(B, std::move(sc));
    }
    {
        Scenario sc;
        sc.id = "prim.xwing_encap";
        sc.name = "X-Wing encapsulation (crypto::pq_encap)";
        sc.description = "ML-KEM-768 encapsulation (deterministic test coins) + ephemeral X25519 + SHA3-256 combiner";
        sc.io_mode = "cpu"; sc.unit = "encap"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
        const int ops = 200;
        sc.work = [pk]() -> WorkStats {
            for (int i = 0; i < ops; ++i) {
                auto e = crypto::pq_encap(vw(*pk));
                if (e.enc.size() != 1120 || e.shared.size() != 32) throw std::runtime_error("bad X-Wing encapsulation size");
            }
            return {static_cast<std::uint64_t>(ops), 0, 0};
        };
        sc.notes = "Recipient public key parsed once in the parent; ML-KEM ciphertext 1088 B + X25519 32 B; RNG cost included.";
        add_primitive(B, std::move(sc));
    }
    {
        Scenario sc;
        sc.id = "prim.xwing_decap";
        sc.name = "X-Wing decapsulation (crypto::pq_decap)";
        sc.description = "X25519 key derivation + ML-KEM-768 decapsulation + SHA3-256 combiner on a precomputed encapsulation";
        sc.io_mode = "cpu"; sc.unit = "decap"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
        const int ops = 200;
        sc.work = [sk, enc_vec]() -> WorkStats {
            for (int i = 0; i < ops; ++i) {
                auto s = crypto::pq_decap(vw(*sk), vw(*enc_vec));
                if (s.size() != 32) throw std::runtime_error("bad X-Wing shared secret size");
            }
            return {static_cast<std::uint64_t>(ops), 0, 0};
        };
        sc.notes = "Identity seed and encapsulation parsed once in the parent.";
        add_primitive(B, std::move(sc));
    }
    {
        Scenario sc;
        sc.id = "prim.age_hybrid_wrap";
        sc.name = "age hybrid recipient wrap (wrap_file_key)";
        sc.description = "X-Wing encapsulation + HPKE base-mode key schedule (HKDF-SHA256) + ChaCha20-Poly1305 wrap of a 16-byte file key";
        sc.io_mode = "cpu"; sc.unit = "wrap"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
        const auto fk = std::make_shared<ByteVec>(16, 0x42);
        const int ops = 200;
        sc.work = [hybrid_recipient, fk]() -> WorkStats {
            for (int i = 0; i < ops; ++i) {
                auto w = recipient::wrap_file_key(hybrid_recipient, vw(*fk), Policy{});
                if (w.stanzas.size() != 1 || w.stanzas[0].body.size() != 32) throw std::runtime_error("bad wrap output");
            }
            return {static_cast<std::uint64_t>(ops), 0, 0};
        };
        sc.notes = "Isolates recipient wrap cost (age stanza construction included); payload and header MAC excluded.";
        add_primitive(B, std::move(sc));
    }
    {
        Scenario sc;
        sc.id = "prim.age_hybrid_unwrap";
        sc.name = "age hybrid recipient unwrap (unwrap_file_key)";
        sc.description = "X-Wing decapsulation + HPKE base-mode schedule + ChaCha20-Poly1305 open of one recipient stanza";
        sc.io_mode = "cpu"; sc.unit = "unwrap"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
        const auto fk = std::make_shared<ByteVec>(16, 0x42);
        auto stanzas = std::make_shared<std::vector<recipient::Stanza>>(recipient::wrap_file_key(hybrid_recipient, vw(*fk), Policy{}).stanzas);
        const auto ids = std::make_shared<std::vector<std::string>>();
        ids->push_back(keys.identity);
        const int ops = 200;
        sc.work = [stanzas, ids, fk]() -> WorkStats {
            for (int i = 0; i < ops; ++i) {
                auto r = recipient::unwrap_file_key(*stanzas, *ids, {}, Policy{});
                if (!r || r->size() != 16) throw std::runtime_error("unwrap failed");
                (void)fk;
            }
            return {static_cast<std::uint64_t>(ops), 0, 0};
        };
        sc.notes = "Identity parsing (Bech32m decode + X-Wing public key re-derivation) is included per call, as in decrypt().";
        add_primitive(B, std::move(sc));
    }

    // Legacy X25519.
    {
        const auto& lk = *B.keys.age_legacy;
        const auto lpk = age_public_bytes(lk.recipient);
        const auto lsk = age_public_bytes(lk.identity);
        const std::string legacy_recipient = lk.recipient;
        Scenario sc;
        sc.id = "prim.age_x25519_keygen";
        sc.name = "age X25519 keygen (generate_identity legacy)";
        sc.description = "generate_identity(legacy_x25519): random 32-byte scalar, X25519 public key, Bech32m encoding";
        sc.io_mode = "cpu"; sc.unit = "keygen"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
        const int ops = 1000;
        sc.work = []() -> WorkStats {
            for (int i = 0; i < ops; ++i) {
                KeyPair k = generate_identity(RecipientKind::legacy_x25519);
                if (k.recipient.empty()) throw std::runtime_error("keygen returned empty key");
            }
            return {static_cast<std::uint64_t>(ops), 0, 0};
        };
        sc.notes = "1000 keygens per sample.";
        add_primitive(B, std::move(sc));
        {
            Scenario s2;
            s2.id = "prim.x25519_ecdh";
            s2.name = "X25519 ECDH (crypto::x_shared, with key import/export overhead)";
            s2.description = "EVP_PKEY X25519 derive: raw key import of private and peer keys, shared secret export, zero check";
            s2.io_mode = "cpu"; s2.unit = "ecdh"; s2.rate_is_bytes = false; s2.rate_unit = "ops/s";
            const int n = 1000;
            s2.work = [lsk, lpk]() -> WorkStats {
                for (int i = 0; i < n; ++i) {
                    auto s = crypto::x_shared(vw(*lsk), vw(*lpk));
                    if (s.size() != 32) throw std::runtime_error("bad X25519 shared secret");
                }
                return {static_cast<std::uint64_t>(n), 0, 0};
            };
            s2.notes = "Includes EVP_PKEY_new_raw_* overhead per call (bloom-seal does not cache key objects).";
            add_primitive(B, std::move(s2));
        }
        {
            Scenario s2;
            s2.id = "prim.age_legacy_wrap";
            s2.name = "age legacy X25519 recipient wrap";
            s2.description = "ephemeral X25519 + HKDF-SHA256 + ChaCha20-Poly1305 wrap of a 16-byte file key";
            s2.io_mode = "cpu"; s2.unit = "wrap"; s2.rate_is_bytes = false; s2.rate_unit = "ops/s";
            Policy pol; pol.allow_legacy_encryption = true;
            const auto fk = std::make_shared<ByteVec>(16, 0x43);
            const int n = 500;
            s2.work = [legacy_recipient, fk, pol]() -> WorkStats {
                for (int i = 0; i < n; ++i) {
                    auto w = recipient::wrap_file_key(legacy_recipient, vw(*fk), pol);
                    if (w.stanzas.size() != 1) throw std::runtime_error("bad legacy wrap");
                }
                return {static_cast<std::uint64_t>(n), 0, 0};
            };
            add_primitive(B, std::move(s2));
        }
        {
            Scenario s2;
            s2.id = "prim.age_legacy_unwrap";
            s2.name = "age legacy X25519 recipient unwrap";
            s2.description = "X25519 shared secret + HKDF-SHA256 + ChaCha20-Poly1305 open of one legacy stanza";
            s2.io_mode = "cpu"; s2.unit = "unwrap"; s2.rate_is_bytes = false; s2.rate_unit = "ops/s";
            Policy pol; pol.allow_legacy_encryption = true;
            const auto fk = std::make_shared<ByteVec>(16, 0x43);
            auto stanzas = std::make_shared<std::vector<recipient::Stanza>>(recipient::wrap_file_key(legacy_recipient, vw(*fk), pol).stanzas);
            const auto ids = std::make_shared<std::vector<std::string>>();
            ids->push_back(lk.identity);
            const int n = 500;
            s2.work = [stanzas, ids, fk]() -> WorkStats {
                for (int i = 0; i < n; ++i) {
                    auto r = recipient::unwrap_file_key(*stanzas, *ids, {}, Policy{});
                    if (!r || r->size() != 16) throw std::runtime_error("legacy unwrap failed");
                    (void)fk;
                }
                return {static_cast<std::uint64_t>(n), 0, 0};
            };
            add_primitive(B, std::move(s2));
        }
    }

    // Native KEM / recipient wrap primitives (both suites).
    for (int suite_i = 0; suite_i < 2; ++suite_i) {
        const bool p256 = suite_i == 1;
        const NativeSuite ns = p256 ? NativeSuite::mlkem768_p256_chacha20poly1305 : NativeSuite::xwing_chacha20poly1305;
        const auto* suite = native::suite_by_enum(ns);
        const std::string label = p256 ? "native_p256" : "native_xwing";
        const std::string suite_name = p256 ? "MLKEM768-P256" : "X-Wing";
        const auto* nk = p256 ? B.keys.native_p256.get() : B.keys.native_xwing.get();
        auto nr = native::decode_native_string(nk->recipient);
        auto ni = native::decode_native_string(nk->identity);
        const auto npk = std::make_shared<ByteVec>(std::move(nr.data));
        const auto nsk = std::make_shared<ByteVec>(std::move(ni.data));
        const auto nid = std::make_shared<native::NativeIdentity>();
        nid->suite = ns;
        nid->public_key = *npk;
        nid->seed = native::Secret(ByteVec(nsk->begin(), nsk->end()));
        const auto fk = std::make_shared<ByteVec>(32, 0x5b);
        const int ops_fast = p256 ? 60 : 200;
        {
            Scenario sc;
            sc.id = "prim." + label + "_keygen";
            sc.name = "native " + suite_name + " keygen (generate_native_identity)";
            sc.description = "native v1 keygen: seed, public key derivation (ML-KEM-768 + X25519 or P-256), Bech32m encodings";
            sc.io_mode = "cpu"; sc.unit = "keygen"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
            sc.work = [ns, ops_fast]() -> WorkStats {
                for (int i = 0; i < ops_fast; ++i) {
                    auto k = generate_native_identity(ns);
                    if (k.recipient.empty()) throw std::runtime_error("native keygen empty");
                }
                return {static_cast<std::uint64_t>(ops_fast), 0, 0};
            };
            sc.notes = std::to_string(ops_fast) + " keygens per sample.";
            add_primitive(B, std::move(sc));
        }
        if (p256) {
            auto e = crypto::mlkem768_p256_encap_native(vw(*npk));
            const auto enc = std::make_shared<ByteVec>(e.enc.begin(), e.enc.end());
            Scenario sc;
            sc.id = "prim." + label + "_encap";
            sc.name = "native " + suite_name + " encapsulation";
            sc.description = "ML-KEM-768 encapsulation + P-256 ephemeral ECDH + SHA3-256 combiner";
            sc.io_mode = "cpu"; sc.unit = "encap"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
            sc.work = [npk, ops_fast]() -> WorkStats {
                for (int i = 0; i < ops_fast; ++i) {
                    auto r = crypto::mlkem768_p256_encap_native(vw(*npk));
                    if (r.enc.size() != 1088 + 65) throw std::runtime_error("bad p256 encapsulation size");
                }
                return {static_cast<std::uint64_t>(ops_fast), 0, 0};
            };
            add_primitive(B, std::move(sc));
            Scenario sd;
            sd.id = "prim." + label + "_decap";
            sd.name = "native " + suite_name + " decapsulation";
            sd.description = "ML-KEM-768 decapsulation + P-256 ECDH + SHA3-256 combiner on a precomputed encapsulation";
            sd.io_mode = "cpu"; sd.unit = "decap"; sd.rate_is_bytes = false; sd.rate_unit = "ops/s";
            sd.work = [nsk, enc, ops_fast]() -> WorkStats {
                for (int i = 0; i < ops_fast; ++i) {
                    auto s = crypto::mlkem768_p256_decap_native(vw(*nsk), vw(*enc));
                    if (s.size() != 32) throw std::runtime_error("bad p256 shared secret");
                }
                return {static_cast<std::uint64_t>(ops_fast), 0, 0};
            };
            add_primitive(B, std::move(sd));
        }
        {
            Scenario sc;
            sc.id = "prim." + label + "_wrap";
            sc.name = "native " + suite_name + " recipient wrap (HPKE base)";
            sc.description = "native wrap_file_key: KEM encap + HPKE base schedule + ChaCha20-Poly1305 with wrap AAD (32-byte file key)";
            sc.io_mode = "cpu"; sc.unit = "wrap"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
            const int n = p256 ? 60 : 200;
            sc.work = [suite, npk, fk, n]() -> WorkStats {
                for (int i = 0; i < n; ++i) {
                    auto w = native::wrap_file_key(*suite, vw(*npk), 1, 0, detail::View{}, vw(*fk));
                    if (w.enc.size() != suite->nenc) throw std::runtime_error("bad native wrap");
                }
                return {static_cast<std::uint64_t>(n), 0, 0};
            };
            add_primitive(B, std::move(sc));
        }
        {
            Scenario sc;
            sc.id = "prim." + label + "_unwrap";
            sc.name = "native " + suite_name + " recipient unwrap (open_record)";
            sc.description = "native open_record: KEM decap + HPKE base schedule + ChaCha20-Poly1305 open with wrap AAD";
            sc.io_mode = "cpu"; sc.unit = "unwrap"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
            auto w = std::make_shared<native::WrapResult>(native::wrap_file_key(*suite, vw(*npk), 1, 0, detail::View{}, vw(*fk)));
            auto aad = std::make_shared<ByteVec>(native::wrap_aad(*suite, 1, 0, detail::View{}));
            const int n = p256 ? 60 : 200;
            sc.work = [suite, nid, w, aad, n]() -> WorkStats {
                for (int i = 0; i < n; ++i) {
                    auto r = native::open_record(*suite, *nid, vw(*aad), w->enc, w->wrapped_key);
                    if (!r || r->size() != 32) throw std::runtime_error("native open_record failed");
                }
                return {static_cast<std::uint64_t>(n), 0, 0};
            };
            add_primitive(B, std::move(sc));
        }
    }

    // AEAD per chunk and throughput.
    {
        const auto key = std::make_shared<ByteVec>(32);
        for (std::size_t i = 0; i < 32; ++i) (*key)[i] = static_cast<detail::Byte>(0x11 + i * 3);
        auto chunk64 = std::make_shared<std::string>(std::string(65536, '\0'));
        std::uint64_t st = 0xabcdef;
        fill_deterministic(chunk64->data(), chunk64->size(), st);
        auto chunk1m = std::make_shared<std::string>(std::string(1u << 20, '\0'));
        fill_deterministic(chunk1m->data(), chunk1m->size(), st);
        auto chunk4k = std::make_shared<std::string>(std::string(4096, '\0'));
        fill_deterministic(chunk4k->data(), chunk4k->size(), st);

        auto add_seal = [&](const std::string& id, const std::string& name, const std::shared_ptr<std::string>& buf,
                            int chunks_per_sample, const std::string& note) {
            Scenario sc;
            sc.id = id;
            sc.name = name;
            sc.description = "crypto::seal (EVP ChaCha20-Poly1305, fresh EVP_CIPHER_CTX and output buffer per chunk, 12-byte nonce varied per chunk)";
            sc.io_mode = "cpu"; sc.unit = "chunk"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
            sc.input_bytes = buf->size();
            sc.work = [key, buf, chunks_per_sample]() -> WorkStats {
                for (int i = 0; i < chunks_per_sample; ++i) {
                    detail::Nonce nonce{};
                    nonce[10] = static_cast<detail::Byte>(i & 0xff);
                    nonce[11] = static_cast<detail::Byte>((i >> 8) & 0xff);
                    auto ct = crypto::seal(vw(*key), nonce, detail::View(reinterpret_cast<const detail::Byte*>(buf->data()), buf->size()), detail::View{});
                    if (ct.size() != buf->size() + 16) throw std::runtime_error("bad AEAD ciphertext size");
                }
                return {static_cast<std::uint64_t>(chunks_per_sample),
                        static_cast<std::uint64_t>(chunks_per_sample) * buf->size(), 0};
            };
            sc.notes = note;
            add_primitive(B, std::move(sc));
        };
        auto add_open = [&](const std::string& id, const std::string& name, const std::shared_ptr<std::string>& buf,
                            int chunks_per_sample, const std::string& note) {
            detail::Nonce nonce{};
            auto ct = std::make_shared<ByteVec>(crypto::seal(
                vw(*key), nonce, detail::View(reinterpret_cast<const detail::Byte*>(buf->data()), buf->size()), detail::View{}));
            Scenario sc;
            sc.id = id;
            sc.name = name;
            sc.description = "crypto::open (EVP ChaCha20-Poly1305 decrypt + tag verify, fresh EVP_CIPHER_CTX and output Secret per chunk)";
            sc.io_mode = "cpu"; sc.unit = "chunk"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
            sc.input_bytes = buf->size();
            sc.work = [key, ct, buf, chunks_per_sample]() -> WorkStats {
                for (int i = 0; i < chunks_per_sample; ++i) {
                    detail::Nonce nonce{};
                    auto pt = crypto::open(vw(*key), nonce, vw(*ct));
                    if (!pt || pt->size() != buf->size()) throw std::runtime_error("AEAD open failed");
                }
                return {static_cast<std::uint64_t>(chunks_per_sample),
                        static_cast<std::uint64_t>(chunks_per_sample) * buf->size(), 0};
            };
            sc.notes = note;
            add_primitive(B, std::move(sc));
        };
        add_seal("prim.aead_chacha20_poly1305_seal_64k", "ChaCha20-Poly1305 seal, 64 KiB chunks", chunk64, 1024,
                 "1024 x 64 KiB = 64 MiB per sample; usage pattern identical to age/native payload chunk sealing.");
        add_open("prim.aead_chacha20_poly1305_open_64k", "ChaCha20-Poly1305 open, 64 KiB chunks", chunk64, 1024,
                 "1024 x 64 KiB = 64 MiB per sample (valid tag verified each chunk).");
        add_seal("prim.aead_chacha20_poly1305_seal_1m", "ChaCha20-Poly1305 seal, 1 MiB chunks", chunk1m, 64,
                 "64 x 1 MiB = 64 MiB per sample (per-chunk overhead amortized).");
        add_open("prim.aead_chacha20_poly1305_open_1m", "ChaCha20-Poly1305 open, 1 MiB chunks", chunk1m, 64,
                 "64 x 1 MiB = 64 MiB per sample.");
        add_seal("prim.aead_chacha20_poly1305_seal_4k", "ChaCha20-Poly1305 seal, 4 KiB chunks", chunk4k, 4096,
                 "4096 x 4 KiB = 16 MiB per sample (shows per-chunk EVP overhead).");
        add_open("prim.aead_chacha20_poly1305_open_4k", "ChaCha20-Poly1305 open, 4 KiB chunks", chunk4k, 4096,
                 "4096 x 4 KiB = 16 MiB per sample.");
    }

    // Key-schedule components.
    {
        auto big = std::make_shared<std::string>(std::string(16u << 20, '\0'));
        std::uint64_t st = 0x1234abcd;
        fill_deterministic(big->data(), big->size(), st);
        const auto key = std::make_shared<ByteVec>(32, 0x77);
        const auto salt = std::make_shared<ByteVec>(16, 0x21);
        {
            Scenario sc;
            sc.id = "prim.sha256_64mib";
            sc.name = "SHA-256 one-shot digest, 64 MiB";
            sc.description = "crypto::sha256 (EVP_Digest SHA-256) over 4 x 16 MiB buffers = 64 MiB per sample";
            sc.io_mode = "cpu"; sc.unit = "hash"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
            sc.work = [big]() -> WorkStats {
                for (int i = 0; i < 4; ++i) {
                    auto h = crypto::sha256(detail::View(reinterpret_cast<const detail::Byte*>(big->data()), big->size()));
                    if (h.size() != 32) throw std::runtime_error("bad sha256");
                }
                return {4, 64ull << 20, 0};
            };
            sc.input_bytes = 64ull << 20;
            sc.notes = "64 MiB hashed per sample.";
            add_primitive(B, std::move(sc));
        }
        {
            Scenario sc;
            sc.id = "prim.hmac_sha256_64mib";
            sc.name = "HMAC-SHA-256 (EVP_Q_mac), 64 MiB";
            sc.description = "crypto::hmac(key32, data) over 4 x 16 MiB = 64 MiB per sample";
            sc.io_mode = "cpu"; sc.unit = "mac"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
            sc.work = [big, key]() -> WorkStats {
                for (int i = 0; i < 4; ++i) {
                    auto m = crypto::hmac(vw(*key), detail::View(reinterpret_cast<const detail::Byte*>(big->data()), big->size()));
                    if (m.size() != 32) throw std::runtime_error("bad hmac");
                }
                return {4, 64ull << 20, 0};
            };
            sc.input_bytes = 64ull << 20;
            add_primitive(B, std::move(sc));
        }
        {
            Scenario sc;
            sc.id = "prim.hkdf_sha256_ops";
            sc.name = "HKDF-SHA-256 extract+expand (crypto::hkdf)";
            sc.description = "EVP_PKEY_HKDF derive: 32-byte key, 16-byte salt, info \"payload\", 32-byte output";
            sc.io_mode = "cpu"; sc.unit = "hkdf"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
            const int n = 5000;
            sc.work = [key, salt]() -> WorkStats {
                for (int i = 0; i < n; ++i) {
                    auto k = crypto::hkdf(vw(*key), vw(*salt), "payload", 32);
                    if (k.size() != 32) throw std::runtime_error("bad hkdf");
                }
                return {static_cast<std::uint64_t>(n), 0, 0};
            };
            sc.notes = "Fresh EVP_PKEY_CTX per call (as used for payload/header/Wrap key schedules).";
            add_primitive(B, std::move(sc));
        }
    }
}

void add_scrypt(Builder& B) {
    if (!B.want_suite("scrypt")) return;
    for (unsigned log_n : B.cfg.scrypt_log_n) {
        const std::uint64_t mem_mib = (static_cast<std::uint64_t>(1) << (log_n + 10)) >> 20; // 128*r*2^N bytes, r=8
        Scenario sc;
        sc.suite = "scrypt"; sc.category = "primitive";
        sc.id = "scrypt.logN" + std::to_string(log_n);
        sc.name = "scrypt logN=" + std::to_string(log_n) + " (N=2^" + std::to_string(log_n) + ", r=8, p=1)";
        sc.description = "crypto::scrypt / EVP_PBE_scrypt with passphrase \"benchmark passphrase\" and 16-byte salt; " +
                         std::to_string(mem_mib) + " MiB memory cost";
        sc.io_mode = "cpu"; sc.unit = "derivation"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
        const auto pw = std::string("benchmark passphrase");
        const auto salt = std::make_shared<ByteVec>(16, 0x5a);
        const unsigned ops = log_n >= 18 ? 1u : 2u;
        sc.work = [pw, salt, log_n, ops]() -> WorkStats {
            for (unsigned i = 0; i < ops; ++i) {
                auto k = crypto::scrypt(pw, vw(*salt), log_n, 20);
                if (k.size() != 32) throw std::runtime_error("bad scrypt output");
            }
            return {ops, 0, 0};
        };
        sc.notes = "Each sample = " + std::to_string(ops) + " derivation(s); age v1 passphrase default work factor is logN 18 (256 MiB). " +
                   "Passphrase and salt are fixed; OpenSSL EVP_PBE_scrypt allocates/frees its own memory per call.";
        B.add(std::move(sc));
    }
}

void add_streaming_age(Builder& B) {
    if (!B.want_suite("streaming")) return;
    auto& keys = *B.keys.age;
    const std::vector<std::string> recips{keys.recipient};
    const std::vector<std::string> ids{keys.identity};
    const std::string outpath = B.data.out_stream_path;
    for (std::uint64_t mib : B.cfg.stream_mib) {
        const std::uint64_t size = mib * (1ull << 20);
        const std::string ms = std::to_string(mib) + "mib";
        const std::string* plain_buf = &B.data.buf_plain.at(mib);
        const std::string* ct_buf = &B.data.buf_age_ct.at(mib);
        const std::string ppath = B.data.plain_path.at(mib);
        const std::string cpath = B.data.age_cipher_path.at(mib);
        const auto add_meta = [&](Scenario& sc, const std::string& direction, const std::string& mode,
                                  const std::string& io) {
            sc.suite = "streaming";
            sc.category = "age-streaming";
            sc.id = "stream.age." + direction + "." + mode + "." + ms;
            sc.name = "age v1 " + direction + " " + mode + " " + std::to_string(mib) + " MiB";
            sc.io_mode = io;
            sc.unit = direction;
            sc.rate_is_bytes = true;
            sc.rate_unit = "MiB/s";
            sc.input_bytes = size;
            sc.worker_threads = 1;
        };
        // buffer -> null (isolates crypto from file I/O; output discarded)
        {
            Scenario sc;
            add_meta(sc, "encrypt", "buffer_to_null", "memory->discard");
            sc.description = "encrypt() from an in-memory plaintext buffer to a counting discard stream (single-threaded)";
            sc.work = [plain_buf, recips, size]() -> WorkStats {
                MemInputBuf inb(plain_buf->data(), plain_buf->size());
                std::istream in(&inb);
                NullBuffer nb;
                std::ostream out(&nb);
                encrypt(in, out, recips);
                const std::uint64_t w = nb.written();
                if (w <= size) throw std::runtime_error("ciphertext shorter than plaintext");
                return {1, size, 0};
            };
            sc.notes = "Header wrap + 16-byte salt + AES-free ChaCha20-Poly1305 payload; in-memory I/O only.";
            B.add(std::move(sc));
        }
        {
            Scenario sc;
            add_meta(sc, "decrypt", "buffer_to_null", "memory->discard");
            sc.description = "decrypt() from an in-memory ciphertext buffer to a counting discard stream (single-threaded)";
            sc.work = [ct_buf, ids, size]() -> WorkStats {
                MemInputBuf inb(ct_buf->data(), ct_buf->size());
                std::istream in(&inb);
                NullBuffer nb;
                std::ostream out(&nb);
                decrypt(in, out, ids);
                if (nb.written() != size) throw std::runtime_error("decrypted size mismatch");
                return {1, size, 0};
            };
            sc.notes = "Header parse + unwrap + header MAC + payload authentication/decryption to discard.";
            B.add(std::move(sc));
        }
        // buffer -> buffer (in-memory output allocation/copy included)
        if (mib == 1 || mib == 64) {
            {
                Scenario sc;
                add_meta(sc, "encrypt", "buffer_to_buffer", "memory->memory");
                sc.description = "encrypt() from an in-memory plaintext buffer into a newly allocated std::string";
                sc.work = [plain_buf, recips, size]() -> WorkStats {
                    MemInputBuf inb(plain_buf->data(), plain_buf->size());
                    std::istream in(&inb);
                    std::string outbuf;
                    StringOutputBuf ob(outbuf, static_cast<std::size_t>(size) + 4096);
                    std::ostream out(&ob);
                    encrypt(in, out, recips);
                    if (outbuf.size() <= size) throw std::runtime_error("ciphertext shorter than plaintext");
                    return {1, size, 0};
                };
                sc.notes = "Ciphertext construction/allocation/copy in memory is included.";
                B.add(std::move(sc));
            }
            {
                Scenario sc;
                add_meta(sc, "decrypt", "buffer_to_buffer", "memory->memory");
                sc.description = "decrypt() from an in-memory ciphertext buffer into a newly allocated std::string";
                sc.work = [ct_buf, plain_buf, ids, size]() -> WorkStats {
                    MemInputBuf inb(ct_buf->data(), ct_buf->size());
                    std::istream in(&inb);
                    std::string outbuf;
                    outbuf.reserve(static_cast<std::size_t>(size));
                    StringOutputBuf ob(outbuf, static_cast<std::size_t>(size));
                    std::ostream out(&ob);
                    decrypt(in, out, ids);
                    if (outbuf.size() != size || outbuf != *plain_buf) throw std::runtime_error("decrypted plaintext mismatch");
                    return {1, size, 0};
                };
                sc.notes = "Plaintext allocation/copy included; output is verified against the original plaintext after timing.";
                B.add(std::move(sc));
            }
        }
        // file -> null (ifstream 64 KiB reads, output discarded)
        {
            Scenario sc;
            add_meta(sc, "encrypt", "file_to_null", "file->discard");
            sc.description = "encrypt() from an std::ifstream plaintext file to a counting discard stream";
            sc.work = [ppath, recips, size]() -> WorkStats {
                std::ifstream fin(ppath, std::ios::binary);
                if (!fin) throw std::runtime_error("cannot open plaintext file");
                NullBuffer nb;
                std::ostream out(&nb);
                encrypt(fin, out, recips);
                if (nb.written() <= size) throw std::runtime_error("ciphertext shorter than plaintext");
                return {1, size, 0};
            };
            sc.notes = "Measures compute + input file reads; output discarded (no output file I/O).";
            B.add(std::move(sc));
        }
        {
            Scenario sc;
            add_meta(sc, "decrypt", "file_to_null", "file->discard");
            sc.description = "decrypt() from an std::ifstream ciphertext file to a counting discard stream";
            sc.work = [cpath, ids, size]() -> WorkStats {
                std::ifstream fin(cpath, std::ios::binary);
                if (!fin) throw std::runtime_error("cannot open ciphertext file");
                NullBuffer nb;
                std::ostream out(&nb);
                decrypt(fin, out, ids);
                if (nb.written() != size) throw std::runtime_error("decrypted size mismatch");
                return {1, size, 0};
            };
            sc.notes = "Measures compute + input file reads; output discarded.";
            B.add(std::move(sc));
        }
        // file -> file (library-level streaming; no CLI staging/fsync)
        {
            Scenario sc;
            add_meta(sc, "encrypt", "file_to_file", "file->file");
            sc.description = "encrypt() from an std::ifstream plaintext file to an std::ofstream ciphertext file (flush inside timing)";
            sc.work = [ppath, outpath, recips, size]() -> WorkStats {
                std::ifstream fin(ppath, std::ios::binary);
                std::ofstream fout(outpath, std::ios::binary | std::ios::trunc);
                if (!fin || !fout) throw std::runtime_error("cannot open stream files");
                encrypt(fin, fout, recips);
                fout.flush();
                if (!fout.good()) throw std::runtime_error("output write failed");
                if (file_size(outpath) <= size) throw std::runtime_error("ciphertext file shorter than plaintext");
                return {1, size, 0};
            };
            sc.notes = "Output file is overwritten each sample; host page cache is warm (no cache dropping/fdatasync). OS does not guarantee durability.";
            B.add(std::move(sc));
        }
        {
            Scenario sc;
            add_meta(sc, "decrypt", "file_to_file", "file->file");
            sc.description = "decrypt() from an std::ifstream ciphertext file to an std::ofstream plaintext file (flush inside timing)";
            sc.work = [cpath, outpath, ids, size]() -> WorkStats {
                std::ifstream fin(cpath, std::ios::binary);
                std::ofstream fout(outpath, std::ios::binary | std::ios::trunc);
                if (!fin || !fout) throw std::runtime_error("cannot open stream files");
                decrypt(fin, fout, ids);
                fout.flush();
                if (!fout.good()) throw std::runtime_error("output write failed");
                if (file_size(outpath) != size) throw std::runtime_error("plaintext file size mismatch");
                return {1, size, 0};
            };
            sc.notes = "Plaintext output file is overwritten each sample; host page cache is warm; no fdatasync.";
            B.add(std::move(sc));
        }
    }
    // ASCII armor transforms (separate stream transforms; the CLI composes
    // encrypt -> armor for -a).
    if (B.data.armor_mib != 0) {
        const std::string ms = std::to_string(B.data.armor_mib) + "mib";
        const std::string* ct = &B.data.buf_age_ct.at(B.data.armor_mib);
        const std::string* armored = &B.data.armored_buf;
        {
            Scenario sc;
            sc.suite = "streaming"; sc.category = "age-streaming";
            sc.id = "stream.age.armor.buffer_to_null." + ms;
            sc.name = "age ASCII armor buffer_to_null " + std::to_string(B.data.armor_mib) + " MiB";
            sc.description = "armor(): 48-byte blocks -> padded base64 lines -> PEM-like framing";
            sc.io_mode = "memory->discard"; sc.unit = "armor"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
            sc.input_bytes = ct->size();
            sc.work = [ct]() -> WorkStats {
                MemInputBuf inb(ct->data(), ct->size());
                std::istream in(&inb);
                NullBuffer nb;
                std::ostream out(&nb);
                armor(in, out);
                if (nb.written() < ct->size()) throw std::runtime_error("armor output too short");
                return {1, ct->size(), 0};
            };
            sc.notes = "Input is a binary age ciphertext of the same size (header + payload).";
            B.add(std::move(sc));
        }
        {
            Scenario sc;
            sc.suite = "streaming"; sc.category = "age-streaming";
            sc.id = "stream.age.dearmor.buffer_to_null." + ms;
            sc.name = "age ASCII dearmor buffer_to_null " + std::to_string(B.data.armor_mib) + " MiB";
            sc.description = "dearmor(): strict PEM parsing + base64 decode";
            sc.io_mode = "memory->discard"; sc.unit = "dearmor"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
            sc.input_bytes = ct->size();
            sc.work = [armored, ct]() -> WorkStats {
                MemInputBuf inb(armored->data(), armored->size());
                std::istream in(&inb);
                NullBuffer nb;
                std::ostream out(&nb);
                dearmor(in, out);
                if (nb.written() != ct->size()) throw std::runtime_error("dearmor size mismatch");
                return {1, ct->size(), 0};
            };
            sc.notes = "Rate denominator is the decoded binary ciphertext size; input armored bytes are larger (~4/3).";
            B.add(std::move(sc));
        }
    }
}

void add_streaming_native(Builder& B) {
    if (!B.want_suite("native")) return;
    const std::string outpath = B.data.out_stream_path;
    auto add_suite = [&](const std::string& label, const NativeKeyPair& kp,
                         const std::map<std::uint64_t, std::string>& paths,
                         const std::map<std::uint64_t, std::string>& cbufs, bool allow_giant) {
        const std::vector<std::string> recips{kp.recipient};
        const std::vector<std::string> ids{kp.identity};
        for (std::uint64_t mib : B.cfg.stream_mib) {
            if (!allow_giant && mib > 256) continue;
            const std::uint64_t size = mib * (1ull << 20);
            const std::string ms = std::to_string(mib) + "mib";
            const std::string* plain_buf = &B.data.buf_plain.at(mib);
            const std::string* ct_buf = &cbufs.at(mib);
            const std::string ppath = B.data.plain_path.at(mib);
            const std::string cpath = paths.at(mib);
            auto meta = [&](Scenario& sc, const std::string& dir, const std::string& mode, const std::string& io) {
                sc.suite = "native"; sc.category = "native-streaming";
                sc.id = "stream.native_" + label + "." + dir + "." + mode + "." + ms;
                sc.name = "native v1 " + label + " " + dir + " " + mode + " " + std::to_string(mib) + " MiB";
                sc.io_mode = io; sc.unit = dir; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
                sc.input_bytes = size; sc.worker_threads = 1;
            };
            {
                Scenario sc;
                meta(sc, "encrypt", "buffer_to_null", "memory->discard");
                sc.description = "encrypt_native() from an in-memory buffer to a counting discard stream (single-threaded)";
                sc.work = [plain_buf, recips, size]() -> WorkStats {
                    MemInputBuf inb(plain_buf->data(), plain_buf->size());
                    std::istream in(&inb);
                    NullBuffer nb; std::ostream out(&nb);
                    encrypt_native(in, out, recips);
                    if (nb.written() <= size) throw std::runtime_error("native ciphertext shorter than plaintext");
                    return {1, size, 0};
                };
                sc.notes = "Recipient record(s) + header tag + Chunked STREAM-style payload.";
                B.add(std::move(sc));
            }
            {
                Scenario sc;
                meta(sc, "decrypt", "buffer_to_null", "memory->discard");
                sc.description = "decrypt_native() transactional decrypt from memory to discard (single-threaded)";
                sc.work = [ct_buf, ids, size]() -> WorkStats {
                    MemInputBuf inb(ct_buf->data(), ct_buf->size());
                    std::istream in(&inb);
                    NullBuffer nb; std::ostream out(&nb);
                    decrypt_native(in, out, ids);
                    if (nb.written() != size) throw std::runtime_error("native decrypted size mismatch");
                    return {1, size, 0};
                };
                sc.notes = "Includes private plaintext staging (tmpfile) required for transactional native decryption, then copy to discard.";
                B.add(std::move(sc));
            }
            if (mib == 1 || mib == 64) {
                Scenario sc;
                meta(sc, "encrypt", "buffer_to_buffer", "memory->memory");
                sc.description = "encrypt_native() from an in-memory plaintext buffer into a newly allocated std::string";
                sc.work = [plain_buf, recips, size]() -> WorkStats {
                    MemInputBuf inb(plain_buf->data(), plain_buf->size());
                    std::istream in(&inb);
                    std::string outbuf;
                    StringOutputBuf ob(outbuf, static_cast<std::size_t>(size) + 4096);
                    std::ostream out(&ob);
                    encrypt_native(in, out, recips);
                    if (outbuf.size() <= size) throw std::runtime_error("native ciphertext shorter than plaintext");
                    return {1, size, 0};
                };
                B.add(std::move(sc));
            }
            {
                Scenario sc;
                meta(sc, "encrypt", "file_to_null", "file->discard");
                sc.description = "encrypt_native() from an std::ifstream plaintext file to a counting discard stream";
                sc.work = [ppath, recips, size]() -> WorkStats {
                    std::ifstream fin(ppath, std::ios::binary);
                    if (!fin) throw std::runtime_error("cannot open plaintext file");
                    NullBuffer nb; std::ostream out(&nb);
                    encrypt_native(fin, out, recips);
                    if (nb.written() <= size) throw std::runtime_error("native ciphertext shorter than plaintext");
                    return {1, size, 0};
                };
                B.add(std::move(sc));
            }
            {
                Scenario sc;
                meta(sc, "decrypt", "file_to_null", "file->discard");
                sc.description = "decrypt_native() from an std::ifstream ciphertext file to a counting discard stream";
                sc.work = [cpath, ids, size]() -> WorkStats {
                    std::ifstream fin(cpath, std::ios::binary);
                    if (!fin) throw std::runtime_error("cannot open ciphertext file");
                    NullBuffer nb; std::ostream out(&nb);
                    decrypt_native(fin, out, ids);
                    if (nb.written() != size) throw std::runtime_error("native decrypted size mismatch");
                    return {1, size, 0};
                };
                B.add(std::move(sc));
            }
            {
                Scenario sc;
                meta(sc, "encrypt", "file_to_file", "file->file");
                sc.description = "encrypt_native() from an std::ifstream plaintext file to an std::ofstream ciphertext file";
                sc.work = [ppath, outpath, recips, size]() -> WorkStats {
                    std::ifstream fin(ppath, std::ios::binary);
                    std::ofstream fout(outpath, std::ios::binary | std::ios::trunc);
                    if (!fin || !fout) throw std::runtime_error("cannot open stream files");
                    encrypt_native(fin, fout, recips);
                    fout.flush();
                    if (!fout.good()) throw std::runtime_error("output write failed");
                    if (file_size(outpath) <= size) throw std::runtime_error("native ciphertext file too small");
                    return {1, size, 0};
                };
                B.add(std::move(sc));
            }
            {
                Scenario sc;
                meta(sc, "decrypt", "file_to_file", "file->file");
                sc.description = "decrypt_native() from an std::ifstream ciphertext file to an std::ofstream plaintext file (transactional staging + copy)";
                sc.work = [cpath, outpath, ids, size]() -> WorkStats {
                    std::ifstream fin(cpath, std::ios::binary);
                    std::ofstream fout(outpath, std::ios::binary | std::ios::trunc);
                    if (!fin || !fout) throw std::runtime_error("cannot open stream files");
                    decrypt_native(fin, fout, ids);
                    fout.flush();
                    if (!fout.good()) throw std::runtime_error("output write failed");
                    if (file_size(outpath) != size) throw std::runtime_error("native plaintext file size mismatch");
                    return {1, size, 0};
                };
                sc.notes = "Transactional native decryption stages the full plaintext in an anonymous temporary file before publishing to the output stream.";
                B.add(std::move(sc));
            }
        }
    };
    add_suite("xwing", *B.keys.native_xwing, B.data.native_xw_path, B.data.buf_native_xw_ct, true);
    add_suite("p256", *B.keys.native_p256, B.data.native_p256_path, B.data.buf_native_p256_ct, false);
}

void add_recipients(Builder& B) {
    if (!B.want_suite("recipients")) return;
    const std::string& one_mib = B.data.recipients_plain_1mib;
    for (unsigned n : B.cfg.recipients) {
        if (n == 0 || n > B.data.age_recipients.size()) continue;
        const unsigned units = n <= 8 ? 40 / n : 1;
        const std::string ns = std::to_string(n);
        // ---- age ----
        {
            Scenario sc;
            sc.suite = "recipients"; sc.category = "multi-recipient";
            sc.id = "recipients.age.encrypt_header_only.n" + ns;
            sc.name = "age encrypt header-only " + ns + " recipients";
            sc.description = "encrypt() empty payload to N hybrid recipients: N X-Wing wraps + header construction/MAC + 16-byte salt + final empty chunk";
            sc.io_mode = "memory->discard"; sc.unit = "encrypt"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
            sc.work = [&B, n, units]() -> WorkStats {
                static const char dummy = 0;
                std::span<const std::string> recs(B.data.age_recipients.data(), n);
                for (unsigned i = 0; i < units; ++i) {
                    MemInputBuf inb(&dummy, 0);
                    std::istream in(&inb);
                    NullBuffer nb; std::ostream out(&nb);
                    encrypt(in, out, recs);
                }
                return {units, 0, 0};
            };
            sc.notes = "Payload is 0 bytes; isolates recipient wrap + header cost (latency_ms = ms per encryption).";
            B.add(std::move(sc));
        }
        {
            Scenario sc;
            sc.suite = "recipients"; sc.category = "multi-recipient";
            sc.id = "recipients.age.encrypt_1mib.n" + ns;
            sc.name = "age encrypt 1 MiB " + ns + " recipients";
            sc.description = "encrypt() 1 MiB to N hybrid recipients (N wraps + header + 16 payload chunks)";
            sc.io_mode = "memory->discard"; sc.unit = "encrypt"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
            sc.input_bytes = one_mib.size();
            sc.work = [&B, &one_mib, n, units]() -> WorkStats {
                std::span<const std::string> recs(B.data.age_recipients.data(), n);
                for (unsigned i = 0; i < units; ++i) {
                    MemInputBuf inb(one_mib.data(), one_mib.size());
                    std::istream in(&inb);
                    NullBuffer nb; std::ostream out(&nb);
                    encrypt(in, out, recs);
                }
                return {units, units * one_mib.size(), 0};
            };
            sc.notes = "Equivalently: wrap cost (see header-only) + 1 MiB payload cost (see streaming age 1 MiB).";
            B.add(std::move(sc));
        }
        for (const bool first : {false, true}) {
            if (first && n < 8) continue;
            Scenario sc;
            sc.suite = "recipients"; sc.category = "multi-recipient";
            sc.id = std::string("recipients.age.decrypt_1mib.") + (first ? "match_first" : "match_last") + ".n" + ns;
            sc.name = std::string("age decrypt 1 MiB ") + (first ? "first" : "last") + " of " + ns + " recipients matches";
            sc.description = std::string("decrypt() 1 MiB ciphertext to N recipients with the matching identity at stanza index ") +
                             (first ? "0 (best case)" : "N-1 (worst case)") + "; header parse + unwrap attempts + 1 MiB payload";
            sc.io_mode = "memory->discard"; sc.unit = "decrypt"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
            sc.input_bytes = one_mib.size();
            const unsigned id_index = first ? 0u : n - 1u;
            sc.work = [&B, n, id_index, units, size = one_mib.size()]() -> WorkStats {
                const std::string* ct = &B.data.age_multi_ct_1mib.at(n);
                std::span<const std::string> ids(&B.data.age_identities[id_index], 1);
                std::size_t total = 0;
                for (unsigned i = 0; i < units; ++i) {
                    MemInputBuf inb(ct->data(), ct->size());
                    std::istream in(&inb);
                    NullBuffer nb; std::ostream out(&nb);
                    decrypt(in, out, ids);
                    total += nb.written();
                }
                if (total != units * size) throw std::runtime_error("multi-recipient decrypt size mismatch");
                return {units, units * size, 0};
            };
            sc.notes = "Unit = one decrypt; rate is MiB of plaintext per second (not total work). Matching identity at last stanza costs N-1 failed KEM decapsulations.";
            B.add(std::move(sc));
        }
        // ---- native xwing ----
        {
            Scenario sc;
            sc.suite = "recipients"; sc.category = "multi-recipient";
            sc.id = "recipients.native_xwing.encrypt_header_only.n" + ns;
            sc.name = "native xwing encrypt header-only " + ns + " recipients";
            sc.description = "encrypt_native() empty payload to N X-Wing recipients: N HPKE base-mode wraps + header tag + final empty chunk";
            sc.io_mode = "memory->discard"; sc.unit = "encrypt"; sc.rate_is_bytes = false; sc.rate_unit = "ops/s";
            sc.work = [&B, n, units]() -> WorkStats {
                static const char dummy = 0;
                std::span<const std::string> recs(B.data.native_recipients.data(), n);
                for (unsigned i = 0; i < units; ++i) {
                    MemInputBuf inb(&dummy, 0);
                    std::istream in(&inb);
                    NullBuffer nb; std::ostream out(&nb);
                    encrypt_native(in, out, recs);
                }
                return {units, 0, 0};
            };
            sc.notes = "Payload is 0 bytes; isolates recipient wrap + header cost.";
            B.add(std::move(sc));
        }
        {
            Scenario sc;
            sc.suite = "recipients"; sc.category = "multi-recipient";
            sc.id = "recipients.native_xwing.encrypt_1mib.n" + ns;
            sc.name = "native xwing encrypt 1 MiB " + ns + " recipients";
            sc.description = "encrypt_native() 1 MiB to N X-Wing recipients (N wraps + header + 16 payload chunks)";
            sc.io_mode = "memory->discard"; sc.unit = "encrypt"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
            sc.input_bytes = one_mib.size();
            sc.work = [&B, &one_mib, n, units]() -> WorkStats {
                std::span<const std::string> recs(B.data.native_recipients.data(), n);
                for (unsigned i = 0; i < units; ++i) {
                    MemInputBuf inb(one_mib.data(), one_mib.size());
                    std::istream in(&inb);
                    NullBuffer nb; std::ostream out(&nb);
                    encrypt_native(in, out, recs);
                }
                return {units, units * one_mib.size(), 0};
            };
            B.add(std::move(sc));
        }
        {
            Scenario sc;
            sc.suite = "recipients"; sc.category = "multi-recipient";
            sc.id = "recipients.native_xwing.decrypt_1mib.match_last.n" + ns;
            sc.name = "native xwing decrypt 1 MiB last of " + ns + " recipients matches";
            sc.description = "decrypt_native() 1 MiB ciphertext to N recipients with the matching identity at record index N-1 (worst case)";
            sc.io_mode = "memory->discard"; sc.unit = "decrypt"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
            sc.input_bytes = one_mib.size();
            sc.work = [&B, n, units, size = one_mib.size()]() -> WorkStats {
                const std::string* ct = &B.data.native_multi_ct_1mib.at(n);
                std::span<const std::string> ids(&B.data.native_identities[n - 1], 1);
                std::size_t total = 0;
                for (unsigned i = 0; i < units; ++i) {
                    MemInputBuf inb(ct->data(), ct->size());
                    std::istream in(&inb);
                    NullBuffer nb; std::ostream out(&nb);
                    decrypt_native(in, out, ids);
                    total += nb.written();
                }
                if (total != units * size) throw std::runtime_error("native multi-recipient decrypt size mismatch");
                return {units, units * size, 0};
            };
            sc.notes = "Includes transactional plaintext staging plus N-1 failed HPKE record opens before the matching record.";
            B.add(std::move(sc));
        }
    }
}

template <class Reader>
void add_random_scenarios(Builder& B, const std::string& suite_label, const std::string& path,
                          const std::string& identity, std::uint64_t size) {
    const std::uint64_t total_chunks = (size + kChunk - 1) / kChunk;
    const std::uint64_t final_len = size % kChunk == 0 ? kChunk : size % kChunk;
    const std::uint64_t mid_off = (total_chunks / 2) * kChunk;
    auto open_reader = [](std::ifstream& fin, const std::string& id) {
        std::array<std::string, 1> ids{id};
        return std::make_unique<Reader>(fin, ids);
    };
    auto auth_from_status = [size](const RandomAccessInfo& st) -> std::uint64_t {
        // Chunk-granularity upper bound: authenticated chunk count x 64 KiB,
        // clamped to the authenticated plaintext size.
        return std::min<std::uint64_t>(size, st.authenticated_chunks * kChunk);
    };
    auto base = [&](Scenario& sc, const std::string& name, const std::string& unit, bool bytes,
                    const std::string& rate_unit, const std::string& io) {
        sc.suite = "random"; sc.category = "random-access";
        sc.id = "random." + suite_label + "." + name;
        sc.name = suite_label + " random access " + name + " (" + std::to_string(size >> 20) + " MiB)";
        sc.io_mode = io; sc.unit = unit; sc.rate_is_bytes = bytes; sc.rate_unit = rate_unit;
        sc.input_bytes = 0; sc.authenticated_bytes_per_unit = 0;
    };
    // Open: header + final chunk authentication.
    {
        Scenario sc;
        base(sc, "open", "open", false, "ops/s", "file");
        sc.description = "RandomAccessReader/NativeRandomAccessReader construction: header + MAC/tag + final chunk authentication";
        sc.authenticated_bytes_per_unit = final_len;
        sc.work = [path, identity, size, final_len, open_reader]() -> WorkStats {
            std::ifstream fin(path, std::ios::binary);
            if (!fin) throw std::runtime_error("cannot open random-access file");
            const int ops = 20;
            for (int i = 0; i < ops; ++i) {
                fin.clear();
                fin.seekg(0, std::ios::beg);
                auto r = open_reader(fin, identity);
                if (r->size() != size) throw std::runtime_error("reader size mismatch");
                if (!r->status().final_chunk_authenticated) throw std::runtime_error("final chunk not authenticated");
            }
            return {static_cast<std::uint64_t>(ops), 0, static_cast<std::uint64_t>(ops) * final_len};
        };
        sc.notes = "20 opens per sample (per-open latency = seconds/20); authenticates header + final chunk only.";
        B.add(std::move(sc));
    }
    // Cold single-chunk reads: fresh open + one selected read.
    for (int which = 0; which < 3; ++which) {
        const char* name = which == 0 ? "read_cold_first" : which == 1 ? "read_cold_middle" : "read_cold_last";
        const std::uint64_t off = which == 0 ? 0 : which == 1 ? mid_off : (total_chunks - 1) * kChunk;
        const std::uint64_t len = which == 2 ? final_len : std::min<std::uint64_t>(kChunk, size - off);
        Scenario sc;
        base(sc, name, "read", true, "MiB/s", "file");
        sc.description = std::string("Cold authenticated read of ") + std::to_string(len) + " B at offset " + std::to_string(off) +
                         " with a freshly opened reader (open + one read)";
        sc.input_bytes = len;
        sc.work = [path, identity, off, len, auth_from_status, open_reader]() -> WorkStats {
            std::ifstream fin(path, std::ios::binary);
            if (!fin) throw std::runtime_error("cannot open random-access file");
            auto r = open_reader(fin, identity);
            std::string data = r->read(off, len);
            if (data.size() != len) throw std::runtime_error("short random-access read");
            const RandomAccessInfo st = r->status();
            if (st.authenticated_chunks < 1) throw std::runtime_error("no chunks authenticated");
            return {1, len, auth_from_status(st)};
        };
        sc.notes = "Cold = fresh reader (open cost included), OS page cache warm. Rate/latency cover open + one chunk read; authenticated_bytes is chunk-granularity (final chunk + touched chunk).";
        B.add(std::move(sc));
    }
    // Warm repeated reads of the same chunk from one open reader.
    {
        const std::uint64_t len = std::min<std::uint64_t>(kChunk, size - mid_off);
        Scenario sc;
        base(sc, "read_warm_same_chunk", "read", true, "MiB/s", "file");
        sc.description = "100 repeated authenticated reads of the same 64 KiB chunk from one open reader";
        sc.input_bytes = len;
        sc.work = [path, identity, mid_off, len, auth_from_status, open_reader]() -> WorkStats {
            std::ifstream fin(path, std::ios::binary);
            if (!fin) throw std::runtime_error("cannot open random-access file");
            auto r = open_reader(fin, identity);
            const int ops = 100;
            std::size_t total = 0;
            for (int i = 0; i < ops; ++i) total += r->read(mid_off, len).size();
            if (total != static_cast<std::size_t>(ops) * len) throw std::runtime_error("short warm read");
            return {static_cast<std::uint64_t>(ops), static_cast<std::uint64_t>(ops) * len, auth_from_status(r->status())};
        };
        sc.notes = "Readers do not cache plaintext: every warm read seeks, reads, re-authenticates and decrypts the chunk; open cost is amortized over 100 reads.";
        B.add(std::move(sc));
    }
    // Random chunk reads from one open reader.
    {
        Scenario sc;
        base(sc, "read_random_chunks", "read", true, "MiB/s", "file");
        sc.description = "200 deterministic pseudo-random selected-chunk reads from one open reader";
        sc.work = [path, identity, size, total_chunks, auth_from_status, open_reader]() -> WorkStats {
            std::ifstream fin(path, std::ios::binary);
            if (!fin) throw std::runtime_error("cannot open random-access file");
            auto r = open_reader(fin, identity);
            SplitMix64 rng(0x9e3779b97f4a7c15ULL);
            const int ops = 200;
            std::uint64_t total = 0;
            for (int i = 0; i < ops; ++i) {
                const std::uint64_t idx = rng.next() % total_chunks;
                const std::uint64_t off = idx * kChunk;
                const std::uint64_t len = std::min<std::uint64_t>(kChunk, size - off);
                const std::string data = r->read(off, len);
                if (data.size() != len) throw std::runtime_error("short random read");
                total += len;
            }
            return {static_cast<std::uint64_t>(ops), total, auth_from_status(r->status())};
        };
        sc.notes = "200 reads per sample from one reader (open included once); distinct chunks are re-authenticated when touched again.";
        B.add(std::move(sc));
    }
    // 4 MiB contiguous range, cold.
    {
        const std::uint64_t len = std::min<std::uint64_t>(4ull << 20, size - mid_off);
        Scenario sc;
        base(sc, "read_range_4mib_cold", "read", true, "MiB/s", "file");
        sc.description = "Fresh reader + one authenticated contiguous 4 MiB (or remaining) range read at the middle offset";
        sc.input_bytes = len;
        sc.work = [path, identity, mid_off, len, auth_from_status, open_reader]() -> WorkStats {
            std::ifstream fin(path, std::ios::binary);
            if (!fin) throw std::runtime_error("cannot open random-access file");
            auto r = open_reader(fin, identity);
            const std::string data = r->read(mid_off, len);
            if (data.size() != len) throw std::runtime_error("short range read");
            return {1, len, auth_from_status(r->status())};
        };
        sc.notes = "Rate is plaintext MiB/s of the returned range; open + final-chunk authentication are included in latency.";
        B.add(std::move(sc));
    }
    // Whole-file verify_all.
    {
        Scenario sc;
        base(sc, "verify_all", "verify", true, "MiB/s", "file");
        sc.description = "RandomAccessReader verify_all(): authenticate and decrypt every chunk in order, discarding plaintext";
        sc.input_bytes = size;
        sc.authenticated_bytes_per_unit = size;
        sc.work = [path, identity, size, open_reader]() -> WorkStats {
            std::ifstream fin(path, std::ios::binary);
            if (!fin) throw std::runtime_error("cannot open random-access file");
            auto r = open_reader(fin, identity);
            r->verify_all();
            if (!r->status().whole_file_verified || r->size() != size) throw std::runtime_error("verify_all incomplete");
            return {1, size, size};
        };
        sc.notes = "Whole-file authentication through the random-access API (not decrypt-to-stream; each chunk is read, authenticated, and discarded).";
        B.add(std::move(sc));
    }
    // Whole-file copy_range to a discard stream.
    {
        Scenario sc;
        base(sc, "copy_range_full", "copy", true, "MiB/s", "file");
        sc.description = "RandomAccessReader copy_range(0, size) streaming authenticated plaintext to a counting discard stream";
        sc.input_bytes = size;
        sc.authenticated_bytes_per_unit = size;
        sc.work = [path, identity, size, open_reader]() -> WorkStats {
            std::ifstream fin(path, std::ios::binary);
            if (!fin) throw std::runtime_error("cannot open random-access file");
            auto r = open_reader(fin, identity);
            NullBuffer nb; std::ostream out(&nb);
            r->copy_range(0, size, out);
            if (nb.written() != size || !r->status().whole_file_verified) throw std::runtime_error("copy_range incomplete");
            return {1, size, size};
        };
        sc.notes = "Sequential whole-file read through the random-access API; compare with decrypt() and verify_all().";
        B.add(std::move(sc));
    }
}

void add_random(Builder& B) {
    if (!B.want_suite("random")) return;
    const std::uint64_t mib = B.data.random_mib;
    const std::uint64_t size = mib * (1ull << 20);
    add_random_scenarios<RandomAccessReader>(B, "age", B.data.age_cipher_path.at(mib),
                                             B.keys.age->identity, size);
    add_random_scenarios<NativeRandomAccessReader>(B, "native_xwing", B.data.native_xw_path.at(mib),
                                                   B.keys.native_xwing->identity, size);
    // Archive entry range through the authenticated outer age ciphertext.
    {
        Scenario sc;
        sc.suite = "random"; sc.category = "random-access";
        sc.id = "random.archive.range_1mib." + std::to_string(B.data.archive_mib) + "mib";
        sc.name = "archive range (1 MiB entry slice from encrypted archive, " + std::to_string(B.data.archive_mib) + " MiB entry)";
        sc.description = "RandomAccessReader on the age-encrypted archive: read 30-byte archive header, manifest, then a 1 MiB slice of entry big.bin (partial entry read; no whole-entry hash verification)";
        sc.io_mode = "file"; sc.unit = "range"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
        sc.input_bytes = 1ull << 20;
        sc.work = [&B]() -> WorkStats {
            const std::uint64_t range_len = 1ull << 20;
            std::ifstream fin(B.data.archive_age_path, std::ios::binary);
            if (!fin) throw std::runtime_error("cannot open encrypted archive");
            std::array<std::string, 1> ids{B.keys.age->identity};
            RandomAccessReader reader(fin, ids);
            const std::string hdr = reader.read(0, 30);
            ArchiveHeader h = parse_archive_header(std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(hdr.data()), hdr.size()));
            const std::string man_bytes = reader.read(30, h.manifest_len);
            ArchiveManifest man = parse_archive_manifest_bytes(std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(man_bytes.data()), man_bytes.size()), ArchivePolicy{});
            const ArchiveEntry* entry = nullptr;
            for (const auto& e : man.entries) {
                if (e.path == "big.bin") entry = &e;
            }
            if (entry == nullptr || entry->size < range_len) throw std::runtime_error("archive entry missing or small");
            const std::uint64_t off = man.data_offset + entry->data_offset + (entry->size / 2 - range_len / 2);
            // Align to the entry start to keep the slice deterministic.
            const std::uint64_t aligned_off = man.data_offset + entry->data_offset;
            const std::string data = reader.read(aligned_off, range_len);
            if (data.size() != range_len) throw std::runtime_error("archive range short read");
            (void)off;
            const RandomAccessInfo st = reader.status();
            const std::uint64_t auth = std::min<std::uint64_t>(reader.size(), st.authenticated_chunks * kChunk);
            if (st.whole_file_verified) throw std::runtime_error("partial archive range unexpectedly verified whole file");
            return {1, range_len, auth};
        };
        sc.notes = "Mirrors the library composition used by `archive range`: open + archive header/manifest reads + 1 MiB entry read. authenticated_bytes counts final chunk + touched archive chunks (chunk-granularity upper bound); whole-file verification is false.";
        B.add(std::move(sc));
    }
}

void add_rekey(Builder& B) {
    if (!B.want_suite("rekey")) return;
    const std::uint64_t mib = B.data.rekey_mib;
    const std::uint64_t size = mib * (1ull << 20);
    const std::string cpath = B.data.age_cipher_path.at(mib);
    const std::string dir = B.data.dir;
    Scenario sc;
    sc.suite = "rekey"; sc.category = "migration";
    sc.id = "rekey.age.decrypt_encrypt_staged." + std::to_string(mib) + "mib";
    sc.name = "rekey-style decrypt + fresh encrypt (staged, " + std::to_string(mib) + " MiB)";
    sc.description = "Library-level rekey shape: authenticated decrypt of a " + std::to_string(mib) + " MiB age file to a private staged file, then fresh encrypt of the staged plaintext to a discard sink";
    sc.io_mode = "file->file,file->discard"; sc.unit = "rekey"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
    sc.input_bytes = size;
    sc.work = [cpath, dir, size, &B]() -> WorkStats {
        std::string tmpl = dir + "/rekey_XXXXXX";
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        const int fd = ::mkstemp(buf.data());
        if (fd < 0) throw std::runtime_error("mkstemp failed");
        ::close(fd);
        const std::string staged(buf.data());
        try {
            std::ifstream fin(cpath, std::ios::binary);
            if (!fin) throw std::runtime_error("cannot open rekey input");
            {
                std::ofstream sout(staged, std::ios::binary | std::ios::trunc);
                if (!sout) throw std::runtime_error("cannot open staged file");
                std::array<std::string, 1> ids{B.keys.age->identity};
                decrypt(fin, sout, ids);
                sout.flush();
                if (!sout.good()) throw std::runtime_error("staged write failed");
            }
            std::ifstream sin(staged, std::ios::binary);
            if (!sin) throw std::runtime_error("cannot reopen staged file");
            NullBuffer nb; std::ostream out(&nb);
            std::array<std::string, 1> recs{B.keys.age->recipient};
            encrypt(sin, out, recs);
            if (nb.written() <= size) throw std::runtime_error("rekey encrypt output too short");
        } catch (...) {
            ::unlink(staged.c_str());
            throw;
        }
        ::unlink(staged.c_str());
        return {1, size, 0};
    };
    sc.notes = "Does not include CLI output verification, fsync or publication; decrypt output is staged to disk (like `rekey`, but without round-trip decryption of the new ciphertext). Single-threaded.";
    B.add(std::move(sc));
}

void add_sign(Builder& B) {
    if (!B.want_suite("sign")) return;
    const std::uint64_t mib = B.data.sign_mib;
    const std::uint64_t size = mib * (1ull << 20);
    const std::string path = B.data.sign_path;
    for (int alg_i = 0; alg_i < 3; ++alg_i) {
        const SignatureAlgorithm alg = static_cast<SignatureAlgorithm>(alg_i + 1);
        const std::string label = alg == SignatureAlgorithm::ed25519 ? "ed25519" :
                                  alg == SignatureAlgorithm::ml_dsa_65 ? "ml-dsa-65" : "ml-dsa-87";
        if (!signature_algorithm_available(alg)) continue;
        const auto pub = std::make_shared<std::string>(B.data.sign_pub.at(alg_i));
        const auto sig = std::make_shared<std::string>(B.data.sign_sig.at(alg_i));
        {
            Scenario sc;
            sc.suite = "sign"; sc.category = "signature";
            sc.id = "sign." + label + ".sign." + std::to_string(mib) + "mib";
            sc.name = label + " detached sign (" + std::to_string(mib) + " MiB payload)";
            sc.description = "sign_detached(): streaming SHA-256 over the payload file + one-shot " + label + " signature + canonical envelope";
            sc.io_mode = "file->memory"; sc.unit = "sign"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
            sc.input_bytes = size;
            sc.work = [path, size, &B, alg_i]() -> WorkStats {
                std::ifstream fin(path, std::ios::binary);
                if (!fin) throw std::runtime_error("cannot open signing payload");
                std::ostringstream sig_out(std::ios::binary);
                sign_detached(fin, sig_out, B.signing_identities.at(alg_i));
                if (sig_out.str().size() < 64) throw std::runtime_error("signature too short");
                return {1, size, 0};
            };
            sc.notes = "Payload is hashed with SHA-256 (64 KiB streaming reads) then signed; signature envelope size is fixed per algorithm.";
            B.add(std::move(sc));
        }
        {
            Scenario sc;
            sc.suite = "sign"; sc.category = "signature";
            sc.id = "sign." + label + ".verify." + std::to_string(mib) + "mib";
            sc.name = label + " detached verify (" + std::to_string(mib) + " MiB payload)";
            sc.description = "verify_detached(): parse envelope, validate trusted key, streaming SHA-256 over payload, " + label + " verify";
            sc.io_mode = "file->memory"; sc.unit = "verify"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
            sc.input_bytes = size;
            sc.work = [path, pub, sig, size]() -> WorkStats {
                std::ifstream fin(path, std::ios::binary);
                if (!fin) throw std::runtime_error("cannot open verify payload");
                std::istringstream sig_in(*sig, std::ios::binary);
                std::array<std::string, 1> trusted{*pub};
                SignatureVerification v = verify_detached(fin, sig_in, trusted);
                if (!v.verified) throw std::runtime_error("signature verification failed");
                return {1, size, 0};
            };
            sc.notes = "Includes trusted public-key decoding/validation and signature envelope parsing each call.";
            B.add(std::move(sc));
        }
    }
}

void add_archive(Builder& B) {
    if (!B.want_suite("archive")) return;
    const std::uint64_t total = B.data.archive_total_bytes;
    const std::string ms = std::to_string(B.data.archive_mib) + "mib";
    {
        Scenario sc;
        sc.suite = "archive"; sc.category = "archive";
        sc.id = "archive.create_plain." + ms;
        sc.name = "archive write_archive_plain (" + std::to_string(B.data.archive_mib) + " MiB tree)";
        sc.description = "write_archive_plain(): scan directory tree, re-hash every file (SHA-256), serialize canonical manifest, stream header + manifest + file bytes";
        sc.io_mode = "directory->discard"; sc.unit = "archive"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
        sc.input_bytes = total;
        sc.work = [&B, total]() -> WorkStats {
            NullBuffer nb; std::ostream out(&nb);
            ArchiveManifest m = write_archive_plain(out, B.data.archive_dir, ArchivePolicy{});
            if (m.total_file_bytes != total || nb.written() <= total) throw std::runtime_error("archive create mismatch");
            return {1, total, 0};
        };
        sc.notes = "Includes directory scan, source reads, SHA-256 hashing and serialization; output discarded (no outer encryption).";
        B.add(std::move(sc));
    }
    {
        Scenario sc;
        sc.suite = "archive"; sc.category = "archive";
        sc.id = "archive.extract_plain." + ms;
        sc.name = "archive extract_archive (" + std::to_string(B.data.archive_mib) + " MiB tree)";
        sc.description = "read_archive_manifest() + extract_archive() into a fresh destination: staging, entry SHA-256 verification, hard-link publication, directory fsync";
        sc.io_mode = "file->directory"; sc.unit = "archive"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
        sc.input_bytes = total;
        sc.work = [&B, total]() -> WorkStats {
            // Each sample runs in its own forked child, so the child PID names
            // a fresh destination directory (created by the child).
#if !defined(_WIN32)
            const std::string dest = B.data.dir + "/archive_dest_pid_" + std::to_string(::getpid());
#else
            const std::string dest = B.data.archive_dests.front();
#endif
            std::error_code ec;
            fs::create_directories(dest, ec);
            if (ec) throw std::runtime_error("cannot create archive destination");
            std::ifstream fin(B.data.archive_plain_path, std::ios::binary);
            if (!fin) throw std::runtime_error("cannot open plaintext archive");
            ArchiveManifest m = read_archive_manifest(fin, ArchivePolicy{});
            ArchiveExtractResult r = extract_archive(fin, dest, m, {}, ArchivePolicy{});
            if (r.verified_entries == 0 || r.extracted.empty()) throw std::runtime_error("archive extract mismatch");
            (void)total;
            return {1, total, 0};
        };
        sc.notes = "Each sample extracts into a distinct fresh destination directory (staging + hash + hard-link + directory fsync); destination files remain until benchmark exit.";
        B.add(std::move(sc));
    }
}

void add_cabi(Builder& B) {
    if (!B.want_suite("cabi")) return;
    const std::uint64_t size = B.data.cabi_mib * (1ull << 20);
    const std::string* plain = &B.data.cabi_plain;
    const std::string* ct = &B.data.cabi_ct;
    const std::string& recip = B.keys.age->recipient;
    const std::string& ident = B.keys.age->identity;
    bloom_seal_context* ctx = nullptr;
    if (bloom_seal_context_create(nullptr, &ctx) != BLOOM_SEAL_OK || ctx == nullptr)
        throw std::runtime_error("bloom_seal_context_create failed");
    const std::string ms = std::to_string(B.data.cabi_mib) + "mib";
    {
        Scenario sc;
        sc.suite = "cabi"; sc.category = "c-abi";
        sc.id = "cabi.age_encrypt.cpp." + ms;
        sc.name = "C++ encrypt() " + std::to_string(B.data.cabi_mib) + " MiB buffer";
        sc.description = "C++ API: encrypt() from memory buffer to std::string output (hybrid recipient)";
        sc.io_mode = "memory->memory"; sc.unit = "encrypt"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
        sc.input_bytes = size;
        sc.work = [plain, recip, size]() -> WorkStats {
            std::vector<std::string> recs{recip};
            MemInputBuf inb(plain->data(), plain->size());
            std::istream in(&inb);
            std::string outbuf;
            StringOutputBuf ob(outbuf, static_cast<std::size_t>(size) + 4096);
            std::ostream out(&ob);
            encrypt(in, out, recs);
            if (outbuf.size() <= size) throw std::runtime_error("C++ encrypt too short");
            return {1, size, 0};
        };
        sc.notes = "Same plaintext and recipient as the C ABI scenario; both produce an in-memory ciphertext.";
        B.add(std::move(sc));
    }
    {
        Scenario sc;
        sc.suite = "cabi"; sc.category = "c-abi";
        sc.id = "cabi.age_encrypt.c_abi." + ms;
        sc.name = "C ABI bloom_seal_age_encrypt " + std::to_string(B.data.cabi_mib) + " MiB buffer";
        sc.description = "C ABI 1.0: bloom_seal_age_encrypt() with default compatibility policy context";
        sc.io_mode = "memory->memory"; sc.unit = "encrypt"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
        sc.input_bytes = size;
        sc.work = [ctx, plain, recip, size]() -> WorkStats {
            const char* recips[1] = {recip.c_str()};
            bloom_seal_buf out = BLOOM_SEAL_BUF_INIT;
            bloom_seal_status st = bloom_seal_age_encrypt(ctx, recips, 1,
                reinterpret_cast<const uint8_t*>(plain->data()), plain->size(), &out);
            if (st != BLOOM_SEAL_OK || out.len <= size) {
                const std::string msg = bloom_seal_last_error_message();
                bloom_seal_buf_free(&out);
                throw std::runtime_error("bloom_seal_age_encrypt failed: " + msg);
            }
            const std::size_t out_len = out.len;
            bloom_seal_buf_free(&out);
            return {1, out_len == 0 ? 0 : size, 0};
        };
        sc.notes = "Output buffer is allocated by the library and freed (wiped) by bloom_seal_buf_free after timing.",
        B.add(std::move(sc));
    }
    {
        Scenario sc;
        sc.suite = "cabi"; sc.category = "c-abi";
        sc.id = "cabi.age_decrypt.cpp." + ms;
        sc.name = "C++ decrypt() " + std::to_string(B.data.cabi_mib) + " MiB buffer";
        sc.description = "C++ API: decrypt() from memory ciphertext buffer to std::string plaintext";
        sc.io_mode = "memory->memory"; sc.unit = "decrypt"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
        sc.input_bytes = size;
        sc.work = [plain, ct, ident, size]() -> WorkStats {
            std::vector<std::string> ids{ident};
            MemInputBuf inb(ct->data(), ct->size());
            std::istream in(&inb);
            std::string outbuf;
            StringOutputBuf ob(outbuf, static_cast<std::size_t>(size));
            std::ostream out(&ob);
            decrypt(in, out, ids);
            const bool ok = outbuf.size() == size && outbuf == *plain;
            if (!ok) throw std::runtime_error("C++ decrypt mismatch");
            return {1, size, 0};
        };
        sc.notes = "Plaintext is compared to the original buffer after timing.",
        B.add(std::move(sc));
    }
    {
        Scenario sc;
        sc.suite = "cabi"; sc.category = "c-abi";
        sc.id = "cabi.age_decrypt.c_abi." + ms;
        sc.name = "C ABI bloom_seal_age_decrypt " + std::to_string(B.data.cabi_mib) + " MiB buffer";
        sc.description = "C ABI 1.0: bloom_seal_age_decrypt() with default compatibility policy context";
        sc.io_mode = "memory->memory"; sc.unit = "decrypt"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
        sc.input_bytes = size;
        sc.work = [ctx, plain, ct, ident, size]() -> WorkStats {
            const char* ids[1] = {ident.c_str()};
            bloom_seal_buf out = BLOOM_SEAL_BUF_INIT;
            bloom_seal_status st = bloom_seal_age_decrypt(ctx, ids, 1, nullptr, 0,
                reinterpret_cast<const uint8_t*>(ct->data()), ct->size(), &out);
            if (st != BLOOM_SEAL_OK || out.len != size) {
                const std::string msg = bloom_seal_last_error_message();
                bloom_seal_buf_free(&out);
                throw std::runtime_error("bloom_seal_age_decrypt failed: " + msg);
            }
            const bool ok = out.len == size && std::memcmp(out.data, plain->data(), size) == 0;
            bloom_seal_buf_free(&out);
            if (!ok) throw std::runtime_error("C ABI decrypt mismatch");
            return {1, size, 0};
        };
        sc.notes = "All-or-nothing buffer decrypt; output buffer wiped by bloom_seal_buf_free after timing.",
        B.add(std::move(sc));
    }
}

void add_parallel(Builder& B) {
    if (!B.want_suite("parallel")) return;
    const std::uint64_t mib = B.data.parallel_mib;
    const std::uint64_t size = mib * (1ull << 20);
    const std::string ms = std::to_string(mib) + "mib";
    const std::string outpath = B.data.parallel_out_path;
    const std::string ppath = B.data.plain_path.at(mib);
    const std::string age_path = B.data.age_cipher_path.at(mib);
    const std::string native_path = B.data.native_xw_path.at(mib);
    const int psamp = B.cfg.preset == "quick" ? 2 : B.cfg.preset == "full" ? 5 : 3;
    for (unsigned t : B.cfg.threads) {
        const ParallelOptions po{t};
        auto meta = [&](Scenario& sc, const std::string& fmt, const std::string& mode, const std::string& dir) {
            sc.suite = "parallel"; sc.category = "parallel-scaling";
            sc.id = "parallel." + fmt + "." + mode + "." + dir + ".t" + std::to_string(t) + "." + ms;
            sc.name = fmt + " " + dir + " " + mode + " threads=" + std::to_string(t) + " (" + std::to_string(mib) + " MiB)";
            sc.io_mode = mode == "file_to_file" ? "file->file" : "memory->discard";
            sc.unit = dir; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
            sc.input_bytes = size; sc.worker_threads = t;
            sc.samples = psamp;
            sc.notes = "Opt-in bounded worker pool (ParallelOptions{worker_threads=" + std::to_string(t) +
                       "}); t=1 calls the original sequential overload. Double-buffered batches of 2*t 64 KiB chunks bound memory.";
        };
        // age buffer->null encrypt/decrypt
        {
            Scenario sc; meta(sc, "age", "buffer_to_null", "encrypt");
            sc.description = "age encrypt() memory buffer to discard (parallel chunk scheduler)";
            const std::string* plain = &B.data.buf_plain.at(mib);
            const std::string& recip = B.keys.age->recipient;
            sc.work = [plain, &recip, size, t, po]() -> WorkStats {
                std::vector<std::string> recs{recip};
                MemInputBuf inb(plain->data(), plain->size());
                std::istream in(&inb);
                NullBuffer nb; std::ostream out(&nb);
                if (t == 1) encrypt(in, out, recs); else encrypt(in, out, recs, Policy{}, po);
                if (nb.written() <= size) throw std::runtime_error("parallel age encrypt too short");
                return {1, size, 0};
            };
            B.add(std::move(sc));
        }
        {
            Scenario sc; meta(sc, "age", "buffer_to_null", "decrypt");
            sc.description = "age decrypt() memory ciphertext to discard (parallel chunk scheduler)";
            const std::string* ct = &B.data.buf_age_ct.at(mib);
            const std::string& ident = B.keys.age->identity;
            sc.work = [ct, &ident, size, t, po]() -> WorkStats {
                std::vector<std::string> ids{ident};
                MemInputBuf inb(ct->data(), ct->size());
                std::istream in(&inb);
                NullBuffer nb; std::ostream out(&nb);
                if (t == 1) decrypt(in, out, ids); else decrypt(in, out, ids, "", Policy{}, po);
                if (nb.written() != size) throw std::runtime_error("parallel age decrypt size mismatch");
                return {1, size, 0};
            };
            B.add(std::move(sc));
        }
        {
            Scenario sc; meta(sc, "age", "file_to_file", "encrypt");
            sc.description = "age encrypt() plaintext file to ciphertext file (parallel chunk scheduler)";
            const std::string& recip = B.keys.age->recipient;
            sc.work = [ppath, outpath, &recip, size, t, po]() -> WorkStats {
                std::vector<std::string> recs{recip};
                std::ifstream fin(ppath, std::ios::binary);
                std::ofstream fout(outpath, std::ios::binary | std::ios::trunc);
                if (!fin || !fout) throw std::runtime_error("cannot open parallel stream files");
                if (t == 1) encrypt(fin, fout, recs); else encrypt(fin, fout, recs, Policy{}, po);
                fout.flush();
                if (!fout.good() || file_size(outpath) <= size) throw std::runtime_error("parallel age file encrypt failed");
                return {1, size, 0};
            };
            B.add(std::move(sc));
        }
        {
            Scenario sc; meta(sc, "age", "file_to_file", "decrypt");
            sc.description = "age decrypt() ciphertext file to plaintext file (parallel chunk scheduler)";
            const std::string& ident = B.keys.age->identity;
            sc.work = [age_path, outpath, &ident, size, t, po]() -> WorkStats {
                std::vector<std::string> ids{ident};
                std::ifstream fin(age_path, std::ios::binary);
                std::ofstream fout(outpath, std::ios::binary | std::ios::trunc);
                if (!fin || !fout) throw std::runtime_error("cannot open parallel stream files");
                if (t == 1) decrypt(fin, fout, ids); else decrypt(fin, fout, ids, "", Policy{}, po);
                fout.flush();
                if (!fout.good() || file_size(outpath) != size) throw std::runtime_error("parallel age file decrypt failed");
                return {1, size, 0};
            };
            B.add(std::move(sc));
        }
        // native xwing buffer->null encrypt + file->file encrypt/decrypt
        {
            Scenario sc; meta(sc, "native_xwing", "buffer_to_null", "encrypt");
            sc.description = "native v1 xwing encrypt_native() memory buffer to discard (parallel chunk scheduler)";
            const std::string* plain = &B.data.buf_plain.at(mib);
            const std::string& recip = B.keys.native_xwing->recipient;
            sc.work = [plain, &recip, size, t, po]() -> WorkStats {
                std::vector<std::string> recs{recip};
                MemInputBuf inb(plain->data(), plain->size());
                std::istream in(&inb);
                NullBuffer nb; std::ostream out(&nb);
                if (t == 1) encrypt_native(in, out, recs); else encrypt_native(in, out, recs, NativePolicy{}, po);
                if (nb.written() <= size) throw std::runtime_error("parallel native encrypt too short");
                return {1, size, 0};
            };
            B.add(std::move(sc));
        }
        {
            Scenario sc; meta(sc, "native_xwing", "file_to_file", "encrypt");
            sc.description = "native v1 xwing encrypt_native() plaintext file to ciphertext file (parallel chunk scheduler)";
            const std::string& recip = B.keys.native_xwing->recipient;
            sc.work = [ppath, outpath, &recip, size, t, po]() -> WorkStats {
                std::vector<std::string> recs{recip};
                std::ifstream fin(ppath, std::ios::binary);
                std::ofstream fout(outpath, std::ios::binary | std::ios::trunc);
                if (!fin || !fout) throw std::runtime_error("cannot open parallel stream files");
                if (t == 1) encrypt_native(fin, fout, recs); else encrypt_native(fin, fout, recs, NativePolicy{}, po);
                fout.flush();
                if (!fout.good() || file_size(outpath) <= size) throw std::runtime_error("parallel native file encrypt failed");
                return {1, size, 0};
            };
            B.add(std::move(sc));
        }
        {
            Scenario sc; meta(sc, "native_xwing", "file_to_file", "decrypt");
            sc.description = "native v1 xwing decrypt_native() ciphertext file to plaintext file (parallel chunk scheduler, transactional staging)";
            const std::string& ident = B.keys.native_xwing->identity;
            sc.work = [native_path, outpath, &ident, size, t, po]() -> WorkStats {
                std::vector<std::string> ids{ident};
                std::ifstream fin(native_path, std::ios::binary);
                std::ofstream fout(outpath, std::ios::binary | std::ios::trunc);
                if (!fin || !fout) throw std::runtime_error("cannot open parallel stream files");
                if (t == 1) decrypt_native(fin, fout, ids); else decrypt_native(fin, fout, ids, NativePolicy{}, po);
                fout.flush();
                if (!fout.good() || file_size(outpath) != size) throw std::runtime_error("parallel native file decrypt failed");
                return {1, size, 0};
            };
            sc.notes += " Seekable input -> parallel native decrypt path; output is staged transactionally by decrypt_native.";
            B.add(std::move(sc));
        }
    }
}

// ---------------------------------------------------------------------------
// CLI stdin/stdout pipe scenarios (parent-side wall clock + wait4 RSS)
// ---------------------------------------------------------------------------
Sample run_cli_pipe(const std::string& cli, const std::vector<std::string>& args, const std::string& input_path,
                    std::uint64_t plaintext_size, bool decrypt_mode, const std::string& stderr_path) {
#if !defined(_WIN32)
    int in_pipe[2];
    int out_pipe[2];
    if (::pipe(in_pipe) != 0 || ::pipe(out_pipe) != 0) throw std::runtime_error("pipe failed");
    const auto wall0 = Clock::now();
    const pid_t pid = ::fork();
    if (pid < 0) throw std::runtime_error("fork failed");
    if (pid == 0) {
        ::dup2(in_pipe[0], 0);
        ::dup2(out_pipe[1], 1);
        const int errfd = ::open(stderr_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (errfd >= 0) {
            ::dup2(errfd, 2);
            if (errfd > 2) ::close(errfd);
        }
        ::close(in_pipe[0]); ::close(in_pipe[1]); ::close(out_pipe[0]); ::close(out_pipe[1]);
        std::vector<std::string> argv_s;
        argv_s.push_back(cli);
        for (const auto& a : args) argv_s.push_back(a);
        std::vector<char*> argv;
        argv.reserve(argv_s.size() + 1);
        for (auto& s : argv_s) argv.push_back(s.data());
        argv.push_back(nullptr);
        ::execv(cli.c_str(), argv.data());
        ::_exit(127);
    }
    ::close(in_pipe[0]);
    ::close(out_pipe[1]);
    ::fcntl(in_pipe[1], F_SETFL, O_NONBLOCK);
    ::fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    const int infd = ::open(input_path.c_str(), O_RDONLY);
    if (infd < 0) {
        ::kill(pid, SIGKILL);
        int st = 0; ::waitpid(pid, &st, 0);
        ::close(in_pipe[1]); ::close(out_pipe[0]);
        throw std::runtime_error("cannot open CLI input file " + input_path);
    }
    std::vector<char> inbuf(1u << 20);
    std::size_t in_pos = 0, in_len = 0;
    bool in_eof = false, in_closed = false, out_eof = false;
    std::vector<char> drain(1u << 16);
    std::uint64_t out_bytes = 0;
    int status = 0;
    struct rusage ru {};
    pid_t reaped = 0;
    auto close_in = [&]() {
        if (!in_closed) { ::close(in_pipe[1]); in_closed = true; }
    };
    while (!(reaped != 0 && out_eof)) {
        struct pollfd pfds[2];
        int in_idx = -1, out_idx = -1, nf = 0;
        if (!in_closed) { pfds[nf].fd = in_pipe[1]; pfds[nf].events = POLLOUT; pfds[nf].revents = 0; in_idx = nf++; }
        if (!out_eof) { pfds[nf].fd = out_pipe[0]; pfds[nf].events = POLLIN; pfds[nf].revents = 0; out_idx = nf++; }
        if (nf > 0) (void)::poll(pfds, static_cast<nfds_t>(nf), 50);
        if (out_idx >= 0 && (pfds[out_idx].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            for (;;) {
                const ssize_t n = ::read(out_pipe[0], drain.data(), drain.size());
                if (n > 0) { out_bytes += static_cast<std::uint64_t>(n); continue; }
                if (n == 0) { out_eof = true; break; }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                out_eof = true;
                break;
            }
        }
        if (in_idx >= 0 && (pfds[in_idx].revents & (POLLOUT | POLLERR | POLLHUP))) {
            while (!in_closed) {
                if (in_pos == in_len) {
                    if (in_eof) { close_in(); break; }
                    const ssize_t r = ::read(infd, inbuf.data(), inbuf.size());
                    if (r > 0) { in_pos = 0; in_len = static_cast<std::size_t>(r); }
                    else if (r == 0) { in_eof = true; close_in(); break; }
                    else if (errno == EINTR) continue;
                    else { in_eof = true; close_in(); break; }
                }
                const ssize_t w = ::write(in_pipe[1], inbuf.data() + in_pos, in_len - in_pos);
                if (w > 0) {
                    in_pos += static_cast<std::size_t>(w);
                    if (in_pos == in_len) in_pos = in_len = 0;
                } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                else if (w < 0 && errno == EINTR) continue;
                else { in_eof = true; close_in(); break; }
            }
        }
        if (reaped == 0) {
            const pid_t r = ::wait4(pid, &status, WNOHANG, &ru);
            if (r == pid) reaped = pid;
        }
    }
    close_in();
    if (!out_eof) ::close(out_pipe[0]);
    ::close(infd);
    if (reaped == 0) {
        pid_t r;
        do { r = ::wait4(pid, &status, 0, &ru); } while (r < 0 && errno == EINTR);
        reaped = r;
    }
    const auto wall1 = Clock::now();
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        const std::string err = read_text_file(stderr_path);
        throw std::runtime_error("CLI scenario failed (exit " + std::to_string(WIFEXITED(status) ? WEXITSTATUS(status) : -1) + "): " + err.substr(0, 400));
    }
    if (decrypt_mode) {
        if (out_bytes != plaintext_size)
            throw std::runtime_error("CLI decrypt output size mismatch: " + std::to_string(out_bytes) + " != " + std::to_string(plaintext_size));
    } else if (out_bytes <= plaintext_size) {
        throw std::runtime_error("CLI encrypt output too short");
    }
#if defined(__APPLE__)
    const std::uint64_t rss = static_cast<std::uint64_t>(ru.ru_maxrss);
#else
    const std::uint64_t rss = static_cast<std::uint64_t>(ru.ru_maxrss) * 1024ULL;
#endif
    Sample s;
    s.seconds = s.wall_seconds = seconds_since(wall0, wall1);
    s.units = 1;
    s.bytes = plaintext_size;
    s.authenticated_bytes = plaintext_size;
    s.peak_rss_bytes = rss;
    return s;
#else
    (void)cli; (void)args; (void)input_path; (void)plaintext_size; (void)decrypt_mode; (void)stderr_path;
    throw std::runtime_error("CLI scenarios are POSIX-only");
#endif
}

void add_cli(Builder& B) {
    if (!B.want_suite("cli")) return;
    const std::uint64_t mib = B.data.cli_mib;
    const std::uint64_t size = mib * (1ull << 20);
    const std::string ms = std::to_string(mib) + "mib";
    const std::string ppath = B.data.plain_path.at(mib);
    const std::string apath = B.data.age_cipher_path.at(mib);
    const std::string npath = B.data.native_xw_path.at(mib);
    const std::string cli = B.data.cli_bin;
    auto add = [&](const std::string& id, const std::string& name, const std::string& desc,
                   const std::vector<std::string>& args, const std::string& input, bool decrypt_mode) {
        Scenario sc;
        sc.suite = "cli"; sc.category = "cli-pipe";
        sc.id = id; sc.name = name; sc.description = desc;
        sc.io_mode = "stdin-pipe->stdout-pipe"; sc.unit = "process"; sc.rate_is_bytes = true; sc.rate_unit = "MiB/s";
        sc.input_bytes = size; sc.authenticated_bytes_per_unit = size;
        sc.parent_wall_timing = true;
        sc.notes = "End-to-end CLI process: plaintext/ciphertext piped to stdin, stdout drained through a pipe, stderr discarded; parent wall clock from fork to exit (includes process startup); peak RSS from wait4 covers the CLI process.";
        if (cli.empty()) {
            sc.skip = true; sc.skip_note = "CLI binary not found (pass --cli PATH or set BLOOM_SEAL_CLI)";
        } else {
            const std::string stderr_path = B.data.cli_stderr_path;
            sc.custom = [cli, args, input, size, decrypt_mode, stderr_path]() {
                return run_cli_pipe(cli, args, input, size, decrypt_mode, stderr_path);
            };
        }
        B.add(std::move(sc));
    };
    add("cli.age.encrypt_pipe." + ms, "CLI age encrypt stdin pipe -> stdout pipe (" + std::to_string(mib) + " MiB)",
        "bloom-seal encrypt -r RECIPIENT -o - - : stdin pipe (non-seekable), stdout staged privately by the CLI then copied to the pipe",
        {"encrypt", "-r", B.keys.age->recipient, "-o", "-", "-"}, ppath, false);
    add("cli.age.decrypt_pipe." + ms, "CLI age decrypt stdin pipe -> stdout pipe (" + std::to_string(mib) + " MiB)",
        "bloom-seal decrypt -i KEY -o - - : stdin pipe (non-seekable), stdout staged privately by the CLI then copied to the pipe",
        {"decrypt", "-i", B.keys.age_key_file, "-o", "-", "-"}, apath, true);
    add("cli.native_xwing.encrypt_pipe." + ms, "CLI native xwing encrypt stdin pipe -> stdout pipe (" + std::to_string(mib) + " MiB)",
        "bloom-seal encrypt --format native -r RECIPIENT -o - -",
        {"encrypt", "--format", "native", "-r", B.keys.native_xwing->recipient, "-o", "-", "-"}, ppath, false);
    add("cli.native_xwing.decrypt_pipe." + ms, "CLI native xwing decrypt stdin pipe -> stdout pipe (" + std::to_string(mib) + " MiB)",
        "bloom-seal decrypt --format native -i KEY -o - - (non-seekable stdin uses the sequential native reader)",
        {"decrypt", "--format", "native", "-i", B.keys.native_key_file, "-o", "-", "-"}, npath, true);
    if (B.cfg.preset != "quick") {
        add("cli.age.encrypt_pipe_threads4." + ms, "CLI age encrypt stdin pipe -> stdout pipe, --threads 4 (" + std::to_string(mib) + " MiB)",
            "bloom-seal encrypt --threads 4 -r RECIPIENT -o - -",
            {"encrypt", "--threads", "4", "-r", B.keys.age->recipient, "-o", "-", "-"}, ppath, false);
        add("cli.age.decrypt_pipe_threads4." + ms, "CLI age decrypt stdin pipe -> stdout pipe, --threads 4 (" + std::to_string(mib) + " MiB)",
            "bloom-seal decrypt --threads 4 -i KEY -o - -",
            {"decrypt", "--threads", "4", "-i", B.keys.age_key_file, "-o", "-", "-"}, apath, true);
    }
}

std::string read_file_bytes(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) throw std::runtime_error("cannot open " + path);
    const std::streampos end = f.tellg();
    if (end < 0) throw std::runtime_error("cannot size " + path);
    const std::size_t n = static_cast<std::size_t>(end);
    f.seekg(0, std::ios::beg);
    std::string out(n, '\0');
    if (n != 0) {
        f.read(out.data(), static_cast<std::streamsize>(n));
        if (!f || static_cast<std::size_t>(f.gcount()) != n) throw std::runtime_error("short read of " + path);
    }
    return out;
}

void prepare(Builder& B) {
    const Config& cfg = B.cfg;
    DataState& D = B.data;
    const bool quick = cfg.preset == "quick";
    const bool full = cfg.preset == "full";
    D.random_mib = quick ? 64 : full ? 512 : 256;
    D.archive_mib = quick ? 16 : 64;
    D.rekey_mib = quick ? 16 : 64;
    D.sign_mib = quick ? 16 : 64;
    D.cabi_mib = quick ? 8 : 16;
    D.parallel_mib = quick ? 64 : 256;
    D.cli_mib = quick ? 16 : 64;
    D.out_stream_path = D.dir + "/stream_out.tmp";
    D.parallel_out_path = D.dir + "/parallel_out.tmp";
    D.cli_stderr_path = D.dir + "/cli_stderr.txt";

    // Ephemeral keys (benchmark process only; never written outside the temp dir).
    B.keys.age = std::make_unique<KeyPair>(generate_identity(RecipientKind::hybrid_pq));
    B.keys.age_legacy = std::make_unique<KeyPair>(generate_identity(RecipientKind::legacy_x25519));
    B.keys.native_xwing = std::make_unique<NativeKeyPair>(generate_native_identity(NativeSuite::xwing_chacha20poly1305));
    B.keys.native_p256 = std::make_unique<NativeKeyPair>(generate_native_identity(NativeSuite::mlkem768_p256_chacha20poly1305));
    B.keys.age_key_file = D.dir + "/age_identity.txt";
    write_text_file(B.keys.age_key_file, "# ephemeral benchmark identity\n" + B.keys.age->identity + "\n");
    B.keys.native_key_file = D.dir + "/native_xw_identity.txt";
    write_text_file(B.keys.native_key_file, B.keys.native_xwing->identity + "\n");
    B.keys.native_p256_key_file = D.dir + "/native_p256_identity.txt";
    write_text_file(B.keys.native_p256_key_file, B.keys.native_p256->identity + "\n");
    D.cli_bin = find_cli(cfg.cli_path);

    // Armor size: largest streaming size <= 64 MiB (else the largest size).
    {
        std::uint64_t best = 0;
        for (std::uint64_t s : cfg.stream_mib) if (s <= 64) best = std::max(best, s);
        if (best == 0) best = *std::max_element(cfg.stream_mib.begin(), cfg.stream_mib.end());
        D.armor_mib = best;
    }

    std::set<std::uint64_t> file_sizes(cfg.stream_mib.begin(), cfg.stream_mib.end());
    file_sizes.insert({D.random_mib, D.rekey_mib, D.sign_mib, D.archive_mib, D.parallel_mib, D.cli_mib});
    std::set<std::uint64_t> age_sizes(cfg.stream_mib.begin(), cfg.stream_mib.end());
    age_sizes.insert({D.random_mib, D.rekey_mib, D.parallel_mib, D.cli_mib});
    std::set<std::uint64_t> nall_sizes(cfg.stream_mib.begin(), cfg.stream_mib.end());
    nall_sizes.insert({D.random_mib, D.parallel_mib, D.cli_mib});
    // Save per-suite native size sets before adding extras (p256 keeps only stream sizes <= 256).
    std::set<std::uint64_t> p256_sizes;
    for (std::uint64_t s : cfg.stream_mib) if (s <= 256) p256_sizes.insert(s);

    const std::uint64_t seed = cfg.seed;
    std::fprintf(stderr, "preparing benchmark data in %s ...\n", D.dir.c_str());
    for (std::uint64_t mib : file_sizes) {
        const std::string p = D.dir + "/plain_" + std::to_string(mib) + "mib.bin";
        write_plain_file(p, mib * (1ull << 20), seed ^ (mib * 0x9e3779b97f4a7c15ULL));
        D.plain_path[mib] = p;
    }
    const std::vector<std::string> age_recips{B.keys.age->recipient};
    for (std::uint64_t mib : age_sizes) {
        const std::string p = D.dir + "/age_" + std::to_string(mib) + "mib.age";
        {
            std::ifstream fin(D.plain_path.at(mib), std::ios::binary);
            std::ofstream fout(p, std::ios::binary | std::ios::trunc);
            if (!fin || !fout) throw std::runtime_error("cannot create age ciphertext file");
            encrypt(fin, fout, age_recips);
            fout.flush();
            if (!fout.good()) throw std::runtime_error("age ciphertext file write failed");
        }
        D.age_cipher_path[mib] = p;
    }
    const std::vector<std::string> nx_recips{B.keys.native_xwing->recipient};
    for (std::uint64_t mib : nall_sizes) {
        const std::string p = D.dir + "/native_xw_" + std::to_string(mib) + "mib.seal";
        {
            std::ifstream fin(D.plain_path.at(mib), std::ios::binary);
            std::ofstream fout(p, std::ios::binary | std::ios::trunc);
            if (!fin || !fout) throw std::runtime_error("cannot create native ciphertext file");
            encrypt_native(fin, fout, nx_recips);
            fout.flush();
            if (!fout.good()) throw std::runtime_error("native ciphertext file write failed");
        }
        D.native_xw_path[mib] = p;
    }
    const std::vector<std::string> np_recips{B.keys.native_p256->recipient};
    for (std::uint64_t mib : p256_sizes) {
        const std::string p = D.dir + "/native_p256_" + std::to_string(mib) + "mib.seal";
        {
            std::ifstream fin(D.plain_path.at(mib), std::ios::binary);
            std::ofstream fout(p, std::ios::binary | std::ios::trunc);
            if (!fin || !fout) throw std::runtime_error("cannot create native p256 ciphertext file");
            encrypt_native(fin, fout, np_recips);
            fout.flush();
            if (!fout.good()) throw std::runtime_error("native p256 ciphertext file write failed");
        }
        D.native_p256_path[mib] = p;
    }
    // In-memory buffers for "buffer" modes.
    std::set<std::uint64_t> buffer_sizes(cfg.stream_mib.begin(), cfg.stream_mib.end());
    buffer_sizes.insert(D.parallel_mib);
    for (std::uint64_t mib : buffer_sizes) {
        D.buf_plain[mib] = read_file_bytes(D.plain_path.at(mib));
        D.buf_age_ct[mib] = read_file_bytes(D.age_cipher_path.at(mib));
        D.buf_native_xw_ct[mib] = read_file_bytes(D.native_xw_path.at(mib));
    }
    for (std::uint64_t mib : p256_sizes) D.buf_native_p256_ct[mib] = read_file_bytes(D.native_p256_path.at(mib));

    // ASCII armor buffer.
    {
        const std::string& ct = D.buf_age_ct.at(D.armor_mib);
        MemInputBuf inb(ct.data(), ct.size());
        std::istream in(&inb);
        std::string out;
        StringOutputBuf ob(out, ct.size() * 2);
        std::ostream os(&ob);
        armor(in, os);
        D.armored_buf = std::move(out);
    }

    // Multi-recipient keys and 1 MiB ciphertexts for each configured count.
    if (!cfg.recipients.empty()) {
        const unsigned max_n = *std::max_element(cfg.recipients.begin(), cfg.recipients.end());
        D.age_recipients.reserve(max_n);
        D.age_identities.reserve(max_n);
        D.native_recipients.reserve(max_n);
        D.native_identities.reserve(max_n);
        for (unsigned i = 0; i < max_n; ++i) {
            KeyPair k = generate_identity(RecipientKind::hybrid_pq);
            D.age_recipients.push_back(k.recipient);
            D.age_identities.push_back(k.identity);
            NativeKeyPair nk = generate_native_identity(NativeSuite::xwing_chacha20poly1305);
            D.native_recipients.push_back(nk.recipient);
            D.native_identities.push_back(nk.identity);
        }
        D.recipients_plain_1mib.assign(1ull << 20, '\0');
        std::uint64_t st = seed ^ 0x5151515151515151ULL;
        fill_deterministic(D.recipients_plain_1mib.data(), D.recipients_plain_1mib.size(), st);
        for (unsigned n : cfg.recipients) {
            if (n == 0 || n > max_n) continue;
            const std::vector<std::string> ar(D.age_recipients.begin(), D.age_recipients.begin() + n);
            const std::vector<std::string> nr(D.native_recipients.begin(), D.native_recipients.begin() + n);
            D.age_multi_ct_1mib[n] = encrypt_age_string(D.recipients_plain_1mib, ar);
            D.native_multi_ct_1mib[n] = encrypt_native_string(D.recipients_plain_1mib, nr, NativeSuite::xwing_chacha20poly1305);
        }
    }

    // Archive source tree, plaintext archive, encrypted archive, extraction destinations.
    D.archive_dir = D.dir + "/archive_src";
    fs::create_directories(D.archive_dir + "/nested/deep");
    write_plain_file(D.archive_dir + "/big.bin", D.archive_mib * (1ull << 20), seed ^ 0xa1a1a1a1ULL);
    write_text_file(D.archive_dir + "/small.txt", "bloom-seal benchmark small file\n");
    write_text_file(D.archive_dir + "/nested/notes.txt", "nested note for archive extraction benchmark\n");
    {
        std::string blob(65536, '\0');
        std::uint64_t st = seed ^ 0xb2b2b2b2ULL;
        fill_deterministic(blob.data(), blob.size(), st);
        write_text_file(D.archive_dir + "/nested/deep/data.bin", blob);
    }
    D.archive_plain_path = D.dir + "/archive_plain.bin";
    {
        std::ofstream aout(D.archive_plain_path, std::ios::binary | std::ios::trunc);
        if (!aout) throw std::runtime_error("cannot create archive plaintext");
        ArchiveManifest am = write_archive_plain(aout, D.archive_dir, ArchivePolicy{});
        D.archive_total_bytes = am.total_file_bytes;
        aout.flush();
        if (!aout.good()) throw std::runtime_error("archive plaintext write failed");
    }
    D.archive_age_path = D.dir + "/archive.age";
    {
        std::ifstream ain(D.archive_plain_path, std::ios::binary);
        std::ofstream cout(D.archive_age_path, std::ios::binary | std::ios::trunc);
        if (!ain || !cout) throw std::runtime_error("cannot encrypt archive plaintext");
        encrypt(ain, cout, age_recips);
        cout.flush();
        if (!cout.good()) throw std::runtime_error("encrypted archive write failed");
    }
    {
        const int nsamp = default_samples(cfg);
        const int nwarm = cfg.warmup > 0 ? cfg.warmup : 1;
        const std::size_t ndests = static_cast<std::size_t>(std::max(16, nsamp + nwarm + 2));
        for (std::size_t i = 0; i < ndests; ++i) {
            const std::string d = D.dir + "/archive_dest_" + std::to_string(i);
            fs::create_directories(d);
            D.archive_dests.push_back(d);
        }
    }

    // Detached signature payloads/signatures (available algorithms only).
    D.sign_path = D.plain_path.at(D.sign_mib);
    B.signing_identities.assign(3, std::string());
    for (int alg_i = 0; alg_i < 3; ++alg_i) {
        const SignatureAlgorithm alg = static_cast<SignatureAlgorithm>(alg_i + 1);
        if (!signature_algorithm_available(alg)) continue;
        auto kp = std::make_unique<SigningKeyPair>(generate_signing_key(alg));
        std::ifstream fin(D.sign_path, std::ios::binary);
        std::ostringstream sig_out(std::ios::binary);
        sign_detached(fin, sig_out, kp->identity);
        D.sign_sig[alg_i] = sig_out.str();
        D.sign_pub[alg_i] = kp->public_key;
        B.signing_identities[alg_i] = kp->identity;
    }

    // C ABI comparison buffers.
    {
        const std::size_t n = D.cabi_mib * (1ull << 20);
        D.cabi_plain.resize(n);
        std::uint64_t st = seed ^ 0xc3c3c3c3ULL;
        fill_deterministic(D.cabi_plain.data(), n, st);
        D.cabi_ct = encrypt_age_string(D.cabi_plain, age_recips);
    }
    std::fprintf(stderr, "preparation complete: %zu plaintext sizes cached\n", file_sizes.size());
}

void execute(Builder& B, double& baseline_rss_mib) {
    const Sample base = run_sample([]() -> WorkStats { return {1, 0, 0}; });
    baseline_rss_mib = static_cast<double>(base.peak_rss_bytes) / kMiB;
    for (Scenario& sc : B.scenarios) {
        ScenarioResult r;
        r.sc = &sc;
        if (sc.skip) {
            r.skip_reason = sc.skip_note;
            B.results.push_back(std::move(r));
            std::fprintf(stderr, "  %-52s SKIP (%s)\n", sc.id.c_str(), sc.skip_note.c_str());
            continue;
        }
        auto run_once = [&]() -> Sample {
            if (sc.custom) return sc.custom();
            return run_sample(sc.work);
        };
        r.warmup = sc.warmup;
        for (int i = 0; i < sc.warmup; ++i) (void)run_once();
        for (int i = 0; i < sc.samples; ++i) r.samples.push_back(run_once());
        const Computed c = compute(r);
        std::fprintf(stderr, "  %-52s n=%d %12.3f %-6s peakRSS=%.1f MiB\n", sc.id.c_str(), sc.samples,
                     c.rate.median, sc.rate_unit.c_str(), c.peak_rss_max_bytes / kMiB);
        B.results.push_back(std::move(r));
    }
}

std::string shell_quote(const std::string& s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out += "'";
    return out;
}

std::string cli_version(const std::string& cli) {
    if (cli.empty()) return {};
    const std::string cmd = shell_quote(cli) + " version 2>/dev/null";
    FILE* p = ::popen(cmd.c_str(), "r");
    if (p == nullptr) return {};
    char buf[256] = {};
    std::string out;
    while (std::fgets(buf, sizeof(buf), p) != nullptr) out += buf;
    ::pclose(p);
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r')) out.pop_back();
    return out;
}

void print_usage(std::ostream& os) {
    os << "Usage: bloom-seal-bench [options]\n"
          "  --preset quick|default|full     preset (env BLOOM_SEAL_BENCH_PRESET; default: default)\n"
          "  --quick | --full                aliases for --preset\n"
          "  --suite NAME[,NAME...]          primitives,scrypt,streaming,native,recipients,random,rekey,\n"
          "                                  sign,archive,cabi,parallel,cli (default: all)\n"
          "  --samples N                     override sample children per scenario\n"
          "  --warmup N                      override warmup children per scenario\n"
          "  --size-mib LIST                 override streaming sizes in MiB (comma-separated)\n"
          "  --threads LIST                  override parallel worker counts (default 1,2,4,8)\n"
          "  --scrypt-log-n LIST             override scrypt logN work factors (default 16,18; full adds 20)\n"
          "  --json FILE | -                 write the JSON report to FILE (or stdout with -)\n"
          "  --csv FILE                      write a CSV table (one row per scenario)\n"
          "  --cli PATH                      bloom-seal CLI for stdin/stdout pipe scenarios\n"
          "                                  (default: $BLOOM_SEAL_CLI or ./build/bloom-seal)\n"
          "  --temp-dir DIR                  directory for generated inputs (default $TMPDIR)\n"
          "  --seed N                        plaintext generation seed (default 1)\n"
          "  --help                          show this help\n";
}

std::vector<std::string> parse_names(const std::string& s) {
    return split_list(s);
}

std::vector<std::uint64_t> parse_u64_list(const std::string& s, const char* opt, std::uint64_t lo, std::uint64_t hi) {
    std::vector<std::uint64_t> out;
    for (const std::string& tok : split_list(s)) {
        if (tok.empty() || tok.size() > 12) throw std::runtime_error(std::string("invalid value for ") + opt + ": " + tok);
        for (char c : tok) if (c < '0' || c > '9') throw std::runtime_error(std::string("invalid value for ") + opt + ": " + tok);
        const std::uint64_t v = std::strtoull(tok.c_str(), nullptr, 10);
        if (v < lo || v > hi) throw std::runtime_error(std::string("value out of range for ") + opt + ": " + tok);
        out.push_back(v);
    }
    if (out.empty()) throw std::runtime_error(std::string(opt) + " requires at least one value");
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

std::vector<unsigned> parse_uint_list(const std::string& s, const char* opt, unsigned lo, unsigned hi) {
    const auto v = parse_u64_list(s, opt, lo, hi);
    std::vector<unsigned> out;
    for (auto x : v) out.push_back(static_cast<unsigned>(x));
    return out;
}

void run_all(Builder& B) {
    add_primitives(B);
    add_scrypt(B);
    add_streaming_age(B);
    add_streaming_native(B);
    add_recipients(B);
    add_random(B);
    add_rekey(B);
    add_sign(B);
    add_archive(B);
    add_cabi(B);
    add_parallel(B);
    add_cli(B);
}

} // namespace

int main(int argc, char** argv) {
#if !defined(_WIN32)
    ::signal(SIGPIPE, SIG_IGN);
#endif
    try {
        // ---- pass 1: preset and help ----
        std::string preset;
        if (const char* envp = std::getenv("BLOOM_SEAL_BENCH_PRESET")) {
            if (*envp) preset = envp;
        }
        bool help = false;
        for (int i = 1; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--help" || a == "-h") help = true;
            else if (a == "--quick") preset = "quick";
            else if (a == "--full") preset = "full";
            else if (a == "--preset" && i + 1 < argc) preset = argv[++i];
            else if (a.rfind("--preset=", 0) == 0) preset = a.substr(9);
        }
        if (help) {
            print_usage(std::cout);
            return 0;
        }
        if (preset.empty()) preset = "default";
        if (preset != "quick" && preset != "default" && preset != "full")
            throw std::runtime_error("unknown preset (expected quick, default or full): " + preset);

        Config cfg;
        cfg.preset = preset;
        if (preset == "quick") {
            cfg.stream_mib = {1, 16};
            cfg.scrypt_log_n = {16, 18};
            cfg.recipients = {1, 8};
        } else if (preset == "full") {
            cfg.stream_mib = {1, 64, 256, 1024};
            cfg.scrypt_log_n = {16, 18, 20};
            cfg.recipients = {1, 8, 64, 256};
        } else {
            cfg.stream_mib = {1, 64, 256};
            cfg.scrypt_log_n = {16, 18};
            cfg.recipients = {1, 8, 64, 256};
        }

        // ---- pass 2: options ----
        auto need = [&](int& i, const std::string& opt) -> std::string {
            if (i + 1 >= argc) throw std::runtime_error("missing value for " + opt);
            return argv[++i];
        };
        for (int i = 1; i < argc; ++i) {
            std::string a = argv[i];
            std::string val;
            const auto eq = a.find('=');
            bool has_inline = false;
            if (a.rfind("--", 0) == 0 && eq != std::string::npos) {
                val = a.substr(eq + 1);
                a = a.substr(0, eq);
                has_inline = true;
            }
            auto value = [&](const char* opt) -> std::string {
                return has_inline ? val : need(i, opt);
            };
            if (a == "--preset" || a == "--quick" || a == "--full") {
                if (!has_inline && a == "--preset") ++i;
                continue;
            } else if (a == "--suite") {
                cfg.suites = parse_names(value("--suite"));
                static const std::vector<std::string> known{"primitives", "scrypt", "streaming", "native", "recipients",
                                                            "random", "rekey", "sign", "archive", "cabi", "parallel", "cli"};
                for (const auto& s : cfg.suites)
                    if (std::find(known.begin(), known.end(), s) == known.end())
                        throw std::runtime_error("unknown suite: " + s);
            } else if (a == "--samples") {
                cfg.samples = static_cast<int>(std::strtol(value("--samples").c_str(), nullptr, 10));
                if (cfg.samples <= 0) throw std::runtime_error("--samples must be positive");
            } else if (a == "--warmup") {
                cfg.warmup = static_cast<int>(std::strtol(value("--warmup").c_str(), nullptr, 10));
                if (cfg.warmup < 0) throw std::runtime_error("--warmup must be non-negative");
            } else if (a == "--size-mib") {
                cfg.stream_mib = parse_u64_list(value("--size-mib"), "--size-mib", 1, 1ull << 20);
            } else if (a == "--threads") {
                cfg.threads = parse_uint_list(value("--threads"), "--threads", 1, 64);
            } else if (a == "--scrypt-log-n") {
                cfg.scrypt_log_n = parse_uint_list(value("--scrypt-log-n"), "--scrypt-log-n", 10, 20);
            } else if (a == "--json") {
                cfg.json_path = value("--json");
            } else if (a == "--csv") {
                cfg.csv_path = value("--csv");
            } else if (a == "--cli") {
                cfg.cli_path = value("--cli");
                cfg.cli_explicit = true;
            } else if (a == "--temp-dir") {
                cfg.temp_dir = value("--temp-dir");
            } else if (a == "--seed") {
                cfg.seed = std::strtoull(value("--seed").c_str(), nullptr, 10);
            } else {
                throw std::runtime_error("unknown option: " + a + " (see --help)");
            }
        }

        std::ostringstream build;
        build << BLOOM_SEAL_BENCH_STRINGIFY(BLOOM_SEAL_BENCH_BUILD_INFO);
        for (int i = 1; i < argc; ++i) build << (i == 1 ? " | argv: " : " ") << argv[i];
        const EnvInfo env = collect_env(build.str());

        std::fprintf(stderr, "bloom-seal-bench preset=%s\n", cfg.preset.c_str());
        TempDir tmp(cfg.temp_dir);
        Builder B;
        B.cfg = cfg;
        B.env = env;
        B.data.dir = tmp.path();
        prepare(B);
        run_all(B);
        double baseline_rss_mib = 0;
        execute(B, baseline_rss_mib);

        const std::string cli_ver = cli_version(B.data.cli_bin);
        if (!cfg.json_path.empty()) {
            if (cfg.json_path == "-") {
                emit_json(std::cout, env, cfg, cli_ver, B.results, "Samples run sequentially on an otherwise idle host; no CPU pinning, no OS page-cache dropping, peak RSS includes the child baseline; CLI pipe scenarios include process startup.", baseline_rss_mib);
            } else {
                std::ofstream jf(cfg.json_path, std::ios::binary | std::ios::trunc);
                if (!jf) throw std::runtime_error("cannot write JSON report " + cfg.json_path);
                emit_json(jf, env, cfg, cli_ver, B.results, "Samples run sequentially on an otherwise idle host; no CPU pinning, no OS page-cache dropping, peak RSS includes the child baseline; CLI pipe scenarios include process startup.", baseline_rss_mib);
                if (!jf.good()) throw std::runtime_error("JSON report write failed");
            }
        }
        if (!cfg.csv_path.empty()) {
            std::ofstream cf(cfg.csv_path, std::ios::binary | std::ios::trunc);
            if (!cf) throw std::runtime_error("cannot write CSV report " + cfg.csv_path);
            emit_csv(cf, B.results);
            if (!cf.good()) throw std::runtime_error("CSV report write failed");
        }
        if (cfg.json_path != "-") {
            emit_text(std::cout, env, cfg, B.results, baseline_rss_mib);
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "benchmark failed: " << e.what() << "\n";
        return 1;
    }
}
