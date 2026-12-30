// Reproducible local benchmarks for bloom-seal 0.1 (not a test suite; not run by
// ctest or the pre-commit hook). Covers sequential encrypt/decrypt throughput,
// random-access selected-chunk reads versus sequential whole-file verification,
// migration/rekey-style decrypt+fresh-encrypt throughput and peak RSS measured
// per scenario in a forked child via wait4/getrusage.
//
// Usage: bloom-seal-bench [--size-mib N] [--iterations N] [--json]
#include <bloom/seal/seal.hpp>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

using namespace bloom::seal;

namespace {
constexpr std::uint64_t kChunk = 65536;

struct BenchContext {
    std::string plain_path;
    std::string cipher_path;
    std::string recipient;
    std::string identity;
    std::uint64_t size = 0;
    int iterations = 200;
};

class NullBuffer : public std::streambuf {
    std::size_t written_ = 0;
protected:
    std::streamsize xsputn(const char*, std::streamsize n) override {
        if (n > 0) written_ += static_cast<std::size_t>(n);
        return n;
    }
    int_type overflow(int_type c) override { return traits_type::not_eof(c); }
public:
    std::size_t written() const { return written_; }
};

std::string make_temp(const std::string& tag) {
#ifndef _WIN32
    const char* tmp = std::getenv("TMPDIR");
    std::string dir = (tmp != nullptr && *tmp != '\0') ? std::string(tmp) : std::string("/tmp");
    while (dir.size() > 1 && dir.back() == '/') dir.pop_back();
    std::string tmpl = dir + "/bloom-seal-bench-" + tag + "-XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    const int fd = ::mkstemp(buf.data());
    if (fd < 0) throw std::runtime_error("mkstemp failed");
    ::close(fd);
    return std::string(buf.data());
#else
    (void)tag;
    throw std::runtime_error("benchmarks are POSIX-only");
#endif
}

std::string format_mib(double bytes) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.2f", bytes / (1024.0 * 1024.0));
    return buf;
}

void check_ok(bool ok, const std::string& what) {
    if (!ok) throw std::runtime_error(what);
}

void run_mode(const std::string& mode, const BenchContext& ctx) {
    std::ifstream plain(ctx.plain_path, std::ios::binary);
    std::ifstream cipher(ctx.cipher_path, std::ios::binary);
    if (mode == "baseline") return;
    if (mode == "encrypt") {
        check_ok(plain.good(), "plaintext open failed");
        std::array<std::string, 1> recipients{ctx.recipient};
        NullBuffer sink;
        std::ostream out(&sink);
        encrypt(plain, out, recipients);
        check_ok(sink.written() > ctx.size, "encrypt output shorter than plaintext");
        return;
    }
    if (mode == "decrypt") {
        check_ok(cipher.good(), "ciphertext open failed");
        std::array<std::string, 1> identities{ctx.identity};
        NullBuffer sink;
        std::ostream out(&sink);
        decrypt(cipher, out, identities);
        check_ok(sink.written() == ctx.size, "decrypt output size mismatch");
        return;
    }
    if (mode == "range-open") {
        std::array<std::string, 1> identities{ctx.identity};
        for (int i = 0; i < 10; ++i) {
            cipher.clear();
            cipher.seekg(0, std::ios::beg);
            RandomAccessReader reader(cipher, identities);
            check_ok(reader.size() == ctx.size, "range-open size mismatch");
            check_ok(reader.status().final_chunk_authenticated, "range-open final chunk not authenticated");
        }
        return;
    }
    if (mode == "range-random") {
        std::array<std::string, 1> identities{ctx.identity};
        RandomAccessReader reader(cipher, identities);
        const std::uint64_t chunks = reader.chunk_count();
        std::uint64_t state = 0x9e3779b97f4a7c15ULL;
        std::uint64_t bytes = 0;
        for (int i = 0; i < ctx.iterations; ++i) {
            state = state * 6364136223846793005ULL + 1442695040888963407ULL;
            const std::uint64_t idx = (state >> 16) % chunks;
            const std::uint64_t off = idx * kChunk;
            const std::uint64_t len = std::min<std::uint64_t>(kChunk, ctx.size - off);
            const std::string data = reader.read(off, len);
            bytes += data.size();
        }
        check_ok(bytes > 0, "range-random read nothing");
        return;
    }
    if (mode == "range-verify") {
        std::array<std::string, 1> identities{ctx.identity};
        RandomAccessReader reader(cipher, identities);
        reader.verify_all();
        check_ok(reader.status().whole_file_verified, "range-verify not whole-file verified");
        return;
    }
    if (mode == "range-copy") {
        std::array<std::string, 1> identities{ctx.identity};
        RandomAccessReader reader(cipher, identities);
        NullBuffer sink;
        std::ostream out(&sink);
        reader.copy_range(0, reader.size(), out);
        check_ok(sink.written() == ctx.size, "range-copy output size mismatch");
        return;
    }
    if (mode == "rekey") {
        // Migration/rekey-equivalent work: authenticated decrypt to a staged
        // file plus fresh encryption of the staged plaintext to a discard sink.
        const std::string staged = make_temp("rekey");
        try {
            std::array<std::string, 1> identities{ctx.identity};
            std::array<std::string, 1> recipients{ctx.recipient};
            {
                std::ofstream out(staged, std::ios::binary | std::ios::trunc);
                check_ok(out.good(), "rekey staging open failed");
                decrypt(cipher, out, identities);
                out.flush();
                check_ok(out.good(), "rekey staging write failed");
            }
            std::ifstream in(staged, std::ios::binary);
            check_ok(in.good(), "rekey staging reopen failed");
            NullBuffer sink;
            std::ostream out(&sink);
            encrypt(in, out, recipients);
            check_ok(sink.written() > ctx.size, "rekey encrypt output too short");
        } catch (...) {
            ::unlink(staged.c_str());
            throw;
        }
        ::unlink(staged.c_str());
        return;
    }
    throw std::runtime_error("unknown benchmark mode: " + mode);
}

struct Result {
    std::string name;
    double seconds = 0;
    double mib_per_s = 0;
    double peak_rss_mib = 0;
    std::string note;
};

Result run_child(const std::string& mode, const BenchContext& ctx, const std::string& label,
                 std::uint64_t bytes_processed, double divisor_for_rate = 1.0) {
#ifndef _WIN32
    auto start = std::chrono::steady_clock::now();
    const pid_t pid = ::fork();
    if (pid < 0) throw std::runtime_error("fork failed");
    if (pid == 0) {
        try {
            run_mode(mode, ctx);
            _exit(0);
        } catch (const std::exception& e) {
            std::fprintf(stderr, "bench child %s failed: %s\n", mode.c_str(), e.what());
            _exit(1);
        }
    }
    int status = 0;
    struct rusage ru {};
    if (::wait4(pid, &status, 0, &ru) < 0) throw std::runtime_error("wait4 failed");
    const auto end = std::chrono::steady_clock::now();
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) throw std::runtime_error("benchmark child failed: " + mode);
#if defined(__APPLE__)
    const double rss_bytes = static_cast<double>(ru.ru_maxrss);
#else
    const double rss_bytes = static_cast<double>(ru.ru_maxrss) * 1024.0;
#endif
    Result r;
    r.name = label;
    r.seconds = std::chrono::duration<double>(end - start).count();
    r.mib_per_s = r.seconds > 0 ? (static_cast<double>(bytes_processed) / divisor_for_rate) / (1024.0 * 1024.0) / r.seconds : 0;
    r.peak_rss_mib = rss_bytes / (1024.0 * 1024.0);
    return r;
#else
    (void)mode; (void)ctx; (void)label; (void)bytes_processed; (void)divisor_for_rate;
    throw std::runtime_error("benchmarks are POSIX-only");
#endif
}
} // namespace

int main(int argc, char** argv) {
    try {
        std::uint64_t size_mib = 64;
        int iterations = 200;
        bool json = false;
        for (int i = 1; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--size-mib" && i + 1 < argc) size_mib = std::strtoull(argv[++i], nullptr, 10);
            else if (arg == "--iterations" && i + 1 < argc) iterations = static_cast<int>(std::strtol(argv[++i], nullptr, 10));
            else if (arg == "--json") json = true;
            else {
                std::cerr << "Usage: bloom-seal-bench [--size-mib N] [--iterations N] [--json]\n";
                return 2;
            }
        }
        if (size_mib == 0 || iterations <= 0) {
            std::cerr << "--size-mib and --iterations must be positive\n";
            return 2;
        }
        BenchContext ctx;
        ctx.size = size_mib * 1024 * 1024;
        ctx.iterations = iterations;
        auto keys = generate_identity();
        ctx.recipient = keys.recipient;
        ctx.identity = keys.identity;
        // Generate deterministic incompressible plaintext streaming (no full
        // plaintext or ciphertext buffer is held in memory by the parent).
        ctx.plain_path = make_temp("plain");
        ctx.cipher_path = make_temp("cipher");
        {
            std::ofstream out(ctx.plain_path, std::ios::binary | std::ios::trunc);
            check_ok(out.good(), "cannot create plaintext file");
            std::array<char, 65536> buf{};
            std::uint64_t state = 0x123456789abcdefULL;
            std::uint64_t remaining = ctx.size;
            while (remaining > 0) {
                const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, buf.size()));
                for (std::size_t i = 0; i < n; ++i) {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    buf[i] = static_cast<char>(state & 0xff);
                }
                out.write(buf.data(), static_cast<std::streamsize>(n));
                check_ok(out.good(), "plaintext write failed");
                remaining -= n;
            }
        }
        {
            std::ifstream in(ctx.plain_path, std::ios::binary);
            std::ofstream out(ctx.cipher_path, std::ios::binary | std::ios::trunc);
            check_ok(in.good() && out.good(), "cannot create ciphertext file");
            std::array<std::string, 1> recipients{ctx.recipient};
            encrypt(in, out, recipients);
            check_ok(out.good(), "ciphertext write failed");
        }

        std::vector<Result> results;
        results.push_back(run_child("baseline", ctx, "baseline (idle child)", 0));
        results.push_back(run_child("encrypt", ctx, "encrypt sequential (lib)", ctx.size));
        results.push_back(run_child("decrypt", ctx, "decrypt sequential (lib)", ctx.size));
        results.push_back(run_child("range-copy", ctx, "range copy_range sequential", ctx.size));
        results.push_back(run_child("range-verify", ctx, "range verify_all sequential", ctx.size));
        results.push_back(run_child("rekey", ctx, "rekey decrypt+encrypt (staged)", ctx.size));
        Result opens = run_child("range-open", ctx, "range open (10x header+final chunk)", 0);
        {
            char note[64];
            std::snprintf(note, sizeof(note), "%.1f opens/s", 10.0 / std::max(opens.seconds, 1e-9));
            opens.note = note;
        }
        results.push_back(opens);
        const std::uint64_t random_bytes = static_cast<std::uint64_t>(iterations) * kChunk;
        Result random = run_child("range-random", ctx, "range random chunk reads", random_bytes);
        random.note = std::to_string(iterations) + " reads x 64 KiB (nominal); " +
                      format_mib(static_cast<double>(random_bytes)) + " MiB";
        results.push_back(random);

        std::ostringstream os;
        if (json) {
            os << "{\"product\":\"bloom-seal 0.1\",\"openssl\":\"" << OPENSSL_VERSION_TEXT
               << "\",\"size_mib\":" << size_mib << ",\"iterations\":" << iterations
               << ",\"chunk_size\":65536,\"results\":[";
            for (std::size_t i = 0; i < results.size(); ++i) {
                if (i) os << ',';
                char sec[32], mib[32], mibs[32];
                std::snprintf(sec, sizeof(sec), "%.6f", results[i].seconds);
                std::snprintf(mib, sizeof(mib), "%.2f", results[i].peak_rss_mib);
                std::snprintf(mibs, sizeof(mibs), "%.3f", results[i].mib_per_s);
                os << "{\"name\":\"" << results[i].name << "\",\"seconds\":" << sec
                   << ",\"mib_per_s\":" << mibs << ",\"peak_rss_mib\":" << mib << "}";
            }
            os << "]}";
        } else {
#ifndef _WIN32
            struct utsname u {};
            const bool have_u = ::uname(&u) == 0;
            os << "bloom-seal 0.1 benchmark\n";
            os << "OpenSSL: " << OPENSSL_VERSION_TEXT << "\n";
#if defined(__clang__)
            os << "Compiler: Clang " << __clang_version__ << " (C++ " << __cplusplus << ")\n";
#elif defined(__GNUC__)
            os << "Compiler: GCC " << __VERSION__ << " (C++ " << __cplusplus << ")\n";
#else
            os << "Compiler: unknown (C++ " << __cplusplus << ")\n";
#endif
            if (have_u) os << "System: " << u.sysname << " " << u.release << " " << u.machine << "\n";
            os << "Payload: " << size_mib << " MiB, iterations: " << iterations << ", chunk: 64 KiB\n\n";
            os << "scenario                                    seconds    MiB/s    peak RSS\n";
            for (const auto& r : results) {
                char line[256];
                std::snprintf(line, sizeof(line), "%-42s %8.4f %9.1f %9.2f MiB\n",
                              r.name.c_str(), r.seconds, r.mib_per_s, r.peak_rss_mib);
                os << line;
            }
            os << "\nnotes:\n";
            os << "  range-open: seconds column covers 10 opens; MiB/s column is 0; " << opens.note << "\n";
            for (const auto& r : results) {
                if (r.name.rfind("range open", 0) != 0 && !r.note.empty())
                    os << "  " << r.name << ": " << r.note << "\n";
            }
            os << "  range-random: MiB/s counts nominal 64 KiB chunks read (short final chunk rounds up)\n";
            os << "  peak RSS is ru_maxrss of each forked child including shared process baseline\n";
#endif
        }
        std::cout << os.str() << "\n";
        ::unlink(ctx.plain_path.c_str());
        ::unlink(ctx.cipher_path.c_str());
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "benchmark failed: " << e.what() << "\n";
        return 1;
    }
}
