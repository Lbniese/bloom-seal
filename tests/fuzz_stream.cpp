// libFuzzer target: full age v1 header/unwrap/STREAM payload parser and
// random-access reader. Uses a deterministic test-only identity generated via
// the BLOOM_SEAL_TESTING RNG seam (no real credential is embedded).
#include "internal.hpp"
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <streambuf>
#include <string>
#include <vector>
using namespace bloom::seal;
namespace {
class NullBuf : public std::streambuf {
protected:
    std::streamsize xsputn(const char*, std::streamsize n) override { return n; }
    int_type overflow(int_type c) override { return traits_type::not_eof(c); }
};
std::string g_identity;
std::string g_recipient;
void ensure_identity() {
    if (!g_identity.empty()) return;
    detail::Bytes seed(32);
    for (std::size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<detail::Byte>(0x5a ^ (i * 7u));
    detail::set_test_rng(seed);
    KeyPair pair = generate_identity();
    detail::clear_test_rng();
    g_identity = pair.identity;
    g_recipient = pair.recipient;
}
} // namespace
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 1024 * 1024) return 0;
    ensure_identity();
    const std::string input(reinterpret_cast<const char*>(data), size);
    std::vector<std::string> ids{g_identity};
    // Identity pass (empty password: scrypt stanzas are not attempted) and a
    // passphrase pass. The passphrase policy caps scrypt at log N 12 (4 MiB at
    // r=8) instead of the default 18 (256 MiB) so one fuzz input cannot force a
    // 256 MiB derivation; the scrypt stanza parser, work-factor checks and KDF
    // path are still exercised with a deterministic bounded cost.
    Policy pass_policy;
    pass_policy.scrypt_max_log_n = 12;
    for (const std::string& pass : {std::string{}, std::string("fuzz-passphrase")}) {
        try {
            std::istringstream in(input);
            NullBuf sink;
            std::ostream out(&sink);
            decrypt(in, out, pass.empty() ? std::span<const std::string>(ids) : std::span<const std::string>{},
                    pass, pass.empty() ? Policy{} : pass_policy);
        } catch (const std::exception&) {
        }
    }
    try {
        std::istringstream in(input);
        RandomAccessReader reader(in, ids);
        (void)reader.read(0, std::min<std::uint64_t>(reader.size(), 128));
    } catch (const std::exception&) {
    }
    try {
        std::istringstream in(input);
        (void)inspect(in, Policy{});
    } catch (const std::exception&) {
    }
    return 0;
}
