// libFuzzer target: bloom-seal native v1 payload stream and random-access
// parser. A fixed deterministic 3-chunk test file is built once via the
// internal BLOOM_SEAL_TESTING RNG seam; fuzz bytes drive payload mutations,
// appends/truncations and arbitrary read ranges. Inputs are capped at 1 MiB.
#include "native/native.hpp"
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>
#include <vector>
using namespace bloom::seal;
using namespace bloom::seal::native;
using namespace bloom::seal::detail;

namespace {

std::vector<std::string> g_ids;
std::string g_base;
std::size_t g_header = 0;

void ensure_base() {
    if (!g_ids.empty()) return;
    Bytes seed = crypto::sha256(detail::bytes("native-fuzz-stream-id"));
    g_ids.push_back(encode_identity(NativeSuite::xwing_chacha20poly1305, seed));
    const std::string recipient =
        encode_recipient(NativeSuite::xwing_chacha20poly1305,
                         public_key_from_seed(*suite_by_enum(NativeSuite::xwing_chacha20poly1305), seed));
    Bytes rng = crypto::sha256(detail::bytes("native-fuzz-stream-key"));
    Bytes block = crypto::sha256(detail::bytes("native-fuzz-stream-rnd"));
    rng.insert(rng.end(), block.begin(), block.end());
    rng.insert(rng.end(), block.begin(), block.end());
    Bytes plain(131073);
    for (std::size_t i = 0; i < plain.size(); ++i) plain[i] = static_cast<Byte>((i * 31 + 7) & 0xff);
    set_test_rng(rng);
    std::istringstream in(std::string(plain.begin(), plain.end()));
    std::ostringstream out;
    try {
        std::vector<std::string> recips{recipient};
        encrypt_native(in, out, recips);
    } catch (...) {
        clear_test_rng();
        throw;
    }
    clear_test_rng();
    g_base = out.str();
    g_header = parse_header_bytes(bytes(g_base), resolve(NativePolicy{})).total_header;
}

void exercise(const std::string& file, const std::uint8_t* data, std::size_t size) {
    // Transactional decrypt (seekable stream).
    try {
        std::istringstream in(file);
        std::ostringstream out;
        decrypt_native(in, out, g_ids, NativePolicy{});
    } catch (const std::exception&) {
    }
    // Random-access reader: open + arbitrary ranges derived from fuzz bytes.
    try {
        std::istringstream in(file);
        NativeRandomAccessReader reader(in, g_ids, NativePolicy{});
        const std::uint64_t sz = reader.size();
        for (std::size_t i = 0; i + 16 <= size && i < 64; i += 16) {
            std::uint64_t off = 0, len = 0;
            for (int j = 0; j < 8; ++j) {
                off = (off << 8) | data[i + j];
                len = (len << 8) | data[i + 8 + j];
            }
            // Mix in-range and out-of-range values; reader must classify via NativeError.
            off %= (sz + 64);
            len %= (sz + 64);
            try {
                (void)reader.read(off, len);
            } catch (const std::exception&) {
            }
            try {
                std::ostringstream sink;
                reader.copy_range(off, len, sink);
            } catch (const std::exception&) {
            }
        }
        try {
            reader.verify_all();
        } catch (const std::exception&) {
        }
    } catch (const std::exception&) {
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 1024 * 1024) return 0;
    ensure_base();
    const std::string input(reinterpret_cast<const char*>(data), size);
    // 1. Arbitrary bytes through decrypt + random access.
    exercise(input, data, size);
    // 2. Payload mutations of the valid 3-chunk file: the header stays intact
    // so the payload layout/chunk parser and AEAD stream see fuzz data.
    if (size >= 4 && g_header < g_base.size()) {
        std::string mutated = g_base;
        const std::size_t payload_len = mutated.size() - g_header;
        const std::size_t limit = size < 96 ? size : 96;
        for (std::size_t i = 0; i + 3 < limit; i += 4) {
            const std::uint32_t v = static_cast<std::uint32_t>(data[i]) | (static_cast<std::uint32_t>(data[i + 1]) << 8) |
                                    (static_cast<std::uint32_t>(data[i + 2]) << 16) | (static_cast<std::uint32_t>(data[i + 3]) << 24);
            const std::size_t off = g_header + (v % payload_len);
            mutated[off] = static_cast<char>(mutated[off] ^ static_cast<char>(data[i + 3] | 1u));
        }
        // Optional truncation / append driven by the first bytes.
        const std::size_t cut = static_cast<std::size_t>(data[0]) * 257u % (payload_len + 1);
        if ((data[1] & 3u) == 1u) mutated.resize(mutated.size() - cut);
        else if ((data[1] & 3u) == 2u) mutated.append(cut, static_cast<char>(data[2]));
        exercise(mutated, data, size);
    }
    return 0;
}
