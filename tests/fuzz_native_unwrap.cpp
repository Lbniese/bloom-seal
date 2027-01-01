// libFuzzer target: bloom-seal native v1 recipient unwrap paths. A fixed
// deterministic test-only identity/template is built once via the internal
// BLOOM_SEAL_TESTING RNG seam (never part of production targets); fuzz bytes
// then drive arbitrary recipient ciphertext/wrapped-key bytes and textual
// identity/recipient strings. Every unwrap failure must be a per-record
// non-match; no crash, hang or unbounded work is allowed.
#include "native/native.hpp"
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>
using namespace bloom::seal;
using namespace bloom::seal::native;
using namespace bloom::seal::detail;

namespace {

std::vector<std::string> g_ids;
std::string g_template1, g_template2;
std::size_t g_records1 = 0, g_records2 = 0;
std::size_t g_header1 = 0, g_header2 = 0;

std::string build_template(NativeSuite suite, const std::string& id_text, std::size_t& record_area, std::size_t& header_size) {
    DecodedText d = decode_native_string(id_text);
    Secret seed(std::move(d.data));
    const SuiteDesc* s = suite_by_enum(suite);
    Bytes pk = public_key_from_seed(*s, seed);
    std::string recipient = encode_recipient(suite, pk);
    // Deterministic file key + two recipients' encapsulation randomness.
    Bytes rng = crypto::sha256(detail::bytes("native-fuzz-template-key"));
    for (int i = 0; i < 2; ++i) {
        const std::size_t rlen = suite == NativeSuite::xwing_chacha20poly1305 ? 64 : 160;
        Bytes block;
        while (block.size() < rlen) {
            Bytes h = crypto::sha256(detail::bytes("native-fuzz-template-rnd-" + std::to_string(i) + "-" + std::to_string(block.size())));
            block.insert(block.end(), h.begin(), h.end());
        }
        rng.insert(rng.end(), block.begin(), block.begin() + static_cast<std::ptrdiff_t>(rlen));
    }
    Bytes plain = {'n', 'a', 't', 'i', 'v', 'e'};
    set_test_rng(rng);
    std::istringstream in(std::string(plain.begin(), plain.end()));
    std::ostringstream out;
    std::vector<std::string> recips{recipient, recipient};
    try {
        encrypt_native(in, out, recips);
    } catch (...) {
        clear_test_rng();
        throw;
    }
    clear_test_rng();
    ParsedHeader h = parse_header_bytes(bytes(out.str()), resolve(NativePolicy{}));
    record_area = static_cast<std::size_t>(h.recipient_count) * h.suite->recipient_len;
    header_size = h.total_header;
    return out.str();
}

void ensure_templates() {
    if (!g_ids.empty()) return;
    for (NativeSuite suite : {NativeSuite::xwing_chacha20poly1305, NativeSuite::mlkem768_p256_chacha20poly1305}) {
        Bytes seed = crypto::sha256(detail::bytes(suite == NativeSuite::xwing_chacha20poly1305 ? "native-fuzz-id-xw" : "native-fuzz-id-p256"));
        g_ids.push_back(encode_identity(suite, seed));
    }
    g_template1 = build_template(NativeSuite::xwing_chacha20poly1305, g_ids[0], g_records1, g_header1);
    g_template2 = build_template(NativeSuite::mlkem768_p256_chacha20poly1305, g_ids[1], g_records2, g_header2);
}

void try_decrypt(const std::string& input, std::size_t fuzz_limit) {
    try {
        std::istringstream in(input);
        std::ostringstream out;
        decrypt_native(in, out, g_ids, NativePolicy{});
    } catch (const std::exception&) {
    }
    try {
        std::istringstream in(input);
        NativeRandomAccessReader reader(in, g_ids, NativePolicy{});
        (void)reader.read(0, 1);
    } catch (const std::exception&) {
    }
    (void)fuzz_limit;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 1024 * 1024) return 0;
    ensure_templates();
    const std::string input(reinterpret_cast<const char*>(data), size);
    // 1. Arbitrary bytes through the full decrypt and random-access paths.
    try_decrypt(input, size);
    // 2. Arbitrary textual identity/recipient strings (Bech32m decoders).
    try { (void)is_native_recipient(input); } catch (...) {}
    try { (void)is_native_identity(input); } catch (...) {}
    try { (void)derive_native_recipient(input); } catch (const std::exception&) {}
    try { (void)describe_native_recipient(input); } catch (const std::exception&) {}
    // 3. Structure-preserving mutations of a valid file: only bytes inside the
    // recipient records change (32-byte key tail, wrapped keys, whole enc),
    // so the header parser succeeds and the KEM/HPKE unwrap sees fuzz data.
    if (size != 0) {
        for (int which = 0; which < 2; ++which) {
            std::string tmpl = which == 0 ? g_template1 : g_template2;
            const std::size_t area = which == 0 ? g_records1 : g_records2;
            const std::size_t hdr = which == 0 ? g_header1 : g_header2;
            if (area == 0 || hdr < 32 + area) continue;
            for (std::size_t i = 0; i < size && i < 64; ++i) {
                const std::size_t off = 31 + ((static_cast<std::size_t>(data[i]) + i * 131) % area);
                tmpl[off] = static_cast<char>(tmpl[off] ^ static_cast<char>(data[i] | 1u));
            }
            try_decrypt(tmpl, size);
        }
    }
    return 0;
}
