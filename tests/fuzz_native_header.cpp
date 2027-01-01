// libFuzzer target: bloom-seal native v1 binary header/parser and canonical
// layout arithmetic. Inputs are capped at 1 MiB; the parser must never crash,
// over-read, allocate unbounded memory or accept non-canonical encodings.
#include "native/native.hpp"
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>
using namespace bloom::seal;
using namespace bloom::seal::native;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 1024 * 1024) return 0;
    const std::string input(reinterpret_cast<const char*>(data), size);
    // Full header parser (steps 1-12) with the default policy.
    try {
        std::istringstream in(input);
        (void)inspect_native(in, NativePolicy{});
    } catch (const std::exception&) {
    }
    // Tighter policies exercise limit/policy precedence.
    try {
        NativePolicy p;
        p.max_header_bytes = size + 25; // never larger than the input
        p.max_recipients = 1;
        p.max_ext_bytes = 8;
        p.reject_unknown_noncritical_extensions = true;
        std::istringstream in(input);
        (void)inspect_native(in, p);
    } catch (const std::exception&) {
    }
    // Layout arithmetic on arbitrary 64-bit ciphertext lengths.
    if (size >= 8) {
        std::uint64_t c = 0;
        for (int i = 0; i < 8; ++i) c = (c << 8) | data[i];
        try {
            (void)payload_layout_u64(c, resolve(NativePolicy{}));
        } catch (const std::exception&) {
        }
    }
    return 0;
}
