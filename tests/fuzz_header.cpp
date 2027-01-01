// libFuzzer target: age v1 binary header/recipient stanza parser (inspect).
#include <bloom/seal/seal.hpp>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <sstream>
#include <string>
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 1024 * 1024) return 0;
    try {
        std::istringstream in(std::string(reinterpret_cast<const char*>(data), size));
        (void)bloom::seal::inspect(in);
    } catch (const std::exception&) {
    }
    return 0;
}
