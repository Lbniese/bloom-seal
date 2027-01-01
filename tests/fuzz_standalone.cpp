// Standalone driver for environments without the libFuzzer runtime: feeds each
// file argument (or stdin when no arguments are given) to
// LLVMFuzzerTestOneInput. Build together with a tests/fuzz_*.cpp target and
// -fsanitize=address,undefined.
//
// With `--batch` it reads a stream of 4-byte little-endian length prefixes
// followed by that many input bytes from stdin and feeds each input to
// LLVMFuzzerTestOneInput in one process. Used by the bounded mutation campaign
// (each input is capped at 1 MiB).
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size);

int main(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "--batch") == 0) {
        unsigned char hdr[4];
        while (std::fread(hdr, 1, 4, stdin) == 4) {
            const std::uint32_t n = static_cast<std::uint32_t>(hdr[0]) |
                                    (static_cast<std::uint32_t>(hdr[1]) << 8) |
                                    (static_cast<std::uint32_t>(hdr[2]) << 16) |
                                    (static_cast<std::uint32_t>(hdr[3]) << 24);
            if (n > (1u << 20)) return 2;
            std::vector<std::uint8_t> input(n);
            if (n != 0 && std::fread(input.data(), 1, n, stdin) != n) return 3;
            (void)LLVMFuzzerTestOneInput(input.data(), input.size());
        }
        return 0;
    }
    if (argc <= 1) {
        std::vector<char> input((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
        return LLVMFuzzerTestOneInput(reinterpret_cast<const std::uint8_t*>(input.data()), input.size());
    }
    for (int i = 1; i < argc; ++i) {
        std::ifstream in(argv[i], std::ios::binary);
        std::vector<char> input((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        (void)LLVMFuzzerTestOneInput(reinterpret_cast<const std::uint8_t*>(input.data()), input.size());
    }
    return 0;
}
