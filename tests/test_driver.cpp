// Test-only library driver: decrypts a CCTV vector through the public stream API
// and writes every byte the library emits (including an authenticated prefix
// before a payload error). Exit codes: 0 success, 2 decryption/armor failure,
// 3 usage error. Failure stage and message are printed as "<stage>: <what>".
#include <bloom/seal/seal.hpp>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
using namespace bloom::seal;

namespace {
int fail(const char* stage, const std::exception& e) {
    std::cout.flush();
    std::cerr << stage << ": " << e.what() << "\n";
    return 2;
}
bool load_line(const char* path, std::string& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::getline(f, out);
    if (!out.empty() && out.back() == '\r') out.pop_back();
    return true;
}
}
int main(int argc, char** argv) {
    bool armored = false;
    std::vector<std::string> identities;
    std::string password;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--armored") { armored = true; continue; }
        if (i + 1 >= argc) return 3;
        if (arg == "--identity") {
            std::ifstream f(argv[++i], std::ios::binary);
            if (!f) return 3;
            std::string line;
            while (std::getline(f, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.empty() || line[0] == '#') continue;
                identities.push_back(line);
            }
            if (!f.eof() && f.fail()) return 3;
        } else if (arg == "--passphrase-file") {
            if (!load_line(argv[++i], password)) return 3;
        } else {
            return 3;
        }
    }
    if (armored) {
        std::stringstream binary;
        try { dearmor(std::cin, binary); }
        catch (const std::exception& e) { return fail("armor", e); }
        try { decrypt(binary, std::cout, identities, password); }
        catch (const std::exception& e) { return fail("decrypt", e); }
    } else {
        try { decrypt(std::cin, std::cout, identities, password); }
        catch (const std::exception& e) { return fail("decrypt", e); }
    }
    std::cout.flush();
    return std::cout.good() ? 0 : 4;
}
