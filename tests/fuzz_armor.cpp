// libFuzzer target: strict ASCII-armor parser (dearmor) with bounded output.
#include "internal.hpp"
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <streambuf>
using namespace bloom::seal;
namespace {
class NullBuf : public std::streambuf {
protected:
    std::streamsize xsputn(const char*, std::streamsize n) override { return n; }
    int_type overflow(int_type c) override { return traits_type::not_eof(c); }
};
} // namespace
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 1024 * 1024) return 0;
    try {
        std::istringstream in(std::string(reinterpret_cast<const char*>(data), size));
        NullBuf sink;
        std::ostream out(&sink);
        dearmor(in, out);
    } catch (const std::exception&) {
    }
    return 0;
}
