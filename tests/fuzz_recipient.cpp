// libFuzzer target: recipient/identity/SSH/tagged/plugin string parsers.
#include "internal.hpp"
#include "plugin.hpp"
#include "recipient.hpp"
#include "ssh.hpp"
#include "tag.hpp"
#include <cstddef>
#include <cstdint>
#include <string>
using namespace bloom::seal;
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 256 * 1024) return 0;
    const std::string s(reinterpret_cast<const char*>(data), size);
    try { (void)describe_recipient(s); } catch (const std::exception&) {}
    try { (void)recipient::parse_identity(s); } catch (const std::exception&) {}
    try { (void)plugin::parse_recipient(s); } catch (const std::exception&) {}
    try { (void)plugin::parse_identity(s); } catch (const std::exception&) {}
    try { (void)ssh::parse_public_line(s); } catch (const std::exception&) {}
    try { (void)ssh::parse_private_key(s); } catch (const std::exception&) {}
    try { (void)tag::parse_recipient(s); } catch (const std::exception&) {}
    return 0;
}
