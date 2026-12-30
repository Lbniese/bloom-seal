#pragma once
#include "secret.hpp"
#include <string>
#include <string_view>

namespace bloom::seal::detail {
std::string b64(View b, bool pad = false);
// Secure Base64 decode into a preallocated move-only Secret; intermediate
// encoded/decoded buffers are cleansed on all paths. Used for private key
// material (for example OpenSSH private key wire blobs).
Bytes unb64(std::string_view s, bool pad = false);
Secret unb64_secret(std::string_view s, bool pad = false);
std::string bech32(std::string_view hrp, View b, bool upper = false);
struct Decoded {
    std::string hrp;
    Secret data; // move-only and cleansed; decoded keys are never left in copies
};
Decoded unbech32(std::string_view s);
}
