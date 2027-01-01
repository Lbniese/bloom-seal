#pragma once
#include "secret.hpp"
#include <string>
#include <vector>

namespace bloom::seal::recipient {
// One age header recipient stanza (or plugin IPC stanza). Bodies are public
// ciphertext/metadata, never raw key material.
struct Stanza {
    std::string type;
    std::vector<std::string> args; // arguments after the stanza type
    detail::Bytes body;
};
} // namespace bloom::seal::recipient
