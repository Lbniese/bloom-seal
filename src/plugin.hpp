#pragma once
#include "crypto/provider.hpp"
#include "stanza.hpp"
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace bloom::seal::plugin {
using detail::Bytes;
using detail::Secret;
using detail::View;

// Plugin name mapping per the C2SP age-plugin protocol: recipients are Bech32
// "age1<name>1...", identities "AGE-PLUGIN-<NAME>-1...", and the executable is
// "age-plugin-<lowercase name>" searched on absolute PATH entries only.
struct Parsed {
    std::string name; // lowercase
    Bytes data;
};
Parsed parse_recipient(std::string_view text);
Parsed parse_identity(std::string_view text);
std::string encode_recipient(std::string_view name, View data);
std::string encode_identity(std::string_view name, View data);
bool valid_name(std::string_view name) noexcept;

struct Wrapped {
    std::vector<recipient::Stanza> stanzas;
    std::vector<std::string> labels; // sorted, unique
};

// Runs the recipient-v1 state machine with add-recipient (identity=false) or
// add-identity (identity=true, identity-as-recipient).
Wrapped wrap(std::string_view name, std::string_view encoding, bool identity, View file_key);

// Runs the identity-v1 state machine over all header stanzas. Returns the
// unwrapped file key, or nullopt when the plugin reports no match.
std::optional<Secret> unwrap(std::string_view name, std::string_view encoding, std::span<const recipient::Stanza> stanzas);
} // namespace bloom::seal::plugin
