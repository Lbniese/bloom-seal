#pragma once
#include "crypto/provider.hpp"
#include "stanza.hpp"
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace bloom::seal::tag {
using detail::Bytes;
using detail::Secret;
using detail::View;

// Tagged recipient (C2SP tagged recipient types, including the
// p256tagv2/mlkem768p256tagv2 update produced by age v1.4.0). The canonical
// recipient encoding is 33-byte compressed P-256 for bloomseal-tag1... and
// 1249-byte ML-KEM-768 encapsulation key || uncompressed P-256 for
// bloomseal-tagpq1.... Legacy age1tag1... / age1tagpq1... strings are accepted
// as silent input aliases and canonicalized on output; wire bytes are unchanged.
struct Recipient {
    bool hybrid = false;
    Bytes encoding;          // Bech32 payload (recipient hash input)
    Bytes p256_uncompressed; // 65-byte uncompressed P-256 point
    Bytes mlkem_pk;          // 1184-byte ML-KEM-768 encapsulation key (hybrid)
};

// Software key material for a tagged recipient. The age specification does not
// define an identity encoding for tagged recipients (hardware plugins provide
// it); this internal representation is used for verification and unwrapping.
struct Identity {
    Identity() : p256_scalar(0), mlkem_seed(0) {}
    bool hybrid = false;
    Secret p256_scalar; // 32-byte big-endian scalar
    Secret mlkem_seed;  // 64-byte ML-KEM seed (hybrid only)
};

Recipient parse_recipient(std::string_view text);
Recipient recipient_from_identity(const Identity& id);

// Produces the current (v2) stanza type; legacy p256tag / mlkem768p256tag
// stanzas are accepted on decryption but never produced.
recipient::Stanza wrap(const Recipient& recipient, View file_key);

// Returns the unwrapped file key, or nullopt if no stanza matches this
// identity. Structurally invalid stanzas of a recognized type throw.
std::optional<Secret> unwrap(const Identity& identity, std::span<const recipient::Stanza> stanzas);

Bytes tag_v2(const Recipient& recipient, View enc);
Bytes tag_legacy(const Recipient& recipient, View enc);

// True if `type` is one of the four tagged stanza types. validate_stanza_shape
// enforces the specification's argument/body length rules and throws otherwise.
bool is_tag_stanza(std::string_view type) noexcept;
void validate_stanza_shape(const recipient::Stanza& stanza);
} // namespace bloom::seal::tag
