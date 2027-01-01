#pragma once
#include "crypto/provider.hpp"
#include "stanza.hpp"
#include <array>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace bloom::seal::recipient {
using detail::Bytes;
using detail::Secret;
using detail::View;

// Immutable wire-format recipient-wrap descriptors. The descriptor is selected
// by the wire stanza type or Bech32 HRP; no user-controlled primitive mixing
// exists. The stanza types and HPKE/HKDF labels are protocol constants of the
// wire-compatible format and must never change. Canonical textual encodings
// use bloomseal-* HRPs; legacy age-era HRPs are accepted as silent input
// aliases and canonicalized on output.
struct WrapSuite {
    std::string_view stanza_type;
    std::string_view recipient_hrp;
    std::string_view identity_hrp;
    std::string_view hpke_info; // hybrid only
    std::string_view hkdf_info; // legacy only
    RecipientKind kind;
    std::size_t share_size;
    std::size_t body_size;
    std::size_t key_size;
    bool hybrid;
};

inline constexpr WrapSuite hybrid_xwing_wrap{
    .stanza_type = "mlkem768x25519",
    .recipient_hrp = "bloomseal-pq",
    .identity_hrp = "bloomseal-secret-key-pq-",
    .hpke_info = "age-encryption.org/mlkem768x25519",
    .hkdf_info = "",
    .kind = RecipientKind::hybrid_pq,
    .share_size = crypto::xwing_suite.ciphertext_size,
    .body_size = crypto::chacha20_poly1305.key_size,
    .key_size = crypto::xwing_suite.shared_size,
    .hybrid = true,
};

inline constexpr WrapSuite legacy_x25519_wrap{
    .stanza_type = "X25519",
    .recipient_hrp = "bloomseal-legacy",
    .identity_hrp = "bloomseal-secret-key-",
    .hpke_info = "",
    .hkdf_info = "age-encryption.org/v1/X25519",
    .kind = RecipientKind::legacy_x25519,
    .share_size = crypto::x25519_suite.key_size,
    .body_size = crypto::chacha20_poly1305.key_size,
    .key_size = crypto::x25519_suite.shared_size,
    .hybrid = false,
};

inline constexpr std::array<const WrapSuite*, 2> wrap_suites{&hybrid_xwing_wrap, &legacy_x25519_wrap};

// Immutable passphrase-wrap descriptor (age scrypt stanza).
struct ScryptSuite {
    std::string_view stanza_type;
    std::string_view label;
    std::size_t salt_size;
    unsigned default_log_n;
    unsigned hard_max_log_n;
    std::size_t body_size;
    std::size_t key_size;
};

inline constexpr ScryptSuite scrypt_suite{
    .stanza_type = "scrypt",
    .label = "age-encryption.org/v1/scrypt",
    .salt_size = 16,
    .default_log_n = 18,
    .hard_max_log_n = 20,
    .body_size = 32,
    .key_size = 32,
};

static_assert(hybrid_xwing_wrap.share_size == 1120 && hybrid_xwing_wrap.body_size == 32);
static_assert(legacy_x25519_wrap.share_size == 32 && legacy_x25519_wrap.body_size == 32);
static_assert(scrypt_suite.body_size == crypto::chacha20_poly1305.tag_size + 16);
static_assert(scrypt_suite.key_size == crypto::chacha20_poly1305.key_size);

inline constexpr const WrapSuite* wrap_suite_for_stanza(std::string_view type) noexcept {
    for (const WrapSuite* suite : wrap_suites) {
        if (suite->stanza_type == type) return suite;
    }
    return nullptr;
}
inline constexpr const WrapSuite* wrap_suite_for_recipient_hrp(std::string_view hrp) noexcept {
    for (const WrapSuite* suite : wrap_suites) {
        if (suite->recipient_hrp == hrp) return suite;
    }
    // Silent legacy input aliases (strings produced before the rename).
    if (hrp == "age1pq") return &hybrid_xwing_wrap;
    if (hrp == "age") return &legacy_x25519_wrap;
    return nullptr;
}
inline constexpr const WrapSuite* wrap_suite_for_identity_hrp(std::string_view hrp) noexcept {
    for (const WrapSuite* suite : wrap_suites) {
        if (suite->identity_hrp == hrp) return suite;
    }
    // Silent legacy input aliases (strings produced before the rename).
    if (hrp == "age-secret-key-pq-") return &hybrid_xwing_wrap;
    if (hrp == "age-secret-key-") return &legacy_x25519_wrap;
    return nullptr;
}
inline constexpr const WrapSuite* wrap_suite_for_kind(RecipientKind kind) noexcept {
    for (const WrapSuite* suite : wrap_suites) {
        if (suite->kind == kind) return suite;
    }
    return nullptr;
}

// Native wire-format identity (hybrid MLKEM768-X25519 or legacy X25519).
struct ParsedIdentity {
    const WrapSuite* suite;
    Secret secret;
    Bytes public_key;
};

// One recipient's wrapped stanzas plus its label set (sorted, unique). Native
// hybrid recipients carry {"postquantum"}; classical recipients and legacy
// tagged recipients carry {}; plugin recipients carry the labels the plugin
// declared MINUS the untrusted "postquantum" claim (plugins are opaque and can
// never establish post-quantum protection by label; see plugin::wrap()). All
// recipients of one file must agree.
struct WrappedStanzas {
    std::vector<Stanza> stanzas;
    std::vector<std::string> labels;
};

unsigned parse_scrypt_work_factor(std::string_view text);
ParsedIdentity parse_identity(std::string_view text);
WrappedStanzas wrap_file_key(std::string_view recipient_text, View file_key, const Policy& policy);
Stanza wrap_passphrase(std::string_view password, View file_key, const Policy& policy);
std::optional<Secret> unwrap_file_key(std::span<const Stanza> stanzas,
                                      std::span<const std::string> identities,
                                      std::string_view password, const Policy& policy);

// True for stanza types that are known to be post-quantum: native hybrid
// X-Wing and the hybrid tagged recipient types (v2 and legacy).
inline constexpr bool is_postquantum_stanza(std::string_view type) noexcept {
    return type == "mlkem768x25519" || type == "mlkem768p256tag" || type == "mlkem768p256tagv2";
}
// Recognized recipient stanza types. Anything else (grease, plugin-provided or
// future types) is "unknown": it is covered by the header MAC and ignored for
// identity matching unless the policy rejects unknown stanzas.
inline constexpr bool is_known_stanza(std::string_view type) noexcept {
    return wrap_suite_for_stanza(type) != nullptr || type == scrypt_suite.stanza_type ||
           type == "ssh-ed25519" || type == "ssh-rsa" ||
           type == "p256tag" || type == "p256tagv2" || type == "mlkem768p256tag" || type == "mlkem768p256tagv2";
}
// Classical public-key recipient stanza types that are deprecated for new
// encryption: native X25519, SSH (Ed25519, RSA) and classic P-256 tags.
// (scrypt is non-post-quantum passphrase wrapping, tracked separately from the
// public-key deprecation list.)
inline constexpr bool is_deprecated_stanza(std::string_view type) noexcept {
    return type == "X25519" || type == "ssh-ed25519" || type == "ssh-rsa" ||
           type == "p256tag" || type == "p256tagv2";
}
} // namespace bloom::seal::recipient
