#pragma once
#include "crypto/provider.hpp"
#include "stanza.hpp"
#include <optional>
#include <string>
#include <string_view>

namespace bloom::seal::ssh {
using detail::Bytes;
using detail::Secret;
using detail::View;

// SSH public key in OpenSSH wire encoding. `blob` is the wire-format public key
// (also the HKDF salt for ssh-ed25519); `fingerprint` is the age stanza tag,
// base64(SHA-256(blob)[:4]).
struct PublicKey {
    std::string type; // "ssh-ed25519" or "ssh-rsa"
    Bytes blob;
    std::string fingerprint;
    Bytes x25519_pub;        // ssh-ed25519: Montgomery u-coordinate
    crypto::RsaKey rsa;      // ssh-rsa: public components (n, e)
    bool is_rsa() const noexcept { return type == "ssh-rsa"; }
};

// Parsed SSH private key. Move-only: holds secret key material in Secret/RSA
// BIGNUM-backed buffers.
struct Identity {
    Identity() : x_secret(0) {}
    PublicKey pub;
    Secret x_secret;    // ssh-ed25519: SHA-512(seed)[:32]
    crypto::RsaKey rsa; // ssh-rsa: private components
};

// Parses one authorized_keys line ("ssh-ed25519 AAAA... [comment]" or
// "ssh-rsa AAAA... [comment]"). Rejects unsupported key types and RSA keys
// smaller than 2048 bits.
PublicKey parse_public_line(std::string_view line);

// Returns the authorized_keys form without a trailing comment.
std::string format_public(const PublicKey& key);

// Parses an unencrypted SSH private key in OpenSSH format, PKCS#8
// ("BEGIN PRIVATE KEY", Ed25519) or PKCS#1 ("BEGIN RSA PRIVATE KEY").
// Encrypted private keys are rejected with an explicit error; passphrase
// decryption of encrypted OpenSSH keys (bcrypt_pbkdf) is not implemented.
Identity parse_private_key(std::string_view pem);

// Returns true for a structurally valid SSH public key line whose type or RSA
// key size is unsupported by age SSH recipients (used to skip such lines with
// a warning in recipient files, matching the reference CLI).
bool is_unsupported_public_line(std::string_view line, std::string* type_out = nullptr);

recipient::Stanza wrap_ed25519(const PublicKey& key, View file_key);
recipient::Stanza wrap_rsa(const PublicKey& key, View file_key);
std::optional<Secret> unwrap_ed25519(const Identity& id, const recipient::Stanza& stanza);
std::optional<Secret> unwrap_rsa(const Identity& id, const recipient::Stanza& stanza);

// Structural validation performed while parsing a header for stanzas that
// claim to be ssh-ed25519 or ssh-rsa.
void validate_stanza_shape(const recipient::Stanza& stanza);
} // namespace bloom::seal::ssh
