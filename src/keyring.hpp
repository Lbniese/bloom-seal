#pragma once
// Local keyring data model and plain-bundle codec (internal module, exposed to
// the CLI and unit tests).
//
// Encrypted keyring files, backups and exports are ordinary wire-compatible
// passphrase-encrypted files produced by encrypt_passphrase(): one `scrypt`
// stanza, ChaCha20-Poly1305 payload. No keyring-specific cipher, KDF or
// container format is defined here. The plaintext inside that standard
// envelope is a commented UTF-8 identity bundle:
//
//   # bloom-seal keyring bundle v1
//   # name: work
//   BLOOMSEAL-SECRET-KEY-PQ-1...
//   # name: ssh-laptop
//   -----BEGIN OPENSSH PRIVATE KEY-----
//   ...
//   -----END OPENSSH PRIVATE KEY-----
//   # name: alice
//   bloomseal-pq1...
//
// Comments other than `# name:` are ignored. Identity lines use the canonical
// bloomseal-* text encodings; legacy identity/recipient lines are accepted on
// import and canonicalized. SSH private keys are unencrypted PEM blocks (one
// identity per block). Recipient entries are public contact keys (no secret
// material). Encrypted keyring files, backups and exports are wire-compatible
// passphrase-encrypted files (one scrypt stanza, ChaCha20-Poly1305 payload).
#include "internal.hpp"
#include <string>
#include <string_view>
#include <vector>

namespace bloom::seal::keyring {

enum class EntryKind { native_hybrid, native_legacy, ssh, plugin, recipient };
enum class Protection { hybrid_pq, classical, plugin };

std::string_view kind_name(EntryKind kind) noexcept;
std::string_view protection_name(Protection protection) noexcept;

// One keyring entry. Move-only; secret material is cleansed on destruction.
struct Entry {
    std::string name;         // unique within a bundle; validated label (not secret)
    bool explicit_name = false; // true when the name came from `# name:` or --name (not auto-generated)
    bool has_private = false; // identity entry (true) or public recipient entry (false)
    EntryKind kind = EntryKind::recipient;
    std::string recipient;    // canonical public recipient; empty only for plugin identities
    std::string fingerprint;  // stable public fingerprint (see fingerprint())
    std::string material;     // secret identity text (identity entries only)
    Protection protection = Protection::classical;

    Entry() = default;
    Entry(const Entry&) = delete;
    Entry& operator=(const Entry&) = delete;
    Entry(Entry&& other) noexcept { *this = std::move(other); }
    Entry& operator=(Entry&& other) noexcept {
        if (this != &other) {
            wipe();
            name = std::move(other.name);
            explicit_name = other.explicit_name;
            has_private = other.has_private;
            kind = other.kind;
            recipient = std::move(other.recipient);
            fingerprint = std::move(other.fingerprint);
            material = std::move(other.material);
            protection = other.protection;
            other.wipe();
        }
        return *this;
    }
    ~Entry() { wipe(); }

private:
    void wipe() noexcept {
        if (!material.empty()) OPENSSL_cleanse(material.data(), material.size());
        material.clear();
        name.clear();
        explicit_name = false;
        has_private = false;
        kind = EntryKind::recipient;
        recipient.clear();
        fingerprint.clear();
        protection = Protection::classical;
    }
};

struct Bundle {
    std::vector<Entry> entries;
    Bundle() = default;
    Bundle(const Bundle&) = delete;
    Bundle& operator=(const Bundle&) = delete;
    Bundle(Bundle&&) noexcept = default;
    Bundle& operator=(Bundle&&) noexcept = default;
};

// Resource limits for a bundle: 256 entries, 64 KiB identity material per
// entry, 16 MiB total plaintext.
inline constexpr std::size_t max_bundle_entries = 256;
inline constexpr std::size_t max_material_bytes = 64 * 1024;
inline constexpr std::size_t max_bundle_bytes = 16 * 1024 * 1024;

// Entry labels: 1..64 characters of [A-Za-z0-9._-], starting alphanumeric.
bool valid_name(std::string_view name) noexcept;

// Stable public fingerprint: hex of the first 16 bytes of
// SHA-256("bloom-seal-fingerprint-v1" || 0x00 || canonical), where canonical is
// the canonical recipient string, or the canonical AGE-PLUGIN identity for
// plugin identities (which have no derivable recipient). It is a local
// identifier for comparing entries and backups, not a wire format or a secret.
std::string fingerprint(std::string_view canonical);

// Deep-copies an entry (including secret material) into a new move-only Entry.
Entry clone_entry(const Entry& other);

// Validates and normalizes an identity string (native age hybrid/legacy line,
// AGE-PLUGIN identity, or unencrypted SSH private key PEM block).
Entry make_identity_entry(std::string_view identity, std::string name = {});
// Validates and normalizes a recipient string (native, SSH, tagged or plugin).
Entry make_recipient_entry(std::string_view recipient, std::string name = {});

// Parses/serializes the commented plain bundle documented above. Missing
// `# name:` labels become empty (auto-assigned later by assign_missing_names).
Bundle parse_bundle(std::string_view text);
std::string serialize_bundle(const Bundle& bundle);
// Unique non-empty names, valid labels, at most one entry per fingerprint.
void validate_bundle(const Bundle& bundle);
// Gives every unnamed entry a unique generated name (<kind>-N).
void assign_missing_names(Bundle& bundle);

// Encrypts/serializes the bundle as a standard age passphrase-encrypted file
// (binary age v1, scrypt work factor 18, ChaCha20-Poly1305). decrypt_bundle
// rejects wrong passphrases with AuthenticationError, malformed envelope bytes
// with Error, and plaintext that is not a valid bundle with Error; output is
// bounded to max_bundle_bytes.
std::string encrypt_bundle(const Bundle& bundle, std::string_view passphrase);
Bundle decrypt_bundle(std::string_view ciphertext, std::string_view passphrase);

} // namespace bloom::seal::keyring
