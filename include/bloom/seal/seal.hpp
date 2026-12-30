#pragma once
#include <iosfwd>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <stdexcept>
#include <cstddef>
#include <cstdint>
#include <memory>

namespace bloom::seal {
inline constexpr std::string_view version = "0.1";
enum class RecipientKind { hybrid_pq, legacy_x25519 };

// Immutable named security policy profiles. Fields of Policy may only tighten
// the profile (see resolve_policy()); a profile never becomes weaker because of
// individual fields or CLI flags.
//   compatibility        Default. Hybrid PQ encryption is preferred; classical
//                        recipients (legacy X25519, SSH, classic P-256 tags,
//                        non-PQ plugins) require explicit opt-in and are
//                        deprecated; passphrase use is allowed; plugins require
//                        explicit opt-in. Unknown/grease stanzas are ignored on
//                        decryption: they stay covered by the header MAC and are
//                        never matched to identities (age forward compatibility).
//   hybrid_only          Only recognized hybrid post-quantum recipient stanzas
//                        are accepted for encryption and decryption. Classical
//                        recipients are refused even with opt-in flags,
//                        passphrases are refused, plugin recipients/identities
//                        are refused (declared plugin labels such as
//                        "postquantum" are not trusted), and any unknown,
//                        plugin, grease or scrypt stanza is rejected with
//                        PolicyError. Resource limits are tighter (see
//                        make_policy()).
//   legacy_decrypt_only  Decryption-only profile for migrating old data. All
//                        encryption (recipients, passphrases, rekey targets) is
//                        refused with PolicyError. Decryption follows the
//                        Policy fields (classical stanzas are allowed and
//                        reported as deprecated through inspect()).
enum class Profile { compatibility, hybrid_only, legacy_decrypt_only };

// Decryption treatment of recipient stanza types that are not recognized
// (grease, plugin-provided, future types). `ignore` keeps age forward
// compatibility: such stanzas are authenticated by the header MAC and skipped
// during identity matching. `reject` refuses the header with PolicyError before
// any key is unwrapped. The hybrid_only profile and Policy::require_pq always
// reject unknown stanzas.
enum class UnknownStanzaPolicy { ignore, reject };

struct Error : std::runtime_error { using std::runtime_error::runtime_error; };
struct AuthenticationError : Error { using Error::Error; };
// A requested recipient/identity profile was refused by policy (for example
// classical encryption without explicit opt-in, a mixed post-quantum and
// classical recipient set, --require-pq/Policy::require_pq violations, unknown
// stanzas under hybrid_only, an scrypt work factor above the policy limit, or
// any encryption under legacy_decrypt_only).
struct PolicyError : Error { using Error::Error; };
struct Policy {
    bool allow_legacy_encryption = false;
    bool require_pq = false;
    // Maximum accepted scrypt work factor (log2 N) and the cost of new
    // passphrase files. 18 is about 256 MiB at scrypt r=8; the hard maximum is
    // 20 (about 1 GiB). hybrid_only caps this at 16 (64 MiB) and
    // legacy_decrypt_only at 18.
    unsigned scrypt_max_log_n = 18;
    std::size_t max_header_bytes = 1024 * 1024;
    std::size_t max_recipients = 256;
    bool allow_plugins = false; // appended for source compatibility; explicit opt-in for age-plugin IPC
    // Appended after the original fields so existing aggregate initializers keep working.
    Profile profile = Profile::compatibility;
    UnknownStanzaPolicy unknown_stanzas = UnknownStanzaPolicy::ignore;
    // Aggregate budget for recipient/identity matching unwrap attempts (and
    // similar expensive per-candidate operations) in one decrypt/random-access
    // open. Prevents a header full of stanzas combined with many identities
    // from forcing unbounded cryptographic work. Profiles only tighten it:
    // default/compatibility 4096, hybrid_only 1024.
    std::size_t max_recipient_attempts = 4096;
};

// Effective policy after applying the immutable profile rules. A named profile
// can only tighten explicit Policy fields, never loosen them.
struct PolicyLimits {
    bool encryption_allowed = true;
    bool allow_legacy_encryption = false;
    bool require_pq = false;
    bool reject_unknown_stanzas = false;
    bool allow_plugins = false;
    unsigned scrypt_max_log_n = 18;
    std::size_t scrypt_max_memory_bytes = std::size_t{1024} << 18; // scrypt r=8: 128*r*2^logN
    std::size_t max_header_bytes = 1024 * 1024;
    std::size_t max_recipients = 256;
    std::size_t max_recipient_attempts = 4096;
};

// Canonical Policy for a named profile, including that profile's default limits.
Policy make_policy(Profile profile);
// Applies the immutable profile rules (and require_pq) to a Policy.
PolicyLimits resolve_policy(const Policy& policy);

// Classification of a recipient string without encrypting anything and without
// executing plugins. Plugin recipients are reported conservatively as
// post_quantum == false because their labels are only known at encryption time.
struct RecipientInfo {
    std::string recipient; // canonical recipient string
    std::string kind;      // hybrid-xwing, legacy-x25519, ssh-ed25519, ssh-rsa, tag-hybrid, tag-classic, plugin
    bool post_quantum = false;
    bool deprecated = false; // classical public-key recipient types deprecated for new encryption
};
RecipientInfo describe_recipient(std::string_view recipient);

struct KeyPair {
    std::string identity;
    std::string recipient;
    KeyPair() = default;
    KeyPair(const KeyPair&) = delete;
    KeyPair& operator=(const KeyPair&) = delete;
    KeyPair(KeyPair&&) noexcept = default;
    KeyPair& operator=(KeyPair&&) = delete;
    ~KeyPair();
};
struct HeaderInfo {
    std::vector<std::string> recipient_types;
    std::size_t header_bytes = 0;
    bool all_hybrid_pq = false; // syntactic, unverified; not a security attestation
    // Appended in 0.1: unknown types (grease, plugin, future) are ignored on
    // decryption unless the policy rejects them; deprecated types are the
    // classical stanza types (X25519, ssh-*, p256tag/p256tagv2).
    std::vector<std::string> unknown_recipient_types;
    std::vector<std::string> deprecated_recipient_types;
};
KeyPair generate_identity(RecipientKind kind = RecipientKind::hybrid_pq);
std::string derive_recipient(std::string_view identity);
void encrypt(std::istream& in, std::ostream& out,
             std::span<const std::string> recipients, const Policy& policy = {});
void encrypt_passphrase(std::istream& in, std::ostream& out,
                        std::string_view password, const Policy& policy = {});
// A stream may contain authenticated prefix plaintext before a later failure.
// Stage output until success when all-or-nothing publication is required.
void decrypt(std::istream& in, std::ostream& out,
             std::span<const std::string> identities,
             std::string_view password = {}, const Policy& policy = {});
HeaderInfo inspect(std::istream& in, const Policy& policy = {});
void armor(std::istream& in, std::ostream& out);
void dearmor(std::istream& in, std::ostream& out);

// Authenticated random access to an age v1 binary payload (STREAM chunks, C2SP
// age specification "Payload"). Constructing a reader authenticates the header
// (including its MAC) and the FINAL payload chunk, and uses the authenticated
// final chunk to determine the total plaintext size. Other chunks are
// authenticated only when read() / copy_range() touches them.
//
// Partial vs whole verification: status().whole_file_verified is true only
// after verify_all() has authenticated every chunk (or after reads have
// authenticated every chunk at least once). A partial read does NOT verify
// the unread chunks; it is never equivalent to decrypt()/verify(). The final
// chunk is authenticated at open, so trailing data appended to the file
// changes the final chunk layout and fails authentication; truncation changes
// the layout and fails as well.
//
// Requirements: `in` must be a seekable binary stream positioned at the start
// of a binary age file and must outlive the reader. Armored files must be
// dearmored first (for example with dearmor() into a seekable file). The
// underlying stream/file content must remain IMMUTABLE for the reader's
// lifetime: the reader seeks the stream itself, does not cache ciphertext, and
// cannot detect a modification that is later reverted or that touches only
// chunks never read again. If an authentication failure (or truncation /
// length mismatch) is observed, verification state is invalidated immediately:
// status() then reports authenticated_chunks == 0,
// final_chunk_authenticated == false and whole_file_verified == false, and all
// subsequent read()/copy_range()/verify_all() calls throw AuthenticationError.
// The reader is not thread-safe. Plaintext returned by read() is sensitive;
// wipe it when no longer needed.
struct RandomAccessInfo {
    std::uint64_t plaintext_size = 0;       // from the authenticated final chunk
    std::uint64_t chunk_size = 65536;       // STREAM plaintext chunk size
    std::uint64_t chunk_count = 0;          // includes the final chunk
    std::uint64_t authenticated_chunks = 0; // distinct chunks authenticated so far
    bool whole_file_verified = false;       // every chunk authenticated at least once
    bool final_chunk_authenticated = false; // true after a successful open
};
class RandomAccessReader {
public:
    static constexpr std::uint64_t chunk_size = 65536;
    RandomAccessReader(std::istream& in, std::span<const std::string> identities,
                       std::string_view password = {}, const Policy& policy = {});
    ~RandomAccessReader();
    RandomAccessReader(RandomAccessReader&&) noexcept;
    RandomAccessReader& operator=(RandomAccessReader&&) noexcept;
    RandomAccessReader(const RandomAccessReader&) = delete;
    RandomAccessReader& operator=(const RandomAccessReader&) = delete;
    // Authenticated plaintext size determined from the final chunk at open().
    std::uint64_t size() const;
    std::uint64_t chunk_count() const;
    // Authenticates and decrypts only the chunks overlapping [offset, offset+length).
    // Throws Error for ranges outside [0, size()] or invalid arithmetic.
    std::string read(std::uint64_t offset, std::uint64_t length);
    // Streams the authenticated range to `out` one chunk at a time (bounded memory).
    void copy_range(std::uint64_t offset, std::uint64_t length, std::ostream& out);
    // Authenticates every payload chunk in order; makes whole_file_verified true.
    void verify_all();
    RandomAccessInfo status() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
