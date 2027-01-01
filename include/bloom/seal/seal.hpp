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

// Opt-in bounded parallel chunk processing (appended; the overloads above are
// unchanged and always single-threaded). worker_threads == 1 selects the
// sequential path; 2..max_parallel_worker_threads uses a bounded pool of that
// many worker threads with double-buffered batches of at most 2*worker_threads
// 64 KiB chunks (fixed memory, no unbounded queue); invalid counts throw Error.
// Ciphertext is byte-identical to the single-threaded path for the same input
// and random bytes: chunk order, chunk counters/nonces, authentication,
// partial-stream boundary, transactional publication and error propagation are
// preserved (a later worker/reader/writer failure is reported after the same
// authenticated prefix; outputs written before an error match the sequential
// path chunk-for-chunk in stream order). Payload chunks only are parallelized;
// key wrap/unwrap, scrypt and header work stay on the calling thread. Native
// v1 decryption uses the parallel path for seekable inputs (files); the
// sequential non-seekable reader is used for pipes/stdin. Random-access
// readers and the C ABI buffer functions remain single-threaded.
struct ParallelOptions {
    unsigned worker_threads = 1;
};
inline constexpr unsigned max_parallel_worker_threads = 64;
void encrypt(std::istream& in, std::ostream& out, std::span<const std::string> recipients,
             const Policy& policy, ParallelOptions options);
void encrypt_passphrase(std::istream& in, std::ostream& out, std::string_view password,
                        const Policy& policy, ParallelOptions options);
void decrypt(std::istream& in, std::ostream& out, std::span<const std::string> identities,
             std::string_view password, const Policy& policy, ParallelOptions options);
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

// ---------------------------------------------------------------------------
// bloom-seal native format v1 (format identifier `bloom-seal/format/v1`).
//
// EXPERIMENTAL / UNREVIEWED FOR PRODUCTION. This is an independent opt-in
// format; it is never produced or accepted implicitly by the age entry points
// above. The design is specified in native-format-spec.md (outside this
// repository) and has had an AI-assisted independent-context review, not a
// qualified human cryptographic audit. Do not use for production data.
//
// The native API is transactional on decryption: decrypt_native() releases no
// plaintext to `out` unless the header tag, every payload chunk, finality and
// EOF checks all pass. NativeRandomAccessReader reports partial reads as
// partial (status().whole_file_verified). Deterministic randomness exists only
// in test-only builds and is never reachable through this API.
// ---------------------------------------------------------------------------
enum class NativeSuite : std::uint16_t {
    xwing_chacha20poly1305 = 0x0001,          // X-Wing (MLKEM768-X25519); required default
    mlkem768_p256_chacha20poly1305 = 0x0002,  // MLKEM768-P256; optional registered suite
};

// Native v1 error taxonomy (spec §9.3). `resource_limit` is an alias of
// `limit_exceeded`; every policy size/count/attempt cap is `limit_exceeded`.
enum class NativeErrorClass {
    invalid_magic,
    unsupported_suite,
    policy_rejected,
    malformed_header,
    limit_exceeded,
    unsupported_critical_extension,
    authentication_failed,
    invalid_payload_layout,
    trailing_data,
    invalid_range,
};
std::string_view native_error_class_name(NativeErrorClass error_class) noexcept;

// All native failures are reported as NativeError carrying the normative
// error class. Callers that need the existing age hierarchy can classify via
// native_error_class_name().
struct NativeError : Error {
    NativeErrorClass error_class;
    NativeError(NativeErrorClass cls, const std::string& message);
};

// Native v1 policy (§11.2). make_native_policy() returns the immutable profile
// defaults: compatibility (both hybrid suites, max_header_bytes 1 MiB,
// max_recipients 256, max_ext_bytes 4096, max_unwrap_attempts 4096),
// hybrid_only (same hybrid suites only, max_header_bytes 256 KiB,
// max_recipients 64, max_unwrap_attempts 1024, matching the age profile) and
// legacy_decrypt_only (all native encryption refused with policy_rejected;
// decryption allowed). Effective limits are always clamped to the protocol
// hard bounds.
struct NativePolicy {
    std::vector<NativeSuite> allowed_suites{NativeSuite::xwing_chacha20poly1305,
                                            NativeSuite::mlkem768_p256_chacha20poly1305};
    std::size_t max_header_bytes = 1024 * 1024;
    std::size_t max_recipients = 256;
    std::size_t max_ext_bytes = 4096; // reader acceptance limit only; writers emit ext_len = 0
    std::uint64_t max_chunks = std::uint64_t{1} << 32; // writer and reader cap (<= 2^88-1)
    std::size_t max_unwrap_attempts = 4096;            // aggregate KEM decapsulation cap
    bool reject_unknown_noncritical_extensions = false;
    bool allow_encryption = true;
};
NativePolicy make_native_policy(Profile profile = Profile::compatibility);

// Raw native key material. Textual forms (spec §14.5) are Bech32m with
// distinct bloom-seal HRPs: lowercase recipients `bloomseal-xw1…` /
// `bloomseal-p2561…` and uppercase identities `BLOOMSEAL-SK-XW1…` /
// `BLOOMSEAL-SK-P2561…`. They are never interchangeable with age strings.
struct NativeKeyInfo {
    NativeSuite suite = NativeSuite::xwing_chacha20poly1305;
    std::size_t public_key_bytes = 0;
    std::string fingerprint; // 32 lowercase hex chars (128-bit SHA-256 prefix), informational
};
struct NativeKeyPair {
    NativeSuite suite = NativeSuite::xwing_chacha20poly1305;
    std::string identity;    // secret string; wiped on destruction
    std::string recipient;
    std::string fingerprint;
    NativeKeyPair() = default;
    NativeKeyPair(const NativeKeyPair&) = delete;
    NativeKeyPair& operator=(const NativeKeyPair&) = delete;
    NativeKeyPair(NativeKeyPair&& other) noexcept;
    NativeKeyPair& operator=(NativeKeyPair&& other) noexcept;
    ~NativeKeyPair();
};
bool is_native_recipient(std::string_view text) noexcept;
bool is_native_identity(std::string_view text) noexcept;
NativeKeyPair generate_native_identity(NativeSuite suite = NativeSuite::xwing_chacha20poly1305);
std::string derive_native_recipient(std::string_view identity);
NativeKeyInfo describe_native_recipient(std::string_view recipient);

// Native header metadata from the unauthenticated header (steps 1-12 only;
// never a security attestation).
struct NativeHeaderInfo {
    NativeSuite suite = NativeSuite::xwing_chacha20poly1305;
    std::uint16_t suite_id = 0;
    std::string suite_name;
    std::uint16_t recipient_count = 0;
    std::uint16_t ext_len = 0;
    std::size_t header_len = 0;
    std::size_t header_bytes = 0; // 25 + header_len
    bool has_noncritical_extensions = false;
};
NativeHeaderInfo inspect_native(std::istream& in, const NativePolicy& policy = {});

// Encrypt with native format v1. The recipient strings must all belong to one
// suite (their HRP selects it: bloomseal-xw -> 0x0001, bloomseal-p256 ->
// 0x0002); mixing suites or passing age recipients throws before any
// cryptography. v1 writers emit no extension block. Throws NativeError for
// policy/limit refusals and Error for invalid recipients or I/O failures.
void encrypt_native(std::istream& in, std::ostream& out, std::span<const std::string> recipients,
                    const NativePolicy& policy = {});
// Transactional decryption: no plaintext is written to `out` unless the whole
// file authenticates. Non-native identity strings in the list are ignored;
// malformed native-looking identities throw Error.
void decrypt_native(std::istream& in, std::ostream& out, std::span<const std::string> identities,
                    const NativePolicy& policy = {});
// Opt-in bounded parallel payload processing (see ParallelOptions above).
// encrypt_native seals chunks concurrently but still emits the header and
// chunks strictly in order; decrypt_native keeps transactional staging and
// publishes nothing unless every chunk authenticates. Parallel native
// decryption applies to seekable inputs; non-seekable inputs use the
// sequential reader.
void encrypt_native(std::istream& in, std::ostream& out, std::span<const std::string> recipients,
                    const NativePolicy& policy, ParallelOptions options);
void decrypt_native(std::istream& in, std::ostream& out, std::span<const std::string> identities,
                    const NativePolicy& policy, ParallelOptions options);

// Authenticated random access to a native v1 payload. Semantics mirror the age
// RandomAccessReader: `in` must be seekable and positioned at the start of a
// native v1 file, must outlive the reader and remain immutable. Opening
// authenticates the header, layout, chunk-count cap and the final chunk; other
// chunks are authenticated only when read()/copy_range() touches them, and
// verify_all() authenticates every chunk. Partial reads are never whole-file
// verification.
class NativeRandomAccessReader {
public:
    static constexpr std::uint64_t chunk_size = 65536;
    NativeRandomAccessReader(std::istream& in, std::span<const std::string> identities, const NativePolicy& policy = {});
    ~NativeRandomAccessReader();
    NativeRandomAccessReader(NativeRandomAccessReader&&) noexcept;
    NativeRandomAccessReader& operator=(NativeRandomAccessReader&&) noexcept;
    NativeRandomAccessReader(const NativeRandomAccessReader&) = delete;
    NativeRandomAccessReader& operator=(const NativeRandomAccessReader&) = delete;
    std::uint64_t size() const;
    std::uint64_t chunk_count() const;
    std::string read(std::uint64_t offset, std::uint64_t length);
    void copy_range(std::uint64_t offset, std::uint64_t length, std::ostream& out);
    void verify_all();
    RandomAccessInfo status() const;
    NativeHeaderInfo header_info() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// ---------------------------------------------------------------------------
// Detached signatures (`bloom-seal/signature/v1`).
//
// Signatures are optional and fully
// separate from encryption: a detached signature is a canonical binary sidecar
// over the exact bytes of an arbitrary payload file. Encryption authentication
// (`decrypt`/`verify`, age or native) proves possession of a recipient identity
// and ciphertext integrity; it is NOT sender identity. A verified signature
// proves that the holder of a specific TRUSTED signing key signed the exact
// payload bytes; it does not decrypt the payload, does not prove the payload is
// well-formed, and does not establish trust beyond the caller's trust store.
//
// Trust is explicit: verify_detached() requires a non-empty list of trusted
// signing public keys; there is no "accept any embedded key" mode. Signing keys
// are separate from age/native encryption keys (distinct key types and textual
// Bech32m encodings). Supported algorithms: Ed25519 (RFC 8032, required) and
// ML-DSA-65 / ML-DSA-87 (FIPS 204, pure, empty context) when the OpenSSL
// provider provides them (checked at runtime).
//
// Signed message (domain separated):
//   M = label(alg) || 0x00 || u16be(alg_id) || key_id(16) || u64be(payload_len)
//       || SHA-256(payload)
// with label "bloom-seal/sig/v1/ed25519" | "bloom-seal/sig/v1/ml-dsa-65" |
// "bloom-seal/sig/v1/ml-dsa-87". The signature file binds alg_id, key_id,
// payload_len, payload_sha256 and the fixed-length signature; trailing data,
// truncation, unknown algorithms and non-canonical encodings are rejected.
// ---------------------------------------------------------------------------
enum class SignatureAlgorithm : std::uint16_t {
    ed25519 = 0x0001,    // RFC 8032 PureEdDSA, 32-byte public key, 64-byte signature
    ml_dsa_65 = 0x0002,  // FIPS 204 ML-DSA-65 (pure, empty context), 1952/3309 bytes
    ml_dsa_87 = 0x0003,  // FIPS 204 ML-DSA-87 (pure, empty context), 2592/4627 bytes
};
std::string_view signature_algorithm_name(SignatureAlgorithm algorithm) noexcept;
// True when the OpenSSL provider can perform this algorithm right now.
bool signature_algorithm_available(SignatureAlgorithm algorithm) noexcept;

struct SigningKeyInfo {
    SignatureAlgorithm algorithm = SignatureAlgorithm::ed25519;
    std::size_t public_key_bytes = 0;
    std::string public_key;  // canonical lowercase textual public key (Bech32m)
    std::string fingerprint; // 32 lowercase hex characters (key id)
};
struct SigningKeyPair {
    SignatureAlgorithm algorithm = SignatureAlgorithm::ed25519;
    std::string identity;    // secret textual signing identity; wiped on destruction
    std::string public_key;
    std::string fingerprint;
    SigningKeyPair() = default;
    SigningKeyPair(const SigningKeyPair&) = delete;
    SigningKeyPair& operator=(const SigningKeyPair&) = delete;
    SigningKeyPair(SigningKeyPair&& other) noexcept;
    SigningKeyPair& operator=(SigningKeyPair&& other) noexcept;
    ~SigningKeyPair();
};
// Generates a signing key pair. Throws Error when the algorithm is unavailable.
SigningKeyPair generate_signing_key(SignatureAlgorithm algorithm = SignatureAlgorithm::ed25519);
// Parses a textual signing public key; throws Error for invalid strings.
SigningKeyInfo describe_signing_public_key(std::string_view public_key);
// Derives the canonical textual public key from a signing identity string.
std::string derive_signing_public_key(std::string_view identity);
bool is_signing_public_key(std::string_view text) noexcept;
bool is_signing_identity(std::string_view text) noexcept;

// Any signature verification failure (malformed/truncated/trailing signature
// file, untrusted signer, invalid signature, payload mismatch).
struct SignatureError : Error { using Error::Error; };

struct SignatureFileInfo {
    SignatureAlgorithm algorithm = SignatureAlgorithm::ed25519;
    std::string key_id;         // 32 lowercase hex characters
    std::uint64_t payload_size = 0;
    std::string payload_sha256; // 64 lowercase hex characters
    std::size_t signature_bytes = 0;
};
struct SignatureVerification {
    bool verified = false;
    SignatureAlgorithm algorithm = SignatureAlgorithm::ed25519;
    std::string key_id;             // trusted signer fingerprint that signed
    std::string trusted_public_key; // matching trusted public key string
    std::uint64_t payload_size = 0;
    std::string payload_sha256;     // 64 lowercase hex characters
};

// Streams `payload` (bounded memory), signs it with the signing identity
// (textual signing identity string, not a public key) and writes the canonical
// detached signature envelope to `signature_out`. Only a clean EOF terminates
// hashing: any stream error (badbit, failbit without EOF, ...) throws Error and
// nothing is written. The library reads arbitrary streams and cannot stat()
// them, so callers opening files must reject directories and other non-regular
// files first (the CLI does with stat before opening; a directory-backed
// std::ifstream can look like an empty clean EOF on some C++ libraries).
// Secret copies inside the library (identity strings, decoded seeds, 5-bit key
// forms) are wiped best-effort on all paths; copies made by callers or the C++
// library itself, swap and core dumps are outside that guarantee.
void sign_detached(std::istream& payload, std::ostream& signature_out, std::string_view identity);
// Strictly parses a detached signature envelope; throws SignatureError.
SignatureFileInfo parse_detached_signature(std::istream& signature_in);
// Verifies `payload` against the detached signature and the explicit trusted
// public keys. Every trusted key is decoded and validated (exact length;
// Ed25519 canonical y < p, on curve and not a small-order point, so keys such
// as the identity 01 00..00 are rejected as invalid trusted keys). Throws
// SignatureError for untrusted signer, invalid signature or payload mismatch;
// Error for invalid trusted key strings, payload read errors or an unavailable
// provider algorithm. Requires at least one trusted key.
SignatureVerification verify_detached(std::istream& payload, std::istream& signature_in,
                                      std::span<const std::string> trusted_public_keys);

// ---------------------------------------------------------------------------
// Encrypted archive container (`bloom-seal/archive/v1`).
//
// A separate archive layer that defines
// only a canonical plaintext container (header + manifest + concatenated entry
// bytes): the entire container is encrypted as one ordinary bloom-seal file
// (age v1 by default, native v1 with explicit opt-in). Filenames, directory
// structure, modes, sizes and hashes live inside the encrypted plaintext. No
// cipher, envelope or mode is added here. Regular files and directories only
// (no symlinks/hardlinks/devices/FIFOs), no compression. Manifests are canonical
// and bounded; extraction is staged, hash-verified, no-clobber and transactional
// with rollback; paths are validated against traversal, absolute/Windows/UNC,
// control characters, duplicates, ASCII case collisions and file/directory
// conflicts. Random access is provided by composing with the existing age/native
// RandomAccessReader classes (partial reads are reported as partial).
// ---------------------------------------------------------------------------
struct ArchiveError : Error { using Error::Error; };

struct ArchivePolicy {
    std::size_t max_entries = 65536;
    std::size_t max_manifest_bytes = 16u * 1024u * 1024u; // 16 MiB
    std::size_t max_path_bytes = 4096;
    std::size_t max_path_depth = 64;
    std::size_t max_component_bytes = 255;
    std::uint64_t max_entry_bytes = std::uint64_t{1} << 36;  // 64 GiB
    std::uint64_t max_total_bytes = std::uint64_t{1} << 38;  // 256 GiB
};

enum class ArchiveEntryType : std::uint8_t { file = 1, directory = 2 };

struct ArchiveEntry {
    std::string path;                        // canonical relative UTF-8 path, '/' separators
    ArchiveEntryType type = ArchiveEntryType::file;
    std::uint16_t mode = 0;                  // stored permission bits (0o777 mask)
    std::uint64_t size = 0;                  // content bytes; 0 for directories
    std::string sha256;                      // 64 lowercase hex; empty for directories
    std::uint64_t data_offset = 0;           // derived offset from start of entry data
};

struct ArchiveManifest {
    std::vector<ArchiveEntry> entries;
    std::size_t manifest_bytes = 0;    // manifest_len
    std::uint64_t data_offset = 0;     // 30 + manifest_bytes
    std::uint64_t plaintext_size = 0;  // data_offset + sum of file sizes
    std::uint64_t total_file_bytes = 0; // sum of file sizes
};

struct ArchiveHeader {
    std::uint32_t manifest_len = 0;
    std::uint32_t flags = 0;
};

struct ArchiveExtractResult {
    std::vector<std::string> extracted; // paths published, canonical manifest order
    std::size_t selected_entries = 0;
    std::size_t total_entries = 0;
    std::size_t verified_entries = 0;    // file contents hash-verified against manifest
    bool whole_archive_verified = false; // every entry selected and every file hash verified
};

// Validates one canonical archive entry path; throws ArchiveError.
void validate_archive_path(std::string_view path, const ArchivePolicy& policy = {});
// Parses the 30-byte archive header; throws ArchiveError.
ArchiveHeader parse_archive_header(std::span<const std::uint8_t> bytes);
// Parses and canonically validates a manifest byte string; throws ArchiveError.
ArchiveManifest parse_archive_manifest_bytes(std::span<const std::uint8_t> manifest,
                                             const ArchivePolicy& policy = {});
// Reads header + manifest from a plaintext archive stream positioned at 0. The
// stream must be seekable; its exact size must equal manifest.plaintext_size.
ArchiveManifest read_archive_manifest(std::istream& plain, const ArchivePolicy& policy = {});
// Scans the directory tree at `root` (regular files and directories only) and
// writes header + manifest + entry bytes to `out`, re-hashing every file while
// streaming. Throws Error/ArchiveError on invalid paths, unsupported file types,
// limit violations or source changes; callers stage `out` so nothing is
// published on failure.
ArchiveManifest write_archive_plain(std::ostream& out, const std::string& root,
                                    const ArchivePolicy& policy = {});
// Transactionally extracts selected entries (empty selection = all entries)
// from the already-authenticated plaintext archive in `plain` (seekable,
// positioned at 0) into the existing directory `destination`. Staging, hash
// verification, no-clobber preflight, hard-link publication and rollback are
// performed relative to a pinned destination directory descriptor. Throws
// ArchiveError for verification/path/limit/selection failures and Error for
// I/O, destination or no-clobber failures; nothing is published on failure.
ArchiveExtractResult extract_archive(std::istream& plain, const std::string& destination,
                                     const ArchiveManifest& manifest,
                                     std::span<const std::string> selected = {},
                                     const ArchivePolicy& policy = {});

// ---------------------------------------------------------------------------
// RAII secret-memory helpers (additive; existing declarations are unchanged).
//
// secure_wipe() erases `size` bytes at `data` with a compiler-resistant
// volatile-byte loop (OPENSSL_cleanse). SecretBytes and SecretString are
// move-only owning wrappers that wipe their storage on destruction and before
// overwriting on move assignment, and never copy. The stable C ABI
// implementation uses the same pattern for caller-supplied passphrases and
// identities. Wiping is best-effort: copies made by callers, swap, core dumps
// and snapshots are outside this guarantee.
// ---------------------------------------------------------------------------
void secure_wipe(void* data, std::size_t size) noexcept;

class SecretBytes {
public:
    SecretBytes() noexcept = default;
    explicit SecretBytes(std::size_t size);
    SecretBytes(const std::uint8_t* data, std::size_t size);
    ~SecretBytes();
    SecretBytes(const SecretBytes&) = delete;
    SecretBytes& operator=(const SecretBytes&) = delete;
    SecretBytes(SecretBytes&& other) noexcept;
    SecretBytes& operator=(SecretBytes&& other) noexcept;
    std::uint8_t* data() noexcept { return data_.data(); }
    const std::uint8_t* data() const noexcept { return data_.data(); }
    std::size_t size() const noexcept { return data_.size(); }
    bool empty() const noexcept { return data_.empty(); }
    std::uint8_t* begin() noexcept { return data_.data(); }
    std::uint8_t* end() noexcept { return data_.data() + data_.size(); }
    const std::uint8_t* begin() const noexcept { return data_.data(); }
    const std::uint8_t* end() const noexcept { return data_.data() + data_.size(); }

private:
    std::vector<std::uint8_t> data_;
};

class SecretString {
public:
    SecretString() noexcept = default;
    explicit SecretString(const char* text) : value_(text != nullptr ? text : "") {}
    explicit SecretString(std::string_view text);
    explicit SecretString(std::string&& text);
    ~SecretString();
    SecretString(const SecretString&) = delete;
    SecretString& operator=(const SecretString&) = delete;
    SecretString(SecretString&& other) noexcept;
    SecretString& operator=(SecretString&& other) noexcept;
    const std::string& str() const noexcept { return value_; }
    std::string_view view() const noexcept { return value_; }
    std::size_t size() const noexcept { return value_.size(); }
    bool empty() const noexcept { return value_.empty(); }

private:
    std::string value_;
};
}
