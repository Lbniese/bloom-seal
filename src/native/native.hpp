#pragma once
// Internal umbrella header for the bloom-seal native format v1 module
// (specification: native-format-spec.md revision 1/2, outside the repo).
//
// The module is deliberately split into independent components:
//   policy.cpp    immutable profile mapping and hard-bound clamping
//   format.cpp    bounded binary header parser, canonical extension TLVs,
//                 layout arithmetic and header serialization (validation steps 1-12, 14-15)
//   recipient.cpp recipient wrap/unwrap (HPKE base mode, X-Wing / MLKEM768-P256),
//                 header key schedule and unwrap-attempt bounding (step 13)
//   payload.cpp   AEAD payload stream writer, whole-file/sequential decrypt
//                 driver and authenticated random-access reader
//   encoding.cpp  Bech32m textual recipient/identity encodings and fingerprints
//   api.cpp       public API entry points (include/bloom/seal/seal.hpp)
//
// It shares only bloom::seal::crypto provider primitives and low-level byte
// utilities with the age module; it never uses the age header parser, stanzas,
// armor or age HKDF labels.
#include "../internal.hpp"
#include <bloom/seal/seal.hpp>
#include <cstdint>
#include <istream>
#include <memory>
#include <optional>
#include <ostream>
#include <span>
#include <string_view>
#include <vector>

namespace bloom::seal::native {

using detail::Byte;
using detail::Bytes;
using detail::Nonce;
using detail::Secret;
using detail::View;

// §4.3 labels (normative wire labels).
inline constexpr std::string_view magic = "bloom-seal/format/v1\n";
inline constexpr std::string_view label_hpke_info = "bloom-seal/format/v1/hpke";
inline constexpr std::string_view label_wrap_aad = "bloom-seal/format/v1/recipient";
inline constexpr std::string_view label_header_key = "bloom-seal/format/v1/header-key";
inline constexpr std::string_view label_header_tag = "bloom-seal/format/v1/header-tag";
inline constexpr std::string_view label_payload_key = "bloom-seal/format/v1/payload-key";
// §14.5 local presentation label (not a wire label).
inline constexpr std::string_view label_key_fingerprint = "bloom-seal/format/v1/key-fingerprint";

inline constexpr std::size_t magic_size = 21;
inline constexpr std::size_t fixed_prefix_size = 25; // magic || header_len
inline constexpr std::size_t suite_field_min = 6;    // suite_id || recipient_count || ext_len
inline constexpr std::size_t header_tag_size = 32;
inline constexpr std::size_t file_key_size = 32;
inline constexpr std::size_t wrapped_key_size = 48;
inline constexpr std::size_t chunk_size = 65536;
inline constexpr std::size_t tag_size = 16;
inline constexpr std::size_t full_chunk_ciphertext_size = chunk_size + tag_size; // 65552
inline constexpr std::size_t max_header_bytes_hard = 1048576;                    // 1 MiB total header
inline constexpr std::size_t max_header_len_hard = max_header_bytes_hard - fixed_prefix_size;
inline constexpr std::size_t max_recipients_hard = 512;
inline constexpr std::size_t max_ext_bytes_hard = 4096;
inline constexpr std::uint16_t header_len_sanity_min = 39; // quick bound only (§9.1 step 4)
inline constexpr std::uint64_t default_max_chunks = std::uint64_t{1} << 32;
inline constexpr std::size_t default_max_recipients = 256;
inline constexpr std::size_t default_max_unwrap_attempts = 4096;
inline constexpr std::size_t hybrid_only_max_unwrap_attempts = 1024;
inline constexpr std::size_t hybrid_only_max_header_bytes = 256 * 1024;
inline constexpr std::size_t hybrid_only_max_recipients = 64;

// Unsigned 128-bit arithmetic is used only for the layout/cap helper so the
// deliberate 2^88-1 chunk-counter boundary can be evaluated exactly.
__extension__ typedef unsigned __int128 u128;
inline constexpr u128 max_chunks_hard = (static_cast<u128>(1) << 88) - 1;

[[noreturn]] void fail(NativeErrorClass cls, std::string_view message);

// Immutable suite registry (§5.1).
struct SuiteDesc {
    NativeSuite suite;
    std::uint16_t id;
    const char* name;
    std::uint16_t kem_id;
    std::size_t nenc;
    std::size_t recipient_len;
    std::size_t public_key_size;
    std::size_t ciphertext_size;
    const crypto::HpkeSuite* hpke;
};
const SuiteDesc* suite_by_id(std::uint16_t id) noexcept;
const SuiteDesc* suite_by_enum(NativeSuite suite) noexcept;

// Effective limits after clamping to the hard protocol bounds (§6.5, §11.2).
struct Limits {
    std::size_t max_header_bytes = max_header_bytes_hard;
    std::size_t max_recipients = default_max_recipients;
    std::size_t max_ext_bytes = max_ext_bytes_hard;
    std::uint64_t max_chunks = default_max_chunks;
    std::size_t max_unwrap_attempts = default_max_unwrap_attempts;
    bool reject_unknown_noncritical_extensions = false;
    bool allow_encryption = true;
    std::vector<NativeSuite> allowed_suites{NativeSuite::xwing_chacha20poly1305, NativeSuite::mlkem768_p256_chacha20poly1305};
};
Limits resolve(const NativePolicy& policy);

// Capability knob. Production builds implement the whole closed registry.
// BLOOM_SEAL_TESTING may override the implemented set to exercise the NR-09
// precedence (unimplemented registered suite -> unsupported_suite before
// allowed_suites). It is not a user policy.
bool suite_implemented(std::uint16_t id) noexcept;
#ifdef BLOOM_SEAL_TESTING
void test_set_implemented_suites(std::vector<NativeSuite> suites);
void test_clear_implemented_suites();
#endif

// Layout arithmetic (§7.3.3, §13.4).
struct Layout {
    std::uint64_t k = 0;
    std::uint64_t p_last = 0;
};
struct Layout128 {
    u128 k = 0;
    std::uint64_t p_last = 0;
};
Layout128 layout_u128(u128 ciphertext_len);           // rules 1-3 -> invalid_payload_layout
Layout layout_u64(std::uint64_t ciphertext_len);      // rules 1-3 -> invalid_payload_layout
void check_layout_cap(u128 k, const Limits& lim);       // k > min(2^88-1, max_chunks) -> limit_exceeded
void check_layout_cap(u128 k, u128 policy_max_chunks);  // same helper with a full-width policy cap (<= 2^88-1)
std::uint64_t effective_max_chunks(const Limits& lim);   // lim.max_chunks (<= 2^64-1 < 2^88-1)
Layout payload_layout_u64(std::uint64_t ciphertext_len, const Limits& lim);
Layout128 payload_layout_u128(u128 ciphertext_len, const Limits& lim);
Layout128 payload_layout_u128(u128 ciphertext_len, u128 policy_max_chunks);
Nonce chunk_nonce(std::uint64_t index, bool final);

// Header parsing/serialization (§6, §9.1 steps 1-12).
struct ParsedHeader {
    const SuiteDesc* suite = nullptr;
    std::uint16_t suite_id = 0;
    std::uint16_t recipient_count = 0;
    std::uint16_t ext_len = 0;
    std::size_t header_len = 0;
    std::size_t total_header = 0; // 25 + header_len
    Bytes header;                  // full header including header_tag
    Bytes ext_block;
    Bytes records;
    Bytes header_tag;
    View h0() const { return View(header).first(header.size() - header_tag_size); }
    View record(std::size_t i) const {
        return View(records).subspan(i * suite->recipient_len, suite->recipient_len);
    }
    View tag() const { return View(header_tag); }
};
ParsedHeader parse_header_bytes(View file, const Limits& lim);
ParsedHeader read_header(std::istream& in, const Limits& lim);
// Canonical extension TLV parse (exposed for tests/fuzzers).
std::vector<std::pair<std::uint16_t, std::pair<std::size_t, std::size_t>>> parse_extension_entries(View ext_block);

// Recipient / identity handling (recipient.cpp, encoding.cpp).
struct NativeIdentity {
    NativeSuite suite = NativeSuite::xwing_chacha20poly1305;
    Secret seed;
    Bytes public_key;
};
struct NativeRecipient {
    NativeSuite suite = NativeSuite::xwing_chacha20poly1305;
    Bytes public_key;
};
struct DecodedText {
    NativeSuite suite = NativeSuite::xwing_chacha20poly1305;
    bool identity = false;
    Bytes data;
};
DecodedText decode_native_string(std::string_view text);
std::string encode_recipient(NativeSuite suite, View public_key);
std::string encode_identity(NativeSuite suite, View seed);
std::string key_fingerprint(NativeSuite suite, View public_key);
bool looks_like_native_identity(std::string_view text) noexcept;

Bytes public_key_from_seed(const SuiteDesc& suite, View seed);
Bytes wrap_context(const SuiteDesc& suite, std::uint16_t recipient_count, std::uint16_t index, View ext_block);
Bytes wrap_aad(const SuiteDesc& suite, std::uint16_t recipient_count, std::uint16_t index, View ext_block);
Secret header_key(View file_key);
Bytes compute_header_tag(View header_key, View h0);
Bytes derive_payload_key(View file_key, View header, Bytes* header_hash_out = nullptr);
void validate_recipient_public_key(const SuiteDesc& suite, View public_key);

struct WrapResult {
    Bytes enc;
    Bytes wrapped_key;
};
WrapResult wrap_file_key(const SuiteDesc& suite, View recipient_public_key, std::uint16_t recipient_count,
                         std::uint16_t index, View ext_block, View file_key);
// One HPKE OpenBase attempt. Every failure (KEM decapsulation, all-zero X25519
// shared secret, invalid/off-curve P-256 point, AEAD open, wrong plaintext
// length) is a per-record non-match returned as nullopt (§7.2, §5.3).
std::optional<Secret> open_record(const SuiteDesc& suite, const NativeIdentity& identity, View aad, View enc,
                                  View wrapped_key) noexcept;
struct UnwrapResult {
    Secret file_key;
    std::size_t attempts = 0;
};
// Step 13: aggregate attempt cap checked before each KEM decapsulation; first
// candidate whose file_key verifies header_tag wins; otherwise
// authentication_failed (or limit_exceeded when the cap blocks a remaining
// candidate).
UnwrapResult unwrap_header_file_key(const ParsedHeader& header, std::span<const NativeIdentity> identities,
                                    const Limits& lim);

// Payload stream (payload.cpp).
struct PayloadStats {
    std::uint64_t chunk_count = 0;
    std::uint64_t plaintext_size = 0;
    std::uint64_t ciphertext_size = 0;
};
// worker_threads == 1 is the sequential writer/reader; 2..64 uses the bounded
// parallel chunk scheduler (see src/parallel.hpp). Parallel decryption applies
// to seekable inputs; non-seekable inputs keep the sequential §9.5 reader.
void seal_payload(std::istream& in, std::ostream& out, View payload_key, const Limits& lim, PayloadStats* stats = nullptr,
                  unsigned worker_threads = 1);
// Decrypts the payload following `h` from `in` to `out`. If `in` is seekable,
// the layout and chunk-count cap are checked from the remaining byte count
// before any chunk is opened (§9.1 steps 14-15); otherwise the sequential
// reader rules of §9.5 apply. `out` may receive authenticated plaintext chunks
// before a later failure; callers requiring all-or-nothing output must stage.
void decrypt_parsed_stream(const ParsedHeader& h, View file_key, std::istream& in, std::ostream& out, const Limits& lim,
                           unsigned worker_threads = 1);

class RandomAccessCore {
public:
    RandomAccessCore(std::istream& in, std::span<const NativeIdentity> identities, const Limits& lim);
    ~RandomAccessCore();
    RandomAccessCore(RandomAccessCore&&) noexcept;
    RandomAccessCore& operator=(RandomAccessCore&&) noexcept;
    RandomAccessCore(const RandomAccessCore&) = delete;
    RandomAccessCore& operator=(const RandomAccessCore&) = delete;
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

} // namespace bloom::seal::native

namespace bloom::seal {
// Internal helper (not part of the installed public header): authenticate a
// native v1 ciphertext without exposing or spooling plaintext anywhere.
// Verification uses a discarding sink with no memory or disk proportional to
// plaintext size (other than the normal chunk buffers).
void verify_native(std::istream& in, std::span<const std::string> identities,
                   const NativePolicy& policy = {}, ParallelOptions options = {});
} // namespace bloom::seal
