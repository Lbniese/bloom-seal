/*
 * bloom-seal stable C ABI (ABI version 1.0; product version 0.1).
 * SPDX-License-Identifier: Apache-2.0
 *
 * This header is the in-repository contract for the C ABI. It is usable from
 * C11 and later, C++, and foreign-function interfaces. It exposes only opaque
 * handles, plain C types, status codes and caller-owned output buffers; no C++
 * type, exception or allocator ever crosses the boundary.
 *
 * DESIGN SUMMARY
 * --------------
 * Versioning. Two versions are independent:
 *   - product version: "0.1" (BLOOM_SEAL_PRODUCT_VERSION, bloom_seal_version()).
 *   - ABI version: 1.0 (BLOOM_SEAL_ABI_VERSION_MAJOR/MINOR, bloom_seal_abi_version()).
 * Within ABI 1.x existing function signatures, enum values, status values and
 * struct layouts never change. Additions are appended as new functions, new
 * status values, or new trailing struct fields gated by struct_size; the ABI
 * minor version is incremented for such backwards-compatible additions. Any
 * breaking change requires ABI major version 2 with new symbol names or a new
 * header, never a silent change to these symbols. Callers should compile-time
 * check the header macros and, when loading dynamically, verify at runtime:
 *   (bloom_seal_abi_version() >> 16) == BLOOM_SEAL_ABI_VERSION_MAJOR
 *   (bloom_seal_abi_version() & 0xffff) >= BLOOM_SEAL_ABI_VERSION_MINOR
 *
 * Versioned structs. Every options/descriptor/output struct starts with
 * `size_t struct_size`, which the caller sets to sizeof(struct) (prefer the
 * BLOOM_SEAL_*_INIT macros). The ABI 1.0 library validates struct_size by
 * exact match: it must equal the library's own sizeof(struct) for that
 * struct; a smaller or larger value is rejected with
 * BLOOM_SEAL_ERR_ABI_MISMATCH and the call has no effect. There is only one
 * layout per struct in ABI 1.0. A future ABI 1.x minor that adds trailing
 * fields would have to define its own compatibility window explicitly; until
 * then callers must pass the exact size of the header they compile against.
 *
 * Opaque handles. bloom_seal_context, bloom_seal_reader are incomplete types.
 * Callers only hold pointers. NULL is accepted as "default context" wherever a
 * context parameter is documented as optional; other NULL handles are invalid
 * arguments (BLOOM_SEAL_ERR_INVALID_ARGUMENT). Passing a dangling or foreign
 * pointer is undefined behaviour. Handles are created and released only by
 * their paired functions; do not free() them.
 *
 * Ownership and allocators. Every byte buffer, string list and structured
 * result returned by this library is owned by the library's allocator and must
 * be released with the matching function (bloom_seal_buf_free,
 * bloom_seal_strlist_free, or the struct-specific *_free). The caller must
 * never call free()/delete on library memory. By default the library allocates
 * with its own C++ runtime operator new/delete; because every allocation is
 * released by the same library through the paired free function (never by the
 * caller's CRT), there is no cross-module allocator mismatch, including on
 * Windows where each DLL/CRT has its own heap. A context may instead carry a
 * caller-supplied bloom_seal_allocator (copied at context creation); all
 * handles and output buffers created through that context then use those
 * hooks, and their paired free functions recover the hooks from a private
 * header in front of the returned data. Internal C++ implementation state
 * (std::string/vector inside the library) always uses the library's C++
 * runtime and is not routed through the caller's allocator. FREE FUNCTIONS
 * ZEROIZE the payload (using the allocator's wipe hook when supplied,
 * otherwise a volatile byte wipe) before releasing it, and reset the
 * descriptor so a second free is a no-op. The free functions accept NULL.
 *
 * Error handling. Every status-returning function returns BLOOM_SEAL_OK (0)
 * on success and a stable non-zero bloom_seal_status otherwise. No exception
 * escapes any exported function; std::bad_alloc maps to
 * BLOOM_SEAL_ERR_OUT_OF_MEMORY and any other unexpected exception to
 * BLOOM_SEAL_ERR_INTERNAL. On failure, output parameters are NOT modified
 * (except that a failed call may have set the thread-local error detail) and
 * nothing is leaked. bloom_seal_strerror() returns a static, thread-safe
 * English description for a status value. bloom_seal_last_error_message()
 * returns a pointer owned by the library with human-readable detail for the
 * most recent failure ON THE CALLING THREAD (empty string if none); it is
 * valid until the next failing call or bloom_seal_clear_error() on the same
 * thread. Detail messages are informational, not a stable interface, are
 * truncated to 2048 bytes, and are never used to carry secret material; they
 * may contain file paths supplied by the caller.
 *
 * Thread safety. With plugins disabled (the default), all functions are
 * reentrant and safe to call concurrently from multiple threads as long as
 * distinct handles are used per thread, or a shared bloom_seal_context is only
 * read (contexts are immutable after creation). bloom_seal_context is
 * immutable and may be shared across threads; a caller-supplied allocator must
 * then be thread-safe. bloom_seal_reader handles are NOT thread-safe (stateful
 * verification status); do not use one reader from two threads at once. The
 * only mutable global state in that mode is the per-thread error detail.
 *
 * Plugin caveat: when a context sets allow_plugins=1 and an operation uses a
 * plugin recipient/identity, the library may spawn an age-plugin subprocess.
 * Plugin host messages/errors and executable provenance are written to stderr,
 * and interactive plugin commands prompt on the controlling terminal via
 * process-global terminal and signal state. That terminal state is not
 * synchronized: concurrent plugin calls that can prompt are not guaranteed to
 * be thread-safe, so serialize such calls (or keep plugin use out of
 * multi-threaded callers). Cancellation: operations are synchronous and do not
 * register signal handlers outside interactive plugin prompts; callers may
 * cancel work only by terminating the call (there is no partial output to roll
 * back, because outputs are only written on success; archive extraction is
 * transactional per the core library's staging/rollback rules).
 *
 * Encrypted data is authenticated data; see the C++ library documentation for
 * the age v1, experimental native v1, signature v1 and archive v1 semantics,
 * limits and caveats. Nothing in this C ABI adds cryptography.
 *
 * SECRET EXPORT POLICY
 * --------------------
 * Ordinary operations never return private key material:
 *   - encrypt/decrypt/verify/inspect/armor/dearmor/sign/archive functions take
 *     caller-supplied key text and return only ciphertext, plaintext, public
 *     metadata, signatures or archive bytes requested by the caller.
 *   - key generation exists in two forms. The *_file functions write the new
 *     private identity to a caller-specified new file created exclusively
 *     (no clobber; mode 0600 on POSIX, best-effort on Windows) and return only
 *     the public recipient/public key. The in-memory functions have an
 *     explicitly named `out_secret_identity` parameter that receives the
 *     private identity; that buffer is owned by the caller like any other
 *     bloom_seal_buf and is wiped by bloom_seal_buf_free(). There is no API
 *     that extracts raw private key bytes or returns a private key through a
 *     generic "result" or error string. Outside plugin-enabled calls the
 *     library does not log or write to stdout/stderr. When allow_plugins=1 is
 *     set and a plugin recipient/identity is used, the plugin host may spawn a
 *     subprocess, write plugin messages/errors and provenance to stderr, and
 *     prompt on the controlling terminal (never stdout, never stdin). Callers
 *     are responsible for the secret strings/buffers they pass in and for
 *     wiping their own copies. The library wipes its internal key and
 *     plaintext buffers on a best-effort basis: owning secret buffers, C ABI
 *     input/output staging and native plaintext staging are cleansed or
 *     overwritten before release, but copies retained by OS swap, core dumps,
 *     crash reports, filesystem journaling or standard-library internals are
 *     not guaranteed to be erasable.
 */

#ifndef BLOOM_SEAL_H
#define BLOOM_SEAL_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) || defined(__CYGWIN__)
#  if defined(BLOOM_SEAL_STATIC)
#    define BLOOM_SEAL_API
#  elif defined(BLOOM_SEAL_BUILDING_LIBRARY)
#    define BLOOM_SEAL_API __declspec(dllexport)
#  else
#    define BLOOM_SEAL_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) || defined(__clang__)
#  define BLOOM_SEAL_API __attribute__((visibility("default")))
#else
#  define BLOOM_SEAL_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* Version and ABI                                                            */
/* ------------------------------------------------------------------------- */

#define BLOOM_SEAL_PRODUCT_VERSION "0.1"
#define BLOOM_SEAL_ABI_VERSION_MAJOR 1u
#define BLOOM_SEAL_ABI_VERSION_MINOR 0u
#define BLOOM_SEAL_ABI_VERSION \
    ((uint32_t)(((uint32_t)BLOOM_SEAL_ABI_VERSION_MAJOR << 16) | (uint32_t)BLOOM_SEAL_ABI_VERSION_MINOR))

/* Runtime ABI version of the loaded library as (major << 16) | minor. */
BLOOM_SEAL_API uint32_t bloom_seal_abi_version(void);
/* Product version of the loaded library, e.g. "0.1" (static storage). */
BLOOM_SEAL_API const char *bloom_seal_version(void);
/* ABI version as "major.minor" (static storage). */
BLOOM_SEAL_API const char *bloom_seal_abi_version_string(void);

/* ------------------------------------------------------------------------- */
/* Status codes and error detail                                              */
/* ------------------------------------------------------------------------- */

/* Status and option "enums" are plain C ints with named constants (rather
 * than C enum types) so that unknown numeric values received across the ABI
 * can always be validated without undefined behaviour in C or C++. In C and
 * C++ the constants are ordinary int constants of the declared type. */
typedef int bloom_seal_status;
enum {
    BLOOM_SEAL_OK = 0,
    /* NULL pointer, empty required string/list, out-of-range enum value, input
     * length without data, zero trusted keys, identity that is not valid for
     * the requested format, or invalid trusted-key text. */
    BLOOM_SEAL_ERR_INVALID_ARGUMENT = 1,
    /* The handle is not in a usable state for this call. */
    BLOOM_SEAL_ERR_INVALID_STATE = 2,
    /* struct_size or ABI version mismatch for a versioned struct. */
    BLOOM_SEAL_ERR_ABI_MISMATCH = 3,
    /* Requested suite/algorithm/feature is not supported or its provider is
     * unavailable (for example ML-DSA when the OpenSSL provider lacks it). */
    BLOOM_SEAL_ERR_UNSUPPORTED = 4,
    BLOOM_SEAL_ERR_OUT_OF_MEMORY = 5,
    /* Wrong key/passphrase, tampered header/payload/chunk, truncation or
     * trailing data detected by authenticated decryption/verification. */
    BLOOM_SEAL_ERR_AUTHENTICATION = 6,
    /* Refused by the effective security policy or profile. */
    BLOOM_SEAL_ERR_POLICY = 7,
    /* Detached signature is malformed, untrusted, does not match the payload,
     * or uses an unavailable algorithm. */
    BLOOM_SEAL_ERR_SIGNATURE = 8,
    /* Archive manifest/path/limit/content-hash/selection validation failed. */
    BLOOM_SEAL_ERR_ARCHIVE = 9,
    /* Malformed input that is not an authentication failure: bad armor,
     * malformed age header syntax, non-canonical textual encodings, etc. */
    BLOOM_SEAL_ERR_FORMAT = 10,
    /* A configured resource limit (native limits, archive limits, scrypt limit)
     * was exceeded. */
    BLOOM_SEAL_ERR_LIMIT_EXCEEDED = 11,
    /* Requested read range lies outside the plaintext or its arithmetic
     * overflows. */
    BLOOM_SEAL_ERR_RANGE = 12,
    /* File/stream input/output failure (cannot open, read, write, stat, or
     * publish; destination exists for archive extraction; etc.). */
    BLOOM_SEAL_ERR_IO = 13,
    /* An output file was not created because the destination already exists
     * (exclusive key-file creation and no-clobber publication). */
    BLOOM_SEAL_ERR_OVERWRITE_REFUSED = 14,
    /* Unexpected internal failure (including any non-standard exception). */
    BLOOM_SEAL_ERR_INTERNAL = 15
    /* New status values may be appended in later ABI 1.x releases; callers
     * must treat unknown non-zero values as a generic failure. */
};

/* Stable symbolic name ("BLOOM_SEAL_OK", "BLOOM_SEAL_ERR_POLICY", ...);
 * "BLOOM_SEAL_ERR_UNKNOWN" for unrecognized values. Static storage, thread-safe. */
BLOOM_SEAL_API const char *bloom_seal_status_name(bloom_seal_status status);
/* Human-readable English description for a status value. Static storage,
 * thread-safe, never NULL. */
BLOOM_SEAL_API const char *bloom_seal_strerror(bloom_seal_status status);
/* Per-thread detail of the most recent failure ("" when none). Valid until the
 * next failing call or bloom_seal_clear_error() on the same thread. Never
 * contains private keys or passphrases; may contain caller-supplied paths. */
BLOOM_SEAL_API const char *bloom_seal_last_error_message(void);
/* Clears the calling thread's error detail. Does not affect other threads. */
BLOOM_SEAL_API void bloom_seal_clear_error(void);

/* ------------------------------------------------------------------------- */
/* Allocator, buffers and string lists                                        */
/* ------------------------------------------------------------------------- */

/*
 * Optional caller-supplied allocator. When a non-NULL allocator is stored in a
 * context, every handle and every returned buffer/result created through that
 * context is allocated with alloc() and released with free() using the exact
 * size passed to alloc(). alloc() must return memory suitably aligned for any
 * type (like malloc) or NULL on failure. free() must accept NULL and the exact
 * (user_data, ptr, size) triple previously returned. wipe(), if non-NULL, is
 * called with the same triple before free() to erase payload bytes (the
 * library never passes pointers it does not own). All three callbacks must be
 * plain C functions that do not throw or longjmp across the ABI boundary.
 * struct_size must equal sizeof(bloom_seal_allocator). The struct is copied at
 * context creation; it need not stay alive afterwards.
 */
typedef struct bloom_seal_allocator {
    size_t struct_size;
    void *user_data;
    void *(*alloc)(void *user_data, size_t size);
    void (*free)(void *user_data, void *ptr, size_t size);
    void (*wipe)(void *user_data, void *ptr, size_t size); /* optional, may be NULL */
} bloom_seal_allocator;

#define BLOOM_SEAL_ALLOCATOR_INIT { sizeof(bloom_seal_allocator), NULL, NULL, NULL, NULL }

/*
 * Owned byte buffer. On success, data is non-NULL (even for len == 0), aligned
 * for any fundamental type, len bytes long, and additionally followed by one
 * NUL byte that is not counted in len so text results can be used as C
 * strings. Release with bloom_seal_buf_free(), which wipes and frees the
 * storage and resets data to NULL and len to 0. Never free data with free().
 * BLOOM_SEAL_BUF_INIT is the empty state; a zero-initialized struct is also
 * valid. Output parameters are only written on success.
 */
typedef struct bloom_seal_buf {
    uint8_t *data;
    size_t len;
} bloom_seal_buf;

#define BLOOM_SEAL_BUF_INIT { NULL, 0 }

/* Wipes and frees a buffer. Accepts NULL; a zeroed/empty buffer is a no-op.
 * Safe to call twice on the same descriptor. */
BLOOM_SEAL_API void bloom_seal_buf_free(bloom_seal_buf *buf);

/*
 * Owned array of NUL-terminated UTF-8 strings. items/count describe the array
 * (items is NULL when count == 0); reserved is library-internal. Release the
 * whole list with bloom_seal_strlist_free(); individual items must not be
 * freed. Freeing wipes and releases all storage and zeroes the descriptor.
 */
typedef struct bloom_seal_strlist {
    char **items;
    size_t count;
    size_t reserved;
} bloom_seal_strlist;

#define BLOOM_SEAL_STRLIST_INIT { NULL, 0, 0 }
BLOOM_SEAL_API void bloom_seal_strlist_free(bloom_seal_strlist *list);

/* Best-effort wipe of caller-owned memory (compiler-barrier volatile loop).
 * Accepts NULL/0. Not a substitute for OS-level key protection. */
BLOOM_SEAL_API void bloom_seal_secure_zero(void *data, size_t len);

/* ------------------------------------------------------------------------- */
/* Context: immutable policy profile, limits and allocator                    */
/* ------------------------------------------------------------------------- */

typedef int bloom_seal_profile;
enum {
    BLOOM_SEAL_PROFILE_COMPATIBILITY = 0,      /* default: hybrid PQ preferred, classical opt-in */
    BLOOM_SEAL_PROFILE_HYBRID_ONLY = 1,        /* PQ only, no passphrases/plugins, unknown stanzas rejected */
    BLOOM_SEAL_PROFILE_LEGACY_DECRYPT_ONLY = 2 /* decryption only; all encryption refused */
};

/*
 * Options for bloom_seal_context_create(). Set struct_size and the fields you
 * need; zero-initialize the rest (BLOOM_SEAL_CONTEXT_OPTIONS_INIT does that).
 * The named profile supplies immutable defaults and limits; individual fields
 * can only tighten them (the core library's resolve_policy() clamps profile
 * rules after overrides). Zero means "use the profile's default" for every
 * numeric limit and for native_suite_mask. Boolean fields are 0/1. Fields:
 *   profile                       selected immutable profile.
 *   allow_legacy_encryption       allow deprecated classical recipients (compatibility only).
 *   require_pq                    require hybrid post-quantum recipients/stanzas.
 *   allow_plugins                 permit age-plugin recipients/identities (compatibility only).
 *                                 Plugin operations may spawn a subprocess, write
 *                                 plugin messages/provenance to stderr and prompt on
 *                                 the controlling terminal; see thread-safety notes.
 *   reject_unknown_stanzas        treat unknown/grease/plugin stanzas as PolicyError on decrypt.
 *   scrypt_max_log_n              max accepted/created scrypt work factor (log2 N); hard max 20.
 *   max_header_bytes              age header size limit.
 *   max_recipients                age recipient stanza count limit.
 *   max_recipient_attempts        aggregate identity/recipient unwrap attempt budget.
 *   native_suite_mask             bit 0 = X-Wing suite (0x0001), bit 1 = MLKEM768-P256 (0x0002);
 *                                 other bits are rejected as INVALID_ARGUMENT. 0 = both suites.
 *   native_max_header_bytes       native header size limit.
 *   native_max_recipients         native recipient record limit.
 *   native_max_ext_bytes          native extension block acceptance limit.
 *   native_max_chunks             native chunk-count cap.
 *   native_max_unwrap_attempts    aggregate native KEM decapsulation budget.
 *   native_reject_unknown_noncritical_extensions  reject unknown non-critical extensions.
 *   allocator                     optional allocator (see bloom_seal_allocator); NULL = built-in.
 */
typedef struct bloom_seal_context_options {
    size_t struct_size;
    bloom_seal_profile profile;
    uint8_t allow_legacy_encryption;
    uint8_t require_pq;
    uint8_t allow_plugins;
    uint8_t reject_unknown_stanzas;
    uint32_t scrypt_max_log_n;
    size_t max_header_bytes;
    size_t max_recipients;
    size_t max_recipient_attempts;
    uint32_t native_suite_mask;
    uint32_t native_max_header_bytes;
    uint32_t native_max_recipients;
    uint32_t native_max_ext_bytes;
    uint64_t native_max_chunks;
    uint32_t native_max_unwrap_attempts;
    uint8_t native_reject_unknown_noncritical_extensions;
    const bloom_seal_allocator *allocator;
} bloom_seal_context_options;

#define BLOOM_SEAL_CONTEXT_OPTIONS_INIT { sizeof(bloom_seal_context_options), BLOOM_SEAL_PROFILE_COMPATIBILITY, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, NULL }

/* Immutable policy/allocator context. Handles created through a context keep
 * a copy of its allocator, so the context may be freed before its handles. */
typedef struct bloom_seal_context bloom_seal_context;

/* options may be NULL for the default compatibility policy and built-in
 * allocator. On success stores a new handle in *out_context. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_context_create(
    const bloom_seal_context_options *options, bloom_seal_context **out_context);
/* Releases a context. NULL is a no-op. Handles created through it stay valid. */
BLOOM_SEAL_API void bloom_seal_context_free(bloom_seal_context *context);

/* ------------------------------------------------------------------------- */
/* Shared enums and descriptors                                               */
/* ------------------------------------------------------------------------- */

typedef int bloom_seal_recipient_kind;
enum {
    BLOOM_SEAL_RECIPIENT_HYBRID_PQ = 0,     /* age X-Wing hybrid post-quantum recipient (default) */
    BLOOM_SEAL_RECIPIENT_LEGACY_X25519 = 1  /* age X25519 classical recipient (deprecated) */
};

typedef int bloom_seal_native_suite;
enum {
    BLOOM_SEAL_NATIVE_SUITE_XWING = 0x0001,          /* X-Wing (MLKEM768-X25519), required default */
    BLOOM_SEAL_NATIVE_SUITE_MLKEM768_P256 = 0x0002   /* MLKEM768-P256, optional registered suite */
};

typedef int bloom_seal_format;
enum {
    BLOOM_SEAL_FORMAT_AUTO = 0,   /* reader only: native magic selects native, otherwise age */
    BLOOM_SEAL_FORMAT_AGE = 1,    /* age v1 binary ciphertext */
    BLOOM_SEAL_FORMAT_NATIVE = 2  /* bloom-seal/format/v1 binary ciphertext */
};

typedef int bloom_seal_signature_algorithm;
enum {
    BLOOM_SEAL_SIG_ED25519 = 0x0001,
    BLOOM_SEAL_SIG_ML_DSA_65 = 0x0002,
    BLOOM_SEAL_SIG_ML_DSA_87 = 0x0003
};

/* ------------------------------------------------------------------------- */
/* age v1                                                                     */
/* ------------------------------------------------------------------------- */

/*
 * Generates an age identity. *out_recipient receives the public recipient
 * string; *out_secret_identity receives the PRIVATE identity string (secret;
 * wipe with bloom_seal_buf_free). Both outputs are required. The in-memory
 * secret export is explicit and opt-in through the parameter name.
 */
BLOOM_SEAL_API bloom_seal_status bloom_seal_age_generate_identity(
    bloom_seal_recipient_kind kind,
    bloom_seal_buf *out_recipient,
    bloom_seal_buf *out_secret_identity);

/*
 * Generates an age identity and writes it exclusively (no clobber, mode 0600
 * on POSIX) to identity_path, which must not exist. Only the public recipient
 * is returned; the private identity is never returned to the caller. File
 * content is compatible with the CLI identity file format (a "# public key:"
 * comment line followed by the identity line; trailing newline).
 * Returns BLOOM_SEAL_ERR_OVERWRITE_REFUSED if the path already exists,
 * BLOOM_SEAL_ERR_IO for other file errors and BLOOM_SEAL_ERR_INVALID_ARGUMENT
 * for an empty path or invalid kind.
 */
BLOOM_SEAL_API bloom_seal_status bloom_seal_age_generate_identity_file(
    bloom_seal_recipient_kind kind,
    const char *identity_path,
    bloom_seal_buf *out_recipient);

/* Derives the public recipient for an age identity string (identity_len bytes,
 * not including any NUL; the identity need not be NUL-terminated). */
BLOOM_SEAL_API bloom_seal_status bloom_seal_age_derive_recipient(
    const char *identity, size_t identity_len, bloom_seal_buf *out_recipient);

typedef struct bloom_seal_recipient_desc {
    size_t struct_size;
    bloom_seal_buf recipient;   /* canonical recipient string */
    bloom_seal_buf kind;        /* "hybrid-xwing", "legacy-x25519", "ssh-ed25519", "ssh-rsa", ... */
    uint8_t post_quantum;
    uint8_t deprecated;
} bloom_seal_recipient_desc;

#define BLOOM_SEAL_RECIPIENT_DESC_INIT { sizeof(bloom_seal_recipient_desc), BLOOM_SEAL_BUF_INIT, BLOOM_SEAL_BUF_INIT, 0, 0 }

/* Describes a recipient string without encrypting or executing plugins. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_age_describe_recipient(
    const char *recipient, size_t recipient_len, bloom_seal_recipient_desc *out_desc);
BLOOM_SEAL_API void bloom_seal_age_recipient_desc_free(bloom_seal_recipient_desc *desc);

/* Encrypts plaintext (plaintext_len bytes; NULL allowed iff len == 0) to one
 * or more age recipients (NUL-terminated strings). context may be NULL for
 * the default compatibility policy. Output is binary age v1 ciphertext. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_age_encrypt(
    const bloom_seal_context *context,
    const char *const *recipients, size_t recipient_count,
    const uint8_t *plaintext, size_t plaintext_len,
    bloom_seal_buf *out_ciphertext);

/* Passphrase encryption (scrypt). passphrase is explicit bytes/length (NULL
 * allowed iff length == 0, which is refused as INVALID_ARGUMENT); empty
 * passphrases are refused. Never pass real passphrases through argv or logs:
 * the library does not log or copy them into errors and wipes its internal
 * copies (best effort), but the caller owns the input buffer. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_age_encrypt_passphrase(
    const bloom_seal_context *context,
    const uint8_t *passphrase, size_t passphrase_len,
    const uint8_t *plaintext, size_t plaintext_len,
    bloom_seal_buf *out_ciphertext);

/*
 * Decrypts binary age v1 ciphertext (dearmor first; see bloom_seal_dearmor).
 * identities is an array of NUL-terminated identity strings (may be NULL/0 for
 * passphrase-only ciphertexts); passphrase may be NULL/0. At least one
 * identity or a passphrase is required. Decryption is all-or-nothing: the
 * complete plaintext is authenticated before *out_plaintext is written, so a
 * failure returns no partial plaintext. Caller should treat plaintext as
 * sensitive and wipe it (bloom_seal_buf_free wipes).
 */
BLOOM_SEAL_API bloom_seal_status bloom_seal_age_decrypt(
    const bloom_seal_context *context,
    const char *const *identities, size_t identity_count,
    const uint8_t *passphrase, size_t passphrase_len,
    const uint8_t *ciphertext, size_t ciphertext_len,
    bloom_seal_buf *out_plaintext);

/* Authenticates binary age ciphertext like decrypt() but discards plaintext
 * and returns only the status (no plaintext buffer is ever exposed; chunks are
 * authenticated into a discarding sink, so no plaintext copy is accumulated). */
BLOOM_SEAL_API bloom_seal_status bloom_seal_age_verify(
    const bloom_seal_context *context,
    const char *const *identities, size_t identity_count,
    const uint8_t *passphrase, size_t passphrase_len,
    const uint8_t *ciphertext, size_t ciphertext_len);

typedef struct bloom_seal_header_info {
    size_t struct_size;
    size_t header_bytes;
    uint8_t all_hybrid_pq; /* syntactic only; not a security attestation */
    bloom_seal_strlist recipient_types;
    bloom_seal_strlist unknown_recipient_types;
    bloom_seal_strlist deprecated_recipient_types;
} bloom_seal_header_info;

#define BLOOM_SEAL_HEADER_INFO_INIT { sizeof(bloom_seal_header_info), 0, 0, BLOOM_SEAL_STRLIST_INIT, BLOOM_SEAL_STRLIST_INIT, BLOOM_SEAL_STRLIST_INIT }

/* Parses an age header (unverified metadata) under the context policy. The
 * caller must call bloom_seal_header_info_free() on success. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_age_inspect(
    const bloom_seal_context *context,
    const uint8_t *ciphertext, size_t ciphertext_len,
    bloom_seal_header_info *out_info);
BLOOM_SEAL_API void bloom_seal_header_info_free(bloom_seal_header_info *info);

/* ASCII armor conversion (age armoring is not encryption). */
BLOOM_SEAL_API bloom_seal_status bloom_seal_armor(
    const uint8_t *input, size_t input_len, bloom_seal_buf *out_armored);
BLOOM_SEAL_API bloom_seal_status bloom_seal_dearmor(
    const uint8_t *input, size_t input_len, bloom_seal_buf *out_binary);

/* ------------------------------------------------------------------------- */
/* Native format v1 (EXPERIMENTAL; opt-in, never implicit)                    */
/* ------------------------------------------------------------------------- */

/* Same secret-export rules as the age functions: the in-memory generator's
 * *out_secret_identity is the only function returning a private native
 * identity; the file variant writes it exclusively (0600 on POSIX) and
 * returns only the public recipient. File format: "# public key: ..." and
 * "# fingerprint: ..." comment lines followed by the identity line. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_native_generate_identity(
    bloom_seal_native_suite suite,
    bloom_seal_buf *out_recipient,
    bloom_seal_buf *out_secret_identity);
BLOOM_SEAL_API bloom_seal_status bloom_seal_native_generate_identity_file(
    bloom_seal_native_suite suite,
    const char *identity_path,
    bloom_seal_buf *out_recipient);

/* Derives the canonical native recipient text from a native identity. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_native_derive_recipient(
    const char *identity, size_t identity_len, bloom_seal_buf *out_recipient);

typedef struct bloom_seal_native_key_info {
    size_t struct_size;
    uint16_t suite_id;         /* wire suite id: 0x0001 or 0x0002 */
    size_t public_key_bytes;   /* raw public key length */
    bloom_seal_buf suite_name;
    bloom_seal_buf fingerprint; /* 32 lowercase hex chars, informational */
} bloom_seal_native_key_info;

#define BLOOM_SEAL_NATIVE_KEY_INFO_INIT { sizeof(bloom_seal_native_key_info), 0, 0, BLOOM_SEAL_BUF_INIT, BLOOM_SEAL_BUF_INIT }

BLOOM_SEAL_API bloom_seal_status bloom_seal_native_describe_recipient(
    const char *recipient, size_t recipient_len, bloom_seal_native_key_info *out_info);
BLOOM_SEAL_API void bloom_seal_native_key_info_free(bloom_seal_native_key_info *info);

/* Syntax predicates; *out_is receives 1 or 0. Text need not be NUL-terminated. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_native_is_recipient(
    const char *text, size_t text_len, int *out_is);
BLOOM_SEAL_API bloom_seal_status bloom_seal_native_is_identity(
    const char *text, size_t text_len, int *out_is);

/* Native v1 encryption. Recipients must all belong to one native suite; age
 * recipients, mixed suites and policy violations fail before any output is
 * produced. Git-style NativeError classes map to POLICY, LIMIT_EXCEEDED,
 * UNSUPPORTED, AUTHENTICATION, FORMAT, RANGE or INVALID_ARGUMENT. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_native_encrypt(
    const bloom_seal_context *context,
    const char *const *recipients, size_t recipient_count,
    const uint8_t *plaintext, size_t plaintext_len,
    bloom_seal_buf *out_ciphertext);

/* Transactional native decryption: *out_plaintext is written only if the
 * header tag, every chunk, finality and EOF all authenticate. On POSIX the
 * authenticated plaintext is staged in a private anonymous 0600 temporary file
 * (in TMPDIR or /tmp, unlinked immediately, overwritten with zeros and
 * truncated before close on a best-effort basis); plan for temporary-disk space
 * proportional to the plaintext for large inputs. Non-native identity strings
 * are ignored; malformed native-looking identities fail. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_native_decrypt(
    const bloom_seal_context *context,
    const char *const *identities, size_t identity_count,
    const uint8_t *ciphertext, size_t ciphertext_len,
    bloom_seal_buf *out_plaintext);

/* Authenticates native ciphertext like decrypt() without returning plaintext.
 * The plaintext is verified into a discarding sink and is not buffered in
 * memory or staged in a temporary file. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_native_verify(
    const bloom_seal_context *context,
    const char *const *identities, size_t identity_count,
    const uint8_t *ciphertext, size_t ciphertext_len);

typedef struct bloom_seal_native_header_info {
    size_t struct_size;
    uint16_t suite_id;
    uint16_t recipient_count;
    uint16_t ext_len;
    uint8_t has_noncritical_extensions;
    size_t header_len;
    size_t header_bytes; /* 25 + header_len */
    bloom_seal_buf suite_name;
} bloom_seal_native_header_info;

#define BLOOM_SEAL_NATIVE_HEADER_INFO_INIT { sizeof(bloom_seal_native_header_info), 0, 0, 0, 0, 0, 0, BLOOM_SEAL_BUF_INIT }

/* Unverified native header metadata (steps 1-12 only; never an attestation). */
BLOOM_SEAL_API bloom_seal_status bloom_seal_native_inspect(
    const bloom_seal_context *context,
    const uint8_t *ciphertext, size_t ciphertext_len,
    bloom_seal_native_header_info *out_info);
BLOOM_SEAL_API void bloom_seal_native_header_info_free(bloom_seal_native_header_info *info);

/* ------------------------------------------------------------------------- */
/* Authenticated random-access reader                                         */
/* ------------------------------------------------------------------------- */

typedef struct bloom_seal_reader bloom_seal_reader;

typedef struct bloom_seal_reader_state {
    size_t struct_size;
    uint64_t plaintext_size;
    uint64_t chunk_size;
    uint64_t chunk_count;
    uint64_t authenticated_chunks;
    uint8_t whole_file_verified;       /* every chunk authenticated at least once */
    uint8_t final_chunk_authenticated; /* 0 after an authentication failure */
} bloom_seal_reader_state;

#define BLOOM_SEAL_READER_STATE_INIT { sizeof(bloom_seal_reader_state), 0, 0, 0, 0, 0, 0 }

/*
 * Opens a binary age or native ciphertext FILE for authenticated random
 * access. The file must remain immutable for the reader's lifetime (the
 * reader seeks the file itself and cannot detect modifications that are later
 * reverted or that touch only unread chunks). Armored age files must be
 * dearmored first. format selects age/native explicitly or BLOOM_SEAL_FORMAT_AUTO
 * (native magic -> native, otherwise age). identities/passphrase are as for
 * decrypt; at least one credential is required. Opening authenticates the
 * header and final chunk; other chunks authenticate when read. The context's
 * allocator is copied into the reader and used for returned buffers.
 */
BLOOM_SEAL_API bloom_seal_status bloom_seal_reader_open(
    const bloom_seal_context *context,
    const char *path,
    bloom_seal_format format,
    const char *const *identities, size_t identity_count,
    const uint8_t *passphrase, size_t passphrase_len,
    bloom_seal_reader **out_reader);

/* Plaintext size derived from the authenticated final chunk. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_reader_size(
    const bloom_seal_reader *reader, uint64_t *out_size);
BLOOM_SEAL_API bloom_seal_status bloom_seal_reader_chunk_count(
    const bloom_seal_reader *reader, uint64_t *out_chunk_count);

/* Snapshot of verification status. After an authentication failure during
 * read/verify_all the reader is invalidated: status reports zero
 * authenticated chunks, final_chunk_authenticated = 0 and
 * whole_file_verified = 0, and every later read/verify_all fails with
 * BLOOM_SEAL_ERR_AUTHENTICATION. Partial reads never verify unread chunks.
 * The reader is NOT thread-safe. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_reader_status(
    const bloom_seal_reader *reader, bloom_seal_reader_state *out_status);

/* Authenticates and decrypts only the chunks covering [offset, offset+length)
 * and returns that plaintext range. Out-of-range or overflowing ranges fail
 * with BLOOM_SEAL_ERR_RANGE. length may be 0 (returns an empty buffer). */
BLOOM_SEAL_API bloom_seal_status bloom_seal_reader_read(
    bloom_seal_reader *reader, uint64_t offset, uint64_t length,
    bloom_seal_buf *out_plaintext);

/* Authenticates every chunk in order; status().whole_file_verified becomes 1. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_reader_verify_all(bloom_seal_reader *reader);

/* Wipes the decrypted file key held by the reader and releases it. NULL is a
 * no-op. The reader must not be used afterwards. */
BLOOM_SEAL_API void bloom_seal_reader_close(bloom_seal_reader *reader);

/* ------------------------------------------------------------------------- */
/* Detached signatures (EXPERIMENTAL, bloom-seal/signature/v1)                */
/* ------------------------------------------------------------------------- */

/* Runtime availability via the OpenSSL provider (never throws; 0 for unknown). */
BLOOM_SEAL_API int bloom_seal_signature_algorithm_available(bloom_seal_signature_algorithm algorithm);
/* "ed25519", "ml-dsa-65", "ml-dsa-87", or NULL for unknown values. Static. */
BLOOM_SEAL_API const char *bloom_seal_signature_algorithm_name(bloom_seal_signature_algorithm algorithm);

/* Signing key generation. *out_secret_identity is the only secret output
 * (wiped by bloom_seal_buf_free); *out_public_key is the canonical public key.
 * The file variant writes a CLI-compatible signing identity file exclusively
 * (no clobber, mode 0600 on POSIX) and returns only the public key. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_generate_key(
    bloom_seal_signature_algorithm algorithm,
    bloom_seal_buf *out_public_key,
    bloom_seal_buf *out_secret_identity);
BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_generate_key_file(
    bloom_seal_signature_algorithm algorithm,
    const char *identity_path,
    bloom_seal_buf *out_public_key);

/* Derives the canonical public key from a signing identity string. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_derive_public_key(
    const char *identity, size_t identity_len, bloom_seal_buf *out_public_key);

typedef struct bloom_seal_signing_key_info {
    size_t struct_size;
    uint16_t algorithm;      /* bloom_seal_signature_algorithm value */
    size_t public_key_bytes; /* raw public key length */
    bloom_seal_buf public_key;
    bloom_seal_buf fingerprint; /* 32 lowercase hex characters (key id) */
} bloom_seal_signing_key_info;

#define BLOOM_SEAL_SIGNING_KEY_INFO_INIT { sizeof(bloom_seal_signing_key_info), 0, 0, BLOOM_SEAL_BUF_INIT, BLOOM_SEAL_BUF_INIT }

BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_describe_public_key(
    const char *public_key, size_t public_key_len, bloom_seal_signing_key_info *out_info);
BLOOM_SEAL_API void bloom_seal_signing_key_info_free(bloom_seal_signing_key_info *info);

BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_is_public_key(
    const char *text, size_t text_len, int *out_is);
BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_is_identity(
    const char *text, size_t text_len, int *out_is);

/* Streams the in-memory payload through SHA-256 and produces the canonical
 * detached signature envelope. The signing identity is secret input. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_detached(
    const char *identity, size_t identity_len,
    const uint8_t *payload, size_t payload_len,
    bloom_seal_buf *out_signature);

typedef struct bloom_seal_signature_info {
    size_t struct_size;
    uint16_t algorithm;
    uint64_t payload_size;
    size_t signature_bytes;
    bloom_seal_buf key_id;
    bloom_seal_buf payload_sha256;
} bloom_seal_signature_info;

#define BLOOM_SEAL_SIGNATURE_INFO_INIT { sizeof(bloom_seal_signature_info), 0, 0, 0, BLOOM_SEAL_BUF_INIT, BLOOM_SEAL_BUF_INIT }

/* Strictly parses a detached signature envelope (malformed -> SIGNATURE). */
BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_parse_detached(
    const uint8_t *signature, size_t signature_len, bloom_seal_signature_info *out_info);
BLOOM_SEAL_API void bloom_seal_signature_info_free(bloom_seal_signature_info *info);

typedef struct bloom_seal_signature_verification {
    size_t struct_size;
    uint8_t verified;
    uint16_t algorithm;
    uint64_t payload_size;
    bloom_seal_buf key_id;
    bloom_seal_buf trusted_public_key;
    bloom_seal_buf payload_sha256;
} bloom_seal_signature_verification;

#define BLOOM_SEAL_SIGNATURE_VERIFICATION_INIT { sizeof(bloom_seal_signature_verification), 0, 0, 0, BLOOM_SEAL_BUF_INIT, BLOOM_SEAL_BUF_INIT, BLOOM_SEAL_BUF_INIT }

/*
 * Verifies a detached signature over payload against an EXPLICIT, non-empty
 * list of trusted public key strings. There is no accept-any-key mode.
 * Status: OK when verified (out_verification, if non-NULL, describes the
 * trusted signer); BLOOM_SEAL_ERR_SIGNATURE for malformed signature, untrusted
 * signer, invalid signature or payload mismatch; BLOOM_SEAL_ERR_INVALID_ARGUMENT
 * for an empty trust list or invalid trusted-key string / empty inputs;
 * BLOOM_SEAL_ERR_UNSUPPORTED when the signature algorithm's provider is
 * unavailable. out_verification is optional and only written on success.
 */
BLOOM_SEAL_API bloom_seal_status bloom_seal_sign_verify_detached(
    const uint8_t *payload, size_t payload_len,
    const uint8_t *signature, size_t signature_len,
    const char *const *trusted_public_keys, size_t trusted_count,
    bloom_seal_signature_verification *out_verification);
BLOOM_SEAL_API void bloom_seal_signature_verification_free(
    bloom_seal_signature_verification *verification);

/* ------------------------------------------------------------------------- */
/* Encrypted archive container (EXPERIMENTAL, bloom-seal/archive/v1)          */
/* ------------------------------------------------------------------------- */

#define BLOOM_SEAL_ARCHIVE_ENTRY_FILE 1u
#define BLOOM_SEAL_ARCHIVE_ENTRY_DIRECTORY 2u

/* Limits for the archive layer. struct_size must be set; pass NULL for the
 * defaults. A zero field selects that field's default (65536 entries, 16 MiB
 * manifest, 4096-byte path, depth 64, 255-byte component, 64 GiB per entry,
 * 256 GiB total). */
typedef struct bloom_seal_archive_policy {
    size_t struct_size;
    size_t max_entries;
    size_t max_manifest_bytes;
    size_t max_path_bytes;
    size_t max_path_depth;
    size_t max_component_bytes;
    uint64_t max_entry_bytes;
    uint64_t max_total_bytes;
} bloom_seal_archive_policy;

#define BLOOM_SEAL_ARCHIVE_POLICY_INIT { sizeof(bloom_seal_archive_policy), 0, 0, 0, 0, 0, 0, 0 }

/*
 * The archive layer is a plaintext container (header + canonical manifest +
 * concatenated entry bytes) that callers encrypt/decrypt with the age or
 * native functions above; it adds no cipher of its own. The C ABI archive
 * functions operate on in-memory plaintext archive buffers and therefore hold
 * the container (and during create/extract one internal copy) in memory.
 */
BLOOM_SEAL_API bloom_seal_status bloom_seal_archive_create_plain(
    const char *root_directory, const bloom_seal_archive_policy *policy,
    bloom_seal_buf *out_plain);

typedef struct bloom_seal_archive_entry {
    const char *path;   /* canonical relative path; owned by the list */
    const char *sha256; /* 64 lowercase hex chars, or "" for directories; owned by the list */
    uint64_t size;
    uint64_t data_offset; /* offset within the entry-data region (from data_offset of list) */
    uint16_t mode;
    uint8_t type;        /* BLOOM_SEAL_ARCHIVE_ENTRY_FILE or _DIRECTORY */
} bloom_seal_archive_entry;

typedef struct bloom_seal_archive_list {
    size_t struct_size;
    bloom_seal_archive_entry *entries; /* owned; free with bloom_seal_archive_list_free */
    size_t count;
    uint64_t manifest_bytes;
    uint64_t data_offset;    /* 30 + manifest_bytes */
    uint64_t plaintext_size; /* data_offset + sum of file sizes */
    uint64_t total_file_bytes;
} bloom_seal_archive_list;

#define BLOOM_SEAL_ARCHIVE_LIST_INIT { sizeof(bloom_seal_archive_list), NULL, 0, 0, 0, 0, 0 }

/* Validates header + manifest canonicality/limits and lists all entries. The
 * plaintext size must match the manifest exactly. Does not hash entry
 * contents. */
BLOOM_SEAL_API bloom_seal_status bloom_seal_archive_list_plain(
    const uint8_t *plain, size_t plain_len,
    const bloom_seal_archive_policy *policy,
    bloom_seal_archive_list *out_list);
BLOOM_SEAL_API void bloom_seal_archive_list_free(bloom_seal_archive_list *list);

typedef struct bloom_seal_archive_extract_result {
    size_t struct_size;
    bloom_seal_strlist extracted; /* paths published, canonical manifest order */
    size_t selected_entries;
    size_t total_entries;
    size_t verified_entries;
    uint8_t whole_archive_verified; /* all entries selected and all file hashes verified */
} bloom_seal_archive_extract_result;

#define BLOOM_SEAL_ARCHIVE_EXTRACT_RESULT_INIT { sizeof(bloom_seal_archive_extract_result), BLOOM_SEAL_STRLIST_INIT, 0, 0, 0, 0 }

/*
 * Transactionally extracts entries from a validated plaintext archive into an
 * existing directory. selected_entries may be NULL/0 to extract everything;
 * otherwise each string selects an exact file or directory subtree (missing
 * selection -> BLOOM_SEAL_ERR_ARCHIVE). Staging, hash verification, no-clobber
 * preflight, publication and rollback follow the core archive rules; nothing
 * is published on failure. Existing destinations fail with
 * BLOOM_SEAL_ERR_ARCHIVE or BLOOM_SEAL_ERR_IO (see the C++ library notes).
 * The caller must call bloom_seal_archive_extract_result_free() on success.
 */
BLOOM_SEAL_API bloom_seal_status bloom_seal_archive_extract_plain(
    const uint8_t *plain, size_t plain_len,
    const char *destination_directory,
    const char *const *selected_entries, size_t selected_count,
    const bloom_seal_archive_policy *policy,
    bloom_seal_archive_extract_result *out_result);
BLOOM_SEAL_API void bloom_seal_archive_extract_result_free(
    bloom_seal_archive_extract_result *result);

/*
 * Authenticated-range-style read from a plaintext archive buffer: copies
 * length bytes starting at offset within the named FILE entry. The manifest
 * is re-validated on each call. Out-of-range/overflowing ranges fail with
 * BLOOM_SEAL_ERR_RANGE; a missing entry or directory selection fails with
 * BLOOM_SEAL_ERR_ARCHIVE. When the requested range covers the complete entry
 * (offset == 0 && length == entry size), the entry's SHA-256 is verified
 * against the manifest before returning data (mismatch -> ARCHIVE); partial
 * ranges are not hash-verified. The caller should have authenticated the
 * outer ciphertext (for example by decrypting with the transactional decrypt
 * functions) before trusting plaintext archive bytes.
 */
BLOOM_SEAL_API bloom_seal_status bloom_seal_archive_read_plain(
    const uint8_t *plain, size_t plain_len,
    const char *entry_path,
    uint64_t offset, uint64_t length,
    const bloom_seal_archive_policy *policy,
    bloom_seal_buf *out_data);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* BLOOM_SEAL_H */
