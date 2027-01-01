//! Raw FFI declarations for the bloom-seal stable C ABI (ABI 1.0).
//!
//! Layouts mirror include/bloom/seal/bloom_seal.h exactly. All functions catch
//! every exception at the C boundary and return a `bloom_seal_status`; no Rust
//! unwind may cross into C (these are plain `extern "C"` calls with no
//! callbacks).
#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_int, c_uint, c_void};

pub type bloom_seal_status = c_int;

pub const BLOOM_SEAL_OK: bloom_seal_status = 0;
pub const BLOOM_SEAL_ERR_INVALID_ARGUMENT: bloom_seal_status = 1;
pub const BLOOM_SEAL_ERR_INVALID_STATE: bloom_seal_status = 2;
pub const BLOOM_SEAL_ERR_ABI_MISMATCH: bloom_seal_status = 3;
pub const BLOOM_SEAL_ERR_UNSUPPORTED: bloom_seal_status = 4;
pub const BLOOM_SEAL_ERR_OUT_OF_MEMORY: bloom_seal_status = 5;
pub const BLOOM_SEAL_ERR_AUTHENTICATION: bloom_seal_status = 6;
pub const BLOOM_SEAL_ERR_POLICY: bloom_seal_status = 7;
pub const BLOOM_SEAL_ERR_SIGNATURE: bloom_seal_status = 8;
pub const BLOOM_SEAL_ERR_ARCHIVE: bloom_seal_status = 9;
pub const BLOOM_SEAL_ERR_FORMAT: bloom_seal_status = 10;
pub const BLOOM_SEAL_ERR_LIMIT_EXCEEDED: bloom_seal_status = 11;
pub const BLOOM_SEAL_ERR_RANGE: bloom_seal_status = 12;
pub const BLOOM_SEAL_ERR_IO: bloom_seal_status = 13;
pub const BLOOM_SEAL_ERR_OVERWRITE_REFUSED: bloom_seal_status = 14;
pub const BLOOM_SEAL_ERR_INTERNAL: bloom_seal_status = 15;

pub const BLOOM_SEAL_PROFILE_COMPATIBILITY: c_int = 0;
pub const BLOOM_SEAL_PROFILE_HYBRID_ONLY: c_int = 1;
pub const BLOOM_SEAL_PROFILE_LEGACY_DECRYPT_ONLY: c_int = 2;

pub const BLOOM_SEAL_RECIPIENT_HYBRID_PQ: c_int = 0;
pub const BLOOM_SEAL_RECIPIENT_LEGACY_X25519: c_int = 1;

pub const BLOOM_SEAL_NATIVE_SUITE_XWING: c_int = 0x0001;
pub const BLOOM_SEAL_NATIVE_SUITE_MLKEM768_P256: c_int = 0x0002;

pub const BLOOM_SEAL_FORMAT_AUTO: c_int = 0;
pub const BLOOM_SEAL_FORMAT_AGE: c_int = 1;
pub const BLOOM_SEAL_FORMAT_NATIVE: c_int = 2;

pub const BLOOM_SEAL_SIG_ED25519: c_int = 0x0001;

pub const BLOOM_SEAL_ARCHIVE_ENTRY_FILE: u8 = 1;

#[repr(C)]
pub struct bloom_seal_buf {
    pub data: *mut u8,
    pub len: usize,
}

impl bloom_seal_buf {
    pub fn empty() -> Self {
        Self { data: std::ptr::null_mut(), len: 0 }
    }
}

#[repr(C)]
pub struct bloom_seal_strlist {
    pub items: *mut *mut c_char,
    pub count: usize,
    pub reserved: usize,
}

impl bloom_seal_strlist {
    pub fn empty() -> Self {
        Self { items: std::ptr::null_mut(), count: 0, reserved: 0 }
    }
}

#[repr(C)]
pub struct bloom_seal_context_options {
    pub struct_size: usize,
    pub profile: c_int,
    pub allow_legacy_encryption: u8,
    pub require_pq: u8,
    pub allow_plugins: u8,
    pub reject_unknown_stanzas: u8,
    pub scrypt_max_log_n: u32,
    pub max_header_bytes: usize,
    pub max_recipients: usize,
    pub max_recipient_attempts: usize,
    pub native_suite_mask: u32,
    pub native_max_header_bytes: u32,
    pub native_max_recipients: u32,
    pub native_max_ext_bytes: u32,
    pub native_max_chunks: u64,
    pub native_max_unwrap_attempts: u32,
    pub native_reject_unknown_noncritical_extensions: u8,
    pub allocator: *const c_void,
}

impl bloom_seal_context_options {
    pub fn new(profile: c_int) -> Self {
        Self {
            struct_size: std::mem::size_of::<Self>(),
            profile,
            allow_legacy_encryption: 0,
            require_pq: 0,
            allow_plugins: 0,
            reject_unknown_stanzas: 0,
            scrypt_max_log_n: 0,
            max_header_bytes: 0,
            max_recipients: 0,
            max_recipient_attempts: 0,
            native_suite_mask: 0,
            native_max_header_bytes: 0,
            native_max_recipients: 0,
            native_max_ext_bytes: 0,
            native_max_chunks: 0,
            native_max_unwrap_attempts: 0,
            native_reject_unknown_noncritical_extensions: 0,
            allocator: std::ptr::null(),
        }
    }
}

#[repr(C)]
pub struct bloom_seal_reader_state {
    pub struct_size: usize,
    pub plaintext_size: u64,
    pub chunk_size: u64,
    pub chunk_count: u64,
    pub authenticated_chunks: u64,
    pub whole_file_verified: u8,
    pub final_chunk_authenticated: u8,
}

impl bloom_seal_reader_state {
    pub fn new() -> Self {
        Self {
            struct_size: std::mem::size_of::<Self>(),
            plaintext_size: 0,
            chunk_size: 0,
            chunk_count: 0,
            authenticated_chunks: 0,
            whole_file_verified: 0,
            final_chunk_authenticated: 0,
        }
    }
}

#[repr(C)]
pub struct bloom_seal_signature_info {
    pub struct_size: usize,
    pub algorithm: u16,
    pub payload_size: u64,
    pub signature_bytes: usize,
    pub key_id: bloom_seal_buf,
    pub payload_sha256: bloom_seal_buf,
}

impl bloom_seal_signature_info {
    pub fn new() -> Self {
        Self {
            struct_size: std::mem::size_of::<Self>(),
            algorithm: 0,
            payload_size: 0,
            signature_bytes: 0,
            key_id: bloom_seal_buf::empty(),
            payload_sha256: bloom_seal_buf::empty(),
        }
    }
}

#[repr(C)]
pub struct bloom_seal_signature_verification {
    pub struct_size: usize,
    pub verified: u8,
    pub algorithm: u16,
    pub payload_size: u64,
    pub key_id: bloom_seal_buf,
    pub trusted_public_key: bloom_seal_buf,
    pub payload_sha256: bloom_seal_buf,
}

impl bloom_seal_signature_verification {
    pub fn new() -> Self {
        Self {
            struct_size: std::mem::size_of::<Self>(),
            verified: 0,
            algorithm: 0,
            payload_size: 0,
            key_id: bloom_seal_buf::empty(),
            trusted_public_key: bloom_seal_buf::empty(),
            payload_sha256: bloom_seal_buf::empty(),
        }
    }
}

#[repr(C)]
pub struct bloom_seal_archive_entry {
    pub path: *const c_char,
    pub sha256: *const c_char,
    pub size: u64,
    pub data_offset: u64,
    pub mode: u16,
    pub entry_type: u8,
}

#[repr(C)]
pub struct bloom_seal_archive_list {
    pub struct_size: usize,
    pub entries: *mut bloom_seal_archive_entry,
    pub count: usize,
    pub manifest_bytes: u64,
    pub data_offset: u64,
    pub plaintext_size: u64,
    pub total_file_bytes: u64,
}

impl bloom_seal_archive_list {
    pub fn new() -> Self {
        Self {
            struct_size: std::mem::size_of::<Self>(),
            entries: std::ptr::null_mut(),
            count: 0,
            manifest_bytes: 0,
            data_offset: 0,
            plaintext_size: 0,
            total_file_bytes: 0,
        }
    }
}

#[repr(C)]
pub struct bloom_seal_archive_extract_result {
    pub struct_size: usize,
    pub extracted: bloom_seal_strlist,
    pub selected_entries: usize,
    pub total_entries: usize,
    pub verified_entries: usize,
    pub whole_archive_verified: u8,
}

impl bloom_seal_archive_extract_result {
    pub fn new() -> Self {
        Self {
            struct_size: std::mem::size_of::<Self>(),
            extracted: bloom_seal_strlist::empty(),
            selected_entries: 0,
            total_entries: 0,
            verified_entries: 0,
            whole_archive_verified: 0,
        }
    }
}

extern "C" {
    pub fn bloom_seal_abi_version() -> u32;
    pub fn bloom_seal_version() -> *const c_char;
    pub fn bloom_seal_abi_version_string() -> *const c_char;
    pub fn bloom_seal_status_name(status: bloom_seal_status) -> *const c_char;
    pub fn bloom_seal_strerror(status: bloom_seal_status) -> *const c_char;
    pub fn bloom_seal_last_error_message() -> *const c_char;
    pub fn bloom_seal_clear_error();
    pub fn bloom_seal_buf_free(buf: *mut bloom_seal_buf);
    pub fn bloom_seal_strlist_free(list: *mut bloom_seal_strlist);

    pub fn bloom_seal_context_create(
        options: *const bloom_seal_context_options,
        out_context: *mut *mut c_void,
    ) -> bloom_seal_status;
    pub fn bloom_seal_context_free(context: *mut c_void);

    pub fn bloom_seal_age_generate_identity(
        kind: c_int,
        out_recipient: *mut bloom_seal_buf,
        out_secret_identity: *mut bloom_seal_buf,
    ) -> bloom_seal_status;
    pub fn bloom_seal_age_generate_identity_file(
        kind: c_int,
        identity_path: *const c_char,
        out_recipient: *mut bloom_seal_buf,
    ) -> bloom_seal_status;
    pub fn bloom_seal_age_derive_recipient(
        identity: *const c_char,
        identity_len: usize,
        out_recipient: *mut bloom_seal_buf,
    ) -> bloom_seal_status;
    pub fn bloom_seal_age_encrypt(
        context: *const c_void,
        recipients: *const *const c_char,
        recipient_count: usize,
        plaintext: *const u8,
        plaintext_len: usize,
        out_ciphertext: *mut bloom_seal_buf,
    ) -> bloom_seal_status;
    pub fn bloom_seal_age_encrypt_passphrase(
        context: *const c_void,
        passphrase: *const u8,
        passphrase_len: usize,
        plaintext: *const u8,
        plaintext_len: usize,
        out_ciphertext: *mut bloom_seal_buf,
    ) -> bloom_seal_status;
    pub fn bloom_seal_age_decrypt(
        context: *const c_void,
        identities: *const *const c_char,
        identity_count: usize,
        passphrase: *const u8,
        passphrase_len: usize,
        ciphertext: *const u8,
        ciphertext_len: usize,
        out_plaintext: *mut bloom_seal_buf,
    ) -> bloom_seal_status;

    pub fn bloom_seal_native_generate_identity(
        suite: c_int,
        out_recipient: *mut bloom_seal_buf,
        out_secret_identity: *mut bloom_seal_buf,
    ) -> bloom_seal_status;
    pub fn bloom_seal_native_encrypt(
        context: *const c_void,
        recipients: *const *const c_char,
        recipient_count: usize,
        plaintext: *const u8,
        plaintext_len: usize,
        out_ciphertext: *mut bloom_seal_buf,
    ) -> bloom_seal_status;
    pub fn bloom_seal_native_decrypt(
        context: *const c_void,
        identities: *const *const c_char,
        identity_count: usize,
        ciphertext: *const u8,
        ciphertext_len: usize,
        out_plaintext: *mut bloom_seal_buf,
    ) -> bloom_seal_status;

    pub fn bloom_seal_reader_open(
        context: *const c_void,
        path: *const c_char,
        format: c_int,
        identities: *const *const c_char,
        identity_count: usize,
        passphrase: *const u8,
        passphrase_len: usize,
        out_reader: *mut *mut c_void,
    ) -> bloom_seal_status;
    pub fn bloom_seal_reader_size(reader: *const c_void, out_size: *mut u64) -> bloom_seal_status;
    pub fn bloom_seal_reader_chunk_count(reader: *const c_void, out_chunk_count: *mut u64) -> bloom_seal_status;
    pub fn bloom_seal_reader_status(
        reader: *const c_void,
        out_status: *mut bloom_seal_reader_state,
    ) -> bloom_seal_status;
    pub fn bloom_seal_reader_read(
        reader: *mut c_void,
        offset: u64,
        length: u64,
        out_plaintext: *mut bloom_seal_buf,
    ) -> bloom_seal_status;
    pub fn bloom_seal_reader_verify_all(reader: *mut c_void) -> bloom_seal_status;
    pub fn bloom_seal_reader_close(reader: *mut c_void);

    pub fn bloom_seal_sign_generate_key(
        algorithm: c_int,
        out_public_key: *mut bloom_seal_buf,
        out_secret_identity: *mut bloom_seal_buf,
    ) -> bloom_seal_status;
    pub fn bloom_seal_sign_detached(
        identity: *const c_char,
        identity_len: usize,
        payload: *const u8,
        payload_len: usize,
        out_signature: *mut bloom_seal_buf,
    ) -> bloom_seal_status;
    pub fn bloom_seal_sign_parse_detached(
        signature: *const u8,
        signature_len: usize,
        out_info: *mut bloom_seal_signature_info,
    ) -> bloom_seal_status;
    pub fn bloom_seal_signature_info_free(info: *mut bloom_seal_signature_info);
    pub fn bloom_seal_sign_verify_detached(
        payload: *const u8,
        payload_len: usize,
        signature: *const u8,
        signature_len: usize,
        trusted_public_keys: *const *const c_char,
        trusted_count: usize,
        out_verification: *mut bloom_seal_signature_verification,
    ) -> bloom_seal_status;
    pub fn bloom_seal_signature_verification_free(verification: *mut bloom_seal_signature_verification);

    pub fn bloom_seal_archive_create_plain(
        root_directory: *const c_char,
        policy: *const c_void,
        out_plain: *mut bloom_seal_buf,
    ) -> bloom_seal_status;
    pub fn bloom_seal_archive_list_plain(
        plain: *const u8,
        plain_len: usize,
        policy: *const c_void,
        out_list: *mut bloom_seal_archive_list,
    ) -> bloom_seal_status;
    pub fn bloom_seal_archive_list_free(list: *mut bloom_seal_archive_list);
    pub fn bloom_seal_archive_extract_plain(
        plain: *const u8,
        plain_len: usize,
        destination_directory: *const c_char,
        selected_entries: *const *const c_char,
        selected_count: usize,
        policy: *const c_void,
        out_result: *mut bloom_seal_archive_extract_result,
    ) -> bloom_seal_status;
    pub fn bloom_seal_archive_extract_result_free(result: *mut bloom_seal_archive_extract_result);
    pub fn bloom_seal_archive_read_plain(
        plain: *const u8,
        plain_len: usize,
        entry_path: *const c_char,
        offset: u64,
        length: u64,
        policy: *const c_void,
        out_data: *mut bloom_seal_buf,
    ) -> bloom_seal_status;
}

// Compile-time sanity: the ABI header defines BLOOM_SEAL_ABI_VERSION as
// (major << 16) | minor with major 1, minor 0.
pub const BLOOM_SEAL_ABI_VERSION: u32 = (1 << 16) | 0;

#[allow(dead_code)]
fn _assert_types(_: c_uint) {}
