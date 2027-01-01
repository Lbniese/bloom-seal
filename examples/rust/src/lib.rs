//! Safe Rust wrapper example for the bloom-seal stable C ABI (ABI 1.0).
//!
//! Ownership is enforced with RAII: `Buffer`, `SecretBuffer`, `Context`,
//! `Reader` and the structured-result guards free (and thereby wipe) native
//! resources in `Drop`, so early `?` returns cannot leak. Secret material is
//! only exposed through `SecretBuffer`, whose `Debug` output is redacted.
//! No third-party crates are required.

pub mod ffi;

use ffi::*;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fmt;
use std::path::Path;
use std::ptr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BloomError {
    pub status: i32,
    pub status_name: String,
    pub detail: String,
}

impl fmt::Display for BloomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.status_name, self.status, self.detail)
    }
}
impl std::error::Error for BloomError {}

fn c_text(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned()
}

fn invalid_argument(what: &str) -> BloomError {
    BloomError {
        status: 1,
        status_name: "BLOOM_SEAL_ERR_INVALID_ARGUMENT".to_string(),
        detail: what.to_string(),
    }
}

/// Converts a status into a Result. On failure the thread-local detail
/// message is copied immediately (it is valid until the next failing call on
/// this thread). The detail never contains private keys or passphrases.
fn check(status: bloom_seal_status) -> Result<(), BloomError> {
    if status == BLOOM_SEAL_OK {
        Ok(())
    } else {
        let name = c_text(unsafe { bloom_seal_status_name(status) });
        let detail = c_text(unsafe { bloom_seal_last_error_message() });
        Err(BloomError { status, status_name: name, detail })
    }
}

pub fn product_version() -> String {
    c_text(unsafe { bloom_seal_version() })
}
pub fn runtime_abi_version() -> u32 {
    unsafe { bloom_seal_abi_version() }
}
pub fn runtime_abi_version_string() -> String {
    c_text(unsafe { bloom_seal_abi_version_string() })
}
pub fn expected_abi_version() -> u32 {
    BLOOM_SEAL_ABI_VERSION
}
pub fn strerror(status: i32) -> String {
    c_text(unsafe { bloom_seal_strerror(status) })
}

// --- RAII buffers ------------------------------------------------------------

pub struct Buffer {
    raw: bloom_seal_buf,
}

impl Buffer {
    fn from_raw(raw: bloom_seal_buf) -> Self {
        Self { raw }
    }
    pub fn as_bytes(&self) -> &[u8] {
        if self.raw.data.is_null() || self.raw.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.raw.data, self.raw.len) }
        }
    }
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).expect("library returned non-UTF-8 text")
    }
    pub fn len(&self) -> usize {
        self.raw.len
    }
    pub fn is_empty(&self) -> bool {
        self.raw.len == 0
    }
}
impl Drop for Buffer {
    fn drop(&mut self) {
        unsafe { bloom_seal_buf_free(&mut self.raw) }
    }
}
impl fmt::Debug for Buffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<Buffer length={}>", self.raw.len)
    }
}

/// Private key material (generated in memory). Debug output is redacted and
/// the native buffer is wiped by `bloom_seal_buf_free` on drop.
pub struct SecretBuffer {
    raw: bloom_seal_buf,
}

impl SecretBuffer {
    fn from_raw(raw: bloom_seal_buf) -> Self {
        Self { raw }
    }
    /// Deliberately named: returns the secret text for use with signing or
    /// decryption calls. Do not log the returned string.
    pub fn expose_secret(&self) -> &str {
        if self.raw.data.is_null() || self.raw.len == 0 {
            ""
        } else {
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(self.raw.data, self.raw.len) })
                .expect("library returned non-UTF-8 secret text")
        }
    }
}
impl Drop for SecretBuffer {
    fn drop(&mut self) {
        unsafe { bloom_seal_buf_free(&mut self.raw) }
    }
}
impl fmt::Debug for SecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<SecretBuffer length={} redacted>", self.raw.len)
    }
}

// --- Context -----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Compatibility,
    HybridOnly,
    LegacyDecryptOnly,
}

impl Profile {
    fn as_c(self) -> c_int {
        match self {
            Profile::Compatibility => BLOOM_SEAL_PROFILE_COMPATIBILITY,
            Profile::HybridOnly => BLOOM_SEAL_PROFILE_HYBRID_ONLY,
            Profile::LegacyDecryptOnly => BLOOM_SEAL_PROFILE_LEGACY_DECRYPT_ONLY,
        }
    }
}

/// Immutable policy context (opaque handle). Shareable across threads by
/// reference; never mutated after creation.
pub struct Context {
    handle: *mut c_void,
}

impl Context {
    pub fn new(profile: Profile) -> Result<Self, BloomError> {
        let options = bloom_seal_context_options::new(profile.as_c());
        Self::from_options(&options)
    }
    pub fn from_options(options: &bloom_seal_context_options) -> Result<Self, BloomError> {
        let mut handle: *mut c_void = ptr::null_mut();
        check(unsafe { bloom_seal_context_create(options, &mut handle) })?;
        Ok(Self { handle })
    }
    fn as_ptr(&self) -> *const c_void {
        self.handle
    }
}
impl Drop for Context {
    fn drop(&mut self) {
        unsafe { bloom_seal_context_free(self.handle) }
    }
}
// The context is immutable; sharing it across threads is documented as safe.
unsafe impl Sync for Context {}
unsafe impl Send for Context {}

// --- helpers -----------------------------------------------------------------

fn path_cstring(path: &Path) -> Result<CString, BloomError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid_argument("path contains NUL"))
    }
    #[cfg(not(unix))]
    {
        let text = path.to_str().ok_or_else(|| invalid_argument("path is not valid UTF-8"))?;
        CString::new(text).map_err(|_| invalid_argument("path contains NUL"))
    }
}

fn make_args(values: &[&str]) -> Result<(Vec<CString>, Vec<*const c_char>), BloomError> {
    let mut owned = Vec::with_capacity(values.len());
    for value in values {
        owned.push(CString::new(*value).map_err(|_| invalid_argument("argument contains NUL"))?);
    }
    let pointers = owned.iter().map(|c| c.as_ptr()).collect();
    Ok((owned, pointers))
}

fn data_ptr(data: &[u8]) -> *const u8 {
    if data.is_empty() {
        ptr::null()
    } else {
        data.as_ptr()
    }
}

fn empty_buf() -> bloom_seal_buf {
    bloom_seal_buf::empty()
}

// --- wire-compatible bloom-seal v1 -------------------------------------------

pub fn age_generate_identity(kind: c_int) -> Result<(Buffer, SecretBuffer), BloomError> {
    let mut recipient = empty_buf();
    let mut secret = empty_buf();
    check(unsafe { bloom_seal_age_generate_identity(kind, &mut recipient, &mut secret) })?;
    Ok((Buffer::from_raw(recipient), SecretBuffer::from_raw(secret)))
}

pub fn age_generate_identity_file(path: &Path, kind: c_int) -> Result<Buffer, BloomError> {
    let path = path_cstring(path)?;
    let mut recipient = empty_buf();
    check(unsafe { bloom_seal_age_generate_identity_file(kind, path.as_ptr(), &mut recipient) })?;
    Ok(Buffer::from_raw(recipient))
}

pub fn age_derive_recipient(identity: &str) -> Result<Buffer, BloomError> {
    let mut recipient = empty_buf();
    check(unsafe {
        bloom_seal_age_derive_recipient(identity.as_ptr() as *const c_char, identity.len(), &mut recipient)
    })?;
    Ok(Buffer::from_raw(recipient))
}

pub fn age_encrypt(
    recipients: &[&str],
    plaintext: &[u8],
    context: Option<&Context>,
) -> Result<Buffer, BloomError> {
    let (_owned, pointers) = make_args(recipients)?;
    let mut out = empty_buf();
    let ctx = context.map_or(ptr::null(), |c| c.as_ptr());
    check(unsafe {
        bloom_seal_age_encrypt(
            ctx,
            pointers.as_ptr(),
            pointers.len(),
            data_ptr(plaintext),
            plaintext.len(),
            &mut out,
        )
    })?;
    Ok(Buffer::from_raw(out))
}

pub fn age_encrypt_passphrase(
    passphrase: &str,
    plaintext: &[u8],
    context: Option<&Context>,
) -> Result<Buffer, BloomError> {
    let mut out = empty_buf();
    let ctx = context.map_or(ptr::null(), |c| c.as_ptr());
    check(unsafe {
        bloom_seal_age_encrypt_passphrase(
            ctx,
            data_ptr(passphrase.as_bytes()),
            passphrase.len(),
            data_ptr(plaintext),
            plaintext.len(),
            &mut out,
        )
    })?;
    Ok(Buffer::from_raw(out))
}

pub fn age_decrypt(
    ciphertext: &[u8],
    identities: &[&str],
    passphrase: Option<&str>,
    context: Option<&Context>,
) -> Result<Buffer, BloomError> {
    let (_owned, pointers) = make_args(identities)?;
    let pass = passphrase.unwrap_or("");
    let mut out = empty_buf();
    let ctx = context.map_or(ptr::null(), |c| c.as_ptr());
    check(unsafe {
        bloom_seal_age_decrypt(
            ctx,
            pointers.as_ptr(),
            pointers.len(),
            data_ptr(pass.as_bytes()),
            pass.len(),
            ciphertext.as_ptr(),
            ciphertext.len(),
            &mut out,
        )
    })?;
    Ok(Buffer::from_raw(out))
}

// --- native v1 ---------------------------------------------------------------

pub fn native_generate_identity(suite: c_int) -> Result<(Buffer, SecretBuffer), BloomError> {
    let mut recipient = empty_buf();
    let mut secret = empty_buf();
    check(unsafe { bloom_seal_native_generate_identity(suite, &mut recipient, &mut secret) })?;
    Ok((Buffer::from_raw(recipient), SecretBuffer::from_raw(secret)))
}

pub fn native_encrypt(
    recipients: &[&str],
    plaintext: &[u8],
    context: Option<&Context>,
) -> Result<Buffer, BloomError> {
    let (_owned, pointers) = make_args(recipients)?;
    let mut out = empty_buf();
    let ctx = context.map_or(ptr::null(), |c| c.as_ptr());
    check(unsafe {
        bloom_seal_native_encrypt(
            ctx,
            pointers.as_ptr(),
            pointers.len(),
            data_ptr(plaintext),
            plaintext.len(),
            &mut out,
        )
    })?;
    Ok(Buffer::from_raw(out))
}

pub fn native_decrypt(
    ciphertext: &[u8],
    identities: &[&str],
    context: Option<&Context>,
) -> Result<Buffer, BloomError> {
    let (_owned, pointers) = make_args(identities)?;
    let mut out = empty_buf();
    let ctx = context.map_or(ptr::null(), |c| c.as_ptr());
    check(unsafe {
        bloom_seal_native_decrypt(
            ctx,
            pointers.as_ptr(),
            pointers.len(),
            ciphertext.as_ptr(),
            ciphertext.len(),
            &mut out,
        )
    })?;
    Ok(Buffer::from_raw(out))
}

// --- random-access reader ----------------------------------------------------

/// Authenticated random-access reader. Not `Sync` (the C handle is stateful
/// and not thread-safe): use it from one thread at a time.
pub struct Reader {
    handle: *mut c_void,
}

impl Reader {
    pub fn open(
        path: &Path,
        identities: &[&str],
        passphrase: Option<&str>,
        context: Option<&Context>,
        format: c_int,
    ) -> Result<Self, BloomError> {
        let path = path_cstring(path)?;
        let (_owned, pointers) = make_args(identities)?;
        let pass = passphrase.unwrap_or("");
        let ctx = context.map_or(ptr::null(), |c| c.as_ptr());
        let mut handle: *mut c_void = ptr::null_mut();
        check(unsafe {
            bloom_seal_reader_open(
                ctx,
                path.as_ptr(),
                format,
                pointers.as_ptr(),
                pointers.len(),
                data_ptr(pass.as_bytes()),
                pass.len(),
                &mut handle,
            )
        })?;
        Ok(Self { handle })
    }
    pub fn size(&self) -> Result<u64, BloomError> {
        let mut size = 0u64;
        check(unsafe { bloom_seal_reader_size(self.handle, &mut size) })?;
        Ok(size)
    }
    pub fn chunk_count(&self) -> Result<u64, BloomError> {
        let mut count = 0u64;
        check(unsafe { bloom_seal_reader_chunk_count(self.handle, &mut count) })?;
        Ok(count)
    }
    pub fn status(&self) -> Result<bloom_seal_reader_state, BloomError> {
        let mut status = bloom_seal_reader_state::new();
        check(unsafe { bloom_seal_reader_status(self.handle, &mut status) })?;
        Ok(status)
    }
    pub fn read(&mut self, offset: u64, length: u64) -> Result<Buffer, BloomError> {
        let mut out = empty_buf();
        check(unsafe { bloom_seal_reader_read(self.handle, offset, length, &mut out) })?;
        Ok(Buffer::from_raw(out))
    }
    pub fn verify_all(&mut self) -> Result<(), BloomError> {
        check(unsafe { bloom_seal_reader_verify_all(self.handle) })
    }
}
impl Drop for Reader {
    fn drop(&mut self) {
        unsafe { bloom_seal_reader_close(self.handle) }
    }
}

// --- detached signatures -----------------------------------------------------

pub struct ParsedSignature {
    pub algorithm: u16,
    pub payload_size: u64,
    pub signature_bytes: usize,
    pub key_id: String,
    pub payload_sha256: String,
}

struct SignatureInfoGuard(bloom_seal_signature_info);
impl Drop for SignatureInfoGuard {
    fn drop(&mut self) {
        unsafe { bloom_seal_signature_info_free(&mut self.0) }
    }
}

pub fn sign_generate_key(algorithm: c_int) -> Result<(Buffer, SecretBuffer), BloomError> {
    let mut public = empty_buf();
    let mut secret = empty_buf();
    check(unsafe { bloom_seal_sign_generate_key(algorithm, &mut public, &mut secret) })?;
    Ok((Buffer::from_raw(public), SecretBuffer::from_raw(secret)))
}

pub fn sign_detached(identity: &str, payload: &[u8]) -> Result<Buffer, BloomError> {
    let mut out = empty_buf();
    check(unsafe {
        bloom_seal_sign_detached(
            identity.as_ptr() as *const c_char,
            identity.len(),
            data_ptr(payload),
            payload.len(),
            &mut out,
        )
    })?;
    Ok(Buffer::from_raw(out))
}

pub fn sign_parse_detached(signature: &[u8]) -> Result<ParsedSignature, BloomError> {
    let mut guard = SignatureInfoGuard(bloom_seal_signature_info::new());
    let status = unsafe { bloom_seal_sign_parse_detached(signature.as_ptr(), signature.len(), &mut guard.0) };
    if let Err(e) = check(status) {
        return Err(e);
    }
    let info = &guard.0;
    let view = |buf: &bloom_seal_buf| -> String {
        if buf.data.is_null() || buf.len == 0 {
            String::new()
        } else {
            String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(buf.data, buf.len) }).into_owned()
        }
    };
    Ok(ParsedSignature {
        algorithm: info.algorithm,
        payload_size: info.payload_size,
        signature_bytes: info.signature_bytes,
        key_id: view(&info.key_id),
        payload_sha256: view(&info.payload_sha256),
    })
}

pub struct VerificationInfo {
    pub verified: bool,
    pub algorithm: u16,
    pub payload_size: u64,
    pub key_id: String,
    pub trusted_public_key: String,
    pub payload_sha256: String,
}

struct VerificationGuard(bloom_seal_signature_verification);
impl Drop for VerificationGuard {
    fn drop(&mut self) {
        unsafe { bloom_seal_signature_verification_free(&mut self.0) }
    }
}

pub fn sign_verify_detached(
    payload: &[u8],
    signature: &[u8],
    trusted_public_keys: &[&str],
) -> Result<VerificationInfo, BloomError> {
    let (_owned, pointers) = make_args(trusted_public_keys)?;
    let mut guard = VerificationGuard(bloom_seal_signature_verification::new());
    let status = unsafe {
        bloom_seal_sign_verify_detached(
            data_ptr(payload),
            payload.len(),
            signature.as_ptr(),
            signature.len(),
            pointers.as_ptr(),
            pointers.len(),
            &mut guard.0,
        )
    };
    check(status)?;
    let info = &guard.0;
    let view = |buf: &bloom_seal_buf| -> String {
        if buf.data.is_null() || buf.len == 0 {
            String::new()
        } else {
            String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(buf.data, buf.len) }).into_owned()
        }
    };
    Ok(VerificationInfo {
        verified: info.verified != 0,
        algorithm: info.algorithm,
        payload_size: info.payload_size,
        key_id: view(&info.key_id),
        trusted_public_key: view(&info.trusted_public_key),
        payload_sha256: view(&info.payload_sha256),
    })
}

// --- archive container (plaintext layer) -------------------------------------

pub fn archive_create_plain(root: &Path) -> Result<Buffer, BloomError> {
    let root = path_cstring(root)?;
    let mut out = empty_buf();
    check(unsafe { bloom_seal_archive_create_plain(root.as_ptr(), ptr::null(), &mut out) })?;
    Ok(Buffer::from_raw(out))
}

#[derive(Debug, Clone)]
pub struct ArchiveEntryInfo {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub data_offset: u64,
    pub mode: u16,
    pub entry_type: u8,
}

pub struct ArchiveListing {
    pub entries: Vec<ArchiveEntryInfo>,
    pub manifest_bytes: u64,
    pub data_offset: u64,
    pub plaintext_size: u64,
    pub total_file_bytes: u64,
}

struct ArchiveListGuard(bloom_seal_archive_list);
impl Drop for ArchiveListGuard {
    fn drop(&mut self) {
        unsafe { bloom_seal_archive_list_free(&mut self.0) }
    }
}

pub fn archive_list_plain(plain: &[u8]) -> Result<ArchiveListing, BloomError> {
    let mut guard = ArchiveListGuard(bloom_seal_archive_list::new());
    let status =
        unsafe { bloom_seal_archive_list_plain(plain.as_ptr(), plain.len(), ptr::null(), &mut guard.0) };
    check(status)?;
    let list = &guard.0;
    let mut entries = Vec::with_capacity(list.count);
    for i in 0..list.count {
        let e = unsafe { &*list.entries.add(i) };
        let cstr = |p: *const c_char| -> String {
            if p.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
            }
        };
        entries.push(ArchiveEntryInfo {
            path: cstr(e.path),
            sha256: cstr(e.sha256),
            size: e.size,
            data_offset: e.data_offset,
            mode: e.mode,
            entry_type: e.entry_type,
        });
    }
    Ok(ArchiveListing {
        entries,
        manifest_bytes: list.manifest_bytes,
        data_offset: list.data_offset,
        plaintext_size: list.plaintext_size,
        total_file_bytes: list.total_file_bytes,
    })
}

pub struct Extraction {
    pub extracted: Vec<String>,
    pub selected_entries: usize,
    pub total_entries: usize,
    pub verified_entries: usize,
    pub whole_archive_verified: bool,
}

struct ExtractResultGuard(bloom_seal_archive_extract_result);
impl Drop for ExtractResultGuard {
    fn drop(&mut self) {
        unsafe { bloom_seal_archive_extract_result_free(&mut self.0) }
    }
}

pub fn archive_extract_plain(
    plain: &[u8],
    destination: &Path,
    selected: &[&str],
) -> Result<Extraction, BloomError> {
    let destination = path_cstring(destination)?;
    let (_owned, pointers) = make_args(selected)?;
    let mut guard = ExtractResultGuard(bloom_seal_archive_extract_result::new());
    let status = unsafe {
        bloom_seal_archive_extract_plain(
            plain.as_ptr(),
            plain.len(),
            destination.as_ptr(),
            pointers.as_ptr(),
            pointers.len(),
            ptr::null(),
            &mut guard.0,
        )
    };
    check(status)?;
    let result = &guard.0;
    let mut extracted = Vec::with_capacity(result.extracted.count);
    for i in 0..result.extracted.count {
        let item = unsafe { *result.extracted.items.add(i) };
        if !item.is_null() {
            extracted.push(unsafe { CStr::from_ptr(item) }.to_string_lossy().into_owned());
        }
    }
    Ok(Extraction {
        extracted,
        selected_entries: result.selected_entries,
        total_entries: result.total_entries,
        verified_entries: result.verified_entries,
        whole_archive_verified: result.whole_archive_verified != 0,
    })
}

pub fn archive_read_plain(
    plain: &[u8],
    entry_path: &str,
    offset: u64,
    length: u64,
) -> Result<Buffer, BloomError> {
    let entry = CString::new(entry_path).map_err(|_| invalid_argument("entry path contains NUL"))?;
    let mut out = empty_buf();
    check(unsafe {
        bloom_seal_archive_read_plain(
            plain.as_ptr(),
            plain.len(),
            entry.as_ptr(),
            offset,
            length,
            ptr::null(),
            &mut out,
        )
    })?;
    Ok(Buffer::from_raw(out))
}
