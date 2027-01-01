"""Safe ctypes binding example for the bloom-seal stable C ABI (ABI 1.0).

Standard library only (ctypes). No build step or third-party package is
needed. This is an example binding, not a separately published package.

Ownership rules demonstrated here:
  * every native buffer returned by the library is wrapped in Buffer and
    released with bloom_seal_buf_free() (the library wipes it first);
  * secret material (in-memory generated identities) is wrapped in
    SecretBuffer, whose repr is redacted and whose native memory is wiped on
    close/destruction;
  * every status is checked and raised as BloomSealError with the thread-local
    detail message; no secret is ever placed in an exception message.

Load the shared library explicitly with BLOOM_SEAL_LIBRARY=/path/to/libbloom-seal
or call load_library(path).
"""

from __future__ import annotations

import ctypes
import os
import sys
from ctypes import (
    POINTER,
    Structure,
    byref,
    c_char_p,
    c_int,
    c_size_t,
    c_uint8,
    c_uint16,
    c_uint32,
    c_uint64,
    c_void_p,
    sizeof,
)

# --- ABI constants -----------------------------------------------------------

PRODUCT_VERSION = "0.1"
ABI_VERSION_MAJOR = 1
ABI_VERSION_MINOR = 0
ABI_VERSION = (ABI_VERSION_MAJOR << 16) | ABI_VERSION_MINOR

OK = 0
ERR_INVALID_ARGUMENT = 1
ERR_INVALID_STATE = 2
ERR_ABI_MISMATCH = 3
ERR_UNSUPPORTED = 4
ERR_OUT_OF_MEMORY = 5
ERR_AUTHENTICATION = 6
ERR_POLICY = 7
ERR_SIGNATURE = 8
ERR_ARCHIVE = 9
ERR_FORMAT = 10
ERR_LIMIT_EXCEEDED = 11
ERR_RANGE = 12
ERR_IO = 13
ERR_OVERWRITE_REFUSED = 14
ERR_INTERNAL = 15

PROFILE_COMPATIBILITY = 0
PROFILE_HYBRID_ONLY = 1
PROFILE_LEGACY_DECRYPT_ONLY = 2

RECIPIENT_HYBRID_PQ = 0
RECIPIENT_LEGACY_X25519 = 1

NATIVE_SUITE_XWING = 0x0001
NATIVE_SUITE_MLKEM768_P256 = 0x0002

FORMAT_AUTO = 0
FORMAT_AGE = 1
FORMAT_NATIVE = 2

SIG_ED25519 = 0x0001
SIG_ML_DSA_65 = 0x0002
SIG_ML_DSA_87 = 0x0003

ARCHIVE_ENTRY_FILE = 1
ARCHIVE_ENTRY_DIRECTORY = 2


class BloomSealError(Exception):
    """A non-OK bloom_seal_status. `detail` is informational, never a secret."""

    def __init__(self, status: int, detail: str, name: str):
        super().__init__(f"{name} ({status}): {detail}")
        self.status = status
        self.detail = detail
        self.status_name = name


# --- C struct layouts (must match include/bloom/seal/bloom_seal.h) -----------

class BloomSealBuf(Structure):
    _fields_ = [("data", POINTER(c_uint8)), ("len", c_size_t)]


class BloomSealStrList(Structure):
    _fields_ = [("items", POINTER(c_char_p)), ("count", c_size_t), ("reserved", c_size_t)]


class BloomSealAllocator(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("user_data", c_void_p),
        ("alloc", c_void_p),
        ("free", c_void_p),
        ("wipe", c_void_p),
    ]


class BloomSealContextOptions(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("profile", c_int),
        ("allow_legacy_encryption", c_uint8),
        ("require_pq", c_uint8),
        ("allow_plugins", c_uint8),
        ("reject_unknown_stanzas", c_uint8),
        ("scrypt_max_log_n", c_uint32),
        ("max_header_bytes", c_size_t),
        ("max_recipients", c_size_t),
        ("max_recipient_attempts", c_size_t),
        ("native_suite_mask", c_uint32),
        ("native_max_header_bytes", c_uint32),
        ("native_max_recipients", c_uint32),
        ("native_max_ext_bytes", c_uint32),
        ("native_max_chunks", c_uint64),
        ("native_max_unwrap_attempts", c_uint32),
        ("native_reject_unknown_noncritical_extensions", c_uint8),
        ("allocator", POINTER(BloomSealAllocator)),
    ]


class BloomSealRecipientDesc(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("recipient", BloomSealBuf),
        ("kind", BloomSealBuf),
        ("post_quantum", c_uint8),
        ("deprecated", c_uint8),
    ]


class BloomSealHeaderInfo(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("header_bytes", c_size_t),
        ("all_hybrid_pq", c_uint8),
        ("recipient_types", BloomSealStrList),
        ("unknown_recipient_types", BloomSealStrList),
        ("deprecated_recipient_types", BloomSealStrList),
    ]


class BloomSealNativeKeyInfo(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("suite_id", c_uint16),
        ("public_key_bytes", c_size_t),
        ("suite_name", BloomSealBuf),
        ("fingerprint", BloomSealBuf),
    ]


class BloomSealNativeHeaderInfo(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("suite_id", c_uint16),
        ("recipient_count", c_uint16),
        ("ext_len", c_uint16),
        ("has_noncritical_extensions", c_uint8),
        ("header_len", c_size_t),
        ("header_bytes", c_size_t),
        ("suite_name", BloomSealBuf),
    ]


class BloomSealReaderState(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("plaintext_size", c_uint64),
        ("chunk_size", c_uint64),
        ("chunk_count", c_uint64),
        ("authenticated_chunks", c_uint64),
        ("whole_file_verified", c_uint8),
        ("final_chunk_authenticated", c_uint8),
    ]


class BloomSealSigningKeyInfo(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("algorithm", c_uint16),
        ("public_key_bytes", c_size_t),
        ("public_key", BloomSealBuf),
        ("fingerprint", BloomSealBuf),
    ]


class BloomSealSignatureInfo(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("algorithm", c_uint16),
        ("payload_size", c_uint64),
        ("signature_bytes", c_size_t),
        ("key_id", BloomSealBuf),
        ("payload_sha256", BloomSealBuf),
    ]


class BloomSealSignatureVerification(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("verified", c_uint8),
        ("algorithm", c_uint16),
        ("payload_size", c_uint64),
        ("key_id", BloomSealBuf),
        ("trusted_public_key", BloomSealBuf),
        ("payload_sha256", BloomSealBuf),
    ]


class BloomSealArchivePolicy(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("max_entries", c_size_t),
        ("max_manifest_bytes", c_size_t),
        ("max_path_bytes", c_size_t),
        ("max_path_depth", c_size_t),
        ("max_component_bytes", c_size_t),
        ("max_entry_bytes", c_uint64),
        ("max_total_bytes", c_uint64),
    ]


class BloomSealArchiveEntry(Structure):
    _fields_ = [
        ("path", c_char_p),
        ("sha256", c_char_p),
        ("size", c_uint64),
        ("data_offset", c_uint64),
        ("mode", c_uint16),
        ("type", c_uint8),
    ]


class BloomSealArchiveList(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("entries", POINTER(BloomSealArchiveEntry)),
        ("count", c_size_t),
        ("manifest_bytes", c_uint64),
        ("data_offset", c_uint64),
        ("plaintext_size", c_uint64),
        ("total_file_bytes", c_uint64),
    ]


class BloomSealArchiveExtractResult(Structure):
    _fields_ = [
        ("struct_size", c_size_t),
        ("extracted", BloomSealStrList),
        ("selected_entries", c_size_t),
        ("total_entries", c_size_t),
        ("verified_entries", c_size_t),
        ("whole_archive_verified", c_uint8),
    ]


def _init(cls):
    value = cls()
    value.struct_size = sizeof(cls)
    return value


def _buf_bytes_raw(buf: BloomSealBuf) -> bytes:
    """Read a borrowed bloom_seal_buf without taking ownership of it."""
    if not buf.data or buf.len == 0:
        return b""
    return ctypes.string_at(buf.data, buf.len)


def _text_of(buf: BloomSealBuf) -> str:
    return _buf_bytes_raw(buf).decode("utf-8")


# --- Ownership helpers -------------------------------------------------------

class _BufferBase:
    """Owns one bloom_seal_buf; freeing calls bloom_seal_buf_free (wipes)."""

    def __init__(self, library: "Library", buf: BloomSealBuf, *, secret: bool = False):
        self._library = library
        self._buf = buf
        self._secret = secret
        self._closed = False

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._library._buf_free(byref(self._buf))

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    @property
    def length(self) -> int:
        return int(self._buf.len)

    def _bytes(self) -> bytes:
        if self._closed:
            raise ValueError("buffer is closed")
        if not self._buf.data or self._buf.len == 0:
            return b""
        return ctypes.string_at(self._buf.data, self._buf.len)

    def __repr__(self) -> str:
        if self._secret:
            return f"<SecretBuffer length={self.length} redacted>"
        return f"<Buffer length={self.length}>"


class Buffer(_BufferBase):
    def bytes(self) -> bytes:
        return self._bytes()

    def text(self) -> str:
        return self._bytes().decode("utf-8")


class SecretBuffer(_BufferBase):
    """Holds a private identity. repr() is redacted; close() wipes it."""

    def __init__(self, library: "Library", buf: BloomSealBuf):
        super().__init__(library, buf, secret=True)

    def take_text(self) -> str:
        """Return a Python str copy (immutable; not wiped by close())."""
        return self._bytes().decode("utf-8")


# --- Shared library wrapper --------------------------------------------------

def _as_bytes(data) -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError("expected bytes or str")


def _all_sizes() -> dict:
    return {
        "BloomSealBuf": sizeof(BloomSealBuf),
        "BloomSealStrList": sizeof(BloomSealStrList),
        "BloomSealAllocator": sizeof(BloomSealAllocator),
        "BloomSealContextOptions": sizeof(BloomSealContextOptions),
        "BloomSealRecipientDesc": sizeof(BloomSealRecipientDesc),
        "BloomSealHeaderInfo": sizeof(BloomSealHeaderInfo),
        "BloomSealNativeKeyInfo": sizeof(BloomSealNativeKeyInfo),
        "BloomSealNativeHeaderInfo": sizeof(BloomSealNativeHeaderInfo),
        "BloomSealReaderState": sizeof(BloomSealReaderState),
        "BloomSealSigningKeyInfo": sizeof(BloomSealSigningKeyInfo),
        "BloomSealSignatureInfo": sizeof(BloomSealSignatureInfo),
        "BloomSealSignatureVerification": sizeof(BloomSealSignatureVerification),
        "BloomSealArchivePolicy": sizeof(BloomSealArchivePolicy),
        "BloomSealArchiveEntry": sizeof(BloomSealArchiveEntry),
        "BloomSealArchiveList": sizeof(BloomSealArchiveList),
        "BloomSealArchiveExtractResult": sizeof(BloomSealArchiveExtractResult),
    }


_SHARED_SIZES = _all_sizes()


class Library:
    """Thin typed wrapper around the shared library (one CDLL handle)."""

    def __init__(self, path: str | None = None):
        if path is None:
            path = os.environ.get("BLOOM_SEAL_LIBRARY")
        if path is None:
            for candidate in ("libbloom-seal.dylib", "libbloom-seal.so", "bloom-seal.dll"):
                if os.path.exists(candidate):
                    path = os.path.abspath(candidate)
                    break
        if path is None:
            raise RuntimeError("set BLOOM_SEAL_LIBRARY or pass the shared library path")
        self.path = path
        self.cdll = ctypes.CDLL(path)
        self._bind()

    # -- prototypes ----------------------------------------------------------
    def _bind(self) -> None:
        c = self.cdll
        c.bloom_seal_abi_version.restype = c_uint32
        c.bloom_seal_abi_version.argtypes = []
        for name in ("bloom_seal_version", "bloom_seal_abi_version_string",
                     "bloom_seal_status_name", "bloom_seal_strerror", "bloom_seal_last_error_message"):
            getattr(c, name).restype = c_char_p
        c.bloom_seal_status_name.argtypes = [c_int]
        c.bloom_seal_strerror.argtypes = [c_int]
        c.bloom_seal_last_error_message.argtypes = []
        c.bloom_seal_clear_error.restype = None
        c.bloom_seal_clear_error.argtypes = []
        c.bloom_seal_buf_free.restype = None
        c.bloom_seal_buf_free.argtypes = [POINTER(BloomSealBuf)]
        c.bloom_seal_strlist_free.restype = None
        c.bloom_seal_strlist_free.argtypes = [POINTER(BloomSealStrList)]
        c.bloom_seal_secure_zero.restype = None
        c.bloom_seal_secure_zero.argtypes = [c_void_p, c_size_t]

        c.bloom_seal_context_create.restype = c_int
        c.bloom_seal_context_create.argtypes = [POINTER(BloomSealContextOptions), POINTER(c_void_p)]
        c.bloom_seal_context_free.restype = None
        c.bloom_seal_context_free.argtypes = [c_void_p]

        # wire-compatible v1 (C ABI symbol names keep the historical age prefix)
        c.bloom_seal_age_generate_identity.restype = c_int
        c.bloom_seal_age_generate_identity.argtypes = [c_int, POINTER(BloomSealBuf), POINTER(BloomSealBuf)]
        c.bloom_seal_age_generate_identity_file.restype = c_int
        c.bloom_seal_age_generate_identity_file.argtypes = [c_int, c_char_p, POINTER(BloomSealBuf)]
        c.bloom_seal_age_derive_recipient.restype = c_int
        c.bloom_seal_age_derive_recipient.argtypes = [c_char_p, c_size_t, POINTER(BloomSealBuf)]
        c.bloom_seal_age_describe_recipient.restype = c_int
        c.bloom_seal_age_describe_recipient.argtypes = [c_char_p, c_size_t, POINTER(BloomSealRecipientDesc)]
        c.bloom_seal_age_recipient_desc_free.restype = None
        c.bloom_seal_age_recipient_desc_free.argtypes = [POINTER(BloomSealRecipientDesc)]
        c.bloom_seal_age_encrypt.restype = c_int
        c.bloom_seal_age_encrypt.argtypes = [c_void_p, POINTER(c_char_p), c_size_t, c_char_p, c_size_t,
                                             POINTER(BloomSealBuf)]
        c.bloom_seal_age_encrypt_passphrase.restype = c_int
        c.bloom_seal_age_encrypt_passphrase.argtypes = [c_void_p, c_char_p, c_size_t, c_char_p, c_size_t,
                                                        POINTER(BloomSealBuf)]
        c.bloom_seal_age_decrypt.restype = c_int
        c.bloom_seal_age_decrypt.argtypes = [c_void_p, POINTER(c_char_p), c_size_t, c_char_p, c_size_t,
                                             c_char_p, c_size_t, POINTER(BloomSealBuf)]
        c.bloom_seal_age_verify.restype = c_int
        c.bloom_seal_age_verify.argtypes = [c_void_p, POINTER(c_char_p), c_size_t, c_char_p, c_size_t,
                                            c_char_p, c_size_t]
        c.bloom_seal_age_inspect.restype = c_int
        c.bloom_seal_age_inspect.argtypes = [c_void_p, c_char_p, c_size_t, POINTER(BloomSealHeaderInfo)]
        c.bloom_seal_header_info_free.restype = None
        c.bloom_seal_header_info_free.argtypes = [POINTER(BloomSealHeaderInfo)]
        c.bloom_seal_armor.restype = c_int
        c.bloom_seal_armor.argtypes = [c_char_p, c_size_t, POINTER(BloomSealBuf)]
        c.bloom_seal_dearmor.restype = c_int
        c.bloom_seal_dearmor.argtypes = [c_char_p, c_size_t, POINTER(BloomSealBuf)]

        # native
        c.bloom_seal_native_generate_identity.restype = c_int
        c.bloom_seal_native_generate_identity.argtypes = [c_int, POINTER(BloomSealBuf), POINTER(BloomSealBuf)]
        c.bloom_seal_native_generate_identity_file.restype = c_int
        c.bloom_seal_native_generate_identity_file.argtypes = [c_int, c_char_p, POINTER(BloomSealBuf)]
        c.bloom_seal_native_derive_recipient.restype = c_int
        c.bloom_seal_native_derive_recipient.argtypes = [c_char_p, c_size_t, POINTER(BloomSealBuf)]
        c.bloom_seal_native_describe_recipient.restype = c_int
        c.bloom_seal_native_describe_recipient.argtypes = [c_char_p, c_size_t, POINTER(BloomSealNativeKeyInfo)]
        c.bloom_seal_native_key_info_free.restype = None
        c.bloom_seal_native_key_info_free.argtypes = [POINTER(BloomSealNativeKeyInfo)]
        for name in ("bloom_seal_native_is_recipient", "bloom_seal_native_is_identity"):
            getattr(c, name).restype = c_int
            getattr(c, name).argtypes = [c_char_p, c_size_t, POINTER(c_int)]
        c.bloom_seal_native_encrypt.restype = c_int
        c.bloom_seal_native_encrypt.argtypes = [c_void_p, POINTER(c_char_p), c_size_t, c_char_p, c_size_t,
                                                POINTER(BloomSealBuf)]
        c.bloom_seal_native_decrypt.restype = c_int
        c.bloom_seal_native_decrypt.argtypes = [c_void_p, POINTER(c_char_p), c_size_t, c_char_p, c_size_t,
                                                POINTER(BloomSealBuf)]
        c.bloom_seal_native_verify.restype = c_int
        c.bloom_seal_native_verify.argtypes = [c_void_p, POINTER(c_char_p), c_size_t, c_char_p, c_size_t]
        c.bloom_seal_native_inspect.restype = c_int
        c.bloom_seal_native_inspect.argtypes = [c_void_p, c_char_p, c_size_t, POINTER(BloomSealNativeHeaderInfo)]
        c.bloom_seal_native_header_info_free.restype = None
        c.bloom_seal_native_header_info_free.argtypes = [POINTER(BloomSealNativeHeaderInfo)]

        # reader
        c.bloom_seal_reader_open.restype = c_int
        c.bloom_seal_reader_open.argtypes = [c_void_p, c_char_p, c_int, POINTER(c_char_p), c_size_t,
                                             c_char_p, c_size_t, POINTER(c_void_p)]
        c.bloom_seal_reader_size.restype = c_int
        c.bloom_seal_reader_size.argtypes = [c_void_p, POINTER(c_uint64)]
        c.bloom_seal_reader_chunk_count.restype = c_int
        c.bloom_seal_reader_chunk_count.argtypes = [c_void_p, POINTER(c_uint64)]
        c.bloom_seal_reader_status.restype = c_int
        c.bloom_seal_reader_status.argtypes = [c_void_p, POINTER(BloomSealReaderState)]
        c.bloom_seal_reader_read.restype = c_int
        c.bloom_seal_reader_read.argtypes = [c_void_p, c_uint64, c_uint64, POINTER(BloomSealBuf)]
        c.bloom_seal_reader_verify_all.restype = c_int
        c.bloom_seal_reader_verify_all.argtypes = [c_void_p]
        c.bloom_seal_reader_close.restype = None
        c.bloom_seal_reader_close.argtypes = [c_void_p]

        # signatures
        c.bloom_seal_signature_algorithm_available.restype = c_int
        c.bloom_seal_signature_algorithm_available.argtypes = [c_int]
        c.bloom_seal_signature_algorithm_name.restype = c_char_p
        c.bloom_seal_signature_algorithm_name.argtypes = [c_int]
        c.bloom_seal_sign_generate_key.restype = c_int
        c.bloom_seal_sign_generate_key.argtypes = [c_int, POINTER(BloomSealBuf), POINTER(BloomSealBuf)]
        c.bloom_seal_sign_generate_key_file.restype = c_int
        c.bloom_seal_sign_generate_key_file.argtypes = [c_int, c_char_p, POINTER(BloomSealBuf)]
        c.bloom_seal_sign_derive_public_key.restype = c_int
        c.bloom_seal_sign_derive_public_key.argtypes = [c_char_p, c_size_t, POINTER(BloomSealBuf)]
        c.bloom_seal_sign_describe_public_key.restype = c_int
        c.bloom_seal_sign_describe_public_key.argtypes = [c_char_p, c_size_t, POINTER(BloomSealSigningKeyInfo)]
        c.bloom_seal_signing_key_info_free.restype = None
        c.bloom_seal_signing_key_info_free.argtypes = [POINTER(BloomSealSigningKeyInfo)]
        for name in ("bloom_seal_sign_is_public_key", "bloom_seal_sign_is_identity"):
            getattr(c, name).restype = c_int
            getattr(c, name).argtypes = [c_char_p, c_size_t, POINTER(c_int)]
        c.bloom_seal_sign_detached.restype = c_int
        c.bloom_seal_sign_detached.argtypes = [c_char_p, c_size_t, c_char_p, c_size_t, POINTER(BloomSealBuf)]
        c.bloom_seal_sign_parse_detached.restype = c_int
        c.bloom_seal_sign_parse_detached.argtypes = [c_char_p, c_size_t, POINTER(BloomSealSignatureInfo)]
        c.bloom_seal_signature_info_free.restype = None
        c.bloom_seal_signature_info_free.argtypes = [POINTER(BloomSealSignatureInfo)]
        c.bloom_seal_sign_verify_detached.restype = c_int
        c.bloom_seal_sign_verify_detached.argtypes = [c_char_p, c_size_t, c_char_p, c_size_t,
                                                      POINTER(c_char_p), c_size_t,
                                                      POINTER(BloomSealSignatureVerification)]
        c.bloom_seal_signature_verification_free.restype = None
        c.bloom_seal_signature_verification_free.argtypes = [POINTER(BloomSealSignatureVerification)]

        # archive
        c.bloom_seal_archive_create_plain.restype = c_int
        c.bloom_seal_archive_create_plain.argtypes = [c_char_p, POINTER(BloomSealArchivePolicy), POINTER(BloomSealBuf)]
        c.bloom_seal_archive_list_plain.restype = c_int
        c.bloom_seal_archive_list_plain.argtypes = [c_char_p, c_size_t, POINTER(BloomSealArchivePolicy),
                                                    POINTER(BloomSealArchiveList)]
        c.bloom_seal_archive_list_free.restype = None
        c.bloom_seal_archive_list_free.argtypes = [POINTER(BloomSealArchiveList)]
        c.bloom_seal_archive_extract_plain.restype = c_int
        c.bloom_seal_archive_extract_plain.argtypes = [c_char_p, c_size_t, c_char_p, POINTER(c_char_p), c_size_t,
                                                       POINTER(BloomSealArchivePolicy),
                                                       POINTER(BloomSealArchiveExtractResult)]
        c.bloom_seal_archive_extract_result_free.restype = None
        c.bloom_seal_archive_extract_result_free.argtypes = [POINTER(BloomSealArchiveExtractResult)]
        c.bloom_seal_archive_read_plain.restype = c_int
        c.bloom_seal_archive_read_plain.argtypes = [c_char_p, c_size_t, c_char_p, c_uint64, c_uint64,
                                                    POINTER(BloomSealArchivePolicy), POINTER(BloomSealBuf)]

    # -- low-level helpers ---------------------------------------------------
    def _buf_free(self, ptr) -> None:
        self.cdll.bloom_seal_buf_free(ptr)

    def _strlist_free(self, ptr) -> None:
        self.cdll.bloom_seal_strlist_free(ptr)

    def _check(self, status: int) -> None:
        if status == OK:
            return
        detail = (self.cdll.bloom_seal_last_error_message() or b"").decode("utf-8", "replace")
        name = (self.cdll.bloom_seal_status_name(status) or b"").decode("ascii", "replace")
        raise BloomSealError(int(status), detail, name)

    @staticmethod
    def _c_argv(values) -> "tuple[object, int]":
        encoded = [_as_bytes(v) for v in values]
        array = (c_char_p * len(encoded))(*encoded) if encoded else None
        return array, len(encoded)

    def _new_buf(self) -> BloomSealBuf:
        return BloomSealBuf()

    def _take(self, buf: BloomSealBuf, *, secret: bool = False) -> _BufferBase:
        return SecretBuffer(self, buf) if secret else Buffer(self, buf)

    @staticmethod
    def _strlist_values(strlist: BloomSealStrList) -> list[str]:
        if not strlist.items or strlist.count == 0:
            return []
        return [strlist.items[i].decode("utf-8") for i in range(strlist.count)]

    # -- version / status ----------------------------------------------------
    def abi_version(self) -> int:
        return int(self.cdll.bloom_seal_abi_version())

    def version(self) -> str:
        return self.cdll.bloom_seal_version().decode("ascii")

    def abi_version_string(self) -> str:
        return self.cdll.bloom_seal_abi_version_string().decode("ascii")

    def last_error_message(self) -> str:
        return (self.cdll.bloom_seal_last_error_message() or b"").decode("utf-8", "replace")

    def clear_error(self) -> None:
        self.cdll.bloom_seal_clear_error()

    def strerror(self, status: int) -> str:
        return self.cdll.bloom_seal_strerror(status).decode("utf-8")

    # -- context -------------------------------------------------------------
    def context(self, profile: int = PROFILE_COMPATIBILITY, **kwargs) -> "Context":
        return Context(self, profile, **kwargs)

    # -- wire-compatible v1 (C ABI symbol names keep the historical prefix) --
    def age_keygen(self, kind: int = RECIPIENT_HYBRID_PQ):
        recipient, secret = self._new_buf(), self._new_buf()
        self._check(self.cdll.bloom_seal_age_generate_identity(kind, byref(recipient), byref(secret)))
        return self._take(recipient), self._take(secret, secret=True)

    def age_keygen_file(self, path, kind: int = RECIPIENT_HYBRID_PQ) -> str:
        recipient = self._new_buf()
        self._check(self.cdll.bloom_seal_age_generate_identity_file(kind, _path(path), byref(recipient)))
        with self._take(recipient) as buf:
            return buf.text()

    def age_derive_recipient(self, identity) -> str:
        data = _as_bytes(identity)
        recipient = self._new_buf()
        self._check(self.cdll.bloom_seal_age_derive_recipient(data, len(data), byref(recipient)))
        with self._take(recipient) as buf:
            return buf.text()

    def age_describe_recipient(self, recipient) -> dict:
        data = _as_bytes(recipient)
        desc = _init(BloomSealRecipientDesc)
        try:
            self._check(self.cdll.bloom_seal_age_describe_recipient(data, len(data), byref(desc)))
            return {
                "recipient": _text_of(desc.recipient),
                "kind": _text_of(desc.kind),
                "post_quantum": bool(desc.post_quantum),
                "deprecated": bool(desc.deprecated),
            }
        finally:
            # Buffer wrappers above own their copies only during text(); free
            # the three native buffers through the struct free function.
            self.cdll.bloom_seal_age_recipient_desc_free(byref(desc))

    def age_encrypt(self, recipients, plaintext, context: "Context | None" = None) -> bytes:
        array, count = self._c_argv(recipients)
        data = _as_bytes(plaintext)
        out = self._new_buf()
        self._check(self.cdll.bloom_seal_age_encrypt(context.handle if context else None, array, count,
                                                     data, len(data), byref(out)))
        with self._take(out) as buf:
            return buf.bytes()

    def age_encrypt_passphrase(self, passphrase, plaintext, context: "Context | None" = None) -> bytes:
        pw = _as_bytes(passphrase)
        data = _as_bytes(plaintext)
        out = self._new_buf()
        self._check(self.cdll.bloom_seal_age_encrypt_passphrase(context.handle if context else None, pw, len(pw),
                                                                data, len(data), byref(out)))
        with self._take(out) as buf:
            return buf.bytes()

    def age_decrypt(self, ciphertext, identities=(), passphrase=None, context: "Context | None" = None) -> Buffer:
        ct = _as_bytes(ciphertext)
        array, count = self._c_argv(identities)
        pw = b"" if passphrase is None else _as_bytes(passphrase)
        out = self._new_buf()
        self._check(self.cdll.bloom_seal_age_decrypt(context.handle if context else None, array, count,
                                                     pw, len(pw), ct, len(ct), byref(out)))
        return self._take(out)

    def age_verify(self, ciphertext, identities=(), passphrase=None, context: "Context | None" = None) -> None:
        ct = _as_bytes(ciphertext)
        array, count = self._c_argv(identities)
        pw = b"" if passphrase is None else _as_bytes(passphrase)
        self._check(self.cdll.bloom_seal_age_verify(context.handle if context else None, array, count,
                                                    pw, len(pw), ct, len(ct)))

    def age_inspect(self, ciphertext, context: "Context | None" = None) -> dict:
        ct = _as_bytes(ciphertext)
        info = _init(BloomSealHeaderInfo)
        try:
            self._check(self.cdll.bloom_seal_age_inspect(context.handle if context else None, ct, len(ct),
                                                         byref(info)))
            return {
                "header_bytes": int(info.header_bytes),
                "all_hybrid_pq": bool(info.all_hybrid_pq),
                "recipient_types": self._strlist_values(info.recipient_types),
                "unknown_recipient_types": self._strlist_values(info.unknown_recipient_types),
                "deprecated_recipient_types": self._strlist_values(info.deprecated_recipient_types),
            }
        finally:
            self.cdll.bloom_seal_header_info_free(byref(info))

    def armor(self, data) -> bytes:
        raw = _as_bytes(data)
        out = self._new_buf()
        self._check(self.cdll.bloom_seal_armor(raw, len(raw), byref(out)))
        with self._take(out) as buf:
            return buf.bytes()

    def dearmor(self, data) -> bytes:
        raw = _as_bytes(data)
        out = self._new_buf()
        self._check(self.cdll.bloom_seal_dearmor(raw, len(raw), byref(out)))
        with self._take(out) as buf:
            return buf.bytes()

    # -- native --------------------------------------------------------------
    def native_keygen(self, suite: int = NATIVE_SUITE_XWING):
        recipient, secret = self._new_buf(), self._new_buf()
        self._check(self.cdll.bloom_seal_native_generate_identity(suite, byref(recipient), byref(secret)))
        return self._take(recipient), self._take(secret, secret=True)

    def native_keygen_file(self, path, suite: int = NATIVE_SUITE_XWING) -> str:
        recipient = self._new_buf()
        self._check(self.cdll.bloom_seal_native_generate_identity_file(suite, _path(path), byref(recipient)))
        with self._take(recipient) as buf:
            return buf.text()

    def native_derive_recipient(self, identity) -> str:
        data = _as_bytes(identity)
        recipient = self._new_buf()
        self._check(self.cdll.bloom_seal_native_derive_recipient(data, len(data), byref(recipient)))
        with self._take(recipient) as buf:
            return buf.text()

    def native_describe_recipient(self, recipient) -> dict:
        data = _as_bytes(recipient)
        info = _init(BloomSealNativeKeyInfo)
        try:
            self._check(self.cdll.bloom_seal_native_describe_recipient(data, len(data), byref(info)))
            return {
                "suite_id": int(info.suite_id),
                "public_key_bytes": int(info.public_key_bytes),
                "suite_name": _text_of(info.suite_name),
                "fingerprint": _text_of(info.fingerprint),
            }
        finally:
            self.cdll.bloom_seal_native_key_info_free(byref(info))

    def native_is_recipient(self, text) -> bool:
        return self._predicate(self.cdll.bloom_seal_native_is_recipient, text)

    def native_is_identity(self, text) -> bool:
        return self._predicate(self.cdll.bloom_seal_native_is_identity, text)

    def _predicate(self, fn, text) -> bool:
        data = _as_bytes(text)
        flag = c_int(0)
        self._check(fn(data, len(data), byref(flag)))
        return bool(flag.value)

    def native_encrypt(self, recipients, plaintext, context: "Context | None" = None) -> bytes:
        array, count = self._c_argv(recipients)
        data = _as_bytes(plaintext)
        out = self._new_buf()
        self._check(self.cdll.bloom_seal_native_encrypt(context.handle if context else None, array, count,
                                                        data, len(data), byref(out)))
        with self._take(out) as buf:
            return buf.bytes()

    def native_decrypt(self, ciphertext, identities, context: "Context | None" = None) -> Buffer:
        ct = _as_bytes(ciphertext)
        array, count = self._c_argv(identities)
        out = self._new_buf()
        self._check(self.cdll.bloom_seal_native_decrypt(context.handle if context else None, array, count,
                                                        ct, len(ct), byref(out)))
        return self._take(out)

    def native_verify(self, ciphertext, identities, context: "Context | None" = None) -> None:
        ct = _as_bytes(ciphertext)
        array, count = self._c_argv(identities)
        self._check(self.cdll.bloom_seal_native_verify(context.handle if context else None, array, count,
                                                       ct, len(ct)))

    def native_inspect(self, ciphertext, context: "Context | None" = None) -> dict:
        ct = _as_bytes(ciphertext)
        info = _init(BloomSealNativeHeaderInfo)
        try:
            self._check(self.cdll.bloom_seal_native_inspect(context.handle if context else None, ct, len(ct),
                                                            byref(info)))
            return {
                "suite_id": int(info.suite_id),
                "recipient_count": int(info.recipient_count),
                "ext_len": int(info.ext_len),
                "has_noncritical_extensions": bool(info.has_noncritical_extensions),
                "header_len": int(info.header_len),
                "header_bytes": int(info.header_bytes),
                "suite_name": _text_of(info.suite_name),
            }
        finally:
            self.cdll.bloom_seal_native_header_info_free(byref(info))

    # -- reader --------------------------------------------------------------
    def reader(self, path, identities=(), passphrase=None, context: "Context | None" = None,
               format: int = FORMAT_AUTO) -> "Reader":
        return Reader(self, path, identities, passphrase, context, format)

    # -- signatures ----------------------------------------------------------
    def signature_algorithm_available(self, algorithm: int) -> bool:
        return bool(self.cdll.bloom_seal_signature_algorithm_available(algorithm))

    def signature_algorithm_name(self, algorithm: int):
        name = self.cdll.bloom_seal_signature_algorithm_name(algorithm)
        return None if name is None else name.decode("ascii")

    def sign_keygen(self, algorithm: int = SIG_ED25519):
        public, secret = self._new_buf(), self._new_buf()
        self._check(self.cdll.bloom_seal_sign_generate_key(algorithm, byref(public), byref(secret)))
        return self._take(public), self._take(secret, secret=True)

    def sign_keygen_file(self, path, algorithm: int = SIG_ED25519) -> str:
        public = self._new_buf()
        self._check(self.cdll.bloom_seal_sign_generate_key_file(algorithm, _path(path), byref(public)))
        with self._take(public) as buf:
            return buf.text()

    def sign_derive_public_key(self, identity) -> str:
        data = _as_bytes(identity)
        public = self._new_buf()
        self._check(self.cdll.bloom_seal_sign_derive_public_key(data, len(data), byref(public)))
        with self._take(public) as buf:
            return buf.text()

    def sign_describe_public_key(self, public_key) -> dict:
        data = _as_bytes(public_key)
        info = _init(BloomSealSigningKeyInfo)
        try:
            self._check(self.cdll.bloom_seal_sign_describe_public_key(data, len(data), byref(info)))
            return {
                "algorithm": int(info.algorithm),
                "public_key_bytes": int(info.public_key_bytes),
                "public_key": _text_of(info.public_key),
                "fingerprint": _text_of(info.fingerprint),
            }
        finally:
            self.cdll.bloom_seal_signing_key_info_free(byref(info))

    def sign_is_public_key(self, text) -> bool:
        return self._predicate(self.cdll.bloom_seal_sign_is_public_key, text)

    def sign_is_identity(self, text) -> bool:
        return self._predicate(self.cdll.bloom_seal_sign_is_identity, text)

    def sign_detached(self, identity, payload) -> bytes:
        ident = _as_bytes(identity)
        data = _as_bytes(payload)
        out = self._new_buf()
        self._check(self.cdll.bloom_seal_sign_detached(ident, len(ident), data, len(data), byref(out)))
        with self._take(out) as buf:
            return buf.bytes()

    def sign_parse_detached(self, signature) -> dict:
        sig = _as_bytes(signature)
        info = _init(BloomSealSignatureInfo)
        try:
            self._check(self.cdll.bloom_seal_sign_parse_detached(sig, len(sig), byref(info)))
            return {
                "algorithm": int(info.algorithm),
                "payload_size": int(info.payload_size),
                "signature_bytes": int(info.signature_bytes),
                "key_id": _text_of(info.key_id),
                "payload_sha256": _text_of(info.payload_sha256),
            }
        finally:
            self.cdll.bloom_seal_signature_info_free(byref(info))

    def sign_verify_detached(self, payload, signature, trusted_public_keys) -> dict:
        data = _as_bytes(payload)
        sig = _as_bytes(signature)
        array, count = self._c_argv(trusted_public_keys)
        ver = _init(BloomSealSignatureVerification)
        try:
            self._check(self.cdll.bloom_seal_sign_verify_detached(data, len(data), sig, len(sig),
                                                                  array, count, byref(ver)))
            return {
                "verified": bool(ver.verified),
                "algorithm": int(ver.algorithm),
                "payload_size": int(ver.payload_size),
                "key_id": _text_of(ver.key_id),
                "trusted_public_key": _text_of(ver.trusted_public_key),
                "payload_sha256": _text_of(ver.payload_sha256),
            }
        finally:
            self.cdll.bloom_seal_signature_verification_free(byref(ver))

    # -- archive -------------------------------------------------------------
    @staticmethod
    def _policy(policy) -> "tuple[BloomSealArchivePolicy | None, object]":
        if policy is None:
            return None, None
        value = _init(BloomSealArchivePolicy)
        for key, _ in value._fields_:
            if key != "struct_size" and key in policy:
                setattr(value, key, int(policy[key]))
        return value, value

    def archive_create_plain(self, root_directory, policy: dict | None = None) -> Buffer:
        value, keepalive = self._policy(policy)
        out = self._new_buf()
        self._check(self.cdll.bloom_seal_archive_create_plain(_path(root_directory),
                                                              None if value is None else byref(value),
                                                              byref(out)))
        return self._take(out)

    def archive_list_plain(self, plain, policy: dict | None = None) -> dict:
        data = _as_bytes(plain)
        value, keepalive = self._policy(policy)
        info = _init(BloomSealArchiveList)
        try:
            self._check(self.cdll.bloom_seal_archive_list_plain(data, len(data),
                                                                None if value is None else byref(value),
                                                                byref(info)))
            entries = []
            for i in range(info.count):
                e = info.entries[i]
                entries.append({
                    "path": e.path.decode("utf-8"),
                    "sha256": e.sha256.decode("ascii"),
                    "size": int(e.size),
                    "data_offset": int(e.data_offset),
                    "mode": int(e.mode),
                    "type": int(e.type),
                })
            return {
                "entries": entries,
                "manifest_bytes": int(info.manifest_bytes),
                "data_offset": int(info.data_offset),
                "plaintext_size": int(info.plaintext_size),
                "total_file_bytes": int(info.total_file_bytes),
            }
        finally:
            self.cdll.bloom_seal_archive_list_free(byref(info))

    def archive_extract_plain(self, plain, destination_directory, selected=(), policy: dict | None = None) -> dict:
        data = _as_bytes(plain)
        value, keepalive = self._policy(policy)
        array, count = self._c_argv(selected)
        result = _init(BloomSealArchiveExtractResult)
        try:
            self._check(self.cdll.bloom_seal_archive_extract_plain(
                data, len(data), _path(destination_directory), array, count,
                None if value is None else byref(value), byref(result)))
            return {
                "extracted": self._strlist_values(result.extracted),
                "selected_entries": int(result.selected_entries),
                "total_entries": int(result.total_entries),
                "verified_entries": int(result.verified_entries),
                "whole_archive_verified": bool(result.whole_archive_verified),
            }
        finally:
            self.cdll.bloom_seal_archive_extract_result_free(byref(result))

    def archive_read_plain(self, plain, entry_path, offset: int, length: int,
                           policy: dict | None = None) -> Buffer:
        data = _as_bytes(plain)
        value, keepalive = self._policy(policy)
        out = self._new_buf()
        self._check(self.cdll.bloom_seal_archive_read_plain(data, len(data), _path(entry_path),
                                                            int(offset), int(length),
                                                            None if value is None else byref(value),
                                                            byref(out)))
        return self._take(out)


def _path(value) -> bytes:
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    if isinstance(value, str):
        return os.fsencode(value)
    if isinstance(value, bytes):
        return value
    raise TypeError("path must be str, bytes or os.PathLike")


class Context:
    """Immutable policy context; owns a bloom_seal_context handle."""

    def __init__(self, library: Library, profile: int = PROFILE_COMPATIBILITY, **kwargs):
        self._library = library
        options = _init(BloomSealContextOptions)
        options.profile = profile
        bool_fields = ("allow_legacy_encryption", "require_pq", "allow_plugins", "reject_unknown_stanzas",
                       "native_reject_unknown_noncritical_extensions")
        value_fields = ("scrypt_max_log_n", "max_header_bytes", "max_recipients", "max_recipient_attempts",
                        "native_suite_mask", "native_max_header_bytes", "native_max_recipients",
                        "native_max_ext_bytes", "native_max_chunks", "native_max_unwrap_attempts")
        for key in bool_fields:
            if key in kwargs:
                setattr(options, key, 1 if kwargs.pop(key) else 0)
        for key in value_fields:
            if key in kwargs:
                setattr(options, key, int(kwargs.pop(key)))
        if kwargs:
            raise TypeError(f"unknown context options: {sorted(kwargs)}")
        handle = c_void_p()
        library._check(library.cdll.bloom_seal_context_create(byref(options), byref(handle)))
        self.handle = handle
        self._freed = False

    def close(self) -> None:
        if not self._freed:
            self._freed = True
            self._library.cdll.bloom_seal_context_free(self.handle)
            self.handle = None

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


class Reader:
    """Authenticated random-access reader handle (not thread-safe)."""

    def __init__(self, library: Library, path, identities=(), passphrase=None,
                 context: "Context | None" = None, format: int = FORMAT_AUTO):
        self._library = library
        array, count = library._c_argv(identities)
        pw = b"" if passphrase is None else _as_bytes(passphrase)
        handle = c_void_p()
        library._check(library.cdll.bloom_seal_reader_open(
            context.handle if context else None, _path(path), int(format), array, count, pw, len(pw),
            byref(handle)))
        self.handle = handle
        self._closed = False

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._library.cdll.bloom_seal_reader_close(self.handle)
            self.handle = None

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def _require_open(self):
        if self._closed:
            raise ValueError("reader is closed")
        return self.handle

    def size(self) -> int:
        value = c_uint64()
        self._library._check(self._library.cdll.bloom_seal_reader_size(self._require_open(), byref(value)))
        return int(value.value)

    def chunk_count(self) -> int:
        value = c_uint64()
        self._library._check(self._library.cdll.bloom_seal_reader_chunk_count(self._require_open(), byref(value)))
        return int(value.value)

    def status(self) -> dict:
        state = _init(BloomSealReaderState)
        self._library._check(self._library.cdll.bloom_seal_reader_status(self._require_open(), byref(state)))
        return {
            "plaintext_size": int(state.plaintext_size),
            "chunk_size": int(state.chunk_size),
            "chunk_count": int(state.chunk_count),
            "authenticated_chunks": int(state.authenticated_chunks),
            "whole_file_verified": bool(state.whole_file_verified),
            "final_chunk_authenticated": bool(state.final_chunk_authenticated),
        }

    def read(self, offset: int, length: int) -> Buffer:
        out = self._library._new_buf()
        self._library._check(self._library.cdll.bloom_seal_reader_read(
            self._require_open(), int(offset), int(length), byref(out)))
        return self._library._take(out)

    def verify_all(self) -> None:
        self._library._check(self._library.cdll.bloom_seal_reader_verify_all(self._require_open()))


def load_library(path: str | None = None) -> Library:
    return Library(path)


if __name__ == "__main__":
    lib = Library(sys.argv[1] if len(sys.argv) > 1 else None)
    print(f"bloom-seal product {lib.version()}, C ABI {lib.abi_version_string()}")
