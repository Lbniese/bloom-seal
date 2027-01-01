// Safe P/Invoke binding example for the bloom-seal stable C ABI (ABI 1.0).
//
// Every native handle and buffer is wrapped in an IDisposable class whose
// Dispose (and finalizer) calls the matching library free function, so the
// library's own allocator/wiping path is always used. Secret material is
// returned only as SecretBuffer, whose ToString() is redacted; the native
// memory is wiped by bloom_seal_buf_free on Dispose.

using System.Runtime.InteropServices;
using System.Text;

namespace BloomSeal.Example;

public static class BloomStatus
{
    public const int Ok = 0;
    public const int InvalidArgument = 1;
    public const int AbiMismatch = 3;
    public const int Unsupported = 4;
    public const int OutOfMemory = 5;
    public const int Authentication = 6;
    public const int Policy = 7;
    public const int Signature = 8;
    public const int Archive = 9;
    public const int Format = 10;
    public const int LimitExceeded = 11;
    public const int Range = 12;
    public const int Io = 13;
    public const int OverwriteRefused = 14;
    public const int Internal = 15;
}

public enum Profile
{
    Compatibility = 0,
    HybridOnly = 1,
    LegacyDecryptOnly = 2,
}

public static class Constants
{
    public const int RecipientHybridPq = 0;
    public const int RecipientLegacyX25519 = 1;
    public const int NativeSuiteXWing = 0x0001;
    public const int NativeSuiteMlkem768P256 = 0x0002;
    public const int FormatAuto = 0;
    public const int FormatAge = 1;
    public const int FormatNative = 2;
    public const int SignatureEd25519 = 0x0001;
    public const int SignatureMlDsa65 = 0x0002;
    public const int SignatureMlDsa87 = 0x0003;
    public const byte ArchiveEntryFile = 1;
}

public sealed class BloomSealException : Exception
{
    public int Status { get; }
    public string StatusName { get; }
    public string Detail { get; }

    public BloomSealException(int status, string statusName, string detail)
        : base($"{statusName} ({status}): {detail}")
    {
        Status = status;
        StatusName = statusName;
        Detail = detail;
    }
}

[StructLayout(LayoutKind.Sequential)]
public struct NativeBuf
{
    public IntPtr Data;
    public nuint Len;
}

[StructLayout(LayoutKind.Sequential)]
public struct StrList
{
    public IntPtr Items;
    public nuint Count;
    public nuint Reserved;
}

[StructLayout(LayoutKind.Sequential)]
public struct ContextOptions
{
    public nuint StructSize;
    public int Profile;
    public byte AllowLegacyEncryption;
    public byte RequirePq;
    public byte AllowPlugins;
    public byte RejectUnknownStanzas;
    public uint ScryptMaxLogN;
    public nuint MaxHeaderBytes;
    public nuint MaxRecipients;
    public nuint MaxRecipientAttempts;
    public uint NativeSuiteMask;
    public uint NativeMaxHeaderBytes;
    public uint NativeMaxRecipients;
    public uint NativeMaxExtBytes;
    public ulong NativeMaxChunks;
    public uint NativeMaxUnwrapAttempts;
    public byte NativeRejectUnknownNoncriticalExtensions;
    public IntPtr Allocator;
}

[StructLayout(LayoutKind.Sequential)]
public struct RecipientDesc
{
    public nuint StructSize;
    public NativeBuf Recipient;
    public NativeBuf Kind;
    public byte PostQuantum;
    public byte Deprecated;
}

[StructLayout(LayoutKind.Sequential)]
public struct HeaderInfo
{
    public nuint StructSize;
    public nuint HeaderBytes;
    public byte AllHybridPq;
    public StrList RecipientTypes;
    public StrList UnknownRecipientTypes;
    public StrList DeprecatedRecipientTypes;
}

[StructLayout(LayoutKind.Sequential)]
public struct NativeHeaderInfo
{
    public nuint StructSize;
    public ushort SuiteId;
    public ushort RecipientCount;
    public ushort ExtLen;
    public byte HasNoncriticalExtensions;
    public nuint HeaderLen;
    public nuint HeaderBytes;
    public NativeBuf SuiteName;
}

[StructLayout(LayoutKind.Sequential)]
public struct ReaderState
{
    public nuint StructSize;
    public ulong PlaintextSize;
    public ulong ChunkSize;
    public ulong ChunkCount;
    public ulong AuthenticatedChunks;
    public byte WholeFileVerified;
    public byte FinalChunkAuthenticated;
}

[StructLayout(LayoutKind.Sequential)]
public struct SignatureInfo
{
    public nuint StructSize;
    public ushort Algorithm;
    public ulong PayloadSize;
    public nuint SignatureBytes;
    public NativeBuf KeyId;
    public NativeBuf PayloadSha256;
}

[StructLayout(LayoutKind.Sequential)]
public struct SignatureVerification
{
    public nuint StructSize;
    public byte Verified;
    public ushort Algorithm;
    public ulong PayloadSize;
    public NativeBuf KeyId;
    public NativeBuf TrustedPublicKey;
    public NativeBuf PayloadSha256;
}

[StructLayout(LayoutKind.Sequential)]
public struct ArchiveEntryNative
{
    public IntPtr Path;
    public IntPtr Sha256;
    public ulong Size;
    public ulong DataOffset;
    public ushort Mode;
    public byte Type;
}

[StructLayout(LayoutKind.Sequential)]
public struct ArchiveListNative
{
    public nuint StructSize;
    public IntPtr Entries;
    public nuint Count;
    public ulong ManifestBytes;
    public ulong DataOffset;
    public ulong PlaintextSize;
    public ulong TotalFileBytes;
}

[StructLayout(LayoutKind.Sequential)]
public struct ArchiveExtractResultNative
{
    public nuint StructSize;
    public StrList Extracted;
    public nuint SelectedEntries;
    public nuint TotalEntries;
    public nuint VerifiedEntries;
    public byte WholeArchiveVerified;
}

public sealed record RecipientDescription(string Recipient, string Kind, bool PostQuantum, bool Deprecated);

public sealed record NativeKeyDescription(ushort SuiteId, nuint PublicKeyBytes, string SuiteName, string Fingerprint);

public sealed record ParsedSignature(ushort Algorithm, ulong PayloadSize, nuint SignatureBytes, string KeyId,
    string PayloadSha256);

public sealed record VerifiedSignature(bool Verified, ushort Algorithm, ulong PayloadSize, string KeyId,
    string TrustedPublicKey, string PayloadSha256);

public sealed record ArchiveEntryInfo(string Path, string Sha256, ulong Size, ulong DataOffset, ushort Mode,
    byte Type);

public sealed record ArchiveListingInfo(List<ArchiveEntryInfo> Entries, ulong ManifestBytes, ulong DataOffset,
    ulong PlaintextSize, ulong TotalFileBytes);

public sealed record ArchiveExtractionInfo(List<string> Extracted, nuint SelectedEntries, nuint TotalEntries,
    nuint VerifiedEntries, bool WholeArchiveVerified);

/// <summary>Raw P/Invoke declarations for libbloom-seal (C ABI 1.0).</summary>
public static class Native
{
    public const string Library = "bloom-seal";

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern uint bloom_seal_abi_version();

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern IntPtr bloom_seal_version();

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern IntPtr bloom_seal_abi_version_string();

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern IntPtr bloom_seal_status_name(int status);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern IntPtr bloom_seal_strerror(int status);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern IntPtr bloom_seal_last_error_message();

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void bloom_seal_clear_error();

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void bloom_seal_buf_free(ref NativeBuf buf);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void bloom_seal_strlist_free(ref StrList list);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_context_create(ref ContextOptions options, out IntPtr context);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void bloom_seal_context_free(IntPtr context);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_age_generate_identity(int kind, out NativeBuf recipient,
        out NativeBuf secretIdentity);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_age_generate_identity_file(int kind, byte[] identityPath,
        out NativeBuf recipient);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_age_derive_recipient(byte[] identity, nuint identityLen,
        out NativeBuf recipient);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_age_describe_recipient(byte[] recipient, nuint recipientLen,
        ref RecipientDesc desc);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void bloom_seal_age_recipient_desc_free(ref RecipientDesc desc);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_age_encrypt(IntPtr context, IntPtr recipients, nuint recipientCount,
        byte[] plaintext, nuint plaintextLen, out NativeBuf ciphertext);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_age_encrypt_passphrase(IntPtr context, byte[] passphrase,
        nuint passphraseLen, byte[] plaintext, nuint plaintextLen, out NativeBuf ciphertext);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_age_decrypt(IntPtr context, IntPtr identities, nuint identityCount,
        byte[]? passphrase, nuint passphraseLen, byte[] ciphertext, nuint ciphertextLen, out NativeBuf plaintext);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_age_inspect(IntPtr context, byte[] ciphertext, nuint ciphertextLen,
        ref HeaderInfo info);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void bloom_seal_header_info_free(ref HeaderInfo info);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_native_generate_identity(int suite, out NativeBuf recipient,
        out NativeBuf secretIdentity);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_native_encrypt(IntPtr context, IntPtr recipients, nuint recipientCount,
        byte[] plaintext, nuint plaintextLen, out NativeBuf ciphertext);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_native_decrypt(IntPtr context, IntPtr identities, nuint identityCount,
        byte[] ciphertext, nuint ciphertextLen, out NativeBuf plaintext);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_native_inspect(IntPtr context, byte[] ciphertext, nuint ciphertextLen,
        ref NativeHeaderInfo info);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void bloom_seal_native_header_info_free(ref NativeHeaderInfo info);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_reader_open(IntPtr context, byte[] path, int format, IntPtr identities,
        nuint identityCount, byte[]? passphrase, nuint passphraseLen, out IntPtr reader);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_reader_size(IntPtr reader, out ulong size);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_reader_chunk_count(IntPtr reader, out ulong count);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_reader_status(IntPtr reader, ref ReaderState state);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_reader_read(IntPtr reader, ulong offset, ulong length,
        out NativeBuf plaintext);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_reader_verify_all(IntPtr reader);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void bloom_seal_reader_close(IntPtr reader);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_sign_generate_key(int algorithm, out NativeBuf publicKey,
        out NativeBuf secretIdentity);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_sign_detached(byte[] identity, nuint identityLen, byte[] payload,
        nuint payloadLen, out NativeBuf signature);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_sign_parse_detached(byte[] signature, nuint signatureLen,
        ref SignatureInfo info);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void bloom_seal_signature_info_free(ref SignatureInfo info);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_sign_verify_detached(byte[] payload, nuint payloadLen, byte[] signature,
        nuint signatureLen, IntPtr trustedPublicKeys, nuint trustedCount, ref SignatureVerification verification);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void bloom_seal_signature_verification_free(ref SignatureVerification verification);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_archive_create_plain(byte[] rootDirectory, IntPtr policy,
        out NativeBuf plain);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_archive_list_plain(byte[] plain, nuint plainLen, IntPtr policy,
        ref ArchiveListNative list);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void bloom_seal_archive_list_free(ref ArchiveListNative list);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_archive_extract_plain(byte[] plain, nuint plainLen,
        byte[] destinationDirectory, IntPtr selectedEntries, nuint selectedCount, IntPtr policy,
        ref ArchiveExtractResultNative result);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void bloom_seal_archive_extract_result_free(ref ArchiveExtractResultNative result);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int bloom_seal_archive_read_plain(byte[] plain, nuint plainLen, byte[] entryPath,
        ulong offset, ulong length, IntPtr policy, out NativeBuf data);
}

internal static class Helpers
{
    public static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);

    public static byte[] CString(string text)
    {
        if (text.Contains('\0')) throw new ArgumentException("string contains NUL", nameof(text));
        var bytes = Encoding.UTF8.GetBytes(text);
        var result = new byte[bytes.Length + 1];
        Buffer.BlockCopy(bytes, 0, result, 0, bytes.Length);
        return result;
    }

    public static string FromPtr(IntPtr ptr) => ptr == IntPtr.Zero ? "" : Marshal.PtrToStringUTF8(ptr) ?? "";

    public static byte[] CopyBuf(ref NativeBuf buf)
    {
        if (buf.Data == IntPtr.Zero || buf.Len == 0) return Array.Empty<byte>();
        var bytes = new byte[(int)buf.Len];
        Marshal.Copy(buf.Data, bytes, 0, bytes.Length);
        return bytes;
    }

    public static List<string> CopyStrList(ref StrList list)
    {
        var result = new List<string>();
        if (list.Items == IntPtr.Zero || list.Count == 0) return result;
        for (nuint i = 0; i < list.Count; i++)
        {
            var item = Marshal.ReadIntPtr(list.Items, checked((int)i * IntPtr.Size));
            result.Add(FromPtr(item));
        }
        return result;
    }

    public static void Check(int status)
    {
        if (status == BloomStatus.Ok) return;
        var name = FromPtr(Native.bloom_seal_status_name(status));
        var detail = FromPtr(Native.bloom_seal_last_error_message());
        throw new BloomSealException(status, name, detail);
    }
}

/// <summary>Pins an array of UTF-8 NUL-terminated strings for a const char* const* parameter.</summary>
internal sealed class Utf8Argv : IDisposable
{
    private readonly IntPtr[] _strings;
    private IntPtr _array;

    public IntPtr Pointer => _array;
    public nuint Count => (nuint)_strings.Length;

    public Utf8Argv(IEnumerable<string> values)
    {
        var items = values.ToArray();
        if (items.Any(v => v.Contains('\0'))) throw new ArgumentException("argument contains NUL");
        _strings = items.Select(Marshal.StringToCoTaskMemUTF8).ToArray();
        if (_strings.Length == 0) return;
        _array = Marshal.AllocHGlobal(IntPtr.Size * _strings.Length);
        for (var i = 0; i < _strings.Length; i++) Marshal.WriteIntPtr(_array, i * IntPtr.Size, _strings[i]);
    }

    public void Dispose()
    {
        if (_array != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_array);
            _array = IntPtr.Zero;
        }
        foreach (var s in _strings) Marshal.FreeCoTaskMem(s);
    }
}

/// <summary>Owns a bloom_seal_buf; Dispose calls bloom_seal_buf_free (which wipes first).</summary>
public class NativeBuffer : IDisposable
{
    private NativeBuf _buf;
    private bool _closed;

    internal NativeBuffer(NativeBuf buf) => _buf = buf;

    public nuint Length => _closed ? 0 : _buf.Len;

    public byte[] ToArray()
    {
        if (_closed) throw new ObjectDisposedException(nameof(NativeBuffer));
        return Helpers.CopyBuf(ref _buf);
    }

    public string ToText() => Encoding.UTF8.GetString(ToArray());

    public void Dispose()
    {
        if (_closed) return;
        _closed = true;
        Native.bloom_seal_buf_free(ref _buf);
        GC.SuppressFinalize(this);
    }

    ~NativeBuffer()
    {
        if (_closed) return;
        _closed = true;
        try { Native.bloom_seal_buf_free(ref _buf); } catch { /* process teardown */ }
    }
}

/// <summary>Private key material; ToString() is redacted and Dispose wipes it.</summary>
public sealed class SecretBuffer : NativeBuffer
{
    internal SecretBuffer(NativeBuf buf) : base(buf) { }
    public override string ToString() => $"<SecretBuffer length={Length} redacted>";
}

public sealed class Context : IDisposable
{
    private IntPtr _handle;

    private Context(IntPtr handle) => _handle = handle;

    public IntPtr Handle => _handle != IntPtr.Zero ? _handle : throw new ObjectDisposedException(nameof(Context));

    public static Context Create(Profile profile = Profile.Compatibility, bool allowLegacy = false,
        uint nativeSuiteMask = 0)
    {
        var options = new ContextOptions
        {
            StructSize = (nuint)Marshal.SizeOf<ContextOptions>(),
            Profile = (int)profile,
            AllowLegacyEncryption = (byte)(allowLegacy ? 1 : 0),
            NativeSuiteMask = nativeSuiteMask,
        };
        Helpers.Check(Native.bloom_seal_context_create(ref options, out var handle));
        return new Context(handle);
    }

    public void Dispose()
    {
        if (_handle == IntPtr.Zero) return;
        Native.bloom_seal_context_free(_handle);
        _handle = IntPtr.Zero;
        GC.SuppressFinalize(this);
    }

    ~Context()
    {
        if (_handle != IntPtr.Zero) Native.bloom_seal_context_free(_handle);
    }
}

public sealed class Reader : IDisposable
{
    private IntPtr _handle;

    private Reader(IntPtr handle) => _handle = handle;

    private IntPtr Handle => _handle != IntPtr.Zero ? _handle : throw new ObjectDisposedException(nameof(Reader));

    public static Reader Open(string path, IEnumerable<string> identities, string? passphrase = null,
        Context? context = null, int format = Constants.FormatAuto)
    {
        using var argv = new Utf8Argv(identities);
        var pw = passphrase is null ? null : Helpers.Utf8(passphrase);
        Helpers.Check(Native.bloom_seal_reader_open(context?.Handle ?? IntPtr.Zero, Helpers.CString(path), format,
            argv.Pointer, argv.Count, pw, (nuint)(pw?.Length ?? 0), out var handle));
        return new Reader(handle);
    }

    public ulong Size()
    {
        Helpers.Check(Native.bloom_seal_reader_size(Handle, out var size));
        return size;
    }

    public ulong ChunkCount()
    {
        Helpers.Check(Native.bloom_seal_reader_chunk_count(Handle, out var count));
        return count;
    }

    public ReaderState Status()
    {
        var state = new ReaderState { StructSize = (nuint)Marshal.SizeOf<ReaderState>() };
        Helpers.Check(Native.bloom_seal_reader_status(Handle, ref state));
        return state;
    }

    public NativeBuffer Read(ulong offset, ulong length)
    {
        Helpers.Check(Native.bloom_seal_reader_read(Handle, offset, length, out var buf));
        return new NativeBuffer(buf);
    }

    public void VerifyAll() => Helpers.Check(Native.bloom_seal_reader_verify_all(Handle));

    public void Dispose()
    {
        if (_handle == IntPtr.Zero) return;
        Native.bloom_seal_reader_close(_handle);
        _handle = IntPtr.Zero;
        GC.SuppressFinalize(this);
    }

    ~Reader()
    {
        if (_handle != IntPtr.Zero) Native.bloom_seal_reader_close(_handle);
    }
}

/// <summary>Safe high-level wrappers over the C ABI.</summary>
public static class Bloom
{
    public static string ProductVersion() => Helpers.FromPtr(Native.bloom_seal_version());
    public static uint AbiVersion() => Native.bloom_seal_abi_version();
    public static string AbiVersionString() => Helpers.FromPtr(Native.bloom_seal_abi_version_string());
    public static string LastError() => Helpers.FromPtr(Native.bloom_seal_last_error_message());
    public static void ClearError() => Native.bloom_seal_clear_error();
    public static string StrError(int status) => Helpers.FromPtr(Native.bloom_seal_strerror(status));

    // --- wire-compatible v1 --------------------------------------------------
    public static (NativeBuffer Recipient, SecretBuffer Secret) AgeGenerateIdentity(int kind = Constants.RecipientHybridPq)
    {
        Helpers.Check(Native.bloom_seal_age_generate_identity(kind, out var recipient, out var secret));
        return (new NativeBuffer(recipient), new SecretBuffer(secret));
    }

    public static NativeBuffer AgeGenerateIdentityFile(string path, int kind = Constants.RecipientHybridPq)
    {
        Helpers.Check(Native.bloom_seal_age_generate_identity_file(kind, Helpers.CString(path), out var recipient));
        return new NativeBuffer(recipient);
    }

    public static string AgeDeriveRecipient(string identity)
    {
        var bytes = Helpers.Utf8(identity);
        Helpers.Check(Native.bloom_seal_age_derive_recipient(bytes, (nuint)bytes.Length, out var recipient));
        using var buf = new NativeBuffer(recipient);
        return buf.ToText();
    }

    public static RecipientDescription AgeDescribeRecipient(string recipient)
    {
        var bytes = Helpers.Utf8(recipient);
        var desc = new RecipientDesc { StructSize = (nuint)Marshal.SizeOf<RecipientDesc>() };
        try
        {
            Helpers.Check(Native.bloom_seal_age_describe_recipient(bytes, (nuint)bytes.Length, ref desc));
            return new RecipientDescription(
                Encoding.UTF8.GetString(Helpers.CopyBuf(ref desc.Recipient)),
                Encoding.UTF8.GetString(Helpers.CopyBuf(ref desc.Kind)),
                desc.PostQuantum != 0, desc.Deprecated != 0);
        }
        finally
        {
            Native.bloom_seal_age_recipient_desc_free(ref desc);
        }
    }

    public static byte[] AgeEncrypt(IEnumerable<string> recipients, byte[] plaintext, Context? context = null)
    {
        using var argv = new Utf8Argv(recipients);
        Helpers.Check(Native.bloom_seal_age_encrypt(context?.Handle ?? IntPtr.Zero, argv.Pointer, argv.Count,
            plaintext, (nuint)plaintext.Length, out var ciphertext));
        using var buf = new NativeBuffer(ciphertext);
        return buf.ToArray();
    }

    public static byte[] AgeEncryptPassphrase(string passphrase, byte[] plaintext, Context? context = null)
    {
        var pw = Helpers.Utf8(passphrase);
        Helpers.Check(Native.bloom_seal_age_encrypt_passphrase(context?.Handle ?? IntPtr.Zero, pw, (nuint)pw.Length,
            plaintext, (nuint)plaintext.Length, out var ciphertext));
        using var buf = new NativeBuffer(ciphertext);
        return buf.ToArray();
    }

    public static NativeBuffer AgeDecrypt(byte[] ciphertext, IEnumerable<string> identities,
        string? passphrase = null, Context? context = null)
    {
        using var argv = new Utf8Argv(identities);
        var pw = passphrase is null ? null : Helpers.Utf8(passphrase);
        Helpers.Check(Native.bloom_seal_age_decrypt(context?.Handle ?? IntPtr.Zero, argv.Pointer, argv.Count, pw,
            (nuint)(pw?.Length ?? 0), ciphertext, (nuint)ciphertext.Length, out var plaintext));
        return new NativeBuffer(plaintext);
    }

    public static HeaderInfo AgeInspect(byte[] ciphertext, Context? context = null)
    {
        var info = new HeaderInfo { StructSize = (nuint)Marshal.SizeOf<HeaderInfo>() };
        try
        {
            Helpers.Check(Native.bloom_seal_age_inspect(context?.Handle ?? IntPtr.Zero, ciphertext,
                (nuint)ciphertext.Length, ref info));
            return info;
        }
        catch
        {
            Native.bloom_seal_header_info_free(ref info);
            throw;
        }
    }

    public static void FreeAgeHeaderInfo(ref HeaderInfo info) => Native.bloom_seal_header_info_free(ref info);

    public static List<string> StrListValues(StrList list) => Helpers.CopyStrList(ref list);

    // --- native --------------------------------------------------------------
    public static (NativeBuffer Recipient, SecretBuffer Secret) NativeGenerateIdentity(int suite = Constants.NativeSuiteXWing)
    {
        Helpers.Check(Native.bloom_seal_native_generate_identity(suite, out var recipient, out var secret));
        return (new NativeBuffer(recipient), new SecretBuffer(secret));
    }

    public static byte[] NativeEncrypt(IEnumerable<string> recipients, byte[] plaintext, Context? context = null)
    {
        using var argv = new Utf8Argv(recipients);
        Helpers.Check(Native.bloom_seal_native_encrypt(context?.Handle ?? IntPtr.Zero, argv.Pointer, argv.Count,
            plaintext, (nuint)plaintext.Length, out var ciphertext));
        using var buf = new NativeBuffer(ciphertext);
        return buf.ToArray();
    }

    public static NativeBuffer NativeDecrypt(byte[] ciphertext, IEnumerable<string> identities,
        Context? context = null)
    {
        using var argv = new Utf8Argv(identities);
        Helpers.Check(Native.bloom_seal_native_decrypt(context?.Handle ?? IntPtr.Zero, argv.Pointer, argv.Count,
            ciphertext, (nuint)ciphertext.Length, out var plaintext));
        return new NativeBuffer(plaintext);
    }

    public static NativeHeaderInfo NativeInspect(byte[] ciphertext, Context? context = null)
    {
        var info = new NativeHeaderInfo { StructSize = (nuint)Marshal.SizeOf<NativeHeaderInfo>() };
        try
        {
            Helpers.Check(Native.bloom_seal_native_inspect(context?.Handle ?? IntPtr.Zero, ciphertext,
                (nuint)ciphertext.Length, ref info));
            return info;
        }
        catch
        {
            Native.bloom_seal_native_header_info_free(ref info);
            throw;
        }
    }

    public static string NativeSuiteName(NativeHeaderInfo info)
    {
        try
        {
            return Encoding.UTF8.GetString(Helpers.CopyBuf(ref info.SuiteName));
        }
        finally
        {
            Native.bloom_seal_native_header_info_free(ref info);
        }
    }

    // --- signatures ----------------------------------------------------------
    public static (NativeBuffer PublicKey, SecretBuffer Secret) SignGenerateKey(int algorithm = Constants.SignatureEd25519)
    {
        Helpers.Check(Native.bloom_seal_sign_generate_key(algorithm, out var pub, out var secret));
        return (new NativeBuffer(pub), new SecretBuffer(secret));
    }

    public static NativeBuffer SignDetached(string identity, byte[] payload)
    {
        var id = Helpers.Utf8(identity);
        Helpers.Check(Native.bloom_seal_sign_detached(id, (nuint)id.Length, payload, (nuint)payload.Length,
            out var signature));
        return new NativeBuffer(signature);
    }

    public static ParsedSignature SignParseDetached(byte[] signature)
    {
        var info = new SignatureInfo { StructSize = (nuint)Marshal.SizeOf<SignatureInfo>() };
        try
        {
            Helpers.Check(Native.bloom_seal_sign_parse_detached(signature, (nuint)signature.Length, ref info));
            return new ParsedSignature(info.Algorithm, info.PayloadSize, info.SignatureBytes,
                Encoding.UTF8.GetString(Helpers.CopyBuf(ref info.KeyId)),
                Encoding.UTF8.GetString(Helpers.CopyBuf(ref info.PayloadSha256)));
        }
        finally
        {
            Native.bloom_seal_signature_info_free(ref info);
        }
    }

    public static VerifiedSignature SignVerifyDetached(byte[] payload, byte[] signature,
        IEnumerable<string> trustedPublicKeys)
    {
        using var argv = new Utf8Argv(trustedPublicKeys);
        var verification = new SignatureVerification
        {
            StructSize = (nuint)Marshal.SizeOf<SignatureVerification>(),
        };
        try
        {
            Helpers.Check(Native.bloom_seal_sign_verify_detached(payload, (nuint)payload.Length, signature,
                (nuint)signature.Length, argv.Pointer, argv.Count, ref verification));
            return new VerifiedSignature(verification.Verified != 0, verification.Algorithm,
                verification.PayloadSize,
                Encoding.UTF8.GetString(Helpers.CopyBuf(ref verification.KeyId)),
                Encoding.UTF8.GetString(Helpers.CopyBuf(ref verification.TrustedPublicKey)),
                Encoding.UTF8.GetString(Helpers.CopyBuf(ref verification.PayloadSha256)));
        }
        finally
        {
            Native.bloom_seal_signature_verification_free(ref verification);
        }
    }

    // --- archive -------------------------------------------------------------
    public static NativeBuffer ArchiveCreatePlain(string rootDirectory)
    {
        Helpers.Check(Native.bloom_seal_archive_create_plain(Helpers.CString(rootDirectory), IntPtr.Zero,
            out var plain));
        return new NativeBuffer(plain);
    }

    public static ArchiveListingInfo ArchiveListPlain(byte[] plain)
    {
        var list = new ArchiveListNative { StructSize = (nuint)Marshal.SizeOf<ArchiveListNative>() };
        try
        {
            Helpers.Check(Native.bloom_seal_archive_list_plain(plain, (nuint)plain.Length, IntPtr.Zero, ref list));
            var entries = new List<ArchiveEntryInfo>();
            var entrySize = Marshal.SizeOf<ArchiveEntryNative>();
            for (nuint i = 0; i < list.Count; i++)
            {
                var e = Marshal.PtrToStructure<ArchiveEntryNative>(list.Entries + checked((int)i) * entrySize);
                entries.Add(new ArchiveEntryInfo(Helpers.FromPtr(e.Path), Helpers.FromPtr(e.Sha256), e.Size,
                    e.DataOffset, e.Mode, e.Type));
            }
            return new ArchiveListingInfo(entries, list.ManifestBytes, list.DataOffset, list.PlaintextSize,
                list.TotalFileBytes);
        }
        finally
        {
            Native.bloom_seal_archive_list_free(ref list);
        }
    }

    public static ArchiveExtractionInfo ArchiveExtractPlain(byte[] plain, string destination,
        IEnumerable<string>? selected = null)
    {
        using var argv = new Utf8Argv(selected ?? Enumerable.Empty<string>());
        var result = new ArchiveExtractResultNative
        {
            StructSize = (nuint)Marshal.SizeOf<ArchiveExtractResultNative>(),
        };
        try
        {
            Helpers.Check(Native.bloom_seal_archive_extract_plain(plain, (nuint)plain.Length,
                Helpers.CString(destination), argv.Pointer, argv.Count, IntPtr.Zero, ref result));
            return new ArchiveExtractionInfo(Helpers.CopyStrList(ref result.Extracted), result.SelectedEntries,
                result.TotalEntries, result.VerifiedEntries, result.WholeArchiveVerified != 0);
        }
        finally
        {
            Native.bloom_seal_archive_extract_result_free(ref result);
        }
    }

    public static NativeBuffer ArchiveReadPlain(byte[] plain, string entryPath, ulong offset, ulong length)
    {
        Helpers.Check(Native.bloom_seal_archive_read_plain(plain, (nuint)plain.Length, Helpers.CString(entryPath),
            offset, length, IntPtr.Zero, out var data));
        return new NativeBuffer(data);
    }
}
