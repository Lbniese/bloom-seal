// Runnable demo/self-test for the C# P/Invoke binding example.
//
// Run against an installed shared library:
//   BLOOM_SEAL_LIBRARY="$PREFIX/lib/libbloom-seal.dylib" dotnet run -c Release
// or copy this directory outside the repository and build it there. On Linux
// use libbloom-seal.so (the platform loader resolves "bloom-seal" through the
// explicit BLOOM_SEAL_LIBRARY path registered below).

using System.Runtime.InteropServices;
using System.Text;
using BloomSeal.Example;

public static class Program
{
    private static int _checks;

    private static void Check(bool condition, string what)
    {
        if (!condition) throw new Exception("check failed: " + what);
        _checks++;
    }

    private static void ExpectStatus(int expected, Action action, string what)
    {
        try
        {
            action();
        }
        catch (BloomSealException exc)
        {
            if (exc.Status != expected)
                throw new Exception($"{what}: expected status {expected}, got {exc.Status}: {exc.Detail}");
            _checks++;
            return;
        }
        throw new Exception($"{what}: expected status {expected}, but the call succeeded");
    }

    private static byte[] Pattern(int length, byte seed)
    {
        var data = new byte[length];
        for (var i = 0; i < length; i++) data[i] = (byte)((i * 131 + seed) & 0xff);
        return data;
    }

    private static bool Same(byte[] a, byte[] b) => a.AsSpan().SequenceEqual(b);

    public static int Main()
    {
        var libPath = Environment.GetEnvironmentVariable("BLOOM_SEAL_LIBRARY");
        if (!string.IsNullOrEmpty(libPath))
        {
            NativeLibrary.SetDllImportResolver(typeof(Bloom).Assembly, (name, _, _) =>
                name == Native.Library ? NativeLibrary.Load(libPath) : IntPtr.Zero);
        }
        var temp = Path.Combine(Path.GetTempPath(),
            "bloom-seal-csharp-" + Environment.ProcessId + "-" + DateTime.UtcNow.Ticks);
        try
        {
            Directory.CreateDirectory(temp);
            Run(temp);
            Console.WriteLine($"csharp_example: ok ({_checks} checks, product {Bloom.ProductVersion()}, C ABI {Bloom.AbiVersionString()})");
            return 0;
        }
        catch (Exception exc)
        {
            Console.Error.WriteLine($"csharp_example: FAILED after {_checks} checks: {exc.Message}");
            return 1;
        }
        finally
        {
            try { Directory.Delete(temp, true); } catch { /* best-effort cleanup */ }
        }
    }

    private static void Run(string temp)
    {
        // Version / ABI / status
        Check(Bloom.ProductVersion() == "0.1", "product version 0.1");
        Check(Bloom.AbiVersion() == ((1u << 16) | 0u), "ABI version 1.0");
        Check(Bloom.AbiVersionString() == "1.0", "ABI version string");
        Check(Bloom.StrError(BloomStatus.Ok) == "success", "strerror OK");
        Check(Bloom.ProductVersion() != Bloom.AbiVersionString(), "product and ABI versions independent");
        Bloom.ClearError();
        Check(Bloom.LastError() == "", "cleared error detail is empty");

        using var compat = Context.Create(Profile.Compatibility);
        using var hybrid = Context.Create(Profile.HybridOnly);

        // --- wire-compatible v1 --------------------------------------------------
        var (r1, s1) = Bloom.AgeGenerateIdentity();
        var (r2, s2) = Bloom.AgeGenerateIdentity();
        var (_, s3) = Bloom.AgeGenerateIdentity();
        using var r1Buf = r1;
        using var r2Buf = r2;
        using var s1Buf = s1;
        using var s2Buf = s2;
        using var s3Buf = s3;
        var r1Text = r1Buf.ToText();
        var r2Text = r2Buf.ToText();
        var s1Text = s1Buf.ToText();
        var s2Text = s2Buf.ToText();
        var s3Text = s3Buf.ToText();
        Check(!s1Buf.ToString().Contains(s1Text), "SecretBuffer.ToString is redacted");
        Check(s1Buf.ToString().Contains("redacted"), "SecretBuffer.ToString says redacted");
        Check(Bloom.AgeDeriveRecipient(s1Text) == r1Text, "derive wire recipient");
        var desc = Bloom.AgeDescribeRecipient(r1Text);
        Check(desc.Kind == "hybrid-xwing" && desc.PostQuantum && !desc.Deprecated, "describe hybrid recipient");
        ExpectStatus(BloomStatus.InvalidArgument, () => Bloom.AgeDescribeRecipient(s1Text),
            "identity is not a recipient");

        var plain = Pattern(70000, 5);
        var ct = Bloom.AgeEncrypt(new[] { r1Text, r2Text }, plain, compat);
        using (var pt = Bloom.AgeDecrypt(ct, new[] { s2Text }, null, compat))
        {
            Check(Same(pt.ToArray(), plain), "wire multi-recipient round trip");
        }
        ExpectStatus(BloomStatus.Authentication, () => Bloom.AgeDecrypt(ct, new[] { s3Text }, null, compat),
            "wrong identity");
        try
        {
            Bloom.AgeDecrypt(ct, new[] { s3Text }, null, compat);
        }
        catch (BloomSealException exc)
        {
            Check(!exc.Detail.Contains(s3Text) && !exc.Detail.Contains(s1Text), "error detail excludes identity");
        }
        var tampered = (byte[])ct.Clone();
        tampered[^1] ^= 0x01;
        ExpectStatus(BloomStatus.Authentication, () => Bloom.AgeDecrypt(tampered, new[] { s1Text }, null, compat),
            "tampered ciphertext");
        var info = Bloom.AgeInspect(ct, compat);
        Check(info.HeaderBytes > 0 && info.AllHybridPq != 0, "wire inspect hybrid header");
        Check(Bloom.StrListValues(info.RecipientTypes).SequenceEqual(new[] { "mlkem768x25519", "mlkem768x25519" }),
            "inspected recipient stanzas");
        Check(Bloom.StrListValues(info.UnknownRecipientTypes).Count == 0 &&
              Bloom.StrListValues(info.DeprecatedRecipientTypes).Count == 0, "no unknown/deprecated stanzas");
        Bloom.FreeAgeHeaderInfo(ref info);

        var (lr, ls) = Bloom.AgeGenerateIdentity(Constants.RecipientLegacyX25519);
        using var lrBuf = lr;
        using var lsBuf = ls;
        var lrText = lrBuf.ToText();
        var lsText = lsBuf.ToText();
        ExpectStatus(BloomStatus.Policy, () => Bloom.AgeEncrypt(new[] { lrText }, "legacy"u8.ToArray(), compat),
            "legacy recipient needs opt-in");
        using var optIn = Context.Create(Profile.Compatibility, allowLegacy: true);
        var legacyCt = Bloom.AgeEncrypt(new[] { lrText }, Encoding.UTF8.GetBytes("legacy"), optIn);
        using (var legacyPt = Bloom.AgeDecrypt(legacyCt, new[] { lsText }, null, optIn))
        {
            Check(legacyPt.ToText() == "legacy", "legacy round trip with opt-in");
        }
        ExpectStatus(BloomStatus.Policy, () => Bloom.AgeDecrypt(legacyCt, new[] { lsText }, null, hybrid),
            "hybrid_only refuses legacy ciphertext");
        var legacyInfo = Bloom.AgeInspect(legacyCt);
        Check(legacyInfo.AllHybridPq == 0 &&
              Bloom.StrListValues(legacyInfo.DeprecatedRecipientTypes).SequenceEqual(new[] { "X25519" }),
            "legacy inspect reports deprecated stanza");
        Bloom.FreeAgeHeaderInfo(ref legacyInfo);

        // passphrase
        const string passphrase = "correct horse battery staple";
        var passCt = Bloom.AgeEncryptPassphrase(passphrase, Encoding.UTF8.GetBytes("passphrase plaintext"), compat);
        using (var passPt = Bloom.AgeDecrypt(passCt, Array.Empty<string>(), passphrase, compat))
        {
            Check(passPt.ToText() == "passphrase plaintext", "passphrase round trip");
        }
        ExpectStatus(BloomStatus.Authentication,
            () => Bloom.AgeDecrypt(passCt, Array.Empty<string>(), "wrong passphrase", compat), "wrong passphrase");
        ExpectStatus(BloomStatus.InvalidArgument, () => Bloom.AgeDecrypt(passCt, Array.Empty<string>()),
            "no credentials");

        // --- native --------------------------------------------------------------
        foreach (var (suite, seed) in new[] { (Constants.NativeSuiteXWing, (byte)7), (Constants.NativeSuiteMlkem768P256, (byte)9) })
        {
            var (np, ns) = Bloom.NativeGenerateIdentity(suite);
            var (_, nw) = Bloom.NativeGenerateIdentity(suite);
            using var npBuf = np;
            using var nsBuf = ns;
            using var nwBuf = nw;
            var nplain = Pattern(70000, seed);
            var nct = Bloom.NativeEncrypt(new[] { npBuf.ToText() }, nplain, compat);
            using (var npt = Bloom.NativeDecrypt(nct, new[] { nsBuf.ToText() }, compat))
            {
                Check(Same(npt.ToArray(), nplain), $"native round trip suite {suite}");
            }
            ExpectStatus(BloomStatus.Authentication,
                () => Bloom.NativeDecrypt(nct, new[] { nwBuf.ToText() }, compat), "native wrong identity");
            var ntampered = (byte[])nct.Clone();
            ntampered[^1] ^= 0x01;
            ExpectStatus(BloomStatus.Authentication,
                () => Bloom.NativeDecrypt(ntampered, new[] { nsBuf.ToText() }, compat), "native tampered ciphertext");
            var nInfo = Bloom.NativeInspect(nct, compat);
            Check(nInfo.SuiteId == suite && nInfo.RecipientCount == 1, "native inspect");
            _ = Bloom.NativeSuiteName(nInfo);
        }

        // --- reader --------------------------------------------------------------
        var wirePath = Path.Combine(temp, "data.bloom");
        File.WriteAllBytes(wirePath, ct);
        using (var reader = Reader.Open(wirePath, new[] { s1Text }, null, compat))
        {
            Check(reader.Size() == (ulong)plain.Length, "reader size");
            Check(reader.ChunkCount() == 2, "reader chunk count");
            var status = reader.Status();
            Check(status.FinalChunkAuthenticated == 1 && status.WholeFileVerified == 0, "reader partial status");
            using (var head = reader.Read(0, 10)) Check(Same(head.ToArray(), plain[..10]), "reader head");
            using (var crossing = reader.Read(65530, 20))
                Check(Same(crossing.ToArray(), plain[65530..65550]), "reader crossing read");
            ExpectStatus(BloomStatus.Range, () => reader.Read((ulong)plain.Length, 1), "reader range");
            reader.VerifyAll();
            Check(reader.Status().WholeFileVerified == 1, "reader verified after VerifyAll");
        }
        ExpectStatus(BloomStatus.Authentication, () => Reader.Open(wirePath, new[] { s3Text }, null, compat),
            "reader wrong identity");

        // --- signatures ----------------------------------------------------------
        var (pub1, sec1) = Bloom.SignGenerateKey();
        var (pub2, _) = Bloom.SignGenerateKey();
        using var pub1Buf = pub1;
        using var sec1Buf = sec1;
        using var pub2Buf = pub2;
        var payload = Encoding.UTF8.GetBytes("csharp detached signature payload");
        using var sig = Bloom.SignDetached(sec1Buf.ToText(), payload);
        Check(sig.Length == 148, "Ed25519 envelope size");
        var parsed = Bloom.SignParseDetached(sig.ToArray());
        Check(parsed.Algorithm == Constants.SignatureEd25519 && parsed.PayloadSize == (ulong)payload.Length &&
              parsed.SignatureBytes == 64 && parsed.KeyId.Length == 32 && parsed.PayloadSha256.Length == 64,
            "parsed signature fields");
        var verified = Bloom.SignVerifyDetached(payload, sig.ToArray(), new[] { pub1Buf.ToText() });
        Check(verified.Verified && verified.TrustedPublicKey == pub1Buf.ToText(), "signature verified");
        ExpectStatus(BloomStatus.Signature,
            () => Bloom.SignVerifyDetached(payload, sig.ToArray(), new[] { pub2Buf.ToText() }), "untrusted signer");
        ExpectStatus(BloomStatus.Signature,
            () => Bloom.SignVerifyDetached(Encoding.UTF8.GetBytes("other payload"), sig.ToArray(), new[] { pub1Buf.ToText() }),
            "payload mismatch");
        ExpectStatus(BloomStatus.Signature,
            () => Bloom.SignVerifyDetached(payload, "garbage"u8.ToArray(), new[] { pub1Buf.ToText() }),
            "malformed signature");
        ExpectStatus(BloomStatus.InvalidArgument,
            () => Bloom.SignVerifyDetached(payload, sig.ToArray(), Array.Empty<string>()), "empty trust list");

        // --- archive container composed with wire encryption ---------------------
        var src = Path.Combine(temp, "archive-src");
        Directory.CreateDirectory(Path.Combine(src, "nested"));
        File.WriteAllText(Path.Combine(src, "a.txt"), "alpha\n");
        var bData = Pattern(600, 21);
        File.WriteAllBytes(Path.Combine(src, "nested", "b.bin"), bData);
        using var plainArchive = Bloom.ArchiveCreatePlain(src);
        var archiveBytes = plainArchive.ToArray();
        var listing = Bloom.ArchiveListPlain(archiveBytes);
        Check(listing.Entries.Select(e => e.Path).SequenceEqual(new[] { "a.txt", "nested", "nested/b.bin" }),
            "archive canonical order");
        Check(listing.Entries[0].Type == Constants.ArchiveEntryFile, "archive entry type");
        using (var part = Bloom.ArchiveReadPlain(archiveBytes, "nested/b.bin", 100, 40))
        {
            Check(Same(part.ToArray(), bData[100..140]), "archive range read");
        }
        ExpectStatus(BloomStatus.Range, () => Bloom.ArchiveReadPlain(archiveBytes, "a.txt", 100, 1),
            "archive range read out of bounds");
        var outer = Bloom.AgeEncrypt(new[] { r1Text }, archiveBytes, compat);
        using var decryptedArchive = Bloom.AgeDecrypt(outer, new[] { s1Text }, null, compat);
        var dest = Path.Combine(temp, "archive-dest");
        Directory.CreateDirectory(dest);
        var extracted = Bloom.ArchiveExtractPlain(decryptedArchive.ToArray(), dest);
        Check(extracted.Extracted.SequenceEqual(new[] { "a.txt", "nested", "nested/b.bin" }) &&
              extracted.WholeArchiveVerified && extracted.VerifiedEntries == 2, "archive extraction");
        Check(Same(File.ReadAllBytes(Path.Combine(dest, "nested", "b.bin")), bData), "extracted file content");
        try
        {
            Bloom.ArchiveExtractPlain(decryptedArchive.ToArray(), dest);
            throw new Exception("no-clobber re-extraction unexpectedly succeeded");
        }
        catch (BloomSealException exc) when (exc.Status == BloomStatus.Archive || exc.Status == BloomStatus.Io)
        {
            _checks++;
        }
    }
}
