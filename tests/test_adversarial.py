#!/usr/bin/env python3
"""Prompt 12 adversarial validation beyond parser fuzzing.

Covers four areas not exercised together elsewhere, on top of the existing
suites (CCTV corpus, cli_io_safety RLIMIT_FSIZE tests, archive_cli malicious
manifest cases, sign_cli trust-store cases, hardening directory-swap and
concurrent-keyring tests):

  1. Malicious files and declared-size resource bounds: age headers with
     excessive stanza counts / multi-megabyte lines, oversized ASCII armor,
     native v1 headers with huge/zero/overflowing counts and extensions,
     a sparse ~281 TB native file that must be rejected by the chunk-count
     cap before reading the payload, low-order X25519 recipients, truncated
     signatures/trust stores and a limited-size (RLIMIT_FSIZE) extraction.
  2. Wrong credentials across age, native, passphrase, signatures, archives,
     rekey/migrate and range: deterministic exit codes, no stdout plaintext,
     no published output files, no temp staging leftovers, and corrupted keys.
  3. Concurrency stress: concurrent no-clobber publication for encrypt,
     rekey and archive extraction (exactly one winner, no mixed/partial
     output, no staging leftovers) and repeated parent-directory swap races.
  4. Scrypt/policy caps and option bounds.

Usage: test_adversarial.py <bloom-seal>
"""
import concurrent.futures
import os
from pathlib import Path
import resource
import stat
import subprocess
import sys
import tempfile
import time

EXE = Path(sys.argv[1]).resolve()
count = 0
skipped = 0
D = None
WORK = None
TMPDIR_PATH = None
NATIVE_MAGIC = b"bloom-seal/format/v1\n"
AMAGIC = b"bloom-seal-archive/v1\n"


def check(condition, name):
    global count
    if not condition:
        raise AssertionError(name)
    count += 1
    print("PASS", name)


def skip(name, reason):
    global skipped
    skipped += 1
    print("SKIP", name, "-", reason)


def base_env(extra=None):
    e = dict(os.environ)
    e["TMPDIR"] = str(TMPDIR_PATH)
    if extra:
        e.update(extra)
    return e


def run(args, data=b"", ok=True, env=None, timeout=60, preexec=None):
    t0 = time.monotonic()
    r = subprocess.run([str(EXE), *map(str, args)], input=data, capture_output=True, timeout=timeout,
                       env=base_env(env), preexec_fn=preexec)
    r.elapsed = time.monotonic() - t0
    if ok and r.returncode != 0:
        raise AssertionError(f"{args[0]} failed rc={r.returncode}: {r.stderr.decode(errors='replace')[:500]}")
    return r


def must(*args, **kw):
    return run(list(args), **kw)


def expect(args, code, needle=None, name=None, data=b"", stdout_empty=True, max_seconds=None):
    r = run(args, data=data, ok=False)
    label = name or f"{' '.join(map(str, args))[:70]} -> exit {code}"
    if r.returncode != code:
        raise AssertionError(f"{label}: expected exit {code}, got {r.returncode}; stderr={r.stderr.decode(errors='replace')[:400]}")
    if needle is not None and needle.encode() not in r.stderr:
        raise AssertionError(f"{label}: missing {needle!r} in stderr {r.stderr.decode(errors='replace')[:400]}")
    if stdout_empty and r.stdout:
        raise AssertionError(f"{label}: failure leaked stdout ({len(r.stdout)} bytes)")
    if not r.stderr.strip():
        raise AssertionError(f"{label}: failure produced no diagnostic on stderr")
    if max_seconds is not None and r.elapsed > max_seconds:
        raise AssertionError(f"{label}: rejection took {r.elapsed:.2f}s (> {max_seconds}s)")
    check(True, f"{label} ({r.elapsed * 1000:.0f} ms)" if max_seconds is not None else label)
    return r


def no_staging(label):
    bad = [p.name for p in WORK.iterdir() if p.name.startswith(".bloom-seal-")]
    tbad = os.listdir(TMPDIR_PATH)
    check(not bad and not tbad, f"no staging/temp leftovers after {label}" + (f" (found {bad + tbad})" if bad or tbad else ""))


def write(path, data):
    Path(path).write_bytes(data if isinstance(data, bytes) else data.encode())
    return Path(path)


# --- Bech32 helper for crafting low-order X25519 recipients (BIP-173) --------
_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def bech32_encode(hrp, data):
    acc = bits = 0
    five = []
    for value in data:
        acc = (acc << 8) | value
        bits += 8
        while bits >= 5:
            bits -= 5
            five.append((acc >> bits) & 31)
    if bits:
        five.append((acc << (5 - bits)) & 31)
    expand = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    pm = _polymod(expand + five + [0] * 6) ^ 1
    return hrp + "1" + "".join(_CHARSET[x] for x in five) + "".join(_CHARSET[(pm >> 5 * (5 - i)) & 31] for i in range(6))


def native_header(header_len, suite=1, recipients=1, ext_len=0, payload=b""):
    return (NATIVE_MAGIC + header_len.to_bytes(4, "big") + suite.to_bytes(2, "big") +
            recipients.to_bytes(2, "big") + ext_len.to_bytes(2, "big") + payload)


def identity_line(path):
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            return line
    raise AssertionError(f"no identity line in {path}")


def public_comment(path, key):
    for line in Path(path).read_text().splitlines():
        if line.startswith(key):
            return line.split(": ", 1)[1]
    raise AssertionError(f"no {key} comment in {path}")


def main():
    global D, WORK, TMPDIR_PATH
    with tempfile.TemporaryDirectory(prefix="bloom-adv-") as d:
        D = Path(d)
        WORK = D / "work"
        TMPDIR_PATH = D / "tmp"
        WORK.mkdir(mode=0o700)
        TMPDIR_PATH.mkdir(mode=0o700)

        # ---------------------------------------------------------------- setup
        for name, extra in (("age", []), ("age2", []), ("xw", ["--format", "native"]),
                            ("xw2", ["--format", "native"]),
                            ("p256", ["--format", "native", "--native-suite", "mlkem768-p256"]),
                            ("p256_2", ["--format", "native", "--native-suite", "mlkem768-p256"])):
            must("keygen", *extra, "-o", WORK / f"{name}.id")
        for name in ("sk1", "sk2"):
            must("sign-keygen", "-o", WORK / f"{name}.id")
        age_id, age2_id = WORK / "age.id", WORK / "age2.id"
        xw_id, xw2_id, p256_id, p256_2_id = WORK / "xw.id", WORK / "xw2.id", WORK / "p256.id", WORK / "p256_2.id"
        rec_age = must("recipient", "-i", age_id).stdout.decode().strip()
        rec_age2 = must("recipient", "-i", age2_id).stdout.decode().strip()
        rec_xw = must("recipient", "-i", xw_id).stdout.decode().strip()
        rec_p256 = must("recipient", "-i", p256_id).stdout.decode().strip()
        check(must("version").stdout.decode().startswith("bloom-seal 0.1 "), "product version remains 0.1")

        plain = bytes(range(256)) * 40  # 10,240 bytes
        pbin = write(WORK / "p.bin", plain)
        p_age = WORK / "p.age"
        p_seal = WORK / "p.seal"
        p2_seal = WORK / "p2.seal"
        must("encrypt", "-r", rec_age, "-o", p_age, pbin)
        must("encrypt", "--format", "native", "-r", rec_xw, "-o", p_seal, pbin)
        must("encrypt", "--format", "native", "-r", rec_p256, "-o", p2_seal, pbin)
        # Passphrase-encrypted file (policy checks below must refuse before KDF).
        write(WORK / "pass.txt", "correct horse battery staple\n")
        write(WORK / "pass_bad.txt", "wrong passphrase\n")
        pp_age = WORK / "pp.age"
        t0 = time.monotonic()
        must("encrypt", "--passphrase-file", WORK / "pass.txt", "-o", pp_age, pbin)
        check(pp_age.exists() and time.monotonic() - t0 < 30, "passphrase fixture created")

        # Small archive with two entries (for extract/wrong-credential tests).
        tree = WORK / "tree"
        (tree / "sub").mkdir(parents=True)
        (tree / "a.txt").write_bytes(b"hello archive\n" * 120)
        (tree / "sub" / "b.bin").write_bytes(bytes(range(256)) * 50)
        arc_age, arc_seal = WORK / "arc.age", WORK / "arc.seal"
        must("archive", "create", "-r", rec_age, "-o", arc_age, tree)
        must("archive", "create", "--format", "native", "-r", rec_xw, "-o", arc_seal, tree)

        # Signature fixture and trust stores.
        sig_file = WORK / "p.sig"
        must("sign", "-i", WORK / "sk1.id", "-o", sig_file, pbin)
        sk1_pub = write(WORK / "sk1.pub", public_comment(WORK / "sk1.id", "# public key:") + "\n")
        sk2_pub = write(WORK / "sk2.pub", public_comment(WORK / "sk2.id", "# public key:") + "\n")
        small_order = "bloomseal-sig-ed255191qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9p96s8"
        write(WORK / "small_order.pub", small_order + "\n")
        write(WORK / "bom.pub", b"\xef\xbb\xbf" + sk1_pub.read_bytes())
        write(WORK / "inline.pub", sk1_pub.read_text().strip() + " # comment\n")

        # ===================================================================
        # 1. Malicious files and declared-size resource bounds
        # ===================================================================
        # 1a. age header with 300 recipient stanzas (> 256 limit): rejected
        #     before any unwrap work; inspect=1, decrypt/verify/range=3.
        many = b"age-encryption.org/v1\n" + (b"-> X25519 x\n\n" * 300) + b"--- x\n" + b"A" * 43 + b"\n"
        f_many = write(WORK / "many_stanzas.age", many)
        expect(["inspect", f_many], 1, "too many recipient stanzas", "age 300-stanza header: inspect rejects", max_seconds=3)
        expect(["decrypt", "-i", age_id, f_many], 3, "too many recipient stanzas", "age 300-stanza header: decrypt rejects", max_seconds=3)
        expect(["verify", "-i", age_id, f_many], 3, "too many recipient stanzas", "age 300-stanza header: verify rejects", max_seconds=3)
        expect(["range", "-i", age_id, f_many], 3, "too many recipient stanzas", "age 300-stanza header: range rejects", max_seconds=3)

        # 1b. age header with a 2 MiB base64 line: bounded line/header rejection.
        f_line = write(WORK / "huge_line.age", b"age-encryption.org/v1\n-> X25519 AAAA\n" + b"A" * (2 * 1024 * 1024) + b"\n")
        expect(["inspect", f_line], 1, "line exceeds limit", "age 2 MiB header line: inspect rejects", max_seconds=3)
        expect(["decrypt", "-i", age_id, f_line], 3, "line exceeds limit", "age 2 MiB header line: decrypt rejects", max_seconds=3)
        expect(["archive", "list", "-i", age_id, f_line], 3, "line exceeds limit", "age 2 MiB header line: archive list rejects", max_seconds=3)
        f_line.unlink()

        # 1c. oversized ASCII armor (2 MiB line) and truncated armor.
        f_armor = write(WORK / "huge.armor",
                        b"-----BEGIN AGE ENCRYPTED FILE-----\n" + b"A" * (2 * 1024 * 1024) + b"\n-----END AGE ENCRYPTED FILE-----\n")
        expect(["decrypt", "--passphrase-file", WORK / "pass.txt", f_armor], 3, "line exceeds limit",
               "2 MiB armor line: decrypt rejects", max_seconds=3)
        f_armor.unlink()
        armored = must("encrypt", "-a", "-r", rec_age, pbin).stdout
        f_trunc_armor = write(WORK / "trunc.armor", armored[:48])
        expect(["decrypt", "-i", age_id, f_trunc_armor], 3, None, "truncated armor: decrypt rejects", max_seconds=3)
        no_staging("malformed armor failures")

        # 1d. native v1 header abuse: huge declared header, below-minimum length,
        #     zero recipients, 300 recipients (> 256), huge extension length,
        #     unknown suite, unknown critical extension, truncated TLV.
        xw_rec_len, p256_rec_len = 1168, 1201
        native_cases = [
            ("huge_header_len", native_header(0xFFFFFF00), 1, "limit_exceeded"),
            ("short_header_len", native_header(37), 1, "malformed_header"),
            ("zero_recipients", native_header(39, recipients=0), 1, "zero recipients"),
            ("many_recipients", native_header(38 + 300 * xw_rec_len, recipients=300), 1, "recipient count exceeds limit"),
            ("huge_ext_len", native_header(38 + xw_rec_len, recipients=1, ext_len=4097), 1, "extension block exceeds limit"),
            ("unknown_suite", native_header(38 + xw_rec_len, suite=3, recipients=1), 1, "unsupported_suite"),
            ("unknown_critical_ext",
             native_header(38 + 4 + xw_rec_len, recipients=1, ext_len=4,
                           payload=b"\x80\x01\x00\x00" + b"\x00" * xw_rec_len + b"\x00" * 32),
             1, "unsupported_critical_extension"),
            ("truncated_ext_tlv",
             native_header(38 + 4 + xw_rec_len, recipients=1, ext_len=4,
                           payload=b"\x00\x01\x00\x09" + b"\x00" * xw_rec_len + b"\x00" * 32),
             1, "truncated extension value"),
            ("p256_unknown_critical_ext",
             native_header(38 + 4 + p256_rec_len, suite=2, recipients=1, ext_len=4,
                           payload=b"\x80\x01\x00\x00" + b"\x00" * p256_rec_len + b"\x00" * 32),
             1, "unsupported_critical_extension"),
        ]
        for name, data, extra_ok, needle in native_cases:
            f = write(WORK / f"native_{name}.seal", data)
            expect(["inspect", f], 1, needle, f"native {name}: inspect rejects", max_seconds=2)
            if extra_ok:
                expect(["decrypt", "-i", xw_id, f], 3, needle, f"native {name}: decrypt rejects", max_seconds=2)
                expect(["range", "-i", xw_id, f], 3, needle, f"native {name}: range rejects", max_seconds=2)
            f.unlink()

        # A valid non-critical extension is parsed but cannot authenticate; it
        # must fail closed like any unauthenticated header.
        f_noncrit = write(WORK / "native_noncrit.seal",
                          native_header(38 + 4 + xw_rec_len, recipients=1, ext_len=4,
                                        payload=b"\x00\x01\x00\x00" + b"\x00" * xw_rec_len + b"\x00" * 32))
        r = run(["inspect", f_noncrit], ok=True)
        check(b"bloom-seal native v1" in r.stdout and b"Extension bytes: 4" in r.stdout,
              "native non-critical TLV header is syntactically valid")
        expect(["decrypt", "-i", xw_id, f_noncrit], 3, "authentication_failed", "native non-critical TLV header still needs authentication")
        f_noncrit.unlink()

        # 1e. Sparse ~281 TB native file: chunk-count cap (2^32) must reject
        #     before reading the payload; range rejects up front, decrypt reads
        #     at most the first chunk (all-zero sparse data) and fails auth.
        base = p_seal.read_bytes()
        header_bytes = 25 + int.from_bytes(base[21:25], "big")
        sparse = WORK / "sparse_huge.seal"
        try:
            with open(sparse, "wb") as f:
                f.write(base[:header_bytes])
            os.truncate(sparse, header_bytes + (2 ** 32 + 1) * 65552)
            sparse_ok = True
        except OSError as exc:
            sparse_ok = False
            skip("sparse huge native file", f"filesystem refused sparse truncate: {exc}")
        if sparse_ok:
            st = os.stat(sparse)
            check(st.st_size > 2 * 10 ** 14 and st.st_blocks * 512 < 1024 * 1024, "sparse native fixture occupies < 1 MiB on disk")
            expect(["range", "-i", xw_id, "--verify-all", sparse], 3, "limit_exceeded",
                   "sparse 281 TB native file: range --verify-all rejects chunk-count cap", max_seconds=3)
            expect(["range", "-i", xw_id, "--length", "1", sparse], 3, "limit_exceeded",
                   "sparse 281 TB native file: range read rejects chunk-count cap", max_seconds=3)
            expect(["decrypt", "-i", xw_id, sparse], 3, None,
                   "sparse 281 TB native file: decrypt fails closed without scanning payload", max_seconds=3)
            expect(["verify", "-i", xw_id, sparse], 3, None,
                   "sparse 281 TB native file: verify fails closed without scanning payload", max_seconds=3)
            sparse.unlink()

        # 1f. Low-order X25519 recipients (all-zero and 0x01||0^31) must be
        #     rejected before any output is produced.
        for label, raw in (("all-zero", bytes(32)), ("identity", bytes([1]) + bytes(31))):
            rec = bech32_encode("age", raw)
            r = run(["encrypt", "--allow-legacy", "-r", rec], data=b"low-order test", ok=False)
            check(r.returncode != 0 and not r.stdout and b"low-order" in r.stderr,
                  f"low-order X25519 recipient ({label}) rejected by encrypt")

        # 1g. Malformed signatures and trust stores.
        sig_bytes = sig_file.read_bytes()
        for label, blob in (("truncated", sig_bytes[:-1]), ("trailing byte", sig_bytes + b"\x00")):
            f = write(WORK / f"sig_{label.replace(' ', '_')}.sig", blob)
            expect(["verify-signature", "--signature", f, "--trusted-signer", sk1_pub, pbin], 3, None,
                   f"signature envelope {label} rejected")
        bad_sig = bytearray(sig_bytes)
        bad_sig[100] ^= 0x01
        f_bad_sig = write(WORK / "sig_bitflip.sig", bytes(bad_sig))
        expect(["verify-signature", "--signature", f_bad_sig, "--trusted-signer", sk1_pub, pbin], 3, None,
               "bit-flipped signature rejected")
        expect(["verify-signature", "--signature", sig_file, "--trusted-signer", sk2_pub, pbin], 3, "untrusted",
               "wrong trusted signer rejected")
        write(WORK / "empty.sig", b"")
        expect(["verify-signature", "--signature", WORK / "empty.sig", "--trusted-signer", sk1_pub, pbin], 3, None,
               "empty signature file rejected")
        expect(["verify-signature", "--signature", sig_file, "--trusted-signer", WORK / "small_order.pub", pbin], 1,
               "not a valid bloomseal-sig", "small-order Ed25519 trust key rejected")
        expect(["verify-signature", "--signature", sig_file, "--trusted-signer", WORK / "bom.pub", pbin], 1, None,
               "UTF-8 BOM trust store rejected")
        expect(["verify-signature", "--signature", sig_file, "--trusted-signer", WORK / "inline.pub", pbin], 1, None,
               "inline comment in trust store rejected")
        huge_trust = write(WORK / "huge.pub", (sk1_pub.read_text().strip() + "\n") + ("A" * 1024 * 1024) + "\n")
        expect(["verify-signature", "--signature", sig_file, "--trusted-signer", huge_trust, pbin], 1, None,
               "1 MiB invalid trust-store line rejected", max_seconds=3)
        huge_trust.unlink()

        # 1h. Extraction under a limited file size (RLIMIT_FSIZE 64 KiB for a
        #     ~300 KiB entry): deterministic failure, nothing published.
        bigtree = WORK / "bigtree"
        bigtree.mkdir()
        bigcontent = bytes(range(256)) * 1200
        (bigtree / "big.bin").write_bytes(bigcontent)
        bigarc = WORK / "bigarc.age"
        must("archive", "create", "-r", rec_age, "-o", bigarc, bigtree)

        def fsize_limit():
            resource.setrlimit(resource.RLIMIT_FSIZE, (65536, 65536))

        dest_fsize = WORK / "dest_fsize"
        dest_fsize.mkdir()
        r = run(["archive", "extract", "-i", age_id, "-o", dest_fsize, bigarc], ok=False, preexec=fsize_limit)
        check(r.returncode != 0 and not r.stdout and list(dest_fsize.iterdir()) == [],
              "limited-size archive extraction fails with nothing published")
        no_staging("RLIMIT_FSIZE archive extraction")
        bigarc.unlink()

        # ===================================================================
        # 2. Resource/policy limits (bounded, deterministic, fast)
        # ===================================================================
        expect(["decrypt", "--passphrase-file", WORK / "pass.txt", "--scrypt-max-log-n", "10", pp_age], 4,
               "scrypt work factor exceeds policy limit", "scrypt logN 18 file refused under --scrypt-max-log-n 10 before KDF", max_seconds=2)
        expect(["verify", "--passphrase-file", WORK / "pass.txt", "--scrypt-max-log-n", "10", pp_age], 4,
               "scrypt work factor exceeds policy limit", "verify applies the same scrypt cap", max_seconds=2)
        expect(["range", "--passphrase-file", WORK / "pass.txt", "--scrypt-max-log-n", "10", pp_age], 4,
               "scrypt work factor exceeds policy limit", "range applies the same scrypt cap", max_seconds=2)
        expect(["decrypt", "--passphrase-file", WORK / "pass.txt", "--profile", "hybrid-only", pp_age], 4,
               "hybrid-only", "hybrid-only profile refuses scrypt headers before KDF", max_seconds=2)
        expect(["decrypt", "--passphrase-file", WORK / "pass.txt", "--scrypt-max-log-n", "21", pp_age], 2,
               "between 1 and 20", "scrypt cap above 20 is a usage error", max_seconds=2)
        for bad in ("0", "65", "abc", "-1"):
            expect(["encrypt", "-r", rec_age, "--threads", bad, pbin], 2, None, f"--threads {bad} rejected as usage error", max_seconds=2)
        no_staging("policy refusal runs")

        # ===================================================================
        # 3. Wrong credentials matrix
        # ===================================================================
        # 3a. age: wrong identity across decrypt/verify/range, with and without -o.
        expect(["decrypt", "-i", age2_id, p_age], 3, "no matching identity", "age decrypt with wrong identity")
        out_wrong = WORK / "wrong_age.out"
        expect(["decrypt", "-i", age2_id, "-o", out_wrong, p_age], 3, "no matching identity", "age decrypt -o with wrong identity")
        check(not out_wrong.exists(), "wrong age identity publishes no output file")
        expect(["verify", "-i", age2_id, p_age], 3, "no matching identity", "age verify with wrong identity")
        expect(["range", "-i", age2_id, p_age], 3, "no matching identity", "age range with wrong identity")
        expect(["range", "-i", age2_id, "--verify-all", p_age], 3, "no matching identity", "age range --verify-all with wrong identity")
        expect(["rekey", "-i", age2_id, "-r", rec_age2, "-o", WORK / "rekey_wrong.age", p_age], 3, "no matching identity",
               "age rekey with wrong identity")
        expect(["migrate", "-i", age2_id, "-r", rec_age2, "-o", WORK / "migrate_wrong.age", p_age], 3, "no matching identity",
               "age migrate with wrong identity")
        check(not (WORK / "rekey_wrong.age").exists() and not (WORK / "migrate_wrong.age").exists(),
              "wrong-identity rekey/migrate publish nothing")

        # 3b. native: wrong identity (same suite and other suite).
        for label, ident in (("wrong same-suite identity", xw2_id), ("wrong other-suite identity", p256_id)):
            expect(["decrypt", "-i", ident, p_seal], 3, "native authentication_failed", f"native decrypt with {label}")
            out_nat = WORK / "wrong_native.out"
            expect(["decrypt", "-i", ident, "-o", out_nat, p_seal], 3, "native authentication_failed", f"native decrypt -o with {label}")
            check(not out_nat.exists(), f"native decrypt with {label} publishes no output file")
            expect(["verify", "-i", ident, p_seal], 3, "native authentication_failed", f"native verify with {label}")
            expect(["range", "-i", ident, p_seal], 3, "native authentication_failed", f"native range with {label}")
            expect(["rekey", "-i", ident, "-r", rec_xw, "-o", WORK / "rekey_nat.out", p_seal], 3, "native authentication_failed",
                   f"native rekey with {label}")
            check(not (WORK / "rekey_nat.out").exists(), f"native rekey with {label} publishes nothing")
        expect(["decrypt", "-i", p256_2_id, p2_seal], 3, "native authentication_failed", "native P-256 decrypt with wrong P-256 identity")

        # 3c. passphrase: wrong passphrase across decrypt/verify/range.
        expect(["decrypt", "--passphrase-file", WORK / "pass_bad.txt", pp_age], 3, "incorrect passphrase", "passphrase decrypt with wrong passphrase")
        expect(["decrypt", "--passphrase-file", WORK / "pass_bad.txt", "-o", WORK / "pp_wrong.out", pp_age], 3, "incorrect passphrase",
               "passphrase decrypt -o with wrong passphrase")
        check(not (WORK / "pp_wrong.out").exists(), "wrong passphrase publishes no output file")
        expect(["verify", "--passphrase-file", WORK / "pass_bad.txt", pp_age], 3, "incorrect passphrase", "passphrase verify with wrong passphrase")
        expect(["range", "--passphrase-file", WORK / "pass_bad.txt", pp_age], 3, "incorrect passphrase", "passphrase range with wrong passphrase")
        no_staging("wrong passphrase")

        # 3d. signatures: wrong signer, modified payload, wrong trusted key.
        tampered_payload = write(WORK / "p_tampered.bin", plain[:-1] + bytes([plain[-1] ^ 1]))
        expect(["verify-signature", "--signature", sig_file, "--trusted-signer", sk1_pub, tampered_payload], 3, None,
               "signature verification fails on modified payload")
        expect(["verify-signature", "--signature", sig_file, "--trusted-signer", sk2_pub, pbin], 3, "untrusted",
               "signature verification fails with a different trusted key")
        r = run(["verify-signature", "--signature", sig_file, "--trusted-signer", sk1_pub, pbin], ok=True)
        check(r.returncode == 0 and b"verified" in (r.stdout + r.stderr).lower(),
              "signature verification succeeds with the matching trusted key")

        # 3e. archives: wrong identity for list/extract/range (age + native).
        for label, ident, arc in (("age", age2_id, arc_age), ("native", p256_id, arc_seal)):
            expect(["archive", "list", "-i", ident, arc], 3, None, f"archive list ({label}) with wrong identity")
            dest = WORK / f"dest_wrong_{label}"
            dest.mkdir()
            expect(["archive", "extract", "-i", ident, "-o", dest, arc], 3, None, f"archive extract ({label}) with wrong identity")
            check(list(dest.iterdir()) == [], f"archive extract ({label}) with wrong identity publishes nothing")
            expect(["archive", "range", "-i", ident, "--entry", "a.txt", arc], 3, None, f"archive range ({label}) with wrong identity")
            expect(["archive", "list", "--json", "-i", ident, arc], 3, None, f"archive list --json ({label}) with wrong identity")
        no_staging("wrong archive credentials")

        # 3f. corrupted keys: bad checksum, truncated, wrong prefix.
        age_text = identity_line(age_id)
        write(WORK / "bad_checksum.id", age_text[:-1] + ("Q" if age_text[-1] != "Q" else "P") + "\n")
        write(WORK / "truncated.id", age_text[:-12] + "\n")
        xw_text = identity_line(xw_id)
        write(WORK / "bad_native.id", xw_text[:-1] + ("q" if xw_text[-1] != "q" else "p") + "\n")
        write(WORK / "empty.id", b"")
        for label, ident, artifact in (("age bad checksum", WORK / "bad_checksum.id", p_age),
                                       ("age truncated", WORK / "truncated.id", p_age),
                                       ("age empty identity file", WORK / "empty.id", p_age),
                                       ("native bad checksum", WORK / "bad_native.id", p_seal)):
            r = run(["decrypt", "-i", ident, artifact], ok=False)
            check(r.returncode != 0 and r.returncode not in (3,) and not r.stdout and r.stderr.strip(),
                  f"corrupted identity rejected before decryption: {label} (rc={r.returncode})")
        no_staging("corrupted identity failures")

        # ===================================================================
        # 4. Concurrency and filesystem races
        # ===================================================================
        def run_parallel(cmds):
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(cmds)) as ex:
                futs = [ex.submit(subprocess.run, [str(EXE), *[str(a) for a in cmd]], capture_output=True, env=base_env(), timeout=120)
                        for cmd in cmds]
                return [f.result() for f in futs]

        # 4a. Concurrent encrypt to the same output: exactly one winner.
        for rnd in range(4):
            shared = WORK / f"race_enc_{rnd}.age"
            cmds = []
            payloads = {}
            for i in range(12):
                data = (f"writer-{rnd}-{i}:".encode() + bytes([i]) * (500 + i * 37))
                pf = write(WORK / f"race_enc_{rnd}_{i}.bin", data)
                payloads[i] = data
                cmds.append(["encrypt", "-r", rec_age, "-o", shared, pf])
            results = run_parallel(cmds)
            wins = [i for i, r in enumerate(results) if r.returncode == 0]
            check(len(wins) == 1 and all(r.returncode == 1 for i, r in enumerate(results) if i not in wins),
                  f"concurrent encrypt round {rnd}: exactly one publisher wins, others exit 1")
            dec = must("decrypt", "-i", age_id, shared)
            check(dec.stdout == payloads[wins[0]], f"concurrent encrypt round {rnd}: published ciphertext fully decrypts to the winner's plaintext")
            no_staging(f"concurrent encrypt round {rnd}")

        # 4b. Concurrent rekey to the same output: exactly one winner.
        for rnd in range(3):
            shared = WORK / f"race_rekey_{rnd}.age"
            results = run_parallel([["rekey", "-i", age_id, "-r", rec_age2, "-o", shared, p_age] for _ in range(8)])
            wins = [r for r in results if r.returncode == 0]
            check(len(wins) == 1 and all(r.returncode == 1 for r in results if r.returncode != 0),
                  f"concurrent rekey round {rnd}: exactly one publisher wins")
            dec = must("decrypt", "-i", age2_id, shared)
            check(dec.stdout == plain, f"concurrent rekey round {rnd}: output decrypts to the original plaintext")
            no_staging(f"concurrent rekey round {rnd}")

        # 4c. Concurrent archive extraction to the same destination: exactly
        #     one extracts; destination contains the complete expected tree.
        for rnd in range(4):
            dest = WORK / f"race_extract_{rnd}"
            dest.mkdir()
            results = run_parallel([["archive", "extract", "-i", age_id, "-o", dest, arc_age] for _ in range(10)])
            wins = [r for r in results if r.returncode == 0]
            check(len(wins) == 1 and all(r.returncode != 0 and not r.stdout for r in results if r.returncode != 0),
                  f"concurrent archive extract round {rnd}: exactly one extractor wins")
            check((dest / "a.txt").read_bytes() == (tree / "a.txt").read_bytes() and
                  (dest / "sub" / "b.bin").read_bytes() == (tree / "sub" / "b.bin").read_bytes() and
                  sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file()) == ["a.txt", "sub/b.bin"],
                  f"concurrent archive extract round {rnd}: destination holds exactly the complete verified tree")
            no_staging(f"concurrent archive extract round {rnd}")

        # 4d. Hard-linked output path is refused and the existing inode is left
        #     untouched (no overwrite through a second name).
        hl_target = write(WORK / "hardlink_target.bin", b"original hardlink content\n")
        hl_out = WORK / "hardlink_out.age"
        os.link(hl_target, hl_out)
        before = os.stat(hl_target)
        r = run(["encrypt", "-r", rec_age, "-o", hl_out, pbin], ok=False)
        after = os.stat(hl_target)
        check(r.returncode == 1 and not r.stdout and
              hl_target.read_bytes() == b"original hardlink content\n" and before.st_nlink == after.st_nlink == 2,
              "hard-linked destination is refused without touching the existing inode")
        no_staging("hard-linked destination refusal")

        # 4e. Parent-directory swap stress loop: while encrypt stages a 4 MiB
        #     ciphertext in the destination directory, swap that directory for
        #     an attacker-controlled symlink. Publication must stay pinned to
        #     the original directory inode: the attacker directory receives
        #     nothing, no partial file is published on failure and no staging
        #     file remains.
        big_plain = bytes(range(256)) * 16384  # 4 MiB
        big_file = write(WORK / "swap_plain.bin", big_plain)
        swaps = 0
        published_ok = 0
        clean_fail = 0
        for it in range(16):
            base = WORK / f"swap_{it}"
            outdir = base / "out"
            moved = base / "moved"
            evil = base / "evil"
            outdir.mkdir(parents=True)
            evil.mkdir()
            proc = subprocess.Popen([str(EXE), "encrypt", "-r", rec_age, "-o", str(outdir / "secret.age"), str(big_file)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=base_env())
            saw_staging = False
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    names = os.listdir(outdir)
                except FileNotFoundError:
                    break
                if any(n.startswith(".bloom-seal-") for n in names):
                    saw_staging = True
                    break
                time.sleep(0.0005)
            if saw_staging and proc.poll() is None:
                try:
                    os.rename(outdir, moved)
                    os.symlink(evil, outdir)
                    swaps += 1
                except OSError:
                    pass
            out, err = proc.communicate(timeout=60)
            check(not out, f"swap iteration {it}: no stdout output")
            check(list(evil.iterdir()) == [], f"swap iteration {it}: attacker-controlled symlink directory receives nothing")
            check(not any(p.name.startswith(".bloom-seal-") for p in moved.iterdir()) if moved.exists() else True,
                  f"swap iteration {it}: no staging leftovers in the real destination directory")
            pub = moved / "secret.age"
            if proc.returncode == 0:
                check(pub.exists(), f"swap iteration {it}: success publishes into the pinned original directory")
                dec = must("decrypt", "-i", age_id, pub)
                check(dec.stdout == big_plain, f"swap iteration {it}: published ciphertext decrypts to the full plaintext")
                published_ok += 1
            else:
                check(proc.returncode == 1 and not pub.exists() and err.strip() != b"",
                      f"swap iteration {it}: refusal publishes nothing and reports an error (rc={proc.returncode})")
                clean_fail += 1
            if outdir.is_symlink():
                outdir.unlink()
            for p in (outdir, moved, evil):
                if p.exists() and not p.is_symlink():
                    for child in list(p.iterdir()):
                        child.unlink()
                    p.rmdir()
            # Recreate for the next iteration only if needed (loop uses fresh names).
        check(swaps >= 8, f"parent-directory swap stress observed {swaps}/16 swaps while staging was live")
        check(published_ok + clean_fail == 16, f"parent-directory swap stress: {published_ok} published, {clean_fail} clean refusals")
        no_staging("parent-directory swap stress loop")

        # 4f. Concurrent keyring reads/listing during imports is covered by
        #     tests/test_hardening.py (keyring_concurrent_imports,
        #     keyring_private_import_rotate_remove) and test_keyring.py.
        print(f"adversarial checks passed: {count}, skipped: {skipped}")
        return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
