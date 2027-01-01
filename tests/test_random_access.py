#!/usr/bin/env python3
"""CLI random-access age payload reader tests (bloom-seal range).

Covers binary and armored inputs, chunk boundaries (0, 1, 65535, 65536, 65537,
exact multiples), offsets, truncation, tampering of non-final and final chunks,
invalid arithmetic/invalid final chunk layouts, partial-vs-whole verification
reporting, policy refusals and no-clobber output.

Usage: test_random_access.py <bloom-seal>
"""
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

EXE = Path(sys.argv[1]).resolve()
ROOT = Path(__file__).resolve().parent
count = 0
skipped = 0
D = None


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
    e["TMPDIR"] = D
    if extra:
        e.update(extra)
    return e


def run(args, data=b"", ok=True, env=None):
    r = subprocess.run([str(EXE), *map(str, args)], input=data, capture_output=True,
                       timeout=120, env=base_env(env))
    if ok and r.returncode != 0:
        raise AssertionError(f"{args[0]} failed rc={r.returncode}: {r.stderr.decode(errors='replace')[:400]}")
    return r


def must(*args, **kw):
    return run(list(args), **kw)


def expect(args, code, needle=None, name=None, data=b"", stdout_empty=True):
    r = run(args, data=data, ok=False)
    label = name or f"{' '.join(map(str, args))[:70]} -> exit {code}"
    if r.returncode != code:
        raise AssertionError(f"{label}: expected exit {code}, got {r.returncode}; stderr={r.stderr.decode(errors='replace')[:300]}")
    if needle is not None and needle.encode() not in r.stderr:
        raise AssertionError(f"{label}: missing {needle!r} in stderr {r.stderr.decode(errors='replace')[:300]}")
    if stdout_empty and r.stdout:
        raise AssertionError(f"{label}: failure leaked stdout ({len(r.stdout)} bytes)")
    check(True, label)
    return r


def plain(n):
    return bytes((i * 131 + 7) & 0xff for i in range(n))


def payload_offset(ct):
    mac = ct.index(b"\n--- ")
    header_end = ct.index(b"\n", mac + 1) + 1
    return header_end + 16


def armor(data):
    b = base64.b64encode(data).decode()
    lines = [b[i:i + 64] for i in range(0, len(b), 64)]
    return ("-----BEGIN AGE ENCRYPTED FILE-----\n" + "\n".join(lines) +
            "\n-----END AGE ENCRYPTED FILE-----\n").encode()


def dearmor(text):
    lines = [line for line in text.decode().splitlines() if line and not line.startswith("-----")]
    return base64.b64decode("".join(lines))


with tempfile.TemporaryDirectory(dir=os.environ.get("TEST_TMPDIR", str(EXE.parent))) as d:
    D = d
    os.environ["TMPDIR"] = d
    tmp = Path(d)
    pq_id, other_id = tmp / "pq.id", tmp / "other.id"
    for path in (pq_id, other_id):
        must("keygen", "-o", path)
    pq_pub = must("recipient", "-i", pq_id).stdout.decode().strip()
    other_pub = must("recipient", "-i", other_id).stdout.decode().strip()
    legacy_id, legacy_pub = tmp / "legacy.id", None
    must("keygen", "--legacy", "-o", legacy_id)
    legacy_pub = must("recipient", "-i", legacy_id).stdout.decode().strip()

    def encrypt_to(data, *extra):
        r = must("encrypt", "-r", pq_pub, *extra, data=data)
        return r.stdout

    # ------------------------------------------------------------------
    # Chunk-size boundaries and whole-file verification.
    # ------------------------------------------------------------------
    sizes = [0, 1, 17, 65535, 65536, 65537, 131072, 131073, 3 * 65536 + 123]
    for n in sizes:
        p = plain(n)
        ct = encrypt_to(p)
        ct_file = tmp / f"c{n}.age"
        ct_file.write_bytes(ct)
        expected_chunks = 1 if n == 0 else (n + 65535) // 65536
        r = must("range", "-i", pq_id, "--verify-all", "--json", ct_file)
        j = json.loads(r.stdout)
        check(j["format"] == "bloom-seal-v1" and j["authenticated"] is True and
              j["final_chunk_authenticated"] is True and j["whole_file_verified"] is True and
              j["partial"] is False and j["verify_all"] is True and
              j["plaintext_size"] == n and j["chunk_size"] == 65536 and
              j["chunk_count"] == expected_chunks and j["authenticated_chunks"] == expected_chunks and
              j["plaintext_written"] is False,
              f"range --verify-all --json boundary size {n}")
        r = must("range", "-i", pq_id, data=ct)
        check(r.stdout == p and b"partial" not in r.stderr,
              f"range full read via stdin matches and verifies all chunks (size {n})")
        r = must("range", "-i", pq_id, ct_file)
        check(r.stdout == p and b"partial" not in r.stderr,
              f"range full read from file matches and verifies all chunks (size {n})")
        r = must("range", "-i", pq_id, "--json", ct_file)
        j2 = json.loads(r.stdout)
        check(j2["offset"] == 0 and j2["length"] == n and j2["whole_file_verified"] is True and
              j2["partial"] is False and j2["authenticated_chunks"] == expected_chunks and
              b"partial" not in r.stderr,
              f"range full-range --json reports whole verification (size {n})")

    # ------------------------------------------------------------------
    # Offsets, cross-chunk reads, partial vs whole verification.
    # ------------------------------------------------------------------
    n3 = 2 * 65536 + 123  # three chunks: two full and a short final chunk
    p3 = plain(n3)
    ct3 = encrypt_to(p3)
    f3 = tmp / "three.age"
    f3.write_bytes(ct3)

    r = must("range", "-i", pq_id, "--offset", 10, "--length", 20, f3)
    check(r.stdout == p3[10:30] and b"partial authenticated read" in r.stderr and
          b"NOT verified" in r.stderr, "partial range read returns bytes and warns that the file was not fully verified")
    r = must("range", "-i", pq_id, "--offset", 10, "--length", 20, "--json", f3)
    j = json.loads(r.stdout)
    check(j["offset"] == 10 and j["length"] == 20 and j["plaintext_size"] == n3 and
          j["chunk_count"] == 3 and j["authenticated_chunks"] == 2 and
          j["whole_file_verified"] is False and j["partial"] is True and
          j["final_chunk_authenticated"] is True and b"partial authenticated read" in r.stderr,
          "range --json distinguishes partial reads (chunk 0 + final chunk only)")
    r = must("range", "-i", pq_id, "--offset", 65530, "--length", 12, f3)
    check(r.stdout == p3[65530:65542] and b"partial" not in r.stderr,
          "range read crossing chunk boundary 65536 verifies both chunks plus the final chunk (whole file)")
    r = must("range", "-i", pq_id, "--offset", 65530, "--length", 2, f3)
    check(r.stdout == p3[65530:65532] and b"partial authenticated read" in r.stderr,
          "range read within chunk 0 leaving chunk 1 unverified is partial")
    r = must("range", "-i", pq_id, "--offset", 65536, "--length", 1, f3)
    check(r.stdout == p3[65536:65537] and b"partial" in r.stderr, "range read at chunk boundary 65536")
    r = must("range", "-i", pq_id, "--offset", 65536, "--length", 65536, f3)
    check(r.stdout == p3[65536:131072] and b"partial" in r.stderr, "range reads a full middle chunk")
    r = must("range", "-i", pq_id, "--offset", n3 - 10, "--length", 10, f3)
    check(r.stdout == p3[-10:] and b"partial" in r.stderr, "range reads the final chunk tail")
    r = must("range", "-i", pq_id, "--offset", n3, "--length", 0, f3)
    check(r.stdout == b"" and b"partial" in r.stderr, "range zero-length read at authenticated end")
    r = must("range", "-i", pq_id, "--offset", 65530, f3)
    check(r.stdout == p3[65530:] and b"partial" not in r.stderr,
          "range default length reads to the authenticated end and verifies every chunk")
    # Offset 65535..65537 touches chunk 0 and chunk 1; together with the final
    # chunk authenticated at open, every chunk is now verified.
    r = must("range", "-i", pq_id, "--offset", 65535, "--length", 2, "--json", f3)
    j = json.loads(r.stdout)
    check(j["authenticated_chunks"] == 3 and j["whole_file_verified"] is True and j["partial"] is False,
          "range read covering the remaining chunk reaches whole verification (spanning two chunks + final)")
    r = must("range", "-i", pq_id, "--offset", n3, "--length", 0, "--json", f3)
    check(json.loads(r.stdout)["whole_file_verified"] is False, "zero-length range read remains partial")
    # A two-chunk file: reading chunk 0 plus the final chunk verified at open
    # covers every chunk, so JSON correctly reports whole-file verification.
    p2 = plain(65536 + 10)
    ct2 = encrypt_to(p2)
    f2 = tmp / "two.age"
    f2.write_bytes(ct2)
    r = must("range", "-i", pq_id, "--offset", 0, "--length", 100, "--json", f2)
    j = json.loads(r.stdout)
    check(j["chunk_count"] == 2 and j["authenticated_chunks"] == 2 and
          j["whole_file_verified"] is True and j["partial"] is False,
          "two-chunk range read of chunk 0 plus final chunk is whole verification")

    # Output destinations.
    out = tmp / "range.out"
    r = must("range", "-i", pq_id, "--offset", 10, "--length", 20, "-o", out, f3)
    check(r.stdout == b"" and out.read_bytes() == p3[10:30] and
          b"partial authenticated read" in r.stderr, "range -o writes selected bytes and no stdout")
    expect(["range", "-i", pq_id, "-o", out, f3], 1, "existing files are never overwritten",
           "range -o never overwrites an existing output")
    check(out.read_bytes() == p3[10:30], "refused range output left existing file untouched")
    expect(["range", "-i", pq_id, "-o", f3, f3], 1, "input and output refer to the same file",
           "range refuses input == output")
    check(f3.read_bytes() == ct3, "refused range input == output left the input intact")
    expect(["range", "-i", pq_id, "--offset", n3 + 1, "-o", tmp / "oob.out", f3], 1,
           "read range exceeds authenticated plaintext size", "range offset beyond size exits 1")
    check(not (tmp / "oob.out").exists(), "out-of-range range read publishes nothing")
    expect(["range", "-i", pq_id, "--length", n3 + 1, "-o", tmp / "oob2.out", f3], 1,
           "read range exceeds authenticated plaintext size", "range length beyond remaining size exits 1")
    expect(["range", "-i", pq_id, "--offset", 18446744073709551615, f3], 1,
           "read range exceeds authenticated plaintext size", "max uint64 offset is rejected as out of range")
    expect(["range", "-i", pq_id, "--offset", "18446744073709551616", f3], 2,
           "64-bit decimal integer", "overflowing --offset is a usage error")
    expect(["range", "-i", pq_id, "--offset", "-1", f3], 2,
           "64-bit decimal integer", "negative --offset is a usage error")
    expect(["range", "-i", pq_id, "--length", "abc", f3], 2,
           "64-bit decimal integer", "non-numeric --length is a usage error")
    expect(["range", "-i", pq_id, "--offset", 1, "--offset", 2, f3], 2,
           "duplicate --offset", "duplicate --offset is a usage error")
    expect(["range", "-i", pq_id, "--verify-all", "--offset", 0, f3], 2,
           "cannot be combined with --offset or --length", "--verify-all rejects --offset")
    expect(["range", "-i", pq_id, "--verify-all", "-o", tmp / "v.out", f3], 2,
           "--output is not applicable to range --verify-all", "--verify-all rejects -o")
    expect(["range", "-i", pq_id, "--json", "-o", tmp / "j.out", f3], 2,
           "--output is not applicable to range --json", "range --json rejects -o")
    expect(["range", f3], 2, "identity or passphrase required", "range requires an identity or passphrase")
    expect(["range", "-p", "-i", pq_id, f3], 2, "passphrase cannot be mixed with keys",
           "range rejects mixing passphrase and keys")
    expect(["range", "-i", pq_id, "-a", f3], 2, "--armor is only valid",
           "range rejects --armor")
    expect(["range", "-i", pq_id, "--stream", f3], 2, "--stream is only valid with decrypt",
           "range rejects --stream")
    expect(["range", "-i", tmp / "missing.id", f3], 1, "cannot open key file", "range missing identity exits 1")
    expect(["range", "-i", pq_id, tmp / "missing.age"], 1, "cannot open input file", "range missing input exits 1")

    # verify --verify-all text output.
    r = must("range", "-i", pq_id, "--verify-all", f3)
    check(r.stdout == b"" and b"whole file was verified" in r.stderr and b"3 payload chunk" in r.stderr,
          "range --verify-all prints a whole-file verification confirmation without stdout")

    # ------------------------------------------------------------------
    # Tampering, truncation, trailing data and invalid final-chunk layouts.
    # ------------------------------------------------------------------
    off3 = payload_offset(ct3)
    chunk = 65536 + 16
    # Tampered middle (chunk 1): open succeeds; unaffected chunks still read.
    bad_mid = bytearray(ct3)
    bad_mid[off3 + chunk + 5] ^= 1
    fm = tmp / "bad_mid.age"
    fm.write_bytes(bytes(bad_mid))
    r = must("range", "-i", pq_id, "--offset", 0, "--length", 10, fm)
    check(r.stdout == p3[:10] and b"partial" in r.stderr,
          "tampered non-final chunk does not affect reading other chunks")
    r = must("range", "-i", pq_id, "--offset", 0, "--length", 10, "--json", fm)
    j = json.loads(r.stdout)
    check(j["authenticated_chunks"] == 2 and j["whole_file_verified"] is False and j["partial"] is True,
          "tampered middle chunk leaves the file only partially verified")
    expect(["range", "-i", pq_id, "--offset", 65536, "--length", 10, fm], 3,
           "payload chunk authentication failed", "reading a tampered non-final chunk exits 3")
    expect(["range", "-i", pq_id, "--verify-all", fm], 3, "payload chunk authentication failed",
           "verify-all rejects a tampered non-final chunk")
    expect(["range", "-i", pq_id, "--offset", 65536, "--length", 10, "--json", fm], 3,
           "payload chunk authentication failed", "partial --json read of a tampered chunk exits 3 without stdout")
    check(not (tmp / "partial_fail.out").exists(), "failed partial read wrote no output placeholder")
    expect(["range", "-i", pq_id, "--offset", 65536, "-o", tmp / "partial_fail.out", fm], 3,
           "payload chunk authentication failed", "failed range -o publishes nothing")
    check(not (tmp / "partial_fail.out").exists(), "failed partial range -o file not created")
    # Tampered first chunk.
    bad_first = bytearray(ct3)
    bad_first[off3 + 3] ^= 1
    ff = tmp / "bad_first.age"
    ff.write_bytes(bytes(bad_first))
    expect(["range", "-i", pq_id, "--offset", 0, "--length", 1, ff], 3,
           "payload chunk authentication failed", "reading a tampered first chunk exits 3")
    r = must("range", "-i", pq_id, "--offset", 65536, "--length", 123, ff)
    check(r.stdout == p3[65536:65536 + 123], "tampered first chunk still allows reading other verified chunks")
    # Tampered final chunk fails at open even for reads that would not touch it.
    bad_final = bytearray(ct3)
    bad_final[-1] ^= 1
    fb = tmp / "bad_final.age"
    fb.write_bytes(bytes(bad_final))
    expect(["range", "-i", pq_id, "--offset", 0, "--length", 1, fb], 3,
           "final payload chunk authentication failed", "tampered final chunk fails at open for partial reads")
    expect(["range", "-i", pq_id, "--json", fb], 3,
           "final payload chunk authentication failed", "tampered final chunk fails --json at open")
    expect(["range", "-i", pq_id, "--verify-all", fb], 3,
           "final payload chunk authentication failed", "tampered final chunk fails --verify-all")
    # Truncation at various boundaries.
    trunc = tmp / "trunc.age"
    trunc.write_bytes(ct3[:-1])
    expect(["range", "-i", pq_id, "--offset", 0, "--length", 1, trunc], 3,
           "final payload chunk authentication failed", "ciphertext truncated by 1 byte is rejected at open")
    trunc.write_bytes(ct3[:off3 + chunk])
    expect(["range", "-i", pq_id, trunc], 3, "final payload chunk authentication failed",
           "ciphertext truncated at a chunk boundary is rejected at open")
    trunc.write_bytes(ct3[:off3])
    expect(["range", "-i", pq_id, trunc], 3, "missing or truncated final chunk",
           "ciphertext with no payload chunks is rejected")
    trunc.write_bytes(ct3[:off3 + 10])
    expect(["range", "-i", pq_id, trunc], 3, "missing or truncated final chunk",
           "payload shorter than a tag is rejected")
    trunc.write_bytes(ct3[:off3 - 3])
    expect(["range", "-i", pq_id, trunc], 3, "truncated payload nonce",
           "ciphertext truncated inside the payload salt is rejected")
    # Trailing data changes the final chunk layout and fails authentication.
    trail = tmp / "trail.age"
    trail.write_bytes(ct3 + b"junk")
    expect(["range", "-i", pq_id, trail], 3, "final payload chunk authentication failed",
           "trailing data after the final chunk is rejected at open")
    trail.write_bytes(ct3 + b"\x00" * (65536 + 16))
    expect(["range", "-i", pq_id, "--offset", 0, "--length", 1, trail], 3,
           "final payload chunk authentication failed", "appended full chunk after final chunk is rejected")
    # Invalid empty final chunk after a non-empty chunk: full chunk + 16-byte tag.
    bad_empty = tmp / "empty_final.age"
    two = encrypt_to(plain(65536 + 10))
    off2 = payload_offset(two)
    bad_empty.write_bytes(two[:off2 + chunk] + b"\x00" * 16)
    expect(["range", "-i", pq_id, bad_empty], 3, "invalid empty final chunk",
           "non-canonical empty final chunk after a full chunk is rejected")
    # Sole empty final chunk with an invalid tag fails authentication.
    bad_empty.write_bytes(ct3[:off3] + b"\x00" * 16)
    expect(["range", "-i", pq_id, bad_empty], 3, "final payload chunk authentication failed",
           "sole empty final chunk with bad tag is rejected")
    # Corrupt inputs.
    expect(["range", "-i", pq_id], 3, "unterminated", "empty input is rejected", data=b"")
    expect(["range", "-i", pq_id], 3, "unsupported format", "garbage input is rejected",
           data=b"not an age file at all\n")
    expect(["range", "-i", pq_id], 3, "unterminated", "truncated header is rejected", data=ct3[:20])
    mac_at = ct3.index(b"\n--- ") + 5
    bad_mac = bytearray(ct3)
    bad_mac[mac_at] = ord("A") if bad_mac[mac_at] != ord("A") else ord("B")
    expect(["range", "-i", pq_id], 3, "header authentication failed",
           "tampered header MAC is rejected", data=bytes(bad_mac))
    expect(["range", "-i", other_id], 3, "no matching identity",
           "wrong identity is rejected", data=ct3)

    # ------------------------------------------------------------------
    # Armored input (dearmored to a private seekable temporary file).
    # ------------------------------------------------------------------
    arm = encrypt_to(p3, "-a")
    af = tmp / "three.armored.age"
    af.write_bytes(arm)
    r = must("range", "-i", pq_id, af)
    check(r.stdout == p3 and b"partial" not in r.stderr, "armored input full range read matches")
    r = must("range", "-i", pq_id, "--offset", 65530, "--length", 12, af)
    check(r.stdout == p3[65530:65542] and b"partial" not in r.stderr,
          "armored input supports offset reads across chunk boundaries")
    r = must("range", "-i", pq_id, "--offset", 65530, "--length", 2, af)
    check(r.stdout == p3[65530:65532] and b"partial authenticated read" in r.stderr,
          "armored input partial range read warns it is not whole-file verification")
    r = must("range", "-i", pq_id, "--verify-all", "--json", af)
    check(json.loads(r.stdout)["whole_file_verified"] is True, "armored input --verify-all reports whole verification")
    padded = tmp / "padded.armored.age"
    padded.write_bytes(b"\n \t\r\n" + arm)
    r = must("range", "-i", pq_id, "--offset", 10, "--length", 20, padded)
    check(r.stdout == p3[10:30], "armored input tolerates bounded leading whitespace")
    r = must("range", "-i", pq_id, "--offset", 10, "--length", 20, data=arm)
    check(r.stdout == p3[10:30], "armored input works from stdin (spooled to a seekable temp file)")
    # Tampered armored payload chunk: untouched chunks still read, verify-all fails.
    inner = bytearray(dearmor(arm))
    inner[off3 + chunk + 5] ^= 1
    arm_bad = tmp / "bad.armored.age"
    arm_bad.write_bytes(armor(bytes(inner)))
    r = must("range", "-i", pq_id, "--offset", 0, "--length", 5, arm_bad)
    check(r.stdout == p3[:5] and b"partial" in r.stderr, "tampered armored non-final chunk still allows other chunks")
    expect(["range", "-i", pq_id, "--verify-all", arm_bad], 3, "payload chunk authentication failed",
           "tampered armored chunk fails --verify-all")
    bad_b64 = tmp / "bad_b64.armored.age"
    bad_b64.write_bytes(arm[:-40] + b"\n")
    expect(["range", "-i", pq_id, bad_b64], 3, "invalid armored", "malformed armor is rejected")
    bad_trail = tmp / "trail.armored.age"
    bad_trail.write_bytes(arm + b"trailing\n")
    expect(["range", "-i", pq_id, bad_trail], 3, "trailing armor data", "trailing armor garbage is rejected")

    # ------------------------------------------------------------------
    # Passphrase input and policy profiles.
    # ------------------------------------------------------------------
    pw = tmp / "pw.txt"
    pw.write_text("range-test-passphrase\n")
    wrong_pw = tmp / "wrong.txt"
    wrong_pw.write_text("wrong-range-passphrase\n")
    pass_ct = must("encrypt", "--passphrase-file", pw, "-a", data=p3).stdout
    r = must("range", "--passphrase-file", pw, "--offset", 65530, "--length", 2, data=pass_ct)
    check(r.stdout == p3[65530:65532] and b"partial authenticated read" in r.stderr,
          "passphrase-encrypted armored input supports partial range reads")
    r = must("range", "--passphrase-file", pw, "--verify-all", "--json", data=pass_ct)
    check(json.loads(r.stdout)["whole_file_verified"] is True,
          "passphrase-encrypted input supports whole-file verification")
    expect(["range", "--passphrase-file", wrong_pw, "--offset", 0, "--length", 5], 3,
           "incorrect passphrase", "range with wrong passphrase exits 3", data=pass_ct)
    # Policy: legacy ciphertext works under compatibility but is refused under
    # stricter profiles.
    legacy_ct = must("encrypt", "--allow-legacy", "-r", legacy_pub, data=p3).stdout
    lf = tmp / "legacy.age"
    lf.write_bytes(legacy_ct)
    r = must("range", "-i", legacy_id, "--offset", 10, "--length", 20, lf)
    check(r.stdout == p3[10:30], "range reads legacy X25519 ciphertext under compatibility")
    expect(["range", "--profile", "hybrid-only", "-i", legacy_id, "--offset", 0, "--length", 1, lf], 4,
           "hybrid-only policy", "range --profile hybrid-only refuses legacy ciphertext")
    expect(["range", "--require-pq", "-i", legacy_id, lf], 4, "header does not satisfy hybrid-only policy",
           "range --require-pq refuses legacy ciphertext")
    expect(["range", "--profile", "legacy-decrypt-only", "-i", legacy_id, "--offset", 0, "--length", 1, lf], 0,
           name="range --profile legacy-decrypt-only still permits decryption", stdout_empty=False)
    # Unknown/grease stanzas are accepted under compatibility and rejected by
    # hybrid-only / explicit rejection (the header MAC is authenticated by open).
    r = must("range", "-i", pq_id, "--scrypt-max-log-n", 16, "--offset", 0, "--length", 1, f3)
    check(r.stdout == p3[:1], "range accepts --scrypt-max-log-n within the profile cap")
    expect(["range", "--profile", "hybrid-only", "--scrypt-max-log-n", 17, "-i", pq_id, f3], 2,
           "exceeds the profile limit", "range --scrypt-max-log-n above profile cap is a usage error")

    # No staging leftovers in destination directories.
    leftovers = [p.name for p in tmp.iterdir() if p.name.startswith(".bloom-seal-")]
    check(not leftovers, "range runs leave no staging files behind")
    leftovers = [p.name for p in Path(D).iterdir() if p.name.startswith("bloom-seal-")]
    check(not leftovers, "range runs leave no temporary files behind")

    print(f"{count} random-access checks passed, {skipped} skipped")
