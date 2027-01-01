#!/usr/bin/env python3
"""CLI tests for detached signatures (bloom-seal/signature/v1).

Covers sign-keygen (Ed25519 and ML-DSA when the OpenSSL provider supports it),
sign (detached envelopes, streaming, no-clobber), verify-signature with explicit
trust stores, and negative cases: wrong/rotated key, signature replacement,
swapped signatures, tampered/truncated/trailing signature files, algorithm
substitution, untrusted signer, trust-store edge cases and option gating.

Usage: test_sign_cli.py <bloom-seal>
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

EXE = Path(sys.argv[1]).resolve()
count = 0
skipped = 0
D = None
MAGIC = b"bloom-seal-signature/v1\n"
SIG_LEN = {"ed25519": 64, "ml-dsa-65": 3309, "ml-dsa-87": 4627}


def check(condition, name):
    global count
    if not condition:
        raise AssertionError(name)
    count += 1
    print("PASS", name)


def base_env(extra=None):
    e = dict(os.environ)
    e["TMPDIR"] = D
    if extra:
        e.update(extra)
    return e


def run(args, data=b"", ok=True, env=None):
    r = subprocess.run([str(EXE), *map(str, args)], input=data, capture_output=True, timeout=180, env=base_env(env))
    if ok and r.returncode != 0:
        raise AssertionError(f"{args[0]} failed rc={r.returncode}: {r.stderr.decode(errors='replace')[:500]}")
    return r


def must(*args, **kw):
    return run(list(args), **kw)


def expect(args, code, needle=None, name=None, data=b"", stdout_empty=True):
    r = run(args, data=data, ok=False)
    label = name or f"{' '.join(map(str, args))[:70]} -> exit {code}"
    if r.returncode != code:
        raise AssertionError(f"{label}: expected exit {code}, got {r.returncode}; stderr={r.stderr.decode(errors='replace')[:400]}")
    if needle is not None and needle.encode() not in r.stderr:
        raise AssertionError(f"{label}: missing {needle!r} in stderr {r.stderr.decode(errors='replace')[:400]}")
    if stdout_empty and r.stdout:
        raise AssertionError(f"{label}: failure leaked stdout ({len(r.stdout)} bytes)")
    check(True, label)


def parse_keyfile(path):
    text = Path(path).read_text()
    lines = text.splitlines()
    pub = [l for l in lines if l.startswith("# public key: ")][0].split(": ", 1)[1]
    fp = [l for l in lines if l.startswith("# fingerprint: ")][0].split(": ", 1)[1]
    alg = [l for l in lines if l.startswith("# algorithm: ")][0].split(": ", 1)[1]
    ident = [l for l in lines if l and not l.startswith("#")][0]
    return pub, fp, alg, ident


def parse_envelope(blob):
    assert blob[:24] == MAGIC, "magic"
    alg_id = int.from_bytes(blob[24:26], "big")
    key_id = blob[26:42]
    payload_len = int.from_bytes(blob[42:50], "big")
    payload_hash = blob[50:82]
    sig_len = int.from_bytes(blob[82:84], "big")
    sig = blob[84:]
    assert sig_len == len(sig)
    return alg_id, key_id, payload_len, payload_hash, sig


def main():
    global D, skipped, count
    with tempfile.TemporaryDirectory(prefix="bloom-sign-cli-") as d:
        D = d
        W = Path(d)

        check(must("version").stdout.decode().startswith("bloom-seal 0.1 "), "product version stays 0.1")

        # ---- key generation -------------------------------------------------
        r = must("sign-keygen", "-o", W / "ed.key")
        pub, fp, alg, ident = parse_keyfile(W / "ed.key")
        check(alg == "ed25519" and pub.startswith("bloomseal-sig-ed25519") and ident.startswith("BLOOMSEAL-SIG-ED25519-SK"),
              "sign-keygen default ed25519 emits distinct Bech32m encodings")
        check(len(fp) == 32 and all(c in "0123456789abcdef" for c in fp), "fingerprint is 32 lowercase hex chars")
        check(pub.encode() in r.stderr and fp.encode() in r.stderr and b"Algorithm: ed25519" in r.stderr,
              "sign-keygen echoes public key, fingerprint and algorithm to stderr")
        check(stat.S_IMODE((W / "ed.key").stat().st_mode) == 0o600, "signing identity file mode is 0600")
        check(not (W / "ed.key").read_bytes().count(b"age1") and b"AGE-SECRET" not in (W / "ed.key").read_bytes(),
              "signing key file is not an age identity")
        expect(["sign-keygen", "-o", W / "ed.key"], 1, "never overwritten", "sign-keygen refuses to overwrite existing identity", stdout_empty=True)
        r = must("sign-keygen")
        check(r.stdout.startswith(b"# public key: bloomseal-sig-ed25519") and b"Public key:" in r.stderr,
              "sign-keygen without -o writes identity to stdout, metadata to stderr")
        r = must("recipient", "-i", W / "ed.key", ok=False)
        check(r.returncode != 0, "encryption 'recipient' command does not accept a signing identity")
        expect(["sign-keygen", "--algorithm", "rsa"], 2, "unsupported --algorithm", "unknown signing algorithm rejected")
        expect(["sign-keygen", "--algorithm"], 2, "missing value", "missing --algorithm value rejected")
        expect(["sign-keygen", "extra"], 2, "unexpected positional", "sign-keygen rejects positional input")
        expect(["sign-keygen", "--trusted-signer", "x"], 2, None, "sign-keygen rejects verify options")
        # Duplicate -o
        expect(["sign-keygen", "-o", W / "a", "-o", W / "b"], 2, "duplicate --output", "duplicate --output rejected")

        # ---- Ed25519 sign / verify ------------------------------------------
        payload = b"hello signature world\n" + bytes(range(256)) * 3
        (W / "msg.bin").write_bytes(payload)
        r = must("sign", "-i", W / "ed.key", "-o", W / "msg.bsig", W / "msg.bin")
        sig = (W / "msg.bsig").read_bytes()
        check(len(sig) == 148 and sig[:24] == MAGIC, "Ed25519 detached signature is 148 bytes with canonical magic")
        alg_id, key_id, plen, phash, rawsig = parse_envelope(sig)
        check(alg_id == 1 and key_id == bytes.fromhex(fp), "envelope carries alg id 1 and the signer key id")
        check(plen == len(payload) and phash == hashlib.sha256(payload).digest(), "envelope binds payload length and SHA-256")
        check(len(rawsig) == 64, "Ed25519 signature part is 64 bytes")
        # Ed25519 is deterministic: signing again to stdout gives the same bytes.
        r = must("sign", "-i", W / "ed.key", W / "msg.bin")
        check(r.stdout == sig, "Ed25519 signature is deterministic and default output is stdout")
        # stdin payload.
        r = must("sign", "-i", W / "ed.key", data=payload)
        check(r.stdout == sig, "sign reads stdin payload")
        # No-clobber for signature output.
        expect(["sign", "-i", W / "ed.key", "-o", W / "msg.bsig", W / "msg.bin"], 1, "never overwritten", "sign refuses to overwrite existing signature file")
        check((W / "msg.bsig").read_bytes() == sig, "existing signature file unchanged after refusal")
        # Empty payload and large payload.
        (W / "empty.bin").write_bytes(b"")
        r = must("sign", "-i", W / "ed.key", W / "empty.bin")
        check(len(r.stdout) == 148 and parse_envelope(r.stdout)[2] == 0 and parse_envelope(r.stdout)[3] == hashlib.sha256(b"").digest(),
              "empty payload signature")
        (W / "empty.bsig").write_bytes(r.stdout)
        big = os.urandom(1_200_000)
        (W / "big.bin").write_bytes(big)
        r = must("sign", "-i", W / "ed.key", W / "big.bin")
        check(len(r.stdout) == 148 and parse_envelope(r.stdout)[2] == len(big) and parse_envelope(r.stdout)[3] == hashlib.sha256(big).digest(),
              "large payload signature (1.2 MB, streaming)")

        # Trust store file with comments, blank lines and duplicate key.
        (W / "trust.txt").write_text(f"# trusted signer\n\n{pub}\n{pub}  \n")
        r = must("verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust.txt", W / "msg.bin")
        out = r.stdout.decode()
        check(fp in out and "ed25519" in out and str(len(payload)) in out and hashlib.sha256(payload).hexdigest() in out,
              "verify-signature text report names trusted signer key id, algorithm and payload hash")
        r = must("verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust.txt", "--json", W / "msg.bin")
        j = json.loads(r.stdout)
        check(j["verified"] is True and j["trusted"] is True and j["algorithm"] == "ed25519" and j["signer_key_id"] == fp and
              j["signer_public_key"] == pub and j["payload_size"] == len(payload) and j["payload_sha256"] == hashlib.sha256(payload).hexdigest(),
              "verify-signature --json reports verified trusted signer identity")
        # stdin payload and empty payload verify.
        r = must("verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust.txt", data=payload)
        check(r.returncode == 0 and fp in r.stdout.decode(), "verify-signature reads stdin payload")
        must("verify-signature", "--signature", W / "empty.bsig", "--trusted-signer", W / "trust.txt", W / "empty.bin")
        check(True, "empty payload verifies")
        # Signature created from stdin verifies against same payload.
        (W / "stdin.bsig").write_bytes(sig)
        must("verify-signature", "--signature", W / "stdin.bsig", "--trusted-signer", W / "trust.txt", W / "msg.bin")

        # ---- second signer: rotated key, trust bundle, replacement ----------
        must("sign-keygen", "-o", W / "ed2.key")
        pub2, fp2, _, ident2 = parse_keyfile(W / "ed2.key")
        (W / "trust2.txt").write_text(pub2 + "\n")
        (W / "trust_both.txt").write_text(pub + "\n" + pub2 + "\n")
        (W / "sig2.bsig").write_bytes(must("sign", "-i", W / "ed2.key", W / "msg.bin").stdout)
        expect(["verify-signature", "--signature", W / "sig2.bsig", "--trusted-signer", W / "trust.txt", W / "msg.bin"], 3, "untrusted signer",
               "signature by rotated/other key rejected when only first key is trusted")
        r = must("verify-signature", "--signature", W / "sig2.bsig", "--trusted-signer", W / "trust_both.txt", "--json", W / "msg.bin")
        check(json.loads(r.stdout)["signer_key_id"] == fp2, "trust bundle accepts second key and reports its key id")
        r = must("verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust_both.txt", "--json", W / "msg.bin")
        check(json.loads(r.stdout)["signer_key_id"] == fp, "trust bundle reports the actual signer (first key)")
        # Pinning: multiple --trusted-signer files; removing the signer's key rejects.
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust2.txt", W / "msg.bin"], 3,
               "untrusted signer", "pinned trust store with only another key rejects")
        # Signature replacement: replace signature over payload B with signature over payload A.
        other = b"completely different payload"
        (W / "other.bin").write_bytes(other)
        (W / "other.bsig").write_bytes(must("sign", "-i", W / "ed.key", W / "other.bin").stdout)
        (W / "swapped.bsig").write_bytes((W / "msg.bsig").read_bytes())
        expect(["verify-signature", "--signature", W / "swapped.bsig", "--trusted-signer", W / "trust.txt", W / "other.bin"], 3,
               "payload does not match", "signature swapped to another payload is rejected")
        # Untrusted signer: trust contains a valid but unrelated key.
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust2.txt", W / "msg.bin"], 3,
               "untrusted signer", "valid signature by untrusted key rejected")

        # ---- payload tampering ----------------------------------------------
        tampered = bytearray(payload)
        tampered[10] ^= 0x01
        (W / "msg_tampered.bin").write_bytes(bytes(tampered))
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust.txt", W / "msg_tampered.bin"], 3,
               "payload does not match", "tampered payload (same length) rejected")
        (W / "msg_short.bin").write_bytes(payload[:-1])
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust.txt", W / "msg_short.bin"], 3,
               "payload does not match", "truncated payload rejected")
        (W / "msg_long.bin").write_bytes(payload + b"x")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust.txt", W / "msg_long.bin"], 3,
               "payload does not match", "extended payload rejected")
        # stdin tampered payload
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust.txt"], 3, "payload does not match",
               "tampered stdin payload rejected", data=bytes(tampered))

        # ---- signature file tampering / non-canonical encodings --------------
        for pos in (0, 10, 23, 24, 25, 26, 40, 41, 42, 49, 50, 80, 81, 82, 83, 84, 100, len(sig) - 1):
            mut = bytearray(sig)
            mut[pos] ^= 0x01
            (W / "mut.bsig").write_bytes(bytes(mut))
            r = run(["verify-signature", "--signature", W / "mut.bsig", "--trusted-signer", W / "trust.txt", W / "msg.bin"], ok=False)
            if r.returncode != 3 or r.stdout:
                raise AssertionError(f"mutated signature byte {pos}: rc={r.returncode} stdout={len(r.stdout)}")
            count += 1
            print("PASS", f"signature byte mutation at offset {pos} rejected with exit 3")
        for cut in (0, 1, 23, 24, 83, 84, 100, 147):
            (W / "cut.bsig").write_bytes(sig[:cut])
            expect(["verify-signature", "--signature", W / "cut.bsig", "--trusted-signer", W / "trust.txt", W / "msg.bin"], 3,
                   "malformed detached signature", f"truncated signature file ({cut} bytes) rejected")
        (W / "trail.bsig").write_bytes(sig + b"\x00")
        expect(["verify-signature", "--signature", W / "trail.bsig", "--trusted-signer", W / "trust.txt", W / "msg.bin"], 3,
               "trailing data", "signature file with one trailing byte rejected")
        (W / "trail2.bsig").write_bytes(sig + b"A" * 5000)
        expect(["verify-signature", "--signature", W / "trail2.bsig", "--trusted-signer", W / "trust.txt", W / "msg.bin"], 3,
               "too large", "signature file with trailing data past the maximum rejected")
        (W / "badmagic.bsig").write_bytes(b"bloom-seal-signature/v2\n" + sig[24:])
        expect(["verify-signature", "--signature", W / "badmagic.bsig", "--trusted-signer", W / "trust.txt", W / "msg.bin"], 3,
               "bad magic", "wrong signature magic rejected")
        # Algorithm substitution: Ed25519 envelope relabelled ML-DSA-65.
        sub = bytearray(sig)
        sub[25] = 0x02
        (W / "sub.bsig").write_bytes(bytes(sub))
        expect(["verify-signature", "--signature", W / "sub.bsig", "--trusted-signer", W / "trust.txt", W / "msg.bin"], 3, None,
               "algorithm substitution (Ed25519 relabelled ML-DSA-65) rejected")
        # Unknown algorithm id with consistent length cannot even be parsed.
        unk = bytearray(sig)
        unk[25] = 0x7F
        (W / "unk.bsig").write_bytes(bytes(unk))
        expect(["verify-signature", "--signature", W / "unk.bsig", "--trusted-signer", W / "trust.txt", W / "msg.bin"], 3,
               "unsupported signature algorithm", "unknown algorithm id rejected")

        # ---- trust store edge cases ------------------------------------------
        expect(["verify-signature", "--signature", W / "msg.bsig", W / "msg.bin"], 2, "explicit --trusted-signer",
               "verification without any trust store is a usage error")
        expect(["verify-signature", "--trusted-signer", W / "trust.txt", W / "msg.bin"], 2, "--signature", "missing --signature rejected")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer"], 2, "missing value", "missing --trusted-signer value rejected")
        expect(["verify-signature", "--signature", "-", "--trusted-signer", W / "trust.txt", W / "msg.bin"], 2, "must name a file",
               "--signature - rejected")
        expect(["verify-signature", "--signature", W / "nope.bsig", "--trusted-signer", W / "trust.txt", W / "msg.bin"], 1, "cannot access signature file",
               "missing signature file is an I/O error")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "nope.txt", W / "msg.bin"], 1,
               "trusted signer file is not readable", "missing trust file is an I/O error")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust.txt", W / "nope.bin"], 1, "cannot access input",
               "missing payload file is an I/O error")
        (W / "trust_garbage.txt").write_text(pub + "\nthis-is-not-a-key\n")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust_garbage.txt", W / "msg.bin"], 1,
               "not a valid bloomseal-sig", "trust file with an invalid line rejected")
        check(b"this-is-not-a-key" not in run(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust_garbage.txt", W / "msg.bin"], ok=False).stderr,
              "invalid trust line is not echoed")
        (W / "trust_empty.txt").write_text("# only comments\n\n")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust_empty.txt", W / "msg.bin"], 1,
               "no trusted public keys", "empty trust file rejected")
        (W / "trust_ident.txt").write_text(ident + "\n")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust_ident.txt", W / "msg.bin"], 1, "public key",
               "signing identity in trust file rejected")
        mixed = pub[:5] + pub[5].upper() + pub[6:] if pub[5].islower() else pub[:5] + pub[5].lower() + pub[6:]
        (W / "trust_mixed.txt").write_text(mixed + "\n")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust_mixed.txt", W / "msg.bin"], 1, "public key",
               "mixed-case public key in trust file rejected")
        (W / "trust_native.txt").write_text("bloomseal-xw1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust_native.txt", W / "msg.bin"], 1, "public key",
               "native recipient string in trust file rejected")
        (W / "trust_dir").mkdir()
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust_dir", W / "msg.bin"], 1, None,
               "directory as trust file rejected")

        # ---- signing key file edge cases -------------------------------------
        (W / "pubonly.txt").write_text(f"# public key: {pub}\n")
        expect(["sign", "-i", W / "pubonly.txt", W / "msg.bin"], 1, "no signing identity", "key file without identity rejected")
        expect(["sign", "-i", W / "msg.bin", W / "msg.bin"], 1, "signing key file", "multi-line non-key file rejected")
        (W / "garbage.key").write_text("not a key\n")
        expect(["sign", "-i", W / "garbage.key", W / "msg.bin"], 1, "does not contain a valid", "garbage key file rejected")
        (W / "twoident.txt").write_text(f"{ident}\n{ident2}\n")
        expect(["sign", "-i", W / "twoident.txt", W / "msg.bin"], 1, "more than one identity", "key file with two identities rejected")
        expect(["sign", "-i", W / "ed.key", W / "nope.bin"], 1, "cannot access input", "sign with missing input rejected")
        expect(["sign", W / "msg.bin"], 2, "exactly one -i", "sign requires an identity")
        expect(["sign", "-i", W / "ed.key", "-i", W / "ed2.key", W / "msg.bin"], 2, "exactly one -i", "sign accepts only one identity")
        expect(["sign", "-i", W / "ed.key", "--json", W / "msg.bin"], 2, None, "sign rejects --json")
        expect(["sign", "-i", W / "ed.key", "--trusted-signer", W / "trust.txt", W / "msg.bin"], 2, None, "sign rejects --trusted-signer")
        # ---- non-regular payload inputs (P9-01) -------------------------------
        paydir = W / "payload_dir"
        paydir.mkdir()
        # sign: directory payload must fail with exit 1, write nothing to stdout
        # and publish no output file (previously signed as the empty payload).
        expect(["sign", "-i", W / "ed.key", paydir], 1, "not a regular file", "sign rejects a directory payload (stdout)")
        expect(["sign", "-i", W / "ed.key", "-o", W / "dir_payload.bsig", paydir], 1, "not a regular file",
               "sign rejects a directory payload (-o)")
        check(not (W / "dir_payload.bsig").exists(), "no signature file published for a directory payload")
        empty_bsig = must("sign", "-i", W / "ed.key", W / "empty.bin").stdout
        check(not (W / "dir_payload.bsig").exists() and len(empty_bsig) == 148, "directory payload is not silently signed as empty")
        # verify-signature: directory payload / directory signature rejected.
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust.txt", paydir], 1, "not a regular file",
               "verify-signature rejects a directory payload")
        expect(["verify-signature", "--signature", paydir, "--trusted-signer", W / "trust.txt", W / "msg.bin"], 1, "not a regular file",
               "verify-signature rejects a directory as signature file")
        # FIFO payload: rejected without blocking.
        fifo = W / "payload_fifo"
        os.mkfifo(fifo)
        expect(["sign", "-i", W / "ed.key", "-o", W / "fifo.bsig", fifo], 1, "not a regular file", "sign rejects a FIFO payload")
        check(not (W / "fifo.bsig").exists(), "no signature file published for a FIFO payload")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust.txt", fifo], 1, "not a regular file",
               "verify-signature rejects a FIFO payload")
        # Unreadable regular file (skipped when running as root).
        if os.geteuid() != 0:
            unreadable = W / "unreadable.bin"
            unreadable.write_bytes(b"secret payload")
            os.chmod(unreadable, 0)
            try:
                expect(["sign", "-i", W / "ed.key", "-o", W / "unreadable.bsig", unreadable], 1, None, "sign fails on an unreadable payload")
                check(not (W / "unreadable.bsig").exists(), "no signature file published for an unreadable payload")
                expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust.txt", unreadable], 1, None,
                       "verify-signature fails on an unreadable payload")
            finally:
                os.chmod(unreadable, 0o600)
        else:
            skipped += 2
            print("SKIP unreadable payload checks (running as root)")

        # ---- Ed25519 small-order / non-canonical public keys in trust store (P9-02) ----
        A_IDENTITY = b"\x01" + b"\x00" * 31
        IDENTITY_PUB_TEXT = "bloomseal-sig-ed255191qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9p96s8"
        ORDER2_PUB_TEXT = "bloomseal-sig-ed255191anlllllllllllllllllllllllllllllllllllllllllllllllalszvrj2p"
        (W / "trust_smallorder.txt").write_text(IDENTITY_PUB_TEXT + "\n")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust_smallorder.txt", W / "msg.bin"], 1,
               "not a valid bloomseal-sig", "identity (small-order) Ed25519 public key in trust store rejected")
        (W / "trust_order2.txt").write_text(pub + "\n" + ORDER2_PUB_TEXT + "\n")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust_order2.txt", W / "msg.bin"], 1,
               "not a valid bloomseal-sig", "mixed valid + small-order trust store rejected")
        # Universal forgery under the identity public key: R = [1]B, S = 1.
        forged_payload = b"forged-under-small-order-key"
        (W / "forged_payload.bin").write_bytes(forged_payload)
        kid = hashlib.sha256(b"bloom-seal/sig/v1/key-id" + b"\x00" + (1).to_bytes(2, "big") + A_IDENTITY).digest()[:16]
        forged_sig = bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666") + (1).to_bytes(32, "little")
        forged_env = (MAGIC + (1).to_bytes(2, "big") + kid + len(forged_payload).to_bytes(8, "big") +
                      hashlib.sha256(forged_payload).digest() + len(forged_sig).to_bytes(2, "big") + forged_sig)
        (W / "forged.bsig").write_bytes(forged_env)
        expect(["verify-signature", "--signature", W / "forged.bsig", "--trusted-signer", W / "trust_smallorder.txt", W / "forged_payload.bin"], 1,
               "not a valid bloomseal-sig", "identity-key universal forgery rejected via trust-store validation")
        expect(["verify-signature", "--signature", W / "forged.bsig", "--trusted-signer", W / "trust.txt", W / "forged_payload.bin"], 3,
               "untrusted signer", "identity-key forgery rejected as untrusted under a genuine trust key")
        # Non-canonical / off-curve keys in trust files are rejected too.
        # Build the textual encodings of the four invalid keys with a tiny local Bech32m encoder.
        CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

        def _polymod(values):
            gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
            chk = 1
            for v in values:
                bb = chk >> 25
                chk = ((chk & 0x1FFFFFF) << 5) ^ v
                for i in range(5):
                    if (bb >> i) & 1:
                        chk ^= gen[i]
            return chk

        def _b32(hrp, data):
            acc = 0; bits = 0; five = []
            for value in data:
                acc = (acc << 8) | value; bits += 8
                while bits >= 5:
                    bits -= 5; five.append((acc >> bits) & 31)
            if bits:
                five.append((acc << (5 - bits)) & 31)
            pm = _polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + five + [0] * 6) ^ 0x2BC830A3
            return hrp + "1" + "".join(CH[d] for d in five + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])

        check(_b32("bloomseal-sig-ed25519", A_IDENTITY) == IDENTITY_PUB_TEXT, "local test Bech32m encoder agrees with identity key text")
        for label, bad_hex in (("y=p (non-canonical)", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
                               ("y=p+1 (non-canonical)", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
                               ("x=0 with sign bit", "0100000000000000000000000000000000000000000000000000000000000080"),
                               ("off-curve", "0200000000000000000000000000000000000000000000000000000000000000")):
            (W / "trust_badcurve.txt").write_text(_b32("bloomseal-sig-ed25519", bytes.fromhex(bad_hex)) + "\n")
            expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust_badcurve.txt", W / "msg.bin"], 1,
                   "not a valid bloomseal-sig", f"trust store rejects Ed25519 key: {label}")

        # Trust file strictness: UTF-8 BOM and inline comments are not accepted (documented).
        (W / "trust_bom.txt").write_bytes(b"\xef\xbb\xbf" + pub.encode() + b"\n")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust_bom.txt", W / "msg.bin"], 1,
               "not a valid bloomseal-sig", "trust file with UTF-8 BOM rejected")
        (W / "trust_inline.txt").write_text(pub + " # inline comment\n")
        expect(["verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust_inline.txt", W / "msg.bin"], 1,
               "not a valid bloomseal-sig", "trust file with inline comment rejected")
        # Valid keys keep verifying after the hardening.
        must("verify-signature", "--signature", W / "msg.bsig", "--trusted-signer", W / "trust.txt", W / "msg.bin")
        check(True, "legitimate Ed25519 key still verifies after small-order hardening")

        # Relative signing key path with comments and CRLF line endings.
        (W / "ed_crlf.key").write_bytes((W / "ed.key").read_bytes().replace(b"\n", b"\r\n"))
        r = must("sign", "-i", W / "ed_crlf.key", W / "empty.bin")
        check(len(r.stdout) == 148, "signing key file with CRLF line endings accepted")

        # ---- signing a ciphertext / archive-like file -------------------------
        must("keygen", "-o", W / "enc.id")
        enc_rec = must("recipient", "-i", W / "enc.id").stdout.decode().strip()
        ct = must("encrypt", "-r", enc_rec, W / "msg.bin").stdout
        (W / "msg.age").write_bytes(ct)
        (W / "msg.age.bsig").write_bytes(must("sign", "-i", W / "ed.key", W / "msg.age").stdout)
        must("verify-signature", "--signature", W / "msg.age.bsig", "--trusted-signer", W / "trust.txt", W / "msg.age")
        check(True, "detached signature over a ciphertext file verifies without decrypting it")
        must("verify", "-i", W / "enc.id", W / "msg.age")
        check(True, "ciphertext authentication is independent of the detached signature")
        # Signing the ciphertext signature as a payload is just another file signature.
        r = must("sign", "-i", W / "ed2.key", W / "msg.age.bsig")
        (W / "nested.bsig").write_bytes(r.stdout)
        must("verify-signature", "--signature", W / "nested.bsig", "--trusted-signer", W / "trust2.txt", W / "msg.age.bsig")

        # ---- ML-DSA (when the provider supports it) ---------------------------
        for alg in ("ml-dsa-65", "ml-dsa-87"):
            r = run(["sign-keygen", "--algorithm", alg, "-o", W / f"{alg}.key"], ok=False)
            if r.returncode != 0:
                if b"not available" in r.stderr:
                    skipped += 1
                    print("SKIP", f"{alg} unavailable in this OpenSSL provider: {r.stderr.decode(errors='replace').strip()[:120]}")
                    continue
                raise AssertionError(f"{alg} sign-keygen failed rc={r.returncode}: {r.stderr.decode(errors='replace')[:300]}")
            mpub, mfp, malg, mident = parse_keyfile(W / f"{alg}.key")
            prefix = "bloomseal-sig-mldsa65" if alg == "ml-dsa-65" else "bloomseal-sig-mldsa87"
            check(malg == alg and mpub.startswith(prefix) and mident.startswith("BLOOMSEAL-SIG-" + ("MLDSA65" if alg == "ml-dsa-65" else "MLDSA87") + "-SK1"),
                  f"{alg} key encodings use distinct HRPs")
            (W / f"{alg}.trust").write_text(mpub + "\n")
            s = must("sign", "-i", W / f"{alg}.key", W / "msg.bin").stdout
            expected_len = 84 + SIG_LEN[alg]
            check(len(s) == expected_len, f"{alg} signature envelope is {expected_len} bytes")
            aid, kid, mlen, mhash, raw = parse_envelope(s)
            check(aid == (2 if alg == "ml-dsa-65" else 3) and kid == bytes.fromhex(mfp) and mlen == len(payload) and
                  mhash == hashlib.sha256(payload).digest() and len(raw) == SIG_LEN[alg],
                  f"{alg} envelope fields (alg id, key id, length, SHA-256, signature length)")
            (W / f"{alg}.bsig").write_bytes(s)
            r = must("verify-signature", "--signature", W / f"{alg}.bsig", "--trusted-signer", W / f"{alg}.trust", "--json", W / "msg.bin")
            j = json.loads(r.stdout)
            check(j["verified"] and j["algorithm"] == alg and j["signer_key_id"] == mfp and j["payload_size"] == len(payload),
                  f"{alg} signature verifies with explicit trust and reports algorithm/key id")
            # Tampered payload / signature / trailing data.
            expect(["verify-signature", "--signature", W / f"{alg}.bsig", "--trusted-signer", W / f"{alg}.trust", W / "msg_tampered.bin"], 3,
                   "payload does not match", f"{alg} tampered payload rejected")
            for pos in (24, 25, 26, 41, 42, 49, 50, 81, 82, 83, 84, 85, len(s) // 2, len(s) - 1):
                mut = bytearray(s)
                mut[pos] ^= 0x01
                (W / "mmut.bsig").write_bytes(bytes(mut))
                r2 = run(["verify-signature", "--signature", W / "mmut.bsig", "--trusted-signer", W / f"{alg}.trust", W / "msg.bin"], ok=False)
                if r2.returncode != 3 or r2.stdout:
                    raise AssertionError(f"{alg} mutated byte {pos}: rc={r2.returncode} stdout={len(r2.stdout)}")
                count += 1
                print("PASS", f"{alg} signature byte mutation at offset {pos} rejected with exit 3")
            (W / "mcut.bsig").write_bytes(s[:-1])
            expect(["verify-signature", "--signature", W / "mcut.bsig", "--trusted-signer", W / f"{alg}.trust", W / "msg.bin"], 3, None,
                   f"{alg} truncated signature rejected")
            (W / "mtrail.bsig").write_bytes(s + b"\x00")
            expect(["verify-signature", "--signature", W / "mtrail.bsig", "--trusted-signer", W / f"{alg}.trust", W / "msg.bin"], 3,
                   "malformed detached signature", f"{alg} signature with trailing byte rejected")
            # Cross-algorithm: ML-DSA-65 signature with ML-DSA-87 trust key / Ed25519 trust key.
            if alg == "ml-dsa-65":
                must("sign-keygen", "--algorithm", "ml-dsa-87", "-o", W / "ml-dsa-87.other.key")
                opub, _, _, _ = parse_keyfile(W / "ml-dsa-87.other.key")
                (W / "ml87.trust").write_text(opub + "\n")
                expect(["verify-signature", "--signature", W / f"{alg}.bsig", "--trusted-signer", W / "ml87.trust", W / "msg.bin"], 3,
                       "untrusted signer", "ML-DSA-65 signature rejected by ML-DSA-87 trust key")
            # Empty and large payloads.
            (W / f"{alg}_empty.bsig").write_bytes(must("sign", "-i", W / f"{alg}.key", W / "empty.bin").stdout)
            must("verify-signature", "--signature", W / f"{alg}_empty.bsig", "--trusted-signer", W / f"{alg}.trust", W / "empty.bin")
            check(True, f"{alg} empty payload round trip")
            (W / f"{alg}_big.bsig").write_bytes(must("sign", "-i", W / f"{alg}.key", W / "big.bin").stdout)
            must("verify-signature", "--signature", W / f"{alg}_big.bsig", "--trusted-signer", W / f"{alg}.trust", W / "big.bin")
            check(True, f"{alg} large payload round trip")
            # Two signatures over the same payload from a randomized scheme both verify.
            s2 = must("sign", "-i", W / f"{alg}.key", W / "msg.bin").stdout
            (W / f"{alg}.bsig2").write_bytes(s2)
            must("verify-signature", "--signature", W / f"{alg}.bsig2", "--trusted-signer", W / f"{alg}.trust", W / "msg.bin")
            check(True, f"{alg} second signature verifies")

        # ---- option gating on existing commands & help/completions -----------
        expect(["encrypt", "-r", enc_rec, "--signature", W / "msg.bsig", W / "msg.bin"], 2, None, "existing encrypt rejects --signature")
        expect(["verify", "-i", W / "enc.id", "--trusted-signer", W / "trust.txt", W / "msg.age"], 2, None, "existing verify rejects --trusted-signer")
        expect(["decrypt", "-i", W / "enc.id", "--algorithm", "ed25519", W / "msg.age"], 2, None, "existing decrypt rejects --algorithm")
        for topic in ("sign-keygen", "sign", "verify-signature"):
            r = must("help", topic)
            check(b"Usage:" in r.stdout, f"help {topic} available")
            r2 = must(topic, "--help")
            check(r2.stdout == r.stdout, f"{topic} --help matches help {topic}")
        for shell in ("bash", "zsh", "fish"):
            r = must("completions", shell)
            text = r.stdout.decode()
            check("sign-keygen" in text and "verify-signature" in text and "trusted-signer" in text, f"{shell} completion includes signature commands")
        r = must("--help")
        check(b"sign-keygen" in r.stdout and b"verify-signature" in r.stdout and b"NOT sender identity" in r.stdout,
              "main help lists signature commands and trust caveat")

        if skipped:
            print(f"{count} signature CLI checks passed, {skipped} skipped (optional checks: ML-DSA provider unavailable or running as root)")
        else:
            print(f"{count} signature CLI checks passed, 0 skipped")


if __name__ == "__main__":
    main()
