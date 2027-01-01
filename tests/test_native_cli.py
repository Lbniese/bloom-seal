#!/usr/bin/env python3
"""CLI tests for the experimental bloom-seal native format v1 (--format native).

Covers explicit opt-in gating, native keygen/recipient/identity paths, both
suites, multi-recipient and multi-chunk payloads, verify/inspect/range,
transactional decryption, format auto-detection without cross-parsing,
no-clobber output, policy profiles, rekey/migrate between age and native and
the unchanged age default.

Usage: test_native_cli.py <bloom-seal>
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

EXE = Path(sys.argv[1]).resolve()
count = 0
D = None
NATIVE_MAGIC = b"bloom-seal/format/v1\n"
AGE_MAGIC = b"age-encryption.org/v1\n"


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
    r = subprocess.run([str(EXE), *map(str, args)], input=data, capture_output=True,
                       timeout=180, env=base_env(env))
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


def main():
    global D
    with tempfile.TemporaryDirectory(prefix="bloom-native-cli-") as d:
        D = d
        W = Path(d)

        check(must("version").stdout.decode().startswith("bloom-seal 0.1 "), "product version stays 0.1")

        # ---- keygen / recipient / identity paths ---------------------------
        r = must("keygen", "--format", "native", "-o", W / "xw.id")
        xw_text = (W / "xw.id").read_text()
        xw_id = [l for l in xw_text.splitlines() if l and not l.startswith("#")][0]
        xw_rec = [l for l in xw_text.splitlines() if l.startswith("# public key: ")][0].split(": ", 1)[1]
        xw_fpr = [l for l in xw_text.splitlines() if l.startswith("# fingerprint: ")][0].split(": ", 1)[1]
        check(xw_rec.startswith("bloomseal-xw1") and xw_id.startswith("BLOOMSEAL-SK-XW1"),
              "native keygen emits Bech32m recipient and uppercase identity")
        check(len(xw_fpr) == 32 and all(c in "0123456789abcdef" for c in xw_fpr) and xw_fpr.encode() in r.stderr,
              "native keygen prints a 128-bit hex fingerprint to file comment and stderr")
        check(must("recipient", "-i", W / "xw.id").stdout.decode().strip() == xw_rec, "recipient derives native recipient from native identity")
        r = must("keygen", "--format", "native", "--native-suite", "mlkem768-p256", "-o", W / "p256.id")
        p256_text = (W / "p256.id").read_text()
        p256_id = [l for l in p256_text.splitlines() if l and not l.startswith("#")][0]
        p256_rec = [l for l in p256_text.splitlines() if l.startswith("# public key: ")][0].split(": ", 1)[1]
        check(p256_rec.startswith("bloomseal-p2561") and p256_id.startswith("BLOOMSEAL-SK-P2561"), "suite 2 native keygen")
        check(must("recipient", "-i", W / "p256.id").stdout.decode().strip() == p256_rec, "recipient derives suite-2 native recipient")
        # A second key per suite (wrong identity / multi-recipient).
        for name, suite in (("xw2", "xwing"), ("p256_2", "mlkem768-p256")):
            must("keygen", "--format", "native", "--native-suite", suite, "-o", W / f"{name}.id")
        def identity_of(path):
            return [l for l in Path(path).read_text().splitlines() if l and not l.startswith("#")][0]
        xw2_id = identity_of(W / "xw2.id")
        p256_2_id = identity_of(W / "p256_2.id")
        # Age identities/recipients for cross-format checks.
        must("keygen", "-o", W / "age.id")
        age_id = identity_of(W / "age.id")
        age_rec = must("recipient", "-i", W / "age.id").stdout.decode().strip()
        # Combined identity file: age + both native suites.
        (W / "all.ids").write_text(f"# combined\n{age_id}\n{xw_id}\n{p256_id}\n")
        lines = must("recipient", "-i", W / "all.ids").stdout.decode().splitlines()
        check(len(lines) == 3 and lines[0] == age_rec and lines[1] == xw_rec and lines[2] == p256_rec,
              "mixed identity file derives age and native recipients side by side")

        # ---- keygen / option gating ---------------------------------------
        expect(["keygen", "--format", "native", "--legacy"], 2, "not applicable to the native format", "--legacy rejected for native keygen")
        expect(["keygen", "--native-suite", "xwing"], 2, "--native-suite requires --format native", "native-suite requires native format")
        expect(["keygen", "--format", "native", "--native-suite", "bogus"], 2, "unsupported --native-suite", "unknown native suite rejected")
        expect(["encrypt", "-r", xw_rec, "--native-suite", "xwing"], 2, "only valid with keygen", "--native-suite only for keygen")
        expect(["encrypt", "-r", xw_rec, "--format", "frobnicate"], 2, "unsupported --format value", "unknown format value rejected")
        check(b"frobnicate" not in run(["encrypt", "-r", xw_rec, "--format", "frobnicate"], ok=False).stderr, "unknown format value not echoed")

        # ---- age default unchanged ----------------------------------------
        plain = bytes(range(256)) * 7 + b"native format CLI test payload"
        (W / "plain.bin").write_bytes(plain)
        r = must("encrypt", "-r", age_rec, W / "plain.bin")
        check(r.stdout.startswith(AGE_MAGIC) and not r.stdout.startswith(NATIVE_MAGIC), "default encryption output remains age v1")
        age_ct = r.stdout
        check(must("decrypt", "-i", W / "age.id", data=age_ct).stdout == plain, "age default round trip unchanged")
        (W / "default.age").write_bytes(age_ct)

        # ---- --format native requires explicit opt-in and native recipients
        expect(["encrypt", "--format", "native", "-r", age_rec], 2, "--format native requires native recipients",
               "age recipient rejected for native format", data=plain)
        expect(["encrypt", "--format", "native", "-i", W / "age.id"], 2, "accepts only native identities",
               "age identity rejected for native encryption", data=plain)
        expect(["encrypt", "--format", "native", "-r", xw_id], 2, "cannot be passed as a recipient",
               "native identity string rejected as -r recipient", data=plain)
        expect(["decrypt", "-i", W / "xw.id", "--format", "native"], 3, "invalid_magic",
               "--format native never falls back to age input", data=r.stdout)
        expect(["inspect", "--format", "native", W / "default.age"], 1, "invalid_magic",
               "inspect --format native rejects age input")

        # ---- native encrypt/decrypt auto-detection, both suites -----------
        r = must("encrypt", "--format", "native", "-r", xw_rec, W / "plain.bin")
        xw_ct = r.stdout
        check(xw_ct.startswith(NATIVE_MAGIC), "native ciphertext starts with the v1 magic")
        check(must("decrypt", "-i", W / "xw.id", data=xw_ct).stdout == plain, "native decrypt auto-detected (no --format)")
        check(must("decrypt", "--format", "native", "-i", W / "xw.id", data=xw_ct).stdout == plain, "native decrypt with explicit --format native")
        r = must("encrypt", "--format", "native", "-r", p256_rec, W / "plain.bin")
        p256_ct = r.stdout
        check(p256_ct.startswith(NATIVE_MAGIC) and len(p256_ct) > len(xw_ct), "suite 2 native ciphertext (larger header)")
        check(must("decrypt", "-i", W / "p256.id", data=p256_ct).stdout == plain, "suite 2 native round trip")
        (W / "xw.seal").write_bytes(xw_ct)
        (W / "p256.seal").write_bytes(p256_ct)
        expect(["decrypt", "-i", W / "xw2.id", W / "xw.seal"], 3, "authentication_failed", "wrong suite-1 identity exits 3")
        expect(["decrypt", "-i", W / "p256_2.id", W / "p256.seal"], 3, "authentication_failed", "wrong suite-2 identity exits 3")
        expect(["decrypt", "-i", W / "p256.id", W / "xw.seal"], 3, "authentication_failed", "cross-suite identity cannot decrypt")
        expect(["decrypt", "-i", W / "xw.id", W / "p256.seal"], 3, "authentication_failed", "suite-1 identity on suite-2 file")
        expect(["decrypt", "-i", W / "age.id", W / "xw.seal"], 3, "no native identity available", "age identity cannot decrypt native file")
        expect(["decrypt", "-i", W / "xw.id", W / "default.age"], 3, "no identity available for the bloom format",
               "native identity cannot decrypt bloom-format file (error, never silent success)")
        # Combined identity file decrypts both formats.
        check(must("decrypt", "-i", W / "all.ids", W / "xw.seal").stdout == plain, "combined identity file decrypts native")
        check(must("decrypt", "-i", W / "all.ids", W / "default.age").stdout == plain, "combined identity file decrypts age")

        # ---- multi-recipient, multi-chunk, payload sizes ------------------
        r = must("encrypt", "--format", "native", "-r", xw_rec, "-r", must("recipient", "-i", W / "xw2.id").stdout.decode().strip(), W / "plain.bin")
        multi = r.stdout
        check(must("decrypt", "-i", W / "xw2.id", data=multi).stdout == plain and
              must("decrypt", "-i", W / "xw.id", data=multi).stdout == plain, "two-recipient suite-1 file decrypts with either identity")
        j = json.loads(must("inspect", "--json", data=multi).stdout)
        check(j["format"] == "bloom-seal-native-v1" and j["authenticated"] is False and j["recipient_count"] == 2 and
              j["suite_id"] == 1 and j["ext_len"] == 0 and j["has_noncritical_extensions"] is False, "inspect --json native header metadata")
        txt = must("inspect", data=multi).stdout.decode()
        check("bloom-seal native v1" in txt and "Recipients: 2" in txt and "unverified header" in txt, "inspect text output for native")
        # Mixed-suite recipients rejected with policy exit 4 before any output.
        r = run(["encrypt", "--format", "native", "-r", xw_rec, "-r", p256_rec, W / "plain.bin"], ok=False)
        check(r.returncode == 4 and b"policy_rejected" in r.stderr and not r.stdout, "mixed-suite recipient list rejected with policy exit 4")
        # Payload size boundaries, multi-chunk, streaming (stdin) and file input.
        sizes = [0, 1, 17, 65535, 65536, 65537, 131072, 131073, 200000]
        for n in sizes:
            body = (bytes((i * 31 + 7) & 0xff for i in range(n)))
            ct = must("encrypt", "--format", "native", "-r", p256_rec, data=body).stdout
            check(ct.startswith(NATIVE_MAGIC), f"native encrypt accepts stdin ({n} bytes)")
            check(must("decrypt", "-i", W / "p256.id", data=ct).stdout == body, f"native stdin round trip suite 2 ({n} bytes)")
            check(must("decrypt", "--profile", "legacy-decrypt-only", "-i", W / "p256.id", data=ct).stdout == body,
                  f"legacy-decrypt-only permits native decryption ({n} bytes)")
            if n == 131073:
                (W / "three.seal").write_bytes(ct)
                (W / "three.bin").write_bytes(body)
            if n == 0:
                (W / "empty.seal").write_bytes(ct)
        # Native encrypt from stdin stream.
        r = run(["encrypt", "--format", "native", "-r", xw_rec], data=plain)
        check(must("decrypt", "-i", W / "xw.id", data=r.stdout).stdout == plain, "native encrypt reads stdin stream")
        # Native input via stdin decrypt.
        check(must("decrypt", "-i", W / "xw.id", data=xw_ct).stdout == plain, "native decrypt reads stdin stream")

        # ---- verify / tamper / truncation / transactional no output -------
        r = must("verify", "-i", W / "xw.id", W / "xw.seal")
        check(b"authentication succeeded" in r.stderr and not r.stdout, "verify native succeeds without plaintext output")
        tam = bytearray(xw_ct)
        tam[-1] ^= 1
        (W / "tampered.seal").write_bytes(bytes(tam))
        expect(["decrypt", "-i", W / "xw.id", "-o", W / "tampered.out", W / "tampered.seal"], 3, "authentication_failed",
               "tampered native final chunk exits 3")
        check(not (W / "tampered.out").exists(), "tampered native decrypt publishes no output file")
        expect(["verify", "-i", W / "xw.id", W / "tampered.seal"], 3, "authentication_failed", "verify rejects tampered native file")
        expect(["decrypt", "-i", W / "xw.id"], 3, "authentication_failed", "truncated native final tag exits 3", data=xw_ct[:-1])
        expect(["decrypt", "-i", W / "xw.id"], 3, "authentication_failed", "appended byte to native file exits 3", data=xw_ct + b"\x00")
        # Tampered header (recipient enc byte) -> authentication_failed exit 3, no output.
        hdr_tam = bytearray(xw_ct)
        hdr_tam[200] ^= 1
        r = run(["decrypt", "-i", W / "xw.id"], data=bytes(hdr_tam), ok=False)
        check(r.returncode == 3 and b"authentication_failed" in r.stderr and not r.stdout, "tampered native recipient record exits 3 with no plaintext")
        # Truncated header -> malformed_header exit 3 at decrypt.
        r = run(["decrypt", "-i", W / "xw.id"], data=xw_ct[:40], ok=False)
        check(r.returncode == 3 and b"malformed_header" in r.stderr and not r.stdout, "truncated native header exits 3 with no plaintext")
        # Unknown version prefix (bloom-seal/format/v2) is reported, never passed to age.
        r = run(["decrypt", "-i", W / "xw.id"], data=b"bloom-seal/format/v2\n" + b"\x00" * 100, ok=False)
        check(r.returncode == 3 and b"invalid_magic" in r.stderr, "native-like v2 prefix rejected with invalid_magic (no age fallback)")
        r = run(["inspect"], data=b"bloom-seal/format/v2\n" + b"\x00" * 100, ok=False)
        check(r.returncode == 1 and b"invalid_magic" in r.stderr, "inspect rejects unknown native version with invalid_magic")
        # A file whose magic was rewritten to age magic is parsed only as age and fails.
        r = run(["decrypt", "-i", W / "xw.id"], data=AGE_MAGIC + xw_ct[21:], ok=False)
        check(r.returncode == 3 and not r.stdout, "age-magic rewrite of native file is rejected by age parser (no cross-parse)")
        # Explicit --format bloom on native magic is a usage error, never a fallback;
        # the retired --format age value is itself a usage error.
        expect(["decrypt", "--format", "bloom", "-i", W / "xw.id", W / "xw.seal"], 2, "does not parse native files",
               "explicit --format bloom refuses native magic")
        expect(["inspect", "--format", "bloom", W / "xw.seal"], 2, "does not parse native files", "inspect --format bloom refuses native magic")
        expect(["range", "--format", "bloom", "-i", W / "xw.id", W / "xw.seal"], 2, "does not parse native files", "range --format bloom refuses native magic")
        for argv in (["decrypt", "--format", "age", "-i", W / "xw.id", W / "xw.seal"],
                     ["inspect", "--format", "age", W / "xw.seal"],
                     ["range", "--format", "age", "-i", W / "xw.id", W / "xw.seal"],
                     ["encrypt", "--format", "age", "-r", age_rec, W / "plain.bin"],
                     ["keygen", "--format", "age", "-o", W / "never.age"]):
            expect(argv, 2, "unsupported --format value", f"--format age is rejected ({argv[0]})")
        check(not (W / "never.age").exists(), "--format age keygen publishes nothing")
        r = run(["encrypt", "--format", "bloom", "-r", age_rec, W / "plain.bin"], ok=False)
        check(r.returncode == 0 and r.stdout.startswith(AGE_MAGIC) and (W / "plain.bin").read_bytes() == plain,
               "--format bloom is accepted and matches the default wire format")

        # ---- native option restrictions -----------------------------------
        expect(["encrypt", "--format", "native", "--armor", "-r", xw_rec, W / "plain.bin"], 2, "--armor is not applicable", "armor rejected for native")
        expect(["encrypt", "--format", "native", "-p", W / "plain.bin"], 2, "passphrase encryption is not defined", "passphrase rejected for native")
        expect(["encrypt", "--format", "native", "--allow-legacy", "-r", xw_rec, W / "plain.bin"], 2, "classical recipients are not supported", "--allow-legacy rejected for native")
        expect(["encrypt", "--format", "native", "--allow-plugins", "-r", xw_rec, W / "plain.bin"], 2, "--allow-plugins is not applicable", "--allow-plugins rejected for native")
        expect(["encrypt", "--format", "native", "--scrypt-max-log-n", "10", "-r", xw_rec, W / "plain.bin"], 2, "--scrypt-max-log-n is not applicable", "scrypt flag rejected for native")
        expect(["encrypt", "--format", "native", "--profile", "legacy-decrypt-only", "-r", xw_rec, W / "plain.bin"], 4, "policy_rejected",
               "legacy-decrypt-only refuses native encryption (exit 4)")
        expect(["decrypt", "--stream", "-i", W / "xw.id", W / "xw.seal"], 2, "--stream is not supported for the native format", "--stream rejected for native input")
        expect(["decrypt", "-p", "--passphrase-file", W / "age.id", W / "xw.seal"], 2, "no passphrase decryption", "passphrase rejected for native decryption")
        check(must("decrypt", "--profile", "hybrid-only", "-i", W / "xw.id", W / "xw.seal").stdout == plain, "hybrid-only profile decrypts native")

        # ---- no-clobber output semantics ----------------------------------
        (W / "keep.seal").write_bytes(b"KEEP")
        expect(["encrypt", "--format", "native", "-r", xw_rec, "-o", W / "keep.seal", W / "plain.bin"], 1, "never overwritten",
               "native encrypt never overwrites an existing output file")
        check((W / "keep.seal").read_bytes() == b"KEEP", "existing output untouched after refused native encrypt")
        (W / "keep.out").write_bytes(b"KEEP")
        expect(["decrypt", "-i", W / "xw.id", "-o", W / "keep.out", W / "xw.seal"], 1, "never overwritten",
               "native decrypt never overwrites an existing output file")
        check((W / "keep.out").read_bytes() == b"KEEP", "existing output untouched after refused native decrypt")

        # ---- random access (range) ----------------------------------------
        three = (W / "three.bin").read_bytes()
        r = must("range", "-i", W / "p256.id", "--offset", "65530", "--length", "10", W / "three.seal")
        check(r.stdout == three[65530:65540], "native range read crosses a chunk boundary")
        r = must("range", "-i", W / "p256.id", "--offset", "0", "--length", "1", "--json", W / "three.seal")
        st = json.loads(r.stdout)
        check(st["format"] == "bloom-seal-native-v1" and st["authenticated"] is True and st["whole_file_verified"] is False and
              st["partial"] is True and st["authenticated_chunks"] == 2 and st["chunk_count"] == 3 and st["plaintext_size"] == 131073 and
              st["final_chunk_authenticated"] is True and st["plaintext_written"] is False, "native range partial read metadata")
        check(b"partial authenticated read" in r.stderr, "native range labels partial reads as partial")
        r = must("range", "-i", W / "p256.id", "--verify-all", "--json", W / "three.seal")
        st = json.loads(r.stdout)
        check(st["whole_file_verified"] is True and st["partial"] is False and st["authenticated_chunks"] == 3 and b"partial authenticated" not in r.stderr,
              "native range --verify-all authenticates every chunk")
        r = must("range", "-i", W / "p256.id", W / "three.seal")
        check(r.stdout == three, "native full range copy equals plaintext")
        # Empty payload range.
        r = must("range", "-i", W / "p256.id", "--json", W / "empty.seal")
        st = json.loads(r.stdout)
        check(st["plaintext_size"] == 0 and st["whole_file_verified"] is True and st["chunk_count"] == 1, "native range on empty payload")
        expect(["range", "-i", W / "p256.id", "--offset", "131073", "--length", "1", W / "three.seal"], 1, "read range exceeds",
               "native range out-of-range rejected")
        expect(["range", "-i", W / "age.id", W / "three.seal"], 3, "no native identity available", "native range requires a native identity")
        expect(["range", "--stream", "-i", W / "p256.id", W / "three.seal"], 2, "--stream is only valid with decrypt", "range rejects --stream")
        expect(["range", "-i", W / "p256.id", "--verify-all"], 3, "invalid_payload_layout",
               "truncated native file rejected by range", data=(W / "three.seal").read_bytes()[:-1])
        # Tamper a middle chunk; reading an untouched chunk still works, touching the tampered one fails (3).
        tam3 = bytearray((W / "three.seal").read_bytes())
        tam3[1264 + 65552 + 10] ^= 1
        (W / "three_tampered.seal").write_bytes(bytes(tam3))
        r = must("range", "-i", W / "p256.id", "--offset", "0", "--length", "1", W / "three_tampered.seal")
        check(r.stdout == three[:1], "native range reads an untouched chunk of a partially tampered file")
        expect(["range", "-i", W / "p256.id", "--offset", "65536", "--length", "1", W / "three_tampered.seal"], 3,
               "authentication_failed", "native range touching a tampered chunk exits 3")
        r = must("range", "-i", W / "p256.id", "--offset", "5", "--length", "3", data=(W / "three.seal").read_bytes())
        check(r.stdout == three[5:8], "native range accepts stdin (spooled)")

        # ---- identity file errors -----------------------------------------
        (W / "rec_in_ids.txt").write_text(xw_rec + "\n")
        expect(["decrypt", "-i", W / "rec_in_ids.txt", W / "xw.seal"], 1, "apparent native recipient", "native recipient in identity file rejected")
        (W / "bad_native_id.txt").write_text("BLOOMSEAL-SK-XW1QQQQQQQQQQQQ\n")
        r = run(["decrypt", "-i", W / "bad_native_id.txt", W / "xw.seal"], ok=False)
        check(r.returncode == 1 and b"invalid native key string" in r.stderr, "malformed native identity rejected eagerly")
        (W / "bad_native_rec.txt").write_text(xw_rec[:-1] + ("q" if xw_rec[-1] != "q" else "p") + "\n")
        expect(["encrypt", "--format", "native", "-r", (W / "bad_native_rec.txt").read_text().strip(), W / "plain.bin"], 2,
               "--format native requires native recipients", "bad-checksum native recipient rejected")

        # ---- rekey / migrate between formats ------------------------------
        must("migrate", "-i", W / "age.id", "-r", xw_rec, "--format", "native", "-o", W / "age_to_native.seal", W / "default.age")
        check((W / "age_to_native.seal").read_bytes().startswith(NATIVE_MAGIC) and
              must("decrypt", "-i", W / "xw.id", W / "age_to_native.seal").stdout == plain,
              "migrate age -> native is a fresh native ciphertext that decrypts")
        must("rekey", "-i", W / "xw.id", "-r", age_rec, "-o", W / "native_to_age.age", W / "xw.seal")
        check((W / "native_to_age.age").read_bytes().startswith(AGE_MAGIC) and
              must("decrypt", "-i", W / "age.id", W / "native_to_age.age").stdout == plain,
              "rekey native -> age is a fresh age ciphertext that decrypts")
        must("migrate", "-i", W / "xw.id", "-r", xw_rec, "--format", "native", "-o", W / "native_to_native.seal", W / "xw.seal")
        n2n = (W / "native_to_native.seal").read_bytes()
        check(n2n.startswith(NATIVE_MAGIC) and n2n != xw_ct and must("decrypt", "-i", W / "xw.id", W / "native_to_native.seal").stdout == plain,
              "migrate native -> native uses fresh keys/ciphertext")
        check((W / "xw.seal").read_bytes() == xw_ct and (W / "default.age").read_bytes() == age_ct,
              "rekey/migrate never modify the source ciphertexts")
        r = must("rekey", "-i", W / "all.ids", "-r", p256_rec, "--format", "native", "--inventory", "--json", W / "default.age", W / "xw.seal")
        arr = json.loads(r.stdout)
        check(len(arr) == 2 and arr[0]["source"].get("recipient_types") == ["mlkem768x25519"] and
              arr[0]["target"]["format"] == "bloom-seal-native-v1" and arr[0]["target"]["type"] == "recipients" and
              arr[0]["target"]["recipients"][0]["kind"] == "native-mlkem768-p256" and
              arr[1]["source"]["format"] == "bloom-seal-native-v1" and arr[1]["source"]["suite_id"] == 1 and
              arr[1]["source"]["recipient_count"] == 1 and arr[1]["plaintext_size"] == len(plain) and
              arr[1]["would_encrypt"] is True and arr[0]["target"]["format"] == "bloom-seal-native-v1", "rekey --inventory --json reports age and native sources")
        r = must("rekey", "-i", W / "all.ids", "-r", xw_rec, "--format", "native", "--dry-run", W / "default.age", W / "xw.seal")
        txt = r.stdout.decode()
        check(txt.count("fresh re-encryption validated") == 2 and "bloom-seal native v1" in txt, "rekey --dry-run validates native targets for both sources")
        expect(["rekey", "-i", W / "xw.id", "-r", xw_rec, "--format", "native", "--armor", "-o", W / "x", W / "xw.seal"], 2,
               "--armor is not applicable", "rekey to native rejects --armor")
        expect(["rekey", "-i", W / "xw.id", "--to-passphrase-file", W / "xw.id", "--format", "native", "-o", W / "x", W / "xw.seal"], 2,
               "passphrase targets are not defined", "rekey to native rejects passphrase target")
        expect(["rekey", "-i", W / "xw.id", "-r", xw_rec, "--format", "native", "--profile", "legacy-decrypt-only", "-o", W / "x", W / "xw.seal"], 4,
               "legacy-decrypt-only", "rekey to native refused under legacy-decrypt-only")
        expect(["rekey", "-i", W / "xw.id", "-r", age_rec, "--format", "native", "-o", W / "x", W / "xw.seal"], 2,
               "--format native requires native recipients", "rekey to native rejects age recipients")
        expect(["migrate", "-i", W / "age.id", "-r", xw_rec, W / "xw.seal"], 3, "no native identity available",
               "native source without native identity is refused, not misparsed")

        print(f"{count} native CLI checks passed, 0 skipped")


if __name__ == "__main__":
    main()
