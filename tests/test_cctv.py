#!/usr/bin/env python3
"""Run the pinned C2SP CCTV age corpus and classify every vector.

Usage: test_cctv.py <bloom-seal-test-driver> <path/to/tests/fixtures/cctv/age>

Every vector is classified as one of:
  pass            expected success, payload hash matches
  expected-fail   failure class matches metadata and any authenticated prefix matches payload hash
  unsupported     vector needs an age feature bloom-seal does not implement (reported, never counted as pass)
Any mismatch is a test failure. Metadata is re-parsed from the vector files and
checked against manifest.json (upstream revision, per-file SHA-256).
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import zlib
from collections import Counter, defaultdict
from pathlib import Path

DRIVER = Path(sys.argv[1]).resolve()
CORPUS = Path(sys.argv[2]).resolve()
MANIFEST_PATH = CORPUS / "manifest.json"
DATA = CORPUS / "testdata"

CLASS = {
    "success": "success",
    "no match": "no_match",
    "HMAC failure": "hmac_failure",
    "header failure": "header_failure",
    "payload failure": "payload_failure",
    "armor failure": "armor_failure",
}
SUPPORTED_STANZA_TYPES = {"X25519", "mlkem768x25519", "scrypt"}
PAYLOAD_ERRORS = {
    "missing or truncated final chunk",
    "invalid empty final chunk",
    "payload authentication failed",
    "trailing data after final chunk",
    "input read failed",
    "chunk counter exhausted",
}
# Our decrypt() reads the 16-byte payload nonce during setup, before streaming
# payload chunks, mirroring the reference API boundary that classifies a missing
# or short nonce as a header-stage (pre-stream) failure.
SETUP_ERRORS = {
    "truncated payload nonce",
}

def fail(message):
    print("FAIL", message)
    sys.exit(1)

def parse_vector(path):
    raw = path.read_bytes()
    head, sep, body = raw.partition(b"\n\n")
    if not sep:
        raise ValueError(f"{path.name}: missing metadata separator")
    fields = defaultdict(list)
    for line in head.split(b"\n"):
        k, v = line.split(b": ", 1)
        fields[k.decode()].append(v.decode())
    if fields.get("compressed") == ["zlib"]:
        body = zlib.decompress(body)
    return raw, fields, body

def stanza_types(fields, body):
    if fields.get("armored") == ["yes"]:
        lines = body.split(b"\n")
        while lines and not lines[0].strip():
            lines.pop(0)
        if not lines or lines[0].rstrip(b"\r") != b"-----BEGIN AGE ENCRYPTED FILE-----":
            return []
        data = []
        for ln in lines[1:]:
            ln = ln.rstrip(b"\r")
            if ln == b"-----END AGE ENCRYPTED FILE-----":
                break
            if not ln or len(ln) > 64:
                return []
            data.append(ln)
        try:
            body = base64.b64decode(b"".join(data), validate=True)
        except Exception:
            return []
    if not body.startswith(b"age-encryption.org/v1\n"):
        return []
    types = []
    for ln in body.split(b"\n")[1:]:
        if ln.startswith(b"-> "):
            parts = ln[3:].split(b" ")
            if parts and parts[0]:
                types.append(parts[0].decode("ascii", errors="replace"))
        elif ln.startswith(b"---"):
            break
    return types

def classify(rc, stderr):
    if rc == 0:
        return "success", ""
    if rc != 2:
        return "driver_error", stderr.strip()
    err = stderr.strip()
    if err.startswith("armor: "):
        return "armor_failure", err[7:]
    if not err.startswith("decrypt: "):
        return "driver_error", err
    msg = err[9:]
    if msg == "no matching identity or incorrect passphrase":
        return "no_match", msg
    if msg == "header authentication failed":
        return "hmac_failure", msg
    if msg in SETUP_ERRORS:
        return "header_failure", msg
    if msg in PAYLOAD_ERRORS:
        return "payload_failure", msg
    # Header parsing/validation, policy, unwrap, and low-order-key errors.
    return "header_failure", msg

def main():
    manifest = json.loads(MANIFEST_PATH.read_text())
    entries = manifest["vectors"]
    if manifest["vector_count"] != len(entries):
        fail("manifest vector_count mismatch")
    files = sorted(p for p in DATA.iterdir() if p.is_file())
    if len(files) != len(entries):
        fail(f"corpus has {len(files)} files but manifest lists {len(entries)}")
    by_name = {e["name"]: e for e in entries}
    if sorted(by_name) != [p.name for p in files]:
        fail("corpus file names do not match manifest")

    # Selected top-level fixtures must remain byte-identical to the pinned corpus.
    fixtures_root = CORPUS.parents[1]
    selected = sorted(p for p in fixtures_root.iterdir() if p.is_file())
    for p in selected:
        upstream = DATA / p.name
        if not upstream.is_file() or upstream.read_bytes() != p.read_bytes():
            fail(f"selected fixture {p.name} differs from pinned upstream vector")
    print(f"PASS {len(selected)} selected top-level fixtures match pinned corpus")

    counts = Counter()
    failure_reasons = Counter()
    failed = False
    with tempfile.TemporaryDirectory(prefix="bloom-seal-cctv-") as tmp:
        tmp = Path(tmp)
        env = dict(os.environ)
        env["TMPDIR"] = tmp
        for path in files:
            entry = by_name[path.name]
            raw, fields, body = parse_vector(path)
            sha = hashlib.sha256(raw).hexdigest()
            if sha != entry["sha256"]:
                fail(f"{path.name}: SHA-256 mismatch with manifest")
            expect = fields["expect"][0]
            expect_class = CLASS[expect]
            payload = fields["payload"][0] if "payload" in fields else None
            armored = fields.get("armored") == ["yes"]
            compressed = fields.get("compressed") == ["zlib"]
            identities = fields.get("identity", [])
            passphrases = fields.get("passphrase", [])
            types = stanza_types(fields, body)
            # Manifest metadata consistency.
            if (entry["expect"] != expect or entry["expect_class"] != expect_class
                    or entry["payload_sha256"] != payload or entry["armored"] != armored
                    or entry["compressed"] != ("zlib" if compressed else None)
                    or entry["identity_count"] != len(identities)
                    or entry["passphrase_count"] != len(passphrases)
                    or entry["stanza_types"] != types):
                fail(f"{path.name}: manifest metadata does not match vector")

            # Features age supports but bloom-seal does not are never counted as passes.
            if expect_class == "success" and types and not (set(types) & SUPPORTED_STANZA_TYPES):
                counts["unsupported"] += 1
                print(f"UNSUPPORTED {path.name}: recipient stanza type(s) {sorted(set(types))} not implemented")
                continue
            if passphrases and len(passphrases) > 1:
                # Only malformed multi-stanza vectors do this; the header must be rejected
                # before any passphrase is used, so the first is sufficient.
                passphrase = passphrases[0]
            elif passphrases:
                passphrase = passphrases[0]
            else:
                passphrase = None

            args = [str(DRIVER)]
            if armored:
                args.append("--armored")
            for i, ident in enumerate(identities):
                idpath = tmp / f"id-{i}"
                idpath.write_text(ident + "\n")
                args += ["--identity", str(idpath)]
            if passphrase is not None:
                pwpath = tmp / "passphrase"
                pwpath.write_bytes(passphrase.encode() + b"\n")
                args += ["--passphrase-file", str(pwpath)]
            try:
                r = subprocess.run(args, input=body, capture_output=True, timeout=120, env=env)
            except subprocess.TimeoutExpired:
                fail(f"{path.name}: timed out")
            actual_class, detail = classify(r.returncode, r.stderr.decode(errors="replace"))
            out_hash = hashlib.sha256(r.stdout).hexdigest()
            ok = True
            if expect_class == "success":
                if actual_class != "success":
                    ok = False
                elif payload is None or out_hash != payload:
                    ok = False
                if ok:
                    counts["pass"] += 1
                    print(f"PASS {path.name} [success]")
                else:
                    failed = True
                    counts["failed"] += 1
                    print(f"FAIL {path.name}: expected success, got {actual_class} ({detail}); output bytes {len(r.stdout)}")
            else:
                if actual_class != expect_class:
                    ok = False
                elif payload is not None and out_hash != payload:
                    ok = False
                elif payload is None and r.stdout:
                    ok = False
                if ok:
                    counts["expected_fail"] += 1
                    failure_reasons[expect_class] += 1
                    print(f"EXPECTED-FAIL {path.name} [{expect_class}: {detail}]")
                else:
                    failed = True
                    counts["failed"] += 1
                    print(f"FAIL {path.name}: expected {expect_class}, got {actual_class} ({detail}); "
                          f"stdout {len(r.stdout)} bytes sha256 {out_hash[:16]} (want {str(payload)[:16]})")
    total = sum(counts.values())
    print(f"CCTV summary: {total} vectors checked ({manifest['revision'][:12]}): "
          f"{counts['pass']} pass, {counts['expected_fail']} expected-fail "
          f"{dict(sorted(failure_reasons.items()))}, {counts['unsupported']} unsupported, {counts['failed']} failed")
    if failed:
        sys.exit(1)

if __name__ == "__main__":
    main()
