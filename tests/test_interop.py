#!/usr/bin/env python3
"""Live reciprocal interoperability tests: bloom-seal <-> official Go age.

Usage: test_interop.py <bloom-seal> [age-binary]

The official age executable is located from BLOOM_SEAL_AGE_BIN, an explicit
second argument, or PATH. If it (or age-keygen) is unavailable the suite prints
SKIP and exits 77 so callers can report a skip instead of a pass.
Skipped cases (for example an age release that refuses legacy encryption) are
always reported explicitly and never counted as passes.
"""
import base64
import fcntl
import hashlib
import json
import os
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

SEAL = Path(sys.argv[1]).resolve()
AGE = None
if len(sys.argv) > 2:
    AGE = Path(sys.argv[2]).resolve()
elif os.environ.get("BLOOM_SEAL_AGE_BIN"):
    AGE = Path(os.environ["BLOOM_SEAL_AGE_BIN"]).resolve()
else:
    found = shutil.which("age")
    AGE = Path(found).resolve() if found else None
if AGE is None or not AGE.is_file():
    print("SKIP live Go age interoperability: age executable not found (set BLOOM_SEAL_AGE_BIN or PATH)")
    sys.exit(77)
if os.environ.get("BLOOM_SEAL_AGE_KEYGEN_BIN"):
    AGEKEYGEN = Path(os.environ["BLOOM_SEAL_AGE_KEYGEN_BIN"]).resolve()
else:
    sibling = AGE.with_name("age-keygen")
    found = shutil.which("age-keygen")
    AGEKEYGEN = sibling if sibling.is_file() else (Path(found).resolve() if found else None)
if AGEKEYGEN is None or not AGEKEYGEN.is_file():
    print("SKIP live Go age interoperability: age-keygen executable not found")
    sys.exit(77)

passed = 0
skipped = 0
TMP = tempfile.gettempdir()

def ok(condition, name):
    global passed
    if not condition:
        raise AssertionError(name)
    passed += 1
    print("PASS", name)

def skip(name, reason):
    global skipped
    skipped += 1
    print("SKIP", name, "-", reason)

def run(cmd, data=b"", env=None, timeout=180):
    e = dict(os.environ)
    e["TMPDIR"] = TMP
    if env:
        e.update(env)
    return subprocess.run([str(c) for c in cmd], input=data, capture_output=True, timeout=timeout, env=e)

def must(cmd, data=b"", name=None, env=None, timeout=180):
    r = run(cmd, data, env, timeout)
    if r.returncode != 0:
        raise AssertionError(f"{name or cmd[0]} failed rc={r.returncode}: {r.stderr.decode(errors='replace')[:500]}")
    return r

def run_age_passphrase(args, passphrase, responses, timeout=240):
    """Run age with stdin as a pty so it can prompt for a passphrase. Input and
    output data are passed with file arguments so stdout/stderr stay pipes."""
    master, slave = pty.openpty()
    env = dict(os.environ)
    env["TMPDIR"] = TMP
    p = subprocess.Popen([str(AGE), *map(str, args)], stdin=slave, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, start_new_session=True, close_fds=True, env=env)
    os.close(slave)
    import fcntl
    fcntl.fcntl(master, fcntl.F_SETFL, fcntl.fcntl(master, fcntl.F_GETFL) | os.O_NONBLOCK)
    buf = b""
    sent = 0
    deadline = time.time() + timeout
    while time.time() < deadline:
        ready, _, _ = select.select([master], [], [], 0.05)
        if ready:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                chunk = b""
            buf += chunk
        if sent < responses and buf.endswith((b": ", b":")):
            try:
                os.write(master, passphrase + b"\n")
            except OSError:
                pass
            sent += 1
            buf = b""
        if p.poll() is not None:
            break
    if p.poll() is None:
        p.kill()
        p.communicate(timeout=10)
        os.close(master)
        raise AssertionError("age passphrase prompt timed out: " + buf.decode(errors="replace")[-200:])
    out, err = p.communicate(timeout=10)
    os.close(master)
    return p.returncode, out, err

def bech32_encode(hrp, data):
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]

    def polymod(values):
        chk = 1
        for v in values:
            b = chk >> 25
            chk = ((chk & 0x1ffffff) << 5) ^ v
            for i in range(5):
                if (b >> i) & 1:
                    chk ^= gen[i]
        return chk

    acc = bits = 0
    values = []
    for value in data:
        acc = (acc << 8) | value
        bits += 8
        while bits >= 5:
            bits -= 5
            values.append((acc >> bits) & 31)
    if bits:
        values.append((acc << (5 - bits)) & 31)
    h = hrp.lower()
    expanded = [ord(x) >> 5 for x in h] + [0] + [ord(x) & 31 for x in h]
    pm = polymod(expanded + values + [0] * 6) ^ 1
    values += [(pm >> (5 * (5 - i))) & 31 for i in range(6)]
    return h + "1" + "".join(charset[v] for v in values)


# The reference Go age CLI (and its plugins) only understand the original
# age-era text encodings, while bloom-seal emits canonical bloomseal-* strings
# and accepts both on input. These helpers convert between the two text forms
# (the Bech32 payload bytes are identical; only the HRP and checksum differ).
_LEGACY_HRP = {
    "bloomseal-pq": "age1pq",
    "bloomseal-legacy": "age",
    "bloomseal-tag": "age1tag",
    "bloomseal-tagpq": "age1tagpq",
    "bloomseal-secret-key-pq-": "age-secret-key-pq-",
    "bloomseal-secret-key-": "age-secret-key-",
}
_CANONICAL_HRP = {v: k for k, v in _LEGACY_HRP.items()}


def _parse_bech32(text):
    text = text.strip()
    pos = text.rfind("1")
    hrp = text[:pos].lower()
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    values = [charset.index(c) for c in text[pos + 1:-6].lower()]
    acc = bits = 0
    out = bytearray()
    for v in values:
        acc = (acc << 5) | v
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    return hrp, bytes(out)


def _remap(text, make_legacy, identity):
    upper = text.strip().isupper()
    hrp, data = _parse_bech32(text)
    if identity:
        if make_legacy:
            if hrp in ("bloomseal-secret-key-pq-", "bloomseal-secret-key-"):
                new = _LEGACY_HRP[hrp]
            elif hrp.startswith("bloomseal-plugin-"):
                new = "age-plugin-" + hrp[len("bloomseal-plugin-"):]
            else:
                new = hrp
        else:
            if hrp in ("age-secret-key-pq-", "age-secret-key-"):
                new = _CANONICAL_HRP[hrp]
            elif hrp.startswith("age-plugin-"):
                new = "bloomseal-plugin-" + hrp[len("age-plugin-"):]
            else:
                new = hrp
    else:
        if make_legacy:
            if hrp in ("bloomseal-pq", "bloomseal-legacy", "bloomseal-tag", "bloomseal-tagpq"):
                new = _LEGACY_HRP[hrp]
            elif hrp.startswith("bloomseal-plugin-"):
                new = "age1" + hrp[len("bloomseal-plugin-"):]
            else:
                new = hrp
        else:
            if hrp in ("age1pq", "age", "age1tag", "age1tagpq"):
                new = _CANONICAL_HRP[hrp]
            elif hrp.startswith("age1"):
                new = "bloomseal-plugin-" + hrp[4:]
            else:
                new = hrp
    out = bech32_encode(new, data)
    return out.upper() if upper else out


def to_legacy_recipient(text):
    return _remap(text, True, False)


def to_bloom_recipient(text):
    return _remap(text, False, False)


def to_legacy_identity(text):
    return _remap(text, True, True)


def to_bloom_identity(text):
    return _remap(text, False, True)


def legacy_identity_bundle(text):
    """Convert canonical bloomseal-* identity lines in a bundle to the legacy
    text encoding the reference CLI reads; comments and PEM blocks unchanged."""
    out = []
    for ln in text.splitlines():
        s = ln.strip()
        if s.upper().startswith("BLOOMSEAL-SECRET-KEY-") or s.upper().startswith("BLOOMSEAL-PLUGIN-"):
            out.append(to_legacy_identity(s))
        else:
            out.append(ln)
    return ("\n".join(out) + "\n").encode()


def run_seal_pty(args, answers, env=None, timeout=240):
    """Runs bloom-seal with a pty as controlling terminal for /dev/tty prompts.

    stdout/stderr go to temporary files so large outputs cannot fill a pipe while
    the helper is waiting for the interactive prompt loop to finish."""
    master, slave = pty.openpty()

    def preexec():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    e = dict(os.environ)
    e["TMPDIR"] = TMP
    if env:
        e.update(env)
    out_file = tempfile.TemporaryFile()
    err_file = tempfile.TemporaryFile()
    p = subprocess.Popen([str(SEAL), *map(str, args)], stdin=slave, stdout=out_file,
                         stderr=err_file, preexec_fn=preexec, env=e, close_fds=True)
    os.close(slave)
    fcntl.fcntl(master, fcntl.F_SETFL, fcntl.fcntl(master, fcntl.F_GETFL) | os.O_NONBLOCK)
    pending = list(answers)
    seen = b""
    deadline = time.time() + timeout
    while time.time() < deadline and p.poll() is None:
        ready, _, _ = select.select([master], [], [], 0.05)
        if not ready:
            continue
        try:
            chunk = os.read(master, 4096)
        except OSError:
            chunk = b""
        if not chunk:
            continue
        seen += chunk
        if pending:
            more, _, _ = select.select([master], [], [], 0.1)
            if more:
                try:
                    seen += os.read(master, 4096)
                except OSError:
                    pass
            try:
                os.write(master, (pending.pop(0) + "\n").encode())
            except OSError:
                pass
    if p.poll() is None:
        p.kill()
        p.communicate(timeout=10)
        os.close(master)
        out_file.close()
        err_file.close()
        raise AssertionError("seal pty prompt timed out: " + seen.decode(errors="replace")[-200:])
    p.communicate(timeout=10)
    os.close(master)
    out_file.seek(0)
    out = out_file.read()
    err_file.seek(0)
    err = err_file.read()
    out_file.close()
    err_file.close()
    return p.returncode, out, err, seen.decode(errors="replace")


def ciphertext_recipients(blob):
    """Return stanza types from a binary or armored age file (syntactic)."""
    if blob.startswith(b"-----BEGIN AGE ENCRYPTED FILE-----"):
        body = b"".join(ln for ln in blob.splitlines()[1:] if not ln.startswith(b"-----"))
        import base64
        try:
            blob = base64.b64decode(body)
        except Exception:
            return []
    types = []
    for line in blob.split(b"\n")[1:]:
        if line.startswith(b"-> "):
            types.append(line.split(b" ")[1].decode())
        elif line.startswith(b"---"):
            break
    return types

if __name__ == "__main__":
    age_version = must([AGE, "--version"]).stdout.decode().strip()
    keygen_version = must([AGEKEYGEN, "--version"]).stdout.decode().strip()
    seal_version = must([SEAL, "--version"]).stdout.decode().strip()
    print(f"INFO age={age_version} ({AGE}) age-keygen={keygen_version} bloom-seal={seal_version!r}")
    ok(seal_version.startswith("bloom-seal 0.1 "), "bloom-seal version is 0.1")

    with tempfile.TemporaryDirectory(prefix="bloom-seal-interop-") as workdir:
        TMP = workdir
        tmp = Path(workdir)
        os.environ["TMPDIR"] = TMP
        env = {"TMPDIR": TMP}

        # Keys from both implementations: default hybrid PQ plus opt-in legacy X25519.
        apq, ax = tmp / "age-pq.key", tmp / "age-x.key"
        spq, sx = tmp / "seal-pq.key", tmp / "seal-x.key"
        must([AGEKEYGEN, "-o", apq], env=env)
        must([AGEKEYGEN, "-pq=false", "-o", ax], env=env)
        r = must([SEAL, "keygen", "-o", spq], env=env)
        ok(apq.read_text().count("AGE-SECRET-KEY-PQ-1") == 1 and ax.read_text().count("AGE-SECRET-KEY-1") == 1,
           "age-keygen wrote hybrid and legacy identities")
        ok(spq.read_text().count("BLOOMSEAL-SECRET-KEY-PQ-1") == 1 and r.stderr.startswith(b"Public key: bloomseal-pq1"),
           "bloom-seal keygen writes canonical hybrid identity and public key notice")
        must([SEAL, "keygen", "--legacy", "-o", sx], env=env)
        ok(sx.read_text().count("BLOOMSEAL-SECRET-KEY-1") == 1, "bloom-seal keygen --legacy writes canonical legacy identity")

        # The reference Go age CLI reads only the legacy identity text
        # encoding, so bloom-seal's canonical key files are converted to legacy
        # copies for age-only invocations (bloom-seal itself reads both).
        spq_age = tmp / "seal-pq-for-age.key"
        spq_age.write_bytes(legacy_identity_bundle(spq.read_text()))
        sx_age = tmp / "seal-x-for-age.key"
        sx_age.write_bytes(legacy_identity_bundle(sx.read_text()))
        ok(spq_age.read_text().count("AGE-SECRET-KEY-PQ-1") == 1 and sx_age.read_text().count("AGE-SECRET-KEY-1") == 1,
           "converted bloom-seal key files use the legacy identity encoding for the reference CLI")
        age_keyfile = {"apq": apq, "ax": ax, "spq": spq_age, "sx": sx_age}
        seal_keyfile = {"apq": apq, "ax": ax, "spq": spq, "sx": sx}

        pub = {}
        for name, key in (("apq", apq), ("ax", ax), ("spq", spq), ("sx", sx)):
            age_y = must([AGEKEYGEN, "-y", age_keyfile[name]], env=env).stdout.decode().strip()
            seal_y = must([SEAL, "recipient", "-i", key], env=env).stdout.decode().strip()
            ok(to_legacy_recipient(seal_y) == age_y and seal_y == to_bloom_recipient(age_y),
               f"recipient derivation agrees for {name} identity (bloomseal-* <-> legacy encoding)")
            pub[name] = age_y
        ok(pub["apq"].startswith("age1pq1") and pub["ax"].startswith("age1") and not pub["ax"].startswith("age1pq"),
           "reference recipient prefixes are age1pq1 (hybrid) and age1 (legacy)")
        ok(to_bloom_recipient(pub["apq"]).startswith("bloomseal-pq1") and
           to_bloom_recipient(pub["ax"]).startswith("bloomseal-legacy1"),
           "bloom-seal canonical recipient prefixes are bloomseal-pq1 and bloomseal-legacy1")
        # Public key comments agree with derived recipients (bloom-seal key files
        # carry the canonical bloomseal-* form; reference key files keep legacy).
        canonical_pub = {name: to_bloom_recipient(age_y) for name, age_y in pub.items()}
        for name, key in (("apq", apq), ("ax", ax), ("spq", spq), ("sx", sx)):
            comments = [ln.split(": ", 1)[1] for ln in key.read_text().splitlines() if ln.startswith("# public key: ")]
            expected = canonical_pub[name] if name in ("spq", "sx") else pub[name]
            ok(comments == [expected], f"{name} key file comment matches derived recipient")

        small = b"bloom-seal <-> age interoperability payload\n"
        empty = b""
        medium = os.urandom(200_003)
        large = os.urandom(5 * 1024 * 1024 + 12_345)  # spans >80 64 KiB chunks

        # 1. Hybrid post-quantum encryption both directions, both key origins.
        for key_name, keyed in (("apq", apq), ("spq", spq)):
            r = must([AGE, "-r", pub[key_name]], large, env=env)
            ok(ciphertext_recipients(r.stdout) == ["mlkem768x25519"], f"age encrypt to {key_name} emits mlkem768x25519 stanza")
            d = must([SEAL, "decrypt", "-i", apq if key_name == "apq" else spq], r.stdout, env=env)
            ok(d.stdout == large, f"hybrid age->bloom large file ({key_name} recipient/key)")
            for label, data in (("empty", empty), ("small", small), ("medium", medium)):
                r = must([AGE, "-r", pub[key_name]], data, env=env)
                ok(must([SEAL, "decrypt", "-i", apq if key_name == "apq" else spq], r.stdout, env=env).stdout == data,
                   f"hybrid age->bloom {label} ({key_name})")
        for key_name, keyfile in (("apq", apq), ("spq", spq_age)):
            r = must([SEAL, "encrypt", "-r", pub[key_name]], large, env=env)
            ok(ciphertext_recipients(r.stdout) == ["mlkem768x25519"], f"bloom encrypt to {key_name} emits mlkem768x25519 stanza")
            d = must([AGE, "-d", "-i", keyfile], r.stdout, env=env)
            ok(d.stdout == large, f"hybrid bloom->age large file ({key_name} recipient/key)")
            for label, data in (("empty", empty), ("small", small), ("medium", medium)):
                r = must([SEAL, "encrypt", "-r", pub[key_name]], data, env=env)
                ok(must([AGE, "-d", "-i", keyfile], r.stdout, env=env).stdout == data,
                   f"hybrid bloom->age {label} ({key_name})")

        # 2. Legacy X25519 (explicit opt-in in bloom-seal; age warns on legacy use).
        legacy_warning = None
        for key_name, keyfile in (("ax", ax), ("sx", sx_age)):
            r = run([AGE, "-r", pub[key_name]], large, env=env)
            if r.returncode != 0:
                msg = r.stderr.decode(errors="replace").strip()
                if "quantum" in msg.lower() or "legacy" in msg.lower() or "warning" in msg.lower():
                    skip(f"age encrypt to legacy recipient {key_name}", f"age refused legacy encryption: {msg[:160]}")
                    continue
                raise AssertionError(f"age legacy encrypt failed: {msg}")
            legacy_warning = r.stderr.decode(errors="replace").strip()
            ok(ciphertext_recipients(r.stdout) == ["X25519"], f"age encrypt to legacy {key_name} emits X25519 stanza")
            ok(must([SEAL, "decrypt", "-i", keyfile], r.stdout, env=env).stdout == large, f"legacy age->bloom large file ({key_name})")
            r = must([SEAL, "encrypt", "--allow-legacy", "-r", pub[key_name]], large, env=env)
            ok(ciphertext_recipients(r.stdout) == ["X25519"], f"bloom --allow-legacy encrypt to {key_name} emits X25519 stanza")
            d = must([AGE, "-d", "-i", keyfile], r.stdout, env=env)
            ok(d.stdout == large, f"legacy bloom->age large file ({key_name})")
            for label, data in (("empty", empty), ("small", small)):
                c = must([AGE, "-r", pub[key_name]], data, env=env).stdout
                ok(must([SEAL, "decrypt", "-i", keyfile], c, env=env).stdout == data, f"legacy age->bloom {label} ({key_name})")
                c = must([SEAL, "encrypt", "--allow-legacy", "-r", pub[key_name]], data, env=env).stdout
                ok(must([AGE, "-d", "-i", keyfile], c, env=env).stdout == data, f"legacy bloom->age {label} ({key_name})")
        if legacy_warning:
            print("NOTE age legacy encryption succeeded with diagnostic:", legacy_warning.splitlines()[0][:200])

        # 3. Scrypt passphrase encryption both directions, plus armor.
        password = b"bloom-seal interop test-only correct horse battery staple"
        wrong = b"wrong passphrase for interop test"
        pwfile = tmp / "passphrase.txt"
        pwfile.write_bytes(password + b"\n")
        data = medium
        # bloom -> age (age auto-detects scrypt and prompts when no -i is given)
        c = must([SEAL, "encrypt", "--passphrase-file", pwfile], data, env=env).stdout
        ok(ciphertext_recipients(c) == ["scrypt"], "bloom passphrase encryption emits scrypt stanza")
        (tmp / "bloom-scrypt.age").write_bytes(c)
        out = tmp / "age-decrypted.bin"
        rc, _, err = run_age_passphrase(["-d", "-o", out, tmp / "bloom-scrypt.age"], password, 1)
        ok(rc == 0 and out.read_bytes() == data, "scrypt bloom->age")
        rc, _, err = run_age_passphrase(["-d", "-o", tmp / "wrong.bin", tmp / "bloom-scrypt.age"], wrong, 1)
        ok(rc != 0 and not (tmp / "wrong.bin").exists(), "scrypt wrong passphrase rejected by age")
        # age -> bloom
        infile = tmp / "plain-in.bin"
        infile.write_bytes(data)
        ctfile = tmp / "age-scrypt.age"
        rc, _, err = run_age_passphrase(["-p", "-o", ctfile, infile], password, 2)
        if rc != 0:
            raise AssertionError("age passphrase encryption failed: " + err.decode(errors="replace")[:400])
        ok(ciphertext_recipients(ctfile.read_bytes()) == ["scrypt"], "age passphrase encryption emits scrypt stanza")
        d = must([SEAL, "decrypt", "--passphrase-file", pwfile, ctfile], env=env)
        ok(d.stdout == data, "scrypt age->bloom")
        # armored passphrase files both directions
        c = must([SEAL, "encrypt", "--passphrase-file", pwfile, "-a"], data, env=env).stdout
        ok(c.startswith(b"-----BEGIN AGE ENCRYPTED FILE-----\n"), "bloom passphrase armor header")
        (tmp / "bloom-scrypt-armor.age").write_bytes(c)
        rc, _, err = run_age_passphrase(["-d", "-o", out, tmp / "bloom-scrypt-armor.age"], password, 1)
        ok(rc == 0 and out.read_bytes() == data, "scrypt armored bloom->age")
        ctarmor = tmp / "age-scrypt-armor.age"
        rc, _, err = run_age_passphrase(["-p", "-a", "-o", ctarmor, infile], password, 2)
        if rc != 0:
            raise AssertionError("age passphrase armor encryption failed")
        d = must([SEAL, "decrypt", "--passphrase-file", pwfile, ctarmor], env=env)
        ok(d.stdout == data, "scrypt armored age->bloom")

        # 3b. Random-access reader (range) cross-checked against Go age output.
        age_large = must([AGE, "-r", pub["apq"]], large, env=env).stdout
        (tmp / "age-large.age").write_bytes(age_large)
        r = must([SEAL, "range", "-i", apq, "--offset", 65530, "--length", 12, tmp / "age-large.age"], env=env)
        ok(r.stdout == large[65530:65542] and b"partial authenticated read" in r.stderr,
           "range reads a chunk-boundary slice of an age-produced hybrid ciphertext (partial, final chunk authenticated)")
        r = must([SEAL, "range", "-i", apq, "--verify-all", "--json", tmp / "age-large.age"], env=env)
        j = json.loads(r.stdout)
        ok(j["plaintext_size"] == len(large) and j["chunk_count"] == (len(large) + 65535) // 65536 and
           j["whole_file_verified"] is True and j["partial"] is False and
           j["authenticated_chunks"] == j["chunk_count"],
           "range --verify-all authenticates every chunk of an age-produced hybrid ciphertext")
        r = must([SEAL, "range", "-i", apq, tmp / "age-large.age"], env=env)
        ok(r.stdout == large and b"partial" not in r.stderr,
           "range full read of an age-produced hybrid ciphertext matches the plaintext")
        r = must([SEAL, "range", "-i", apq, "--offset", len(large) - 100, "--length", 100,
                  tmp / "age-large.age"], env=env)
        ok(r.stdout == large[-100:] and b"partial authenticated read" in r.stderr,
           "range reads the authenticated final-chunk tail of an age-produced ciphertext")

        age_large_armor = must([AGE, "-a", "-r", pub["apq"]], large, env=env).stdout
        (tmp / "age-large-armor.age").write_bytes(age_large_armor)
        r = must([SEAL, "range", "-i", apq, "--offset", 131072, "--length", 17,
                  tmp / "age-large-armor.age"], env=env)
        ok(r.stdout == large[131072:131089] and b"partial" in r.stderr,
           "range reads an offset slice of an age-produced ASCII-armored ciphertext")
        r = must([SEAL, "range", "-i", apq, "--verify-all", "--json", tmp / "age-large-armor.age"], env=env)
        ok(json.loads(r.stdout)["whole_file_verified"] is True,
           "range --verify-all authenticates every chunk of an age-produced armored ciphertext")

        r = must([SEAL, "range", "--passphrase-file", pwfile, "--offset", 65530, "--length", 12, ctfile], env=env)
        ok(r.stdout == medium[65530:65542] and b"partial authenticated read" in r.stderr,
           "range reads a slice of an age-produced scrypt passphrase ciphertext")
        r = must([SEAL, "range", "--passphrase-file", pwfile, "--verify-all", "--json", ctfile], env=env)
        ok(json.loads(r.stdout)["whole_file_verified"] is True and
           json.loads(r.stdout)["plaintext_size"] == len(medium),
           "range --verify-all authenticates every chunk of an age-produced scrypt ciphertext")
        r = must([SEAL, "range", "--passphrase-file", pwfile, ctfile], env=env)
        ok(r.stdout == medium, "range full read of an age-produced scrypt ciphertext matches")

        # 3c. Migration/rekey interop with Go age (fresh ciphertexts both ways).
        (tmp / "age-large.age").write_bytes(age_large)
        rekey_pass = tmp / "age-rekey-pass.age"
        r = must([SEAL, "rekey", "-i", apq, "--to-passphrase-file", pwfile, "-o", rekey_pass,
                  tmp / "age-large.age"], env=env)
        ok(b"round-trip verified" in r.stderr and age_large != rekey_pass.read_bytes(),
           "rekey of an age hybrid ciphertext to a passphrase target is fresh and round-trip verified")
        out = tmp / "age-decrypted-rekey.bin"
        rc, _, err = run_age_passphrase(["-d", "-o", out, rekey_pass], password, 1)
        ok(rc == 0 and out.read_bytes() == large,
           "age decrypts a bloom-seal rekeyed passphrase output")
        rekey_hybrid = tmp / "rekey-to-age.age"
        r = must([SEAL, "rekey", "--passphrase-file", pwfile, "-r", pub["apq"], "-o", rekey_hybrid, ctfile], env=env)
        d = must([AGE, "-d", "-i", apq, rekey_hybrid], env=env)
        ok(d.stdout == medium and ctfile.read_bytes() != rekey_hybrid.read_bytes() and
           b"not modified or revoked" in r.stderr,
           "rekey of an age scrypt ciphertext to a hybrid recipient is fresh and decrypts with age")
        rekey_other = tmp / "rekey-to-spq.age"
        must([SEAL, "rekey", "-i", apq, "-r", pub["spq"], "-o", rekey_other, tmp / "age-large.age"], env=env)
        d = must([AGE, "-d", "-i", spq_age, rekey_other], env=env)
        ok(d.stdout == large and rekey_other.read_bytes() != age_large,
           "rekey of an age hybrid ciphertext to another age hybrid recipient decrypts with age")

        # 4. ASCII armor: hybrid and legacy, both directions, large payload, whitespace/CRLF/no-EOL tolerance.
        for key_name, keyfile, rid in (("apq", apq, "apq"), ("ax", ax, "ax"), ("spq", spq, "spq"), ("sx", sx, "sx")):
            hybrid = key_name.endswith("pq")
            large_armor = (key_name in ("apq", "spq"))
            payload = large if large_armor else medium
            r = must([AGE, "-a", "-r", pub[key_name]], payload, env=env)
            ok(r.stdout.startswith(b"-----BEGIN AGE ENCRYPTED FILE-----\n") and r.stdout.endswith(b"-----END AGE ENCRYPTED FILE-----\n"),
               f"age armor framing ({key_name})")
            ok(must([SEAL, "decrypt", "-i", seal_keyfile[key_name]], r.stdout, env=env).stdout == payload,
               f"armor age->bloom {'large ' if large_armor else ''}({key_name})")
            # Whitespace before/after armor and a missing final newline are accepted by bloom-seal.
            padded = b"\n\r \t\n" + r.stdout + b"\n\n \t\r\n"
            ok(must([SEAL, "decrypt", "-i", seal_keyfile[key_name]], padded, env=env).stdout == payload,
               f"armor age->bloom with surrounding whitespace ({key_name})")
            no_eol = r.stdout.rstrip(b"\n")
            ok(must([SEAL, "decrypt", "-i", seal_keyfile[key_name]], no_eol, env=env).stdout == payload,
               f"armor age->bloom without final newline ({key_name})")
            cmd = [SEAL, "encrypt", "-a", "-r", pub[key_name]]
            if not hybrid:
                cmd.insert(2, "--allow-legacy")
            b = must(cmd, payload, env=env).stdout
            ok(b.startswith(b"-----BEGIN AGE ENCRYPTED FILE-----\n") and b.endswith(b"-----END AGE ENCRYPTED FILE-----\n"),
               f"bloom armor framing ({key_name})")
            ok(must([AGE, "-d", "-i", age_keyfile[key_name]], b, env=env).stdout == payload,
               f"armor bloom->age {'large ' if large_armor else ''}({key_name})")
        # CRLF-armored age output decrypts with bloom-seal.
        r = must([AGE, "-a", "-r", pub["apq"]], small, env=env)
        crlf = r.stdout.replace(b"\n", b"\r\n")
        ok(must([SEAL, "decrypt", "-i", apq], crlf, env=env).stdout == small, "armor age->bloom with CRLF line endings")

        # 5. Multiple recipients: mixed age-issued and bloom-issued PQ recipients; armor and binary.
        for armor in (False, True):
            args = [SEAL, "encrypt", "-r", pub["apq"], "-r", pub["spq"]] + (["-a"] if armor else [])
            c = must(args, large if not armor else medium, env=env).stdout
            payload = medium if armor else large
            label = "armored " if armor else ""
            ok(sorted(ciphertext_recipients(c)) == ["mlkem768x25519", "mlkem768x25519"], f"bloom multi-recipient has two PQ stanzas {label}".strip())
            ok(must([AGE, "-d", "-i", apq], c, env=env).stdout == payload, f"multi-recipient {label}bloom->age (age key)")
            ok(must([AGE, "-d", "-i", spq_age], c, env=env).stdout == payload, f"multi-recipient {label}bloom->age (bloom key)")
            ok(must([SEAL, "decrypt", "-i", apq], c, env=env).stdout == payload, f"multi-recipient {label}bloom->bloom (age key)")
            ok(must([SEAL, "decrypt", "-i", spq], c, env=env).stdout == payload, f"multi-recipient {label}bloom->bloom (bloom key)")
            args = [AGE, "-r", pub["apq"], "-r", pub["spq"]] + (["-a"] if armor else [])
            c = must(args, medium, env=env).stdout
            ok(sorted(ciphertext_recipients(c)) == ["mlkem768x25519", "mlkem768x25519"], f"age multi-recipient has two PQ stanzas {label}".strip())
            ok(must([SEAL, "decrypt", "-i", apq], c, env=env).stdout == medium, f"multi-recipient {label}age->bloom (age key)")
            ok(must([SEAL, "decrypt", "-i", spq], c, env=env).stdout == medium, f"multi-recipient {label}age->bloom (bloom key)")

        # 6. stdin/stdout and named files, including explicit '-'.
        data = small
        c = must([SEAL, "encrypt", "-r", pub["apq"], "-o", "-", "-"], data, env=env).stdout
        ok(must([AGE, "-d", "-i", apq], c, env=env).stdout == data, "bloom stdin/stdout explicit '-' -> age")
        c = must([AGE, "-r", pub["apq"], "-o", "-", "-"], data, env=env).stdout
        ok(must([SEAL, "decrypt", "-i", apq, "-o", "-", "-"], c, env=env).stdout == data, "age stdin/stdout explicit '-' -> bloom")
        p_in = tmp / "named-input.bin"; p_in.write_bytes(medium)
        p_ct = tmp / "named-bloom.age"; p_pt = tmp / "named-age-out.bin"
        must([SEAL, "encrypt", "-r", pub["apq"], "-o", p_ct, p_in], env=env)
        must([AGE, "-d", "-i", apq, "-o", p_pt, p_ct], env=env)
        ok(p_pt.read_bytes() == medium, "named files bloom encrypt -> age decrypt")
        p_ct2 = tmp / "named-age.age"; p_pt2 = tmp / "named-bloom-out.bin"
        must([AGE, "-r", pub["apq"], "-o", p_ct2, p_in], env=env)
        must([SEAL, "decrypt", "-i", apq, "-o", p_pt2, p_ct2], env=env)
        ok(p_pt2.read_bytes() == medium, "named files age encrypt -> bloom decrypt")

        # 7. Identity and recipient file formats: comments, blank lines, CRLF, multiple keys.
        recfile = tmp / "recipients.txt"
        recfile.write_bytes(b"# recipients for interop (test-only)\r\n\r\n" + pub["spq"].encode() + b"\r\n# another comment\r\n" + pub["apq"].encode() + b"\r\n")
        c = must([SEAL, "encrypt", "-R", recfile], small, env=env).stdout
        ok(must([AGE, "-d", "-i", apq], c, env=env).stdout == small and must([AGE, "-d", "-i", spq_age], c, env=env).stdout == small,
           "bloom -R recipient file with comments/CRLF/multiple keys -> age")
        c = must([AGE, "-R", recfile], small, env=env).stdout
        ok(must([SEAL, "decrypt", "-i", apq], c, env=env).stdout == small and must([SEAL, "decrypt", "-i", spq], c, env=env).stdout == small,
           "age -R recipient file with comments/CRLF/multiple keys -> bloom")
        # Age identity file with comments and CRLF accepted by bloom-seal; bloom identity file accepted by age.
        age_id = apq.read_bytes().replace(b"\n", b"\r\n")
        (tmp / "age-pq-crlf.key").write_bytes(age_id)
        c = must([AGE, "-r", pub["apq"]], small, env=env).stdout
        ok(must([SEAL, "decrypt", "-i", tmp / "age-pq-crlf.key"], c, env=env).stdout == small, "bloom reads age identity file with CRLF/comments")
        # Multiple identities in one identity file.
        both = tmp / "both-identities.txt"
        both.write_bytes(b"# test-only identities\n" + spq.read_bytes() + ax.read_bytes())
        c = must([AGE, "-r", pub["ax"]], small, env=env).stdout
        ok(must([SEAL, "decrypt", "-i", both], c, env=env).stdout == small, "bloom identity file with multiple keys ignores unused key")
        c = must([SEAL, "encrypt", "--allow-legacy", "-r", pub["sx"]], small, env=env).stdout
        both2 = tmp / "both-identities-for-age.txt"
        # The reference CLI reads the legacy text encoding; bloom-seal key files
        # carry canonical bloomseal-* identities, so convert them for age.
        both2.write_bytes(b"# test-only identities\n" + legacy_identity_bundle(spq.read_text()) + legacy_identity_bundle(sx.read_text()))
        ok(must([AGE, "-d", "-i", both2], c, env=env).stdout == small, "age identity file with multiple keys decrypts bloom legacy output")
        # Canonical bloomseal-* recipients are accepted by bloom-seal for the same ciphertext.
        c2 = must([SEAL, "encrypt", "-r", canonical_pub["apq"]], small, env=env).stdout
        ok(must([AGE, "-d", "-i", apq], c2, env=env).stdout == small and
           must([SEAL, "decrypt", "-i", spq], must([AGE, "-r", pub["spq"]], small, env=env).stdout, env=env).stdout == small,
           "bloom encrypts to canonical bloomseal-pq for age to decrypt; bloom decrypts age output with canonical identity")

        # 8. inspect/verify on official age output (syntactic/authenticated checks).
        hy = must([AGE, "-r", pub["apq"]], small, env=env).stdout
        info = json.loads(must([SEAL, "inspect", "--json"], hy, env=env).stdout)
        ok(info["format"] == "bloom-seal-v1" and info["recipient_types"] == ["mlkem768x25519"] and info["all_hybrid_pq"] is True and info["authenticated"] is False,
           "bloom inspect parses age hybrid header as unverified hybrid metadata")
        lx = must([AGE, "-r", pub["ax"]], small, env=env).stdout
        info = json.loads(must([SEAL, "inspect", "--json"], lx, env=env).stdout)
        ok(info["recipient_types"] == ["X25519"] and info["all_hybrid_pq"] is False, "bloom inspect parses age legacy header")
        sx_ct = must([SEAL, "encrypt", "-r", pub["apq"]], small, env=env).stdout
        must([SEAL, "verify", "-i", apq], sx_ct, env=env)
        ok(True, "bloom verify authenticates age-key hybrid ciphertext")
        # require-pq on age hybrid output.
        must([SEAL, "decrypt", "--require-pq", "-i", apq], hy, env=env)
        ok(True, "bloom --require-pq accepts age hybrid ciphertext")


        # 9. SSH recipients/identities (requires ssh-keygen; keys generated locally).
        ssh_keygen = shutil.which("ssh-keygen")
        if ssh_keygen is None:
            skip("SSH live interop", "ssh-keygen not found on PATH")
        else:
            for kind, keyargs in (("ed25519", ["-t", "ed25519"]), ("rsa", ["-t", "rsa", "-b", "2048"])):
                key = tmp / f"ssh_{kind}_key"
                subprocess.run([ssh_keygen, "-q", *keyargs, "-N", "", "-C", "interop@test", "-f", str(key)],
                               check=True, capture_output=True)
                ssh_pub = " ".join((tmp / f"ssh_{kind}_key.pub").read_text().split()[:2])
                stanza_type = "ssh-rsa" if kind == "rsa" else "ssh-ed25519"
                ok(must([SEAL, "recipient", "-i", key], env=env).stdout.decode().strip() == ssh_pub,
                   f"SSH {kind} recipient derivation matches OpenSSH public key")
                r = run([AGE, "-r", ssh_pub], medium, env=env)
                ok(r.returncode == 0, f"age encrypts to SSH {kind} recipient")
                ok(ciphertext_recipients(r.stdout) == [stanza_type], f"age emits {stanza_type} stanza")
                ok(must([SEAL, "decrypt", "-i", key], r.stdout, env=env).stdout == medium,
                   f"SSH {kind} age->bloom decrypt")
                for label, data in (("empty", empty), ("small", small)):
                    c = must([AGE, "-r", ssh_pub], data, env=env).stdout
                    ok(must([SEAL, "decrypt", "-i", key], c, env=env).stdout == data,
                       f"SSH {kind} age->bloom {label}")
                c = must([SEAL, "encrypt", "--allow-legacy", "-r", ssh_pub], medium, env=env).stdout
                ok(ciphertext_recipients(c) == [stanza_type], f"bloom emits {stanza_type} stanza")
                ok(must([AGE, "-d", "-i", key], c, env=env).stdout == medium, f"SSH {kind} bloom->age decrypt")
                for label, data in (("empty", empty), ("small", small)):
                    c = must([SEAL, "encrypt", "--allow-legacy", "-r", ssh_pub], data, env=env).stdout
                    ok(must([AGE, "-d", "-i", key], c, env=env).stdout == data,
                       f"SSH {kind} bloom->age {label}")
                # Identity used as recipient (age -e -i / bloom encrypt -i).
                c = must([SEAL, "encrypt", "--allow-legacy", "-i", key], medium, env=env).stdout
                ok(must([AGE, "-d", "-i", key], c, env=env).stdout == medium,
                   f"SSH {kind} bloom encrypt -i -> age")
                r = run([AGE, "-e", "-i", key], medium, env=env)
                ok(r.returncode == 0 and must([SEAL, "decrypt", "-i", key], r.stdout, env=env).stdout == medium,
                   f"SSH {kind} age encrypt -i -> bloom")
                # CRLF private key file accepted by bloom-seal.
                crlf = tmp / f"ssh_{kind}_crlf"
                crlf.write_bytes(key.read_bytes().replace(b"\n", b"\r\n"))
                ok(must([SEAL, "decrypt", "-i", crlf], r.stdout, env=env).stdout == medium,
                   f"SSH {kind} CRLF private key accepted")
                # Policy: classical SSH requires opt-in and cannot be mixed with hybrid.
                ok(run([SEAL, "encrypt", "-r", ssh_pub], small, env=env).returncode != 0,
                   f"SSH {kind} refused without --allow-legacy")
                ok(run([SEAL, "encrypt", "--allow-legacy", "-r", ssh_pub, "-r", pub["apq"]], small, env=env).returncode != 0,
                   f"SSH {kind} cannot be mixed with hybrid recipients")

            # PKCS#8 Ed25519 private key (OpenSSL with Ed25519 support, if available).
            openssl = os.environ.get("BLOOM_SEAL_OPENSSL_BIN") or shutil.which("openssl")
            pkcs8 = tmp / "pkcs8_ed25519.pem"
            made = False
            if openssl:
                pr = subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(pkcs8)],
                                    capture_output=True, env={**os.environ, "TMPDIR": TMP})
                made = pr.returncode == 0 and pkcs8.exists()
            if not made:
                skip("SSH PKCS#8 Ed25519 interop", "OpenSSL with Ed25519 genpkey not available")
            else:
                ssh_pub = must([SEAL, "recipient", "-i", pkcs8], env=env).stdout.decode().strip()
                ok(ssh_pub.startswith("ssh-ed25519 "), "PKCS#8 Ed25519 key derives an ssh-ed25519 recipient")
                r = run([AGE, "-r", ssh_pub], medium, env=env)
                ok(r.returncode == 0 and must([SEAL, "decrypt", "-i", pkcs8], r.stdout, env=env).stdout == medium,
                   "PKCS#8 Ed25519 age->bloom")
                r = run([AGE, "-e", "-i", pkcs8], medium, env=env)
                ok(r.returncode == 0 and must([SEAL, "decrypt", "-i", pkcs8], r.stdout, env=env).stdout == medium,
                   "PKCS#8 Ed25519 age encrypt -i -> bloom")
                c = must([SEAL, "encrypt", "--allow-legacy", "-r", ssh_pub], medium, env=env).stdout
                ok(must([AGE, "-d", "-i", pkcs8], c, env=env).stdout == medium, "PKCS#8 Ed25519 bloom->age")
                enc_pkcs8 = tmp / "pkcs8_encrypted.pem"
                pr = subprocess.run([openssl, "pkcs8", "-topk8", "-in", str(pkcs8), "-out", str(enc_pkcs8),
                                     "-passout", "pass:interop-test-pass"], capture_output=True,
                                    env={**os.environ, "TMPDIR": TMP})
                if pr.returncode == 0:
                    r = run([SEAL, "recipient", "-i", enc_pkcs8], env=env)
                    ok(r.returncode != 0 and b"encrypted" in r.stderr,
                       "encrypted PKCS#8 SSH key rejected clearly (passphrase decryption unsupported)")

        # 10. Passphrase-encrypted identity files both directions.
        ident_pq = tmp / "ident_pq.age"
        rc, _, err = run_age_passphrase(["-p", "-o", ident_pq, spq], password, 2)
        if rc != 0:
            raise AssertionError("age encrypted identity file failed: " + err.decode(errors="replace")[:300])
        target_pq = tmp / "target_pq.age"
        target_pq.write_bytes(must([AGE, "-r", pub["spq"]], medium, env=env).stdout)
        rc, out, err, tty = run_seal_pty(["decrypt", "-i", ident_pq, "-o", "-", target_pq], [password.decode()])
        ok(rc == 0 and out == medium and "Enter passphrase for identity file" in tty,
           "age-encrypted identity file decrypts with bloom-seal via prompt")
        rc, out, err, tty = run_seal_pty(["decrypt", "-i", ident_pq, "-o", "-", target_pq], ["wrong-password"])
        ok(rc != 0 and out == b"" and b"failed to decrypt identity file" in err,
           "bloom-seal rejects wrong passphrase for age-encrypted identity file")
        # The container payload is a legacy-text identity file so the reference
        # CLI can parse it after decrypting the passphrase container.
        bloom_ident = tmp / "bloom_ident.age"
        must([SEAL, "encrypt", "--passphrase-file", pwfile, "-o", bloom_ident, spq_age], env=env)
        age_dec = tmp / "age_from_bloom_ident.bin"
        if age_dec.exists():
            age_dec.unlink()
        rc, _, err = run_age_passphrase(["-d", "-i", bloom_ident, "-o", age_dec, target_pq], password, 1)
        ok(rc == 0 and age_dec.read_bytes() == medium, "bloom-encrypted identity file decrypts with age")
        bloom_ident_armor = tmp / "bloom_ident_armor.age"
        must([SEAL, "encrypt", "--passphrase-file", pwfile, "-a", "-o", bloom_ident_armor, spq_age], env=env)
        padded_ident = tmp / "bloom_ident_padded.age"
        padded_ident.write_bytes(b"\n \n" + bloom_ident_armor.read_bytes())
        if age_dec.exists():
            age_dec.unlink()
        rc, _, err = run_age_passphrase(["-d", "-i", padded_ident, "-o", age_dec, target_pq], password, 1)
        ok(rc == 0 and age_dec.read_bytes() == medium, "armored bloom-encrypted identity file with whitespace decrypts with age")

        # 10b. Keyring interop: keyring files, exports and backups are standard
        # age passphrase-encrypted files; exported identity bundles are standard
        # identity files that age can read directly.
        kr = tmp / "interop-kr.age"
        kr_pw = tmp / "interop-kr-pw.txt"
        kr_pw.write_text("keyring interop pass\n")
        must([SEAL, "keyring", "init", "--keyring", kr, "--passphrase-file", kr_pw], env=env)
        must([SEAL, "keyring", "import", "--keyring", kr, "--passphrase-file", kr_pw, "--name", "work", spq],
             env=env)
        kr_plain = tmp / "interop-kr-plain.id"
        must([SEAL, "keyring", "export", "--keyring", kr, "--passphrase-file", kr_pw, "--format", "plain",
              "-o", kr_plain], env=env)
        plain_text = kr_plain.read_text()
        ok("BLOOMSEAL-SECRET-KEY-PQ-1" in plain_text and "AGE-SECRET-KEY" not in plain_text,
           "plain keyring export contains canonical BLOOMSEAL-SECRET-KEY-PQ-1 identity text")
        kr_plain_for_age = tmp / "interop-kr-plain-for-age.id"
        kr_plain_for_age.write_bytes(legacy_identity_bundle(plain_text))
        r = run([AGE, "-d", "-i", kr_plain_for_age, target_pq], env=env)
        ok(r.returncode == 0 and r.stdout == medium,
           "age decrypts with a plain identity bundle exported by bloom keyring (canonical lines converted to legacy)")
        c = must([SEAL, "encrypt", "-r", pub["spq"]], medium, env=env).stdout
        r = run([AGE, "-d", "-i", kr_plain_for_age], c, env=env)
        ok(r.returncode == 0 and r.stdout == medium,
           "bloom ciphertext decrypts with age using the converted keyring plain export")
        kr_backup = tmp / "interop-backup.age"
        kr_backup_pw = tmp / "interop-backup-pw.txt"
        kr_backup_pw.write_text("backup interop pass\n")
        must([SEAL, "keyring", "backup", "--keyring", kr, "--passphrase-file", kr_pw,
              "--backup-passphrase-file", kr_backup_pw, "-o", kr_backup], env=env)
        decoded_bundle = tmp / "interop-backup-decoded.txt"
        if decoded_bundle.exists():
            decoded_bundle.unlink()
        rc, _, err = run_age_passphrase(["-d", "-o", decoded_bundle, kr_backup], b"backup interop pass", 1)
        decoded_text = decoded_bundle.read_text()
        ok(rc == 0 and "# name: work" in decoded_text and
           spq.read_text().splitlines()[-1] in decoded_text and "AGE-SECRET-KEY" not in decoded_text,
           "age decrypts a bloom-seal keyring backup to the documented canonical identity bundle")
        decoded_for_age = tmp / "interop-backup-for-age.id"
        decoded_for_age.write_bytes(legacy_identity_bundle(decoded_text))
        r = run([AGE, "-d", "-i", decoded_for_age, target_pq], env=env)
        ok(r.returncode == 0 and r.stdout == medium,
           "age uses the decrypted backup bundle (converted to legacy) as an identity file")
        age_bundle = tmp / "interop-age-identity-bundle.age"
        rc, _, err = run_age_passphrase(["-p", "-o", age_bundle, spq], password, 2)
        if rc == 0:
            kr2 = tmp / "interop-kr2.age"
            must([SEAL, "keyring", "init", "--keyring", kr2, "--passphrase-file", kr_pw], env=env)
            rc2, out2, err2, tty2 = run_seal_pty(["keyring", "import", "--keyring", kr2, "--passphrase-file",
                                                  kr_pw, "--name", "fromage", age_bundle],
                                                 [password.decode()])
            entries2 = json.loads(must([SEAL, "keyring", "list", "--keyring", kr2, "--passphrase-file", kr_pw,
                                        "--json"], env=env).stdout) if rc2 == 0 else []
            ok(rc2 == 0 and len(entries2) == 1 and entries2[0]["recipient"] == canonical_pub["spq"],
               "bloom keyring imports an age-encrypted identity file created by age -p and canonicalizes its recipient")
        else:
            skip("age -p identity bundle import into keyring", err.decode(errors="replace")[:120])

        # 11. Plugin protocol interop with Go age using the committed mock plugin.
        mock_src = Path(__file__).resolve().parent / "mock_plugin.py"
        plugbin = tmp / "plugbin"
        plugbin.mkdir()
        for pname in ("mock", "mockpq"):
            os.symlink(mock_src, plugbin / f"age-plugin-{pname}")
        plugin_env = {"TMPDIR": TMP, "PATH": f"{plugbin}:{os.environ.get('PATH', '')}"}
        payload = b"interop-key"
        mock_rec = bech32_encode("age1mock", payload)
        mock_pq_rec = bech32_encode("age1mockpq", payload)
        mock_id = tmp / "mock.id"
        mock_id.write_text(bech32_encode("age-plugin-mock-", payload).upper() + "\n")
        mock_pq_id = tmp / "mockpq.id"
        mock_pq_id.write_text(bech32_encode("age-plugin-mockpq-", payload).upper() + "\n")
        r = run([AGE, "-r", mock_rec], medium, env=plugin_env)
        ok(r.returncode == 0 and ciphertext_recipients(r.stdout) == ["mock"], "age encrypts to mock plugin recipient")
        ok(must([SEAL, "decrypt", "--allow-plugins", "-i", mock_id], r.stdout, env=plugin_env).stdout == medium,
           "plugin age->bloom decrypt (classical mock plugin)")
        c = must([SEAL, "encrypt", "--allow-plugins", "--allow-legacy", "-r", mock_rec], medium, env=plugin_env).stdout
        ok(ciphertext_recipients(c) == ["mock"], "bloom encrypts to legacy mock plugin recipient string")
        ok(must([AGE, "-d", "-i", mock_id], c, env=plugin_env).stdout == medium,
           "plugin bloom->age decrypt (classical mock plugin)")
        canon_mock_rec = to_bloom_recipient(mock_rec)
        ok(canon_mock_rec.startswith("bloomseal-plugin-mock1"), "canonical mock plugin recipient uses bloomseal-plugin-mock1")
        c = must([SEAL, "encrypt", "--allow-plugins", "--allow-legacy", "-r", canon_mock_rec], medium, env=plugin_env).stdout
        ok(ciphertext_recipients(c) == ["mock"] and must([AGE, "-d", "-i", mock_id], c, env=plugin_env).stdout == medium,
           "canonical bloomseal-plugin- recipient interoperates with reference age through the plugin protocol")
        c = must([SEAL, "encrypt", "--allow-plugins", "--allow-legacy", "-i", mock_id], medium, env=plugin_env).stdout
        ok(must([AGE, "-d", "-i", mock_id], c, env=plugin_env).stdout == medium,
           "plugin identity-as-recipient bloom->age")
        r = run([AGE, "-e", "-i", mock_id], medium, env=plugin_env)
        ok(r.returncode == 0 and must([SEAL, "decrypt", "--allow-plugins", "-i", mock_id], r.stdout, env=plugin_env).stdout == medium,
           "plugin identity-as-recipient age->bloom")
        # PQ-labelled plugin mixed with native hybrid recipients in both directions.
        r = run([AGE, "-r", mock_pq_rec, "-r", pub["apq"]], medium, env=plugin_env)
        ok(r.returncode == 0 and sorted(ciphertext_recipients(r.stdout)) == ["mlkem768x25519", "mock"],
           "age combines PQ plugin recipient with native hybrid recipient")
        ok(must([SEAL, "decrypt", "--allow-plugins", "-i", mock_pq_id], r.stdout, env=plugin_env).stdout == medium and
           must([SEAL, "decrypt", "-i", apq], r.stdout, env=env).stdout == medium,
           "PQ plugin + native hybrid age->bloom decrypt")
        r = run([SEAL, "encrypt", "--allow-plugins", "--allow-legacy", "-r", mock_pq_rec, "-r", pub["spq"]], medium, env=plugin_env)
        ok(r.returncode != 0 and b"can't mix post-quantum and classic recipients" in r.stderr,
           "bloom refuses mixing a PQ-labelled plugin recipient with a native hybrid recipient")
        ok(run([AGE, "-r", mock_rec, "-r", pub["apq"]], small, env=plugin_env).returncode != 0,
           "age refuses mixing classical plugin recipient with hybrid recipient")

        # 12. Optional real plugin interop: age-plugin-batchpass (built from Go age v1.4.0).
        batchpass = os.environ.get("BLOOM_SEAL_AGE_PLUGIN_BATCHPASS_BIN") or shutil.which("age-plugin-batchpass")
        if not batchpass:
            skip("real age-plugin-batchpass interop", "age-plugin-batchpass not found on PATH or in BLOOM_SEAL_AGE_PLUGIN_BATCHPASS_BIN")
        else:
            batch_id = tmp / "batchpass.id"
            batch_id.write_text("AGE-PLUGIN-BATCHPASS-1JCS0Q9\n")
            penv = {**env, "AGE_PASSPHRASE": "batchpass-interop-pass"}
            c = must([SEAL, "encrypt", "--allow-plugins", "-i", batch_id], medium, env=penv).stdout
            ok(ciphertext_recipients(c) == ["scrypt"], "bloom -> batchpass emits scrypt stanza via plugin")
            ok(must([AGE, "-d", "-i", batch_id], c, env=penv).stdout == medium,
               "bloom -> age(plugin batchpass) decrypt")
            r = must([AGE, "-e", "-i", batch_id], medium, env=penv).stdout
            ok(ciphertext_recipients(r) == ["scrypt"], "age -> batchpass emits scrypt stanza via plugin")
            ok(must([SEAL, "decrypt", "--allow-plugins", "-i", batch_id], r, env=penv).stdout == medium,
               "age(plugin batchpass) -> bloom decrypt")
            bad = run([SEAL, "decrypt", "--allow-plugins", "-i", batch_id], r,
                      env={**env, "AGE_PASSPHRASE": "wrong-batchpass-pass"})
            ok(bad.returncode != 0 and b"incorrect passphrase" in bad.stderr,
               "batchpass plugin wrong passphrase rejected")

        # 13. Tagged recipient header interop: current Go age produces p256tagv2 /
        # mlkem768p256tagv2; bloom-seal inspects them and refuses mixed routes.
        tag_classic = "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"
        tag_hybrid = ("age1tagpq1m3e4wvp6hzcrn9exhy0ae3xfx2sjymp594k3tg7j4dpmj922we65vtnmrt2pyallax8669zqkr2pmfchptr4n38kug2xm"
                      "cmp3adk2lnjqu00x5kxz5pvhmrltvfh9wuq973pcx35cnq8syn9qd3tzpehgztl4xpzr3tpd67g8af9trnjpc05gh7wu536aq4qt2y8zhsm4t"
                      "vrfpsfl36qs5fpzysnk3sp9w77qzeg49357xex40v4s2lvt620swyys7u8yxdcnu4rkkwxdmt55gsuc3h5c5swahnegjgqwc60hn085ec3sjztwm4"
                      "5l44y3j2at9t6v9zra4ek3kek6waecqm98yaxl37w0d2zra626nz63jdm5sg59w7lyptw83zm6fntd8d0x03a9z6h9prfgpygzar6zrxjcrt4cdctk"
                      "2mhf95s4a6v4zklfd49xhpsaeujm57thx2x3e3hwzc86ftfhmq5mkxxz3d6r8ws24xj4qfn73eyezg2wy094e3why592pghz27ruq3vkyegrv80ef"
                      "tnw9wqzwgvnwyseaus0yt84fylzrpzp6x2fguxuqjmgudr8xd33qm30evdpxd3jvjg8qh4q60kyq80jgff369k7nrepdc38grd2dava520excqp0ey"
                      "0x39khx8ry03yffcatgv84fsx5j49djpapedsy693zute5xv5g2ewzrlj5se7akvkc4g4vmzhputpq8eyj9wz5dz6qtn7g3cfpd95nahw4ytspan0f"
                      "eyye04dcylv24ege7zkaj004gjwcxqxfqu2quawa83sx452jqjn8t48czp0xspwgnmvjyhttzzy6nhq8xzkdwnvsfefkwva6asrqc93zjn4rly5gnl"
                      "v93xy3uzmr39szvjnf63426qzyeyvguc4vdcquwgsxgq236afcpqz866ny4tn7ckc0umefj242rt5vtvwqzzrvfev2mpvqcufp9pqvefyv4ftyuhg"
                      "ausfzuaadsczeykmft5wv3frzgrcp9ztr93h478ke4t86spp2uhyjkj73mp9g92ddk2fpv7v3njzsqgwhq3789sqrgkskehn0zjscckhwftyq4vet7v"
                      "rlx2hs5kd9cwnq6t0djffhh3zquh4j3p0yaj9z2rc9wykg0usqw7983rrgur9jg8rnnqypwcz2lyclnnc705fc5g3an93ps60q6mxqp85u0ewtxdj"
                      "lqcks84yduft0a0g6e7naew3v9u2d08knarvajn8q3gq9pgxde3s7nx94lus48wwvw2xjm7k82tvylec2393jdsuvch2xpe77w8hpv9nvsxfsrs27"
                      "0njpmfvpmgyk2cffl9tjp3qqcc4dfkf5rme2dg0x7ew8g39www5smm705q5da4eqvnqwrkavtq6xje9ss38hnkglz4eddz8f5qruvqmq2ff9l22g"
                      "wkv8h432rdkysy0grkul8e2fedvkyyapfxt760udcgu92m54wl9yavmj4ga3ph9r5n99cjrq6wj5v33x33fe5vkjvfwnnt40wuv2hyexc9f4ylyq"
                      "v9ldqq9epd4yuv8vrsfx2qy2kqz08kqhnzspy6s0x8fa5c2xkg5y2q0rvz4vnk7rp0acg6eksc3t7cxnn8y7glkjsqja3p56uz6vvhcw55d3ysad0h"
                      "vsqxpjnc7svenf2gc5xn5kyr0et2vvyruxlnpqcdpqh9pzplumy5yzjxftyzh9ujfw0jq7ee60zx2x23p0jzyh9dvmly8p9h9ysptlqu7kwnejd65"
                      "dnr75a0np2fvke8xen38r57w6z3wz3mycjmmn267wwxndfh9jdps7uxtct2wwfgamkpa5ap8s96lhfjztpwcm6fguhphu38yunu2v4vz3syzrvgw"
                      "tqpemkewzp766nyu6texxvjlaemnhyyqutkcy6a42vqfsz49rw5wr4gt70r4vdaasehqjg46fnyts4sthrxadfllha3avu49wsj2c4jx")
        r = must([SEAL, "encrypt", "-r", to_bloom_recipient(tag_hybrid)], small, env=env)
        ok(ciphertext_recipients(r.stdout) == ["mlkem768p256tagv2"],
           "bloom encrypts to canonical bloomseal-tagpq recipient as mlkem768p256tagv2")
        r = run([AGE, "-r", tag_classic], small, env=env)
        if r.returncode == 0:
            ok(ciphertext_recipients(r.stdout) == ["p256tagv2"], "age emits p256tagv2 stanza for classic tag recipient")
            info = json.loads(must([SEAL, "inspect", "--json"], r.stdout, env=env).stdout)
            ok(info["recipient_types"] == ["p256tagv2"] and info["all_hybrid_pq"] is False,
               "bloom inspect parses age p256tagv2 header as classical")
            ok(run([SEAL, "decrypt", "-i", apq], r.stdout, env=env).returncode != 0,
               "bloom refuses age p256tagv2 file without a matching tag identity")
        else:
            skip("age classic tag recipient output", r.stderr.decode(errors="replace").strip()[:160])
        r = run([AGE, "-r", tag_hybrid], small, env=env)
        if r.returncode == 0:
            ok(ciphertext_recipients(r.stdout) == ["mlkem768p256tagv2"], "age emits mlkem768p256tagv2 stanza for hybrid tag recipient")
            info = json.loads(must([SEAL, "inspect", "--json"], r.stdout, env=env).stdout)
            ok(info["recipient_types"] == ["mlkem768p256tagv2"] and info["all_hybrid_pq"] is True,
               "bloom inspect parses age mlkem768p256tagv2 header as hybrid PQ")
        else:
            skip("age hybrid tag recipient output", r.stderr.decode(errors="replace").strip()[:160])

    print(f"{passed} interop checks passed, {skipped} skipped")
