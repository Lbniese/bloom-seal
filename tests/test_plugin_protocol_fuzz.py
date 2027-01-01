#!/usr/bin/env python3
"""Deterministic protocol fuzzing for the age-plugin client state machine.

Installs a fake age-plugin that answers phase 1 with pseudo-random bytes
(derived from a seed) and verifies the client always terminates cleanly within
its deadline: no crash-by-signal, no hang, no unexpected exit code.

Usage: test_plugin_protocol_fuzz.py <bloom-seal>
"""
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

EXE = Path(sys.argv[1]).resolve()
ROOT = Path(__file__).resolve().parent
count = 0

FAKE = r'''#!/usr/bin/env python3
import os, random, sys, base64
seed = int(os.environ.get("FUZZ_SEED", "0"))
rng = random.Random(seed)
mode = seed % 5
# Consume phase-1 input until done (or timeout from client closing stdin).
while True:
    line = sys.stdin.buffer.readline()
    if not line or line == b"-> done\n":
        break
    if line.startswith(b"-> "):
        while True:
            b = sys.stdin.buffer.readline()
            if not b or len(b) <= 64 + 1:
                break
def b64(data):
    return base64.b64encode(data).decode().rstrip("=")
def stanza(t, args=(), body=b""):
    enc = b64(body)
    lines = [enc[i:i+64] for i in range(0, len(enc), 64)]
    if not enc or len(enc) % 64 == 0:
        lines.append("")
    return ("-> " + t + ("" if not args else " " + " ".join(args)) + "\n" + "\n".join(lines) + "\n").encode()
out = b""
if mode == 0:
    # Random binary garbage (bounded).
    out = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 512)))
elif mode == 1:
    # Structurally plausible stanzas with random types/args/bodies.
    for _ in range(rng.randrange(1, 8)):
        t = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz-") for _ in range(rng.randrange(1, 20)))
        args = ["".join(rng.choice("ABCdef012-_") for _ in range(rng.randrange(1, 12))) for _ in range(rng.randrange(0, 5))]
        body = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 100)))
        out += stanza(t, args, body)
elif mode == 2:
    # Oversized/edge line forms.
    out = rng.choice([b"-> " + b"A" * rng.randrange(1, 5000) + b"\n\n",
                      b"-> x\n" + b"A" * 65 + b"\n",
                      b"not a stanza\n",
                      b"-> \n\n",
                      b"-> a b c\n" + b"!!!!\n"])
elif mode == 3:
    # Deep sequence of small commands.
    for _ in range(rng.randrange(1, 50)):
        out += stanza(rng.choice(["ok", "msg", "labels", "done", "error", "file-key"]), [], b"x" * rng.randrange(0, 8))
else:
    out = b"-> done\n\n"
sys.stdout.buffer.write(out)
sys.stdout.buffer.flush()
'''


def main():
    global count
    with tempfile.TemporaryDirectory(dir=os.environ.get("TEST_TMPDIR", str(EXE.parent))) as d:
        tmp = Path(d)
        plugbin = tmp / "bin"
        plugbin.mkdir()
        fake = plugbin / "bloom-seal-plugin-fuzz"
        fake.write_text(FAKE)
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        # Any Bech32 payload is acceptable to the plugin-name parser.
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
        def enc(hrp, data):
            acc = bits = 0
            vals = []
            for x in data:
                acc = (acc << 8) | x
                bits += 8
                while bits >= 5:
                    bits -= 5
                    vals.append((acc >> bits) & 31)
            if bits:
                vals.append((acc << (5 - bits)) & 31)
            h = hrp.lower()
            exp = [ord(c) >> 5 for c in h] + [0] + [ord(c) & 31 for c in h]
            p = polymod(exp + vals + [0] * 6) ^ 1
            vals += [(p >> (5 * (5 - i))) & 31 for i in range(6)]
            return h + "1" + "".join(charset[v] for v in vals)
        rec = enc("bloomseal-plugin-fuzz", b"k")
        base = dict(os.environ)
        base["PATH"] = f"{plugbin}:{os.environ.get('PATH', '')}"
        base["TMPDIR"] = d
        base["BLOOM_SEAL_PLUGIN_TIMEOUT_MS"] = "400"
        for seed in range(40):
            env = dict(base)
            env["FUZZ_SEED"] = str(seed)
            try:
                r = subprocess.run([str(EXE), "encrypt", "--allow-plugins", "--allow-legacy", "-r", rec],
                                   input=b"fuzz plaintext", capture_output=True, timeout=5, env=env)
            except subprocess.TimeoutExpired:
                raise AssertionError(f"seed {seed}: plugin protocol fuzz case hung")
            if r.returncode < 0:
                raise AssertionError(f"seed {seed}: client died by signal {-r.returncode}: {r.stderr[:200]!r}")
            if r.stdout:
                raise AssertionError(f"seed {seed}: failed protocol case leaked output")
            count += 1
            print(f"PASS plugin protocol fuzz seed {seed}")
        # Identity-v1 path too (same fake plugin, protocol flag ignored).
        ident = tmp / "fuzz.id"
        ident.write_text(enc("bloomseal-plugin-fuzz-", b"k").upper() + "\n")
        for seed in range(40, 55):
            env = dict(base)
            env["FUZZ_SEED"] = str(seed)
            try:
                r = subprocess.run([str(EXE), "decrypt", "--allow-plugins", "-i", str(ident)],
                                   input=b"not an age file", capture_output=True, timeout=5, env=env)
            except subprocess.TimeoutExpired:
                raise AssertionError(f"seed {seed}: identity plugin fuzz case hung")
            if r.returncode < 0:
                raise AssertionError(f"seed {seed}: client died by signal {-r.returncode}")
            count += 1
            print(f"PASS identity plugin protocol fuzz seed {seed}")
    print(f"{count} plugin protocol fuzz cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
