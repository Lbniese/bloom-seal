#!/usr/bin/env python3
"""CLI tests for the opt-in bounded parallel payload scheduler (--threads).

Usage: test_parallel_cli.py <bloom-seal>

Covers: --threads option validation per command, byte-identical round trips
for age (hybrid, armor, passphrase, multi-recipient, --stream) and native v1
(both suites) across 1/2/4/8 workers, tamper/truncation/transactional
behavior, stdin/stdout pipes, rekey and archive create/list/extract, and help
and completion text. Uses only ephemeral keys in a private temp directory.
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SEAL = Path(sys.argv[1]).resolve()
passed = 0
skipped = 0


def ok(cond, name):
    global passed
    if not cond:
        raise AssertionError(name)
    passed += 1
    print("PASS", name)


def run(args, data=None, env=None, timeout=120):
    e = dict(os.environ)
    e.setdefault("TMPDIR", tempfile.gettempdir())
    if env:
        e.update(env)
    return subprocess.run([str(a) for a in args], input=data, capture_output=True, timeout=timeout, env=e)


def must(args, data=None, env=None):
    r = run(args, data, env)
    if r.returncode != 0:
        raise AssertionError(f"{args[0]} failed rc={r.returncode}: {r.stderr.decode(errors='replace')[:500]}")
    return r


def main():
    global skipped
    with tempfile.TemporaryDirectory(prefix="bloom-seal-parallel-") as td:
        tmp = Path(td)
        env = {"TMPDIR": td}
        km, kp, kn, kn2 = tmp / "k", tmp / "k.pub", tmp / "nk", tmp / "nk2"
        r = must([SEAL, "keygen", "-o", km], env=env)
        pub = [ln.split(": ", 1)[1].strip() for ln in r.stderr.decode().splitlines() if ln.startswith("Public key: ")][0]
        ok(pub.startswith("bloomseal-pq1"), "hybrid recipient generated")
        must([SEAL, "keygen", "--legacy", "-o", kp], env=env)
        rp = run([SEAL, "recipient", "-i", kp], env=env).stdout.decode().strip()
        r = must([SEAL, "keygen", "--format", "native", "-o", kn], env=env)
        npub = [ln.split(": ", 1)[1].strip() for ln in r.stderr.decode().splitlines() if ln.startswith("Public key: ")][0]
        ok(npub.startswith("bloomseal-xw1"), "native xwing recipient generated")
        r = must([SEAL, "keygen", "--format", "native", "--native-suite", "mlkem768-p256", "-o", kn2], env=env)
        npub2 = [ln.split(": ", 1)[1].strip() for ln in r.stderr.decode().splitlines() if ln.startswith("Public key: ")][0]
        ok(npub2.startswith("bloomseal-p2561"), "native p256 recipient generated")

        plain = os.urandom(1600003)  # ~24.4 chunks: > one 8-chunk batch at 4 workers
        pf = tmp / "plain.bin"
        pf.write_bytes(plain)

        # ---- option validation ----
        for bad in ["0", "65", "1000", "abc", "-1", "", "2.5", "+4"]:
            r = run([SEAL, "encrypt", f"--threads={bad}", "-r", pub, str(pf)], env=env)
            ok(r.returncode == 2 and b"--threads must be an integer between 1 and 64" in r.stderr,
               f"--threads={bad!r} rejected as usage error")
        for cmd in (["keygen", "--threads", "2", "-o", str(tmp / "kx")],
                    ["inspect", "--threads", "2", str(pf)],
                    ["range", "--threads", "2", "-i", km, str(pf)]):
            r = run([SEAL, *cmd], env=env)
            ok(r.returncode == 2 and b"--threads is only valid with encrypt, decrypt, verify, rekey or migrate" in r.stderr,
               f"--threads rejected for {cmd[0]}")
        r = run([SEAL, "sign-keygen", "--threads", "2", "-o", str(tmp / "sx")], env=env)
        ok(r.returncode == 2 and b"unknown option" in r.stderr, "--threads rejected for sign-keygen")
        r = run([SEAL, "archive", "range", "--threads", "2", "--entry", "a", "-i", km, str(pf)], env=env)
        ok(r.returncode == 2 and b"--threads is not applicable to 'archive range'" in r.stderr,
           "--threads rejected for archive range")
        r = run([SEAL, "encrypt", "--threads", "2", "--threads", "4", "-r", pub, str(pf)], env=env)
        ok(r.returncode == 2 and b"duplicate --threads option" in r.stderr, "duplicate --threads rejected")
        r = run([SEAL, "completions", "bash", "--threads", "2"], env=env)
        ok(r.returncode == 2, "--threads rejected with completions")
        r = run([SEAL, "encrypt", "--threads", "-r", pub, str(pf)], env=env)
        ok(r.returncode == 2, "--threads without value rejected")

        # ---- age: same ciphertext decrypts identically across worker counts ----
        c_serial = tmp / "serial.age"
        must([SEAL, "encrypt", "-r", pub, "-o", c_serial, str(pf)], env=env)
        c_par = tmp / "par.age"
        must([SEAL, "encrypt", "--threads", "4", "-r", pub, "-o", c_par, str(pf)], env=env)
        for t in ["1", "2", "3", "4", "8", "64"]:
            out = tmp / f"dec{t}.bin"
            must([SEAL, "decrypt", "--threads", t, "-i", km, "-o", out, c_serial], env=env)
            ok(out.read_bytes() == plain, f"age file decrypt --threads {t} matches plaintext")
            out.unlink()
        # Verify
        for t in ["1", "4", "8"]:
            r = must([SEAL, "verify", "--threads", t, "-i", km, c_serial], env=env)
            ok(b"authentication succeeded" in r.stderr, f"age verify --threads {t} succeeds")
        # stdout decrypt (staged) and --stream stdout
        out = must([SEAL, "decrypt", "--threads", "4", "-i", km, c_serial], env=env).stdout
        ok(out == plain, "age decrypt --threads 4 to stdout matches")
        out = must([SEAL, "decrypt", "--stream", "--threads", "4", "-i", km, c_serial], env=env).stdout
        ok(out == plain, "age decrypt --stream --threads 4 matches")
        out = must([SEAL, "decrypt", "--threads", "4", "-i", km, "-o", "-", "-"], data=plain[:0] + c_serial.read_bytes(), env=env).stdout
        ok(out == plain, "age decrypt --threads 4 from stdin matches")
        # encrypt from stdin to stdout
        ct = must([SEAL, "encrypt", "--threads", "4", "-r", pub, "-o", "-", "-"], data=plain, env=env).stdout
        out = must([SEAL, "decrypt", "-i", km, "-o", "-", "-"], data=ct, env=env).stdout
        ok(out == plain, "age encrypt --threads 4 via stdin/stdout round trip")

        # ---- age legacy + armor + passphrase ----
        ct = must([SEAL, "encrypt", "--allow-legacy", "--threads", "4", "-r", rp, str(pf)], env=env).stdout
        out = must([SEAL, "decrypt", "--threads", "4", "-i", kp], data=ct, env=env).stdout
        ok(out == plain, "age legacy x25519 encrypt/decrypt --threads 4")
        ct = must([SEAL, "encrypt", "--threads", "4", "-a", "-r", pub, str(pf)], env=env).stdout
        ok(ct.startswith(b"-----BEGIN AGE ENCRYPTED FILE-----\n"), "armored ciphertext produced with --threads 4")
        out = must([SEAL, "decrypt", "--threads", "4", "-i", km], data=ct, env=env).stdout
        ok(out == plain, "armored decrypt --threads 4 matches")
        r = run([SEAL, "verify", "--threads", "4", "-i", km], data=ct, env=env)
        ok(r.returncode == 0, "armored verify --threads 4 succeeds")
        pw = tmp / "pw"
        pw.write_bytes(b"parallel cli test passphrase\n")
        small = os.urandom(900000)
        ct = must([SEAL, "encrypt", "--threads", "4", "--passphrase-file", pw], data=small, env=env).stdout
        out = must([SEAL, "decrypt", "--threads", "4", "--passphrase-file", pw], data=ct, env=env).stdout
        ok(out == small, "age passphrase encrypt/decrypt --threads 4")
        # Multi-recipient: decrypt with matching identity at first/last positions.
        recips = [pub]
        for i in range(3):
            k2 = tmp / f"m{i}"
            rr = must([SEAL, "keygen", "-o", k2], env=env)
            recips.append([ln.split(": ", 1)[1].strip() for ln in rr.stderr.decode().splitlines() if ln.startswith("Public key: ")][0])
        ct = must([SEAL, "encrypt", "--threads", "4", *sum((["-r", x] for x in recips), []), str(pf)], env=env).stdout
        ok(must([SEAL, "decrypt", "--threads", "4", "-i", km], data=ct, env=env).stdout == plain,
           "multi-recipient decrypt with first identity --threads 4")
        ok(must([SEAL, "decrypt", "--threads", "4", "-i", tmp / "m2"], data=ct, env=env).stdout == plain,
           "multi-recipient decrypt with last identity --threads 4")

        # ---- age tamper: exit 3, --stream boundary equals sequential ----
        ct = bytearray(c_serial.read_bytes())
        ct[len(ct) // 2] ^= 0x01
        tampered = bytes(ct)
        r = run([SEAL, "decrypt", "-i", km], data=tampered, env=env)
        ok(r.returncode == 3 and r.stdout == b"", "age tampered decrypt fails transactionally (exit 3, no stdout)")
        ts = tmp / "tampered.age"
        ts.write_bytes(tampered)
        r_stream_serial = run([SEAL, "decrypt", "--stream", "-i", km, ts], env=env)
        r_stream_par = run([SEAL, "decrypt", "--stream", "--threads", "4", "-i", km, ts], env=env)
        ok(r_stream_serial.returncode == 3 and r_stream_par.returncode == 3,
           "age tampered --stream exits 3 serial and parallel")
        ok(r_stream_serial.stdout == r_stream_par.stdout,
           "age tampered --stream authenticated prefix identical serial vs --threads 4")
        ok(0 < len(r_stream_par.stdout) < len(plain),
           "age tampered --stream emitted a verified prefix (not the whole file)")
        # Truncation + trailing data
        for label, data in (("truncated", c_serial.read_bytes()[:-100]), ("trailing", c_serial.read_bytes() + b"X")):
            rs = run([SEAL, "decrypt", "-i", km], data=data, env=env)
            rp_ = run([SEAL, "decrypt", "--threads", "4", "-i", km], data=data, env=env)
            ok(rs.returncode == 3 and rp_.returncode == 3 and rp_.stdout == b"",
               f"age {label} decrypt fails transactionally with --threads 4")

        # ---- native v1 both suites ----
        for label, recip, key in (("xwing", npub, kn), ("p256", npub2, kn2)):
            c = tmp / f"n_{label}.seal"
            must([SEAL, "encrypt", "--format", "native", "--threads", "4", "-r", recip, "-o", c, str(pf)], env=env)
            for t in ["1", "2", "4", "8"]:
                out = must([SEAL, "decrypt", "--format", "native", "--threads", t, "-i", key, c], env=env).stdout
                ok(out == plain, f"native {label} decrypt --threads {t} matches")
            # stdin -> file: non-seekable native input takes the sequential reader.
            out = must([SEAL, "decrypt", "--format", "native", "--threads", "8", "-i", key], data=c.read_bytes(), env=env).stdout
            ok(out == plain, f"native {label} stdin decrypt --threads 8 matches")
            r = must([SEAL, "verify", "--format", "native", "--threads", "4", "-i", key, c], env=env)
            ok(b"authentication succeeded" in r.stderr, f"native {label} verify --threads 4 succeeds")
            # Tamper: exit 3, transactional (stdout empty) both seekable and stdin.
            raw = bytearray(c.read_bytes())
            raw[len(raw) // 2] ^= 0x01
            bad = tmp / f"bad_{label}.seal"
            bad.write_bytes(bytes(raw))
            for t in ["1", "4"]:
                r = run([SEAL, "decrypt", "--format", "native", "--threads", t, "-i", key, bad], env=env)
                ok(r.returncode == 3 and r.stdout == b"", f"native {label} tampered decrypt --threads {t} transactional")
                r = run([SEAL, "decrypt", "--format", "native", "--threads", t, "-i", key], data=bytes(raw), env=env)
                ok(r.returncode == 3 and r.stdout == b"", f"native {label} tampered stdin decrypt --threads {t} transactional")

        # ---- rekey/migrate with --threads ----
        rk = tmp / "rekeyed.age"
        must([SEAL, "rekey", "--threads", "4", "-i", km, "-r", pub, "-o", rk, c_serial], env=env)
        ok(must([SEAL, "decrypt", "--threads", "4", "-i", km, rk], env=env).stdout == plain,
           "rekey --threads 4 round trip")
        rk2 = tmp / "migrated.seal"
        must([SEAL, "migrate", "--threads", "4", "--format", "native", "-i", km, "-r", npub, "-o", rk2, c_serial], env=env)
        ok(must([SEAL, "decrypt", "--format", "native", "--threads", "4", "-i", kn, rk2], env=env).stdout == plain,
           "migrate --threads 4 age->native round trip")
        r = must([SEAL, "rekey", "--threads", "4", "--dry-run", "-i", km, "-r", pub, c_serial], env=env)
        ok(b"fresh re-encryption validated" in r.stdout, "rekey --dry-run --threads 4 succeeds")

        # ---- archive create/list/extract with --threads ----
        src = tmp / "adir"
        (src / "sub").mkdir(parents=True)
        (src / "big.bin").write_bytes(plain)
        (src / "sub" / "txt").write_bytes(b"parallel archive test\n")
        ar = tmp / "arch.age"
        must([SEAL, "archive", "create", "--threads", "4", "-r", pub, "-o", ar, src], env=env)
        r = must([SEAL, "archive", "list", "--threads", "4", "-i", km, "--json", ar], env=env)
        ok(b'"big.bin"' in r.stdout and b'"verified_entries"' not in r.stdout, "archive list --threads 4 lists big.bin")
        for t in ["1", "4"]:
            dest = tmp / f"out{t}"
            dest.mkdir()
            must([SEAL, "archive", "extract", "--threads", t, "-i", km, "-o", dest, ar], env=env)
            ok((dest / "big.bin").read_bytes() == plain and (dest / "sub" / "txt").read_bytes() == b"parallel archive test\n",
               f"archive extract --threads {t} matches")
        # Native archive path
        arn = tmp / "arch.seal"
        must([SEAL, "archive", "create", "--threads", "4", "--format", "native", "-r", npub, "-o", arn, src], env=env)
        dest = tmp / "outn"
        dest.mkdir()
        must([SEAL, "archive", "extract", "--threads", "4", "--format", "native", "-i", kn, "-o", dest, arn], env=env)
        ok((dest / "big.bin").read_bytes() == plain, "native archive extract --threads 4 matches")
        rr = run([SEAL, "archive", "list", "--threads", "4", "-i", kn, "--json", arn], env=env)
        ok(rr.returncode == 0 and b'"big.bin"' in rr.stdout, "native archive list --threads 4 succeeds")

        # ---- help and completion exposure ----
        for topic in (["--help"], ["help", "encrypt"], ["help", "decrypt"], ["help", "verify"], ["help", "rekey"], ["help", "archive"]):
            out = must([SEAL, *topic], env=env).stdout.decode()
            ok("--threads" in out, f"--threads documented in {' '.join(topic)}")
        for shell in ("bash", "zsh", "fish"):
            out = must([SEAL, "completions", shell], env=env).stdout.decode()
            needle = " -l threads " if shell == "fish" else "--threads"
            ok(needle in out, f"--threads present in {shell} completions")

    print(f"parallel CLI: {passed} passed, {skipped} skipped")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        traceback.print_exc()
        print("FAIL", e, file=sys.stderr)
        sys.exit(1)
