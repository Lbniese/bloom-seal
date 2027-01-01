#!/usr/bin/env python3
"""CLI regression tests for the independent C++ security review findings.

Covers directory/non-regular input rejection (CPS-01), plugin/helper child fd
hygiene (CPS-02), plaintext staging cleanup and discard-only verification
(CPS-09/CPS-12), and terminal-output sanitization for plugin messages,
provenance and SSH key-type warnings (CPS-08).

Usage: test_security_fixes.py <bloom-seal>
"""
import base64
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time

EXE = Path(sys.argv[1]).resolve()
ROOT = Path(__file__).resolve().parent
count = 0
D = None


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


def run(args, data=b"", ok=True, env=None, cwd=None):
    r = subprocess.run([str(EXE), *map(str, args)], input=data, capture_output=True,
                       timeout=180, env=base_env(env), cwd=cwd)
    if ok and r.returncode != 0:
        raise AssertionError(f"{args[0]} failed rc={r.returncode}: {r.stderr.decode(errors='replace')[:600]}")
    return r


def must(*args, **kw):
    return run(list(args), **kw)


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


def plugin_recipient(name, payload=b""):
    return bech32_encode("bloomseal-plugin-" + name, payload)


def plugin_identity(name, payload=b""):
    return bech32_encode("bloomseal-plugin-" + name.lower() + "-", payload).upper()


def expect_fail(args, needle, name, out=None, data=b"", env=None):
    r = run(args, data=data, ok=False, env=env)
    check(r.returncode != 0, name + ": nonzero exit")
    check(r.stdout == b"", name + ": no stdout output")
    if needle is not None:
        check(needle in r.stderr.decode(errors="replace"), name + f": stderr mentions {needle!r}")
    if out is not None:
        check(not Path(out).exists(), name + ": output not created")
    return r


def main():
    global D
    with tempfile.TemporaryDirectory(prefix="bloom-sec-fixes-") as d:
        D = d
        W = Path(d)
        pass_file = W / "pass.txt"
        pass_file.write_text("correct horse battery staple\n")
        plain = b"TOP SECRET PLAINTEXT FOR FD INHERITANCE TEST\n"
        plain_file = W / "plain.txt"
        plain_file.write_bytes(plain)

        # Keys: age and native (X-Wing).
        age_key = W / "age.id"
        must("keygen", "-o", age_key)
        age_rec = [l for l in age_key.read_text().splitlines() if l.startswith("# public key: ")][0].split(": ", 1)[1]
        native_key = W / "native.id"
        must("keygen", "--format", "native", "-o", native_key)
        native_rec = [l for l in native_key.read_text().splitlines() if l.startswith("# public key: ")][0].split(": ", 1)[1]

        # --------------------------------------------------------------
        # CPS-01: directory and symlink-to-directory inputs are rejected
        # --------------------------------------------------------------
        in_dir = W / "in_dir"
        in_dir.mkdir()
        (in_dir / "file.txt").write_text("hello\n")
        link_dir = W / "link_dir"
        try:
            os.symlink(in_dir, link_dir)
            have_symlink = True
        except (OSError, NotImplementedError):
            have_symlink = False

        out = W / "dir_out"
        expect_fail(["encrypt", "--passphrase-file", pass_file, "-o", out, in_dir], "directory",
                    "CPS-01 age passphrase encrypt rejects directory", out=out)
        expect_fail(["encrypt", "-p", "--passphrase-file", pass_file, in_dir], "directory",
                    "CPS-01 age passphrase encrypt rejects directory on stdout")
        out = W / "dir_recipient.age"
        expect_fail(["encrypt", "-r", age_rec, "-o", out, in_dir], "directory",
                    "CPS-01 age recipient encrypt rejects directory", out=out)
        out = W / "dir_armor.age"
        expect_fail(["encrypt", "-r", age_rec, "--armor", "-o", out, in_dir], "directory",
                    "CPS-01 age armor encrypt rejects directory", out=out)
        out = W / "native_dir.seal"
        expect_fail(["encrypt", "--format", "native", "-r", native_rec, "-o", out, in_dir], "directory",
                    "CPS-01 native encrypt rejects directory", out=out)
        expect_fail(["encrypt", "--format", "native", "-r", native_rec, in_dir], "directory",
                    "CPS-01 native encrypt rejects directory on stdout")
        if have_symlink:
            out = W / "link_dir.age"
            expect_fail(["encrypt", "--passphrase-file", pass_file, "-o", out, link_dir], "directory",
                        "CPS-01 encrypt rejects symlink to directory", out=out)
            out = W / "link_dir.seal"
            expect_fail(["encrypt", "--format", "native", "-r", native_rec, "-o", out, link_dir], "directory",
                        "CPS-01 native encrypt rejects symlink to directory", out=out)

        # Empty regular files still encrypt/decrypt as empty plaintext.
        empty = W / "empty.bin"
        empty.write_bytes(b"")
        must("encrypt", "-r", age_rec, "-o", W / "empty.age", empty)
        check(must("decrypt", "-i", age_key, W / "empty.age").stdout == b"", "CPS-01 empty age file still works")
        must("encrypt", "--format", "native", "-r", native_rec, "-o", W / "empty.seal", empty)
        check(must("decrypt", "-i", native_key, W / "empty.seal").stdout == b"", "CPS-01 empty native file still works")

        # Character devices (/dev/null) and FIFOs remain valid stream inputs.
        if os.path.exists("/dev/null"):
            must("encrypt", "--passphrase-file", pass_file, "-o", W / "devnull.age", "/dev/null")
            check(must("decrypt", "-p", "--passphrase-file", pass_file, W / "devnull.age").stdout == b"",
                  "CPS-01 char device input (/dev/null) still accepted")
        if hasattr(os, "mkfifo"):
            fifo = W / "fifo_in"
            os.mkfifo(fifo)
            written = {}

            def fifo_writer():
                with open(fifo, "wb") as f:
                    f.write(b"fifo plaintext")

            t = threading.Thread(target=fifo_writer)
            t.start()
            try:
                r = run(["encrypt", "-r", age_rec, "-o", W / "fifo.age", fifo])
                written["ok"] = r.returncode == 0
            finally:
                t.join(timeout=30)
            check(written.get("ok") is True and
                  must("decrypt", "-i", age_key, W / "fifo.age").stdout == b"fifo plaintext",
                  "CPS-01 FIFO input still accepted and round-trips")

        # Other path-based commands reject directory inputs too.
        age_ct_file = W / "plain.age"
        must("encrypt", "-r", age_rec, "-o", age_ct_file, plain_file)
        must("encrypt", "--format", "native", "-r", native_rec, "-o", W / "plain.seal", plain_file)
        expect_fail(["decrypt", "-i", age_key, in_dir], "directory", "CPS-01 decrypt rejects directory")
        expect_fail(["verify", "-i", age_key, in_dir], "directory", "CPS-01 verify rejects directory")
        expect_fail(["inspect", in_dir], "directory", "CPS-01 inspect rejects directory")
        expect_fail(["range", "-i", age_key, "--offset", "0", "--length", "1", in_dir], "directory",
                    "CPS-01 range rejects directory")
        out = W / "rekey_dir.age"
        expect_fail(["rekey", "-i", age_key, "-r", age_rec, "-o", out, in_dir], "directory",
                    "CPS-01 rekey rejects directory", out=out)
        out = W / "rekey_native_dir.seal"
        expect_fail(["migrate", "-i", native_key, "-r", native_rec, "--format", "native", "-o", out, in_dir],
                    "directory", "CPS-01 migrate rejects directory", out=out)
        expect_fail(["archive", "list", "-i", age_key, in_dir], "directory",
                    "CPS-01 archive list rejects directory")
        expect_fail(["archive", "range", "-i", age_key, "--entry", "a.txt", in_dir], "directory",
                    "CPS-01 archive range rejects directory")
        dest = W / "extract_dest"
        dest.mkdir()
        expect_fail(["archive", "extract", "-i", age_key, "-o", dest, in_dir], "directory",
                    "CPS-01 archive extract rejects directory input")
        check(list(dest.iterdir()) == [], "CPS-01 archive extract wrote nothing for directory input")
        out = W / "rec_dir.age"
        expect_fail(["encrypt", "-R", in_dir, "-o", out, plain_file], "directory",
                    "CPS-01 recipient file directory rejected", out=out)
        age_id_dir = W / "id_dir"
        age_id_dir.mkdir()
        out = W / "id_dir.age"
        expect_fail(["encrypt", "-i", age_id_dir, "-r", age_rec, "-o", out, plain_file], "directory",
                    "CPS-01 identity file directory rejected", out=out)

        # --------------------------------------------------------------
        # CPS-02: plugin child sees no inherited caller file descriptors
        # --------------------------------------------------------------
        plugbin = W / "plugbin"
        plugbin.mkdir()
        mock_src = ROOT / "mock_plugin.py"
        for name in ("mock", "mockfd", "mockctrl", "mockctrlerr"):
            os.symlink(mock_src, plugbin / f"bloom-seal-plugin-{name}")
        plugin_env = {"PATH": f"{plugbin}:{os.environ.get('PATH', '')}"}
        fdlog = W / "fd.log"
        mockfd_rec = plugin_recipient("mockfd", b"fd-key")
        mockfd_id = plugin_identity("mockfd", b"fd-key")
        mockfd_id_file = W / "mockfd.id"
        mockfd_id_file.write_text(mockfd_id + "\n")
        env_fd = {**plugin_env, "BLOOM_SEAL_PLUGIN_ENV_MOCKFD": "AGE_PLUGIN_MOCK_LOG",
                  "AGE_PLUGIN_MOCK_LOG": str(fdlog)}
        r = run(["encrypt", "--allow-plugins", "--allow-legacy", "-r", mockfd_rec,
                 "-o", W / "fd.age", plain_file], env=env_fd)
        entries = [json.loads(line) for line in fdlog.read_text().splitlines()]
        check(entries and all(e.get("fds") == [] for e in entries),
              "CPS-02 encrypt plugin child inherits no descriptors above stderr")
        check(b"TOP SECRET" not in r.stderr, "CPS-02 fd test plaintext absent from stderr")
        # Decrypt path with plugin identity and a file input.
        fdlog.unlink()
        ct = (W / "fd.age").read_bytes()
        ct_file = W / "fd_cipher.age"
        ct_file.write_bytes(ct)
        run(["decrypt", "--allow-plugins", "-i", mockfd_id_file, "-o", W / "fd.out", ct_file], env=env_fd)
        entries = [json.loads(line) for line in fdlog.read_text().splitlines()]
        check(entries and all(e.get("fds") == [] for e in entries),
              "CPS-02 decrypt plugin child inherits no descriptors above stderr")
        # Normal plugin protocol still works end to end (no deadlock/leak).
        mock_rec = plugin_recipient("mock", b"plain-key")
        mock_id_txt = plugin_identity("mock", b"plain-key")
        mock_id_file = W / "mock.id"
        mock_id_file.write_text(mock_id_txt + "\n")
        out = must("encrypt", "--allow-plugins", "--allow-legacy", "-r", mock_rec, plain_file, env=plugin_env).stdout
        check(must("decrypt", "--allow-plugins", "-i", mock_id_file, data=out, env=plugin_env).stdout == plain,
              "CPS-02 plugin protocol round-trip still works")

        # --------------------------------------------------------------
        # CPS-08: C0/C1/bidi sanitization in plugin output/provenance/SSH warning
        # --------------------------------------------------------------
        control_rec = plugin_recipient("mockctrl", b"ctrl-key")
        r = run(["encrypt", "--allow-plugins", "--allow-legacy", "-r", control_rec,
                 "-o", W / "ctrl.age", plain_file], env=plugin_env)
        err = r.stderr
        check(b"caf\xc3\xa9" in err and b"?[31m ?31m ? RTL ? iso\tend" in err,
              "CPS-08 plugin msg sanitizes C0/C1/bidi while preserving printable UTF-8")
        check(b"\x1b" not in err and b"\xc2\x9b" not in err and b"\xe2\x80\xae" not in err and
              b"\xe2\x81\xa6" not in err, "CPS-08 plugin msg raw control/bidi bytes absent from stderr")
        errrec = plugin_recipient("mockctrlerr", b"ctrl-key")
        r = run(["encrypt", "--allow-plugins", "--allow-legacy", "-r", errrec,
                 "-o", W / "ctrlerr.age", plain_file], ok=False, env=plugin_env)
        check(r.returncode != 0 and b"bad ?31m ? error" in r.stderr and
              b"\xc2\x9b" not in r.stderr and b"\xe2\x80\xae" not in r.stderr,
              "CPS-08 plugin error text sanitized")
        # Provenance path containing bidi/C1 controls is sanitized in prompts/messages.
        evil_bin = W / "plug_\u202e\u009bdir"
        evil_bin.mkdir()
        os.symlink(mock_src, evil_bin / "bloom-seal-plugin-mockctrl")
        evil_env = {"PATH": f"{evil_bin}:{os.environ.get('PATH', '')}"}
        r = run(["encrypt", "--allow-plugins", "--allow-legacy", "-r", control_rec,
                 "-o", W / "ctrl_prov.age", plain_file], env=evil_env)
        raw_dir = str(evil_bin).encode("utf-8")
        check(raw_dir not in r.stderr and b"plug_??dir" in r.stderr,
              "CPS-08 plugin provenance path with bidi/C1 controls is sanitized")
        # SSH unsupported-key warning uses the same sanitizer.
        evil_type = "ssh-evil\u202e\u009bX"
        blob = len(evil_type.encode("utf-8")).to_bytes(4, "big") + evil_type.encode("utf-8")
        bad_ssh = evil_type + " " + base64.b64encode(blob).decode("ascii")
        rec_file = W / "rec_mixed.txt"
        rec_file.write_text(age_rec + "\n" + bad_ssh + "\n")
        r = must("encrypt", "-R", rec_file, "-o", W / "mixed.age", plain_file)
        check(b"ssh-evil??X" in r.stderr and b"\xe2\x80\xae" not in r.stderr and
              b"\xc2\x9b" not in r.stderr, "CPS-08 SSH unsupported-key warning type sanitized")

        # --------------------------------------------------------------
        # CPS-09 / CPS-12: private staging, cleanup, and no disk verify
        # --------------------------------------------------------------
        must("encrypt", "--format", "native", "-r", native_rec, "-o", W / "native.seal", plain_file)
        must("encrypt", "-r", age_rec, "-o", W / "age.seal", plain_file)
        spool_dir = W / "spool_tmp"
        spool_dir.mkdir()
        out = W / "native.dec"
        r = run(["decrypt", "-i", native_key, "-o", out, W / "native.seal"], env={"TMPDIR": str(spool_dir)})
        check(r.returncode == 0 and out.read_bytes() == plain and list(spool_dir.iterdir()) == [],
              "CPS-09 native decrypt stages anonymously and leaves TMPDIR empty")
        # Tampered native decrypt leaves no visible temp file and publishes nothing.
        tampered = bytearray((W / "native.seal").read_bytes())
        tampered[-1] ^= 0x01
        (W / "native_bad.seal").write_bytes(bytes(tampered))
        out_bad = W / "native_bad.dec"
        r = run(["decrypt", "-i", native_key, "-o", out_bad, W / "native_bad.seal"], ok=False,
                env={"TMPDIR": str(spool_dir)})
        check(r.returncode == 3 and not out_bad.exists() and list(spool_dir.iterdir()) == [],
              "CPS-09 failed native decrypt leaves no visible temp file or output")
        # Native decrypt really uses TMPDIR for the spool: a nonexistent TMPDIR fails.
        out_no_tmp = W / "no_tmp.dec"
        r = run(["decrypt", "-i", native_key, "-o", out_no_tmp, W / "native.seal"], ok=False,
                env={"TMPDIR": str(W / "does_not_exist_tmp")})
        check(r.returncode != 0 and not out_no_tmp.exists(),
              "CPS-09 native decrypt fails cleanly when the staging directory is unavailable")
        # Verify is discard-only (no temporary file needed for native or age).
        r = run(["verify", "-i", native_key, W / "native.seal"], env={"TMPDIR": str(W / "does_not_exist_tmp")})
        check(r.returncode == 0 and b"authentication succeeded" in r.stderr,
              "CPS-12 native verify works without a temp directory (no plaintext staging)")
        r = run(["verify", "-i", age_key, W / "age.seal"], env={"TMPDIR": str(W / "does_not_exist_tmp")})
        check(r.returncode == 0 and b"authentication succeeded" in r.stderr,
              "CPS-12 age verify works without a temp directory")

        print(f"{count} security-fix CLI checks passed, 0 skipped")


if __name__ == "__main__":
    main()
