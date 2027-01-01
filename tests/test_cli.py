"""Self tests, CLI conformance, public CCTV age vectors, and feature coverage.

Usage: test_cli.py <bloom-seal>
"""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import termios
import time
import zlib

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


def run(*args, data=b"", ok=True, env=None, cwd=None):
    e = dict(os.environ)
    if D:
        e["TMPDIR"] = D
    if env:
        e.update(env)
    r = subprocess.run([str(EXE), *map(str, args)], input=data, capture_output=True, timeout=120, env=e, cwd=cwd)
    if ok and r.returncode:
        raise AssertionError(f"{args[0]} failed: {r.stderr.decode(errors='replace')}")
    if not ok:
        assert r.returncode != 0, f"{args[0]} unexpectedly succeeded"
        assert not r.stdout, "failure leaked output"
    return r.stdout


def run_err(*args, **kw):
    """Runs a command expected to fail and returns (stdout, stderr, returncode)."""
    e = dict(os.environ)
    if D:
        e["TMPDIR"] = D
    if kw.get("env"):
        e.update(kw["env"])
    r = subprocess.run([str(EXE), *map(str, args)], input=kw.get("data", b""), capture_output=True,
                       timeout=120, env=e, cwd=kw.get("cwd"))
    assert r.returncode != 0, f"{args[0]} unexpectedly succeeded"
    assert not r.stdout, "failure leaked output"
    return r.stdout, r.stderr, r.returncode


def run_pty(args, answers, env=None, cwd=None, timeout=90):
    """Runs bloom-seal with a pty as controlling terminal for /dev/tty prompts."""
    master, slave = pty.openpty()

    def preexec():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    e = dict(os.environ)
    e["TMPDIR"] = D
    if env:
        e.update(env)
    out_file = tempfile.TemporaryFile()
    err_file = tempfile.TemporaryFile()
    p = subprocess.Popen([str(EXE), *map(str, args)], stdin=slave, stdout=out_file,
                         stderr=err_file, preexec_fn=preexec, env=e, cwd=cwd, close_fds=True)
    os.close(slave)
    flags = fcntl.fcntl(master, fcntl.F_GETFL)
    fcntl.fcntl(master, fcntl.F_SETFL, flags | os.O_NONBLOCK)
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
            # Wait briefly for the rest of the prompt, then answer it.
            more_ready, _, _ = select.select([master], [], [], 0.1)
            if more_ready:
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
        raise AssertionError("pty run timed out; tty output: " + seen.decode(errors="replace")[-400:])
    p.communicate(timeout=10)
    os.close(master)
    out_file.seek(0)
    out = out_file.read()
    err_file.seek(0)
    err = err_file.read()
    out_file.close()
    err_file.close()
    return p.returncode, out, err, seen.decode(errors="replace")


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


def shlex_quote(text):
    return "'" + str(text).replace("'", "'\''") + "'"


def plugin_recipient(name, payload=b""):
    return bech32_encode("bloomseal-plugin-" + name, payload)


def plugin_identity(name, payload=b""):
    return bech32_encode("bloomseal-plugin-" + name.lower() + "-", payload).upper()


with tempfile.TemporaryDirectory(dir=os.environ.get("TEST_TMPDIR", str(EXE.parent))) as d:
    D = d
    os.environ["TMPDIR"] = d
    tmp = Path(d)
    ids, pubs = [], []
    for name in ("pq", "other", "legacy"):
        path = tmp / name
        run("keygen", "-o", path, *(["--legacy"] if name == "legacy" else []))
        ids.append(path)
        pubs.append(run("recipient", "-i", path).decode().strip())
        check(path.stat().st_mode & 0o777 == 0o600, f"{name} private key permissions")
    check(pubs[0].startswith("bloomseal-pq1") and pubs[2].startswith("bloomseal-legacy1"), "key prefixes")
    check(run("--version").startswith(b"bloom-seal 0.1 "), "version fixed")
    pq_id, other_id, legacy_id = ids
    pq_pub, other_pub, legacy_pub = pubs

    for n in (0, 1, 65535, 65536, 65537, 131072, 200003):
        plain = os.urandom(n)
        ct = run("encrypt", "-r", pq_pub, data=plain)
        check(run("decrypt", "-i", pq_id, data=ct) == plain, f"PQ roundtrip {n} bytes")
        check(run("decrypt", "-i", pq_id, data=ct[:-1], ok=False) == b"", f"truncated {n}")
    plain = b"binary\0payload" * 100
    ct = run("encrypt", "-r", pq_pub, "-r", other_pub, "-a", data=plain)
    for identity in ids[:2]:
        check(run("decrypt", "-i", identity, data=ct) == plain, "multiple PQ recipients / armor")
    check(run("decrypt", "-i", legacy_id, data=ct, ok=False) == b"", "wrong key")
    check(json.loads(run("inspect", "--json", data=ct))["all_hybrid_pq"], "inspect hybrid")
    check(run("verify", "-i", pq_id, data=ct) == b"", "verify")
    check(run("encrypt", "-r", legacy_pub, data=plain, ok=False) == b"", "legacy refused by default")
    legacy = run("encrypt", "--allow-legacy", "-r", legacy_pub, data=plain)
    check(run("decrypt", "-i", legacy_id, data=legacy) == plain, "explicit legacy encryption")
    check(run("decrypt", "--require-pq", "-i", legacy_id, data=legacy, ok=False) == b"", "PQ policy on decryption")
    check(run("encrypt", "--allow-legacy", "-r", legacy_pub, "-r", pq_pub, data=plain, ok=False) == b"", "mixed PQ/legacy denied")
    upgraded = run("migrate", "-i", legacy_id, "-r", pq_pub, "--require-pq", data=legacy)
    check(run("decrypt", "-i", pq_id, data=upgraded) == plain, "legacy-to-hybrid migration")
    run("decrypt", "-i", legacy_id, data=upgraded, ok=False)
    check(True, "old recipient cannot decrypt migrated replacement")
    password = tmp / "pass"
    password.write_text("test-only-passphrase\n")
    ct = run("encrypt", "--passphrase-file", password, data=plain)
    check(run("decrypt", "--passphrase-file", password, data=ct) == plain, "scrypt roundtrip")
    ct = run("encrypt", "-r", pq_pub, data=plain)
    bad = bytearray(ct)
    bad[-1] ^= 1
    out = tmp / "not-published"
    run("decrypt", "-i", pq_id, "-o", out, data=bytes(bad), ok=False)
    check(not out.exists(), "tampered output not published")
    out.write_bytes(b"keep")
    run("decrypt", "-i", pq_id, "-o", out, data=ct, ok=False)
    check(out.read_bytes() == b"keep", "existing output not overwritten")
    modified = ct.replace(b"mlkem768x25519", b"unknown", 1)
    run("decrypt", "-i", pq_id, data=modified, ok=False)
    check(True, "modified header rejected")

    # Selected public CCTV vectors; tests/fixtures/cctv/ holds the full corpus, run by test_cctv.py.
    for f in sorted(p for p in (ROOT / "fixtures").iterdir() if p.is_file()):
        head, body = f.read_bytes().split(b"\n\n", 1)
        fields = {}
        for line in head.splitlines():
            k, v = line.split(b": ", 1)
            fields.setdefault(k, []).append(v)
        if b"compressed" in fields:
            body = zlib.decompress(body)
        args = ["decrypt"]
        for i, k in enumerate(fields.get(b"identity", [])):
            key = tmp / f"fixture-id-{i}"
            key.write_bytes(k + b"\n")
            args += ["-i", key]
        if b"passphrase" in fields:
            password.write_bytes(fields[b"passphrase"][0] + b"\n")
            args += ["--passphrase-file", password]
        success = fields[b"expect"][0] == b"success"
        result = run(*args, data=body, ok=success)
        check(not success or hashlib.sha256(result).hexdigest().encode() == fields[b"payload"][0],
              f"CCTV vector {f.name}")

    # ------------------------------------------------------------------
    # SSH recipients and identities (requires ssh-keygen).
    # ------------------------------------------------------------------
    ssh_keygen = shutil.which("ssh-keygen")
    if ssh_keygen is None:
        skip("SSH recipient/identity CLI checks", "ssh-keygen not found on PATH")
    else:
        def pub_line(path):
            return " ".join(Path(str(path) + ".pub").read_text().split()[:2])

        ed_key, rsa_key, ec_key = tmp / "ed25519_key", tmp / "rsa_key", tmp / "ecdsa_key"
        for key, args in ((ed_key, ["-t", "ed25519"]), (rsa_key, ["-t", "rsa", "-b", "2048"]),
                          (ec_key, ["-t", "ecdsa", "-b", "256"])):
            r = subprocess.run([ssh_keygen, "-q", *args, "-N", "", "-C", "cli@test", "-f", str(key)],
                               capture_output=True)
            if r.returncode != 0:
                raise AssertionError("ssh-keygen failed: " + r.stderr.decode(errors="replace"))
        ed_pub, rsa_pub, ec_pub = pub_line(ed_key), pub_line(rsa_key), pub_line(ec_key)
        check(run("recipient", "-i", ed_key).decode().strip() == ed_pub, "recipient derivation matches ssh-ed25519")
        check(run("recipient", "-i", rsa_key).decode().strip() == rsa_pub, "recipient derivation matches ssh-rsa")
        # CRLF SSH private key file.
        crlf_ed = tmp / "ed25519_crlf"
        crlf_ed.write_bytes(ed_key.read_bytes().replace(b"\n", b"\r\n"))
        for key, pub, name in ((ed_key, ed_pub, "ssh-ed25519"), (rsa_key, rsa_pub, "ssh-rsa")):
            ct = run("encrypt", "--allow-legacy", "-r", pub, data=plain)
            check(b"-> " + name.encode() + b" " in ct, f"{name} stanza emitted")
            check(run("decrypt", "-i", key, data=ct) == plain, f"{name} roundtrip")
            ct2 = run("encrypt", "--allow-legacy", "-i", key, data=plain)
            check(run("decrypt", "-i", key, data=ct2) == plain, f"{name} encrypt -i roundtrip")
            check(run("decrypt", "-i", other_id, data=ct, ok=False) == b"", f"{name} wrong identity rejected")
        ct = run("encrypt", "--allow-legacy", "-r", ed_pub, data=plain)
        check(run("decrypt", "-i", crlf_ed, data=ct) == plain, "CRLF OpenSSH private key accepted")
        run("encrypt", "-r", ed_pub, data=plain, ok=False)
        check(True, "SSH recipient refused without --allow-legacy")
        run("encrypt", "--allow-legacy", "-r", ed_pub, "-r", rsa_pub, "-r", legacy_pub, data=plain)
        check(True, "SSH and classical X25519 recipients can be combined")
        run("encrypt", "--allow-legacy", "-r", ed_pub, "-r", pq_pub, data=plain, ok=False)
        check(True, "SSH and hybrid recipients cannot be mixed")
        _, err, _ = run_err("encrypt", "--allow-legacy", "-r", ec_pub, data=plain)
        check(b"unsupported recipient type" in err, "unsupported SSH recipient type rejected")
        # Recipient file: unsupported SSH key skipped with a warning, comments/CRLF accepted.
        recfile = tmp / "ssh_recipients.txt"
        recfile.write_bytes(b"# mixed classical recipient file\r\n\r\n" + ec_pub.encode() + b"\r\n" +
                            legacy_pub.encode() + b"\r\n" + ed_pub.encode() + b" comment\r\n")
        e = dict(os.environ)
        e["TMPDIR"] = d
        r = subprocess.run([str(EXE), "encrypt", "--allow-legacy", "-R", str(recfile)], input=plain,
                           capture_output=True, env=e, timeout=120)
        check(r.returncode == 0 and b"ignoring unsupported SSH key" in r.stderr, "recipient file skips unsupported SSH key with warning")
        check(run("decrypt", "-i", ed_key, data=r.stdout) == plain and
              run("decrypt", "-i", legacy_id, data=r.stdout) == plain, "recipient file with SSH and X25519 works")
        only_ec = tmp / "only_ec.txt"
        only_ec.write_text(ec_pub + "\n")
        _, err, _ = run_err("encrypt", "--allow-legacy", "-R", only_ec, data=plain)
        check(b"no recipients found" in err, "recipient file with only unsupported keys is rejected")
        # Encrypted OpenSSH key is rejected accurately.
        enc_key = tmp / "ed_encrypted"
        subprocess.run([ssh_keygen, "-q", "-t", "ed25519", "-N", "secret", "-f", str(enc_key)], check=True)
        _, err, _ = run_err("recipient", "-i", enc_key)
        check(b"encrypted" in err and b"not supported" in err, "encrypted OpenSSH private key rejected clearly")
        _, err, _ = run_err("decrypt", "-i", enc_key, data=ct)
        check(b"encrypted" in err, "encrypted OpenSSH key rejected during decrypt")

    # ------------------------------------------------------------------
    # Recipient and identity file formats.
    # ------------------------------------------------------------------
    recfile = tmp / "rec_formats.txt"
    recfile.write_bytes(b"# comment\r\n\r\n" + pq_pub.encode() + b"\r\n# another\r\n" + other_pub.encode() + b"\r\n")
    ct = run("encrypt", "-R", recfile, data=plain)
    check(run("decrypt", "-i", pq_id, data=ct) == plain and run("decrypt", "-i", other_id, data=ct) == plain,
          "recipient file with comments/blank lines/CRLF/multiple recipients")
    badrec = tmp / "bad_recipients.txt"
    badrec.write_text("# only comments\n\n")
    _, err, _ = run_err("encrypt", "-R", badrec, data=plain)
    check(b"no recipients found" in err, "recipient file without recipients rejected")
    badrec.write_text(pq_id.read_text().splitlines()[-1] + "\n")
    _, err, _ = run_err("encrypt", "-R", badrec, data=plain)
    check(b"apparent identity" in err, "identity in recipients file rejected")
    badrec.write_bytes(b"bloomseal-pq1" + b"q" * 9000 + b"\n")
    _, err, _ = run_err("encrypt", "-R", badrec, data=plain)
    check(b"too long" in err, "overlong recipient file line rejected")
    badrec.write_bytes(b"# comment\n\xff\xfe\n")
    _, err, _ = run_err("encrypt", "-R", badrec, data=plain)
    check(b"UTF-8" in err, "invalid UTF-8 in recipient file rejected")
    # Multiple identities in one identity file (comments, blank lines, CRLF).
    both_ids = tmp / "both_ids.txt"
    both_ids.write_bytes(b"# both test identities\r\n\r\n" + pq_id.read_bytes().replace(b"\n", b"\r\n") +
                         b"# second\r\n" + legacy_id.read_bytes().replace(b"\n", b"\r\n"))
    ct_legacy = run("encrypt", "--allow-legacy", "-r", legacy_pub, data=plain)
    check(run("decrypt", "-i", both_ids, data=ct_legacy) == plain, "identity file multiple keys/CRLF/comments (legacy)")
    check(run("decrypt", "-i", both_ids, data=run("encrypt", "-r", pq_pub, data=plain)) == plain,
          "identity file multiple keys (hybrid)")
    derived = run("recipient", "-i", both_ids).decode().splitlines()
    check(derived == [pq_pub, legacy_pub], "recipient derives all identities in file order")
    badid = tmp / "bad_ids.txt"
    badid.write_text(pq_pub + "\n")
    _, err, _ = run_err("decrypt", "-i", badid, data=ct)
    check(b"apparent recipient" in err, "recipient in identity file rejected")
    badid.write_text("not-an-identity\n")
    _, err, _ = run_err("decrypt", "-i", badid, data=ct)
    check(b"unknown identity type" in err, "unknown identity type in identity file rejected")
    badid.write_text("# no identities\n\n")
    _, err, _ = run_err("decrypt", "-i", badid, data=ct)
    check(b"no identities found" in err, "identity file without identities rejected")

    # ------------------------------------------------------------------
    # Passphrase-encrypted identity files (detection + /dev/tty prompting).
    # ------------------------------------------------------------------
    password.write_text("test-only-passphrase\n")  # CCTV loop above reuses this file
    id_bundle = tmp / "bundle_id.txt"
    id_bundle.write_bytes(b"# public test-only bundle\n" + pq_id.read_bytes() + legacy_id.read_bytes())
    enc_id = tmp / "bundle.age"
    run("encrypt", "--passphrase-file", password, "-o", enc_id, id_bundle)
    target = tmp / "target.age"
    target.write_bytes(run("encrypt", "-r", pq_pub, data=plain))
    rc, out, err, tty = run_pty(["decrypt", "-i", enc_id, target], ["test-only-passphrase"])
    check(rc == 0 and out == plain and "Enter passphrase for identity file" in tty,
          "passphrase-encrypted identity file decrypted after /dev/tty prompt")
    wrong_out = tmp / "wrong_id_out"
    rc, out, err, tty = run_pty(["decrypt", "-i", enc_id, "-o", wrong_out, target], ["wrong-passphrase"])
    check(rc != 0 and not wrong_out.exists() and b"failed to decrypt identity file" in err,
          "wrong passphrase for encrypted identity file rejected without output")
    rc, out, err, tty = run_pty(["recipient", "-i", enc_id], ["test-only-passphrase"])
    check(rc == 0 and out.decode().splitlines() == [pq_pub, legacy_pub],
          "recipient command works with passphrase-encrypted identity file")
    armored_id = tmp / "bundle_armor.age"
    run("encrypt", "--passphrase-file", password, "-a", "-o", armored_id, id_bundle)
    padded_id = tmp / "bundle_armor_padded.age"
    padded_id.write_bytes(b"\n \t\r\n" + armored_id.read_bytes())
    rc, out, err, tty = run_pty(["decrypt", "-i", padded_id, target], ["test-only-passphrase"])
    check(rc == 0 and out == plain, "armored encrypted identity file with leading whitespace works")
    # Encrypted identity file that decrypts to a recipients file must be rejected.
    recipients_only = tmp / "recipients_only.txt"
    recipients_only.write_text(pq_pub + "\n")
    enc_rec = tmp / "encrypted_recipients.age"
    run("encrypt", "--passphrase-file", password, "-o", enc_rec, recipients_only)
    rc, out, err, tty = run_pty(["decrypt", "-i", enc_rec, target], ["test-only-passphrase"])
    check(rc != 0 and b"apparent recipient" in err, "encrypted identity file with recipient line rejected")
    # Encrypting to a passphrase-encrypted identity file works after prompting.
    enc_pq_id = tmp / "pq_encrypted.age"
    run("encrypt", "--passphrase-file", password, "-o", enc_pq_id, pq_id)
    enc_out = tmp / "to_encrypted_id.age"
    plain_file = tmp / "plain_input.bin"
    plain_file.write_bytes(plain)
    rc, out, err, tty = run_pty(["encrypt", "-i", enc_pq_id, "-o", enc_out, plain_file], ["test-only-passphrase"])
    check(rc == 0 and run("decrypt", "-i", pq_id, data=enc_out.read_bytes()) == plain,
          "encrypt -i with passphrase-encrypted identity file uses derived recipients")
    rc, out, err, tty = run_pty(["encrypt", "--allow-legacy", "-i", enc_id, "-o", tmp / "enc_mixed_out", plain_file],
                                ["test-only-passphrase"])
    check(rc != 0 and b"incompatible recipients" in err and not (tmp / "enc_mixed_out").exists(),
          "encrypt -i still rejects mixed routes from identity file")

    # ------------------------------------------------------------------
    # Tagged hardware recipient encodings (native P-256 / ML-KEM-768+P-256).
    # ------------------------------------------------------------------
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
    run("encrypt", "-r", tag_classic, data=plain, ok=False)
    check(True, "classic P-256 tag recipient refused without --allow-legacy")
    ct_tagc = run("encrypt", "--allow-legacy", "-r", tag_classic, data=plain)
    info = json.loads(run("inspect", "--json", data=ct_tagc))
    check(info["recipient_types"] == ["p256tagv2"] and info["all_hybrid_pq"] is False,
          "classic tag encrypts as p256tagv2 classical metadata")
    ct_tagh = run("encrypt", "-r", tag_hybrid, data=plain)
    info = json.loads(run("inspect", "--json", data=ct_tagh))
    check(info["recipient_types"] == ["mlkem768p256tagv2"] and info["all_hybrid_pq"] is True,
          "hybrid tag encrypts as mlkem768p256tagv2 PQ metadata")
    run("encrypt", "-r", tag_hybrid, "-r", pq_pub, data=plain)
    check(True, "hybrid tag and hybrid X-Wing recipients can be combined")
    run("encrypt", "--allow-legacy", "-r", tag_hybrid, "-r", tag_classic, data=plain, ok=False)
    run("encrypt", "--allow-legacy", "-r", tag_classic, "-r", pq_pub, data=plain, ok=False)
    check(True, "mixed tagged PQ/classical recipients rejected")
    run("encrypt", "--require-pq", "-r", tag_hybrid, data=plain)
    run("encrypt", "--require-pq", "-r", tag_classic, data=plain, ok=False)
    check(True, "require-pq accepts hybrid tag and rejects classic tag on encrypt")
    # No software identity encoding exists for tagged recipients in the age spec:
    # decryption with an unrelated age identity must be a clean no-match.
    run("verify", "-i", pq_id, data=ct_tagh, ok=False)
    check(True, "tagged recipient ciphertext has no implicit software identity")

    # ------------------------------------------------------------------
    # Age plugin protocol via explicit, controlled subprocess IPC (mock plugin).
    # ------------------------------------------------------------------
    mock_src = ROOT / "mock_plugin.py"
    plugbin = tmp / "plugbin"
    plugbin.mkdir()
    variants = ["mock", "mockpq", "mocklabel", "mocklabelb", "mocklabelsdiff", "mockduplabels", "mockmulti",
                "mockerr", "mockexit", "mockhang", "mockbadproto", "mockbigline", "mockwronglen", "mockdupkey",
                "mockui", "mockunknown", "mockstderr"]
    for name in variants:
        os.symlink(mock_src, plugbin / f"bloom-seal-plugin-{name}")
    plugin_env = {"PATH": f"{plugbin}:{os.environ.get('PATH', '')}"}
    plugin_env_log = {**plugin_env, "BLOOM_SEAL_PLUGIN_ENV_MOCK": "AGE_PLUGIN_MOCK_LOG"}
    payload = b"plugin-key-1"
    mock_rec = plugin_recipient("mock", payload)
    mock_id_text = plugin_identity("mock", payload)
    mock_id = tmp / "mock.id"
    mock_id.write_text(mock_id_text + "\n")
    log = tmp / "mock.log"

    # Disabled by default, and no process is spawned.
    _, err, _ = run_err("encrypt", "--allow-legacy", "-r", mock_rec, data=plain,
                        env={**plugin_env, "AGE_PLUGIN_MOCK_LOG": str(log)})
    check(b"plugins are disabled" in err and not log.exists(),
          "plugin recipient refused without --allow-plugins (no spawn)")
    pq_ct = run("encrypt", "-r", pq_pub, data=plain)
    _, err, _ = run_err("decrypt", "-i", mock_id, data=pq_ct,
                        env={**plugin_env, "AGE_PLUGIN_MOCK_LOG": str(log)})
    check(b"plugins are disabled" in err and not log.exists(),
          "plugin identity refused without --allow-plugins (no spawn)")
    _, err, _ = run_err("recipient", "-i", mock_id)
    check(b"cannot derive a recipient string from a plugin identity" in err,
          "recipient command rejects plugin identities")

    # Classical plugin recipient/identity roundtrip and explicit opt-in policy.
    ct = run("encrypt", "--allow-plugins", "--allow-legacy", "-r", mock_rec, data=plain,
             env={**plugin_env_log, "AGE_PLUGIN_MOCK_LOG": str(log)})
    check(b"-> mock " in ct and json.loads(run("inspect", "--json", data=ct))["recipient_types"] == ["mock"],
          "plugin recipient emits plugin-defined stanza")
    check(run("decrypt", "--allow-plugins", "-i", mock_id, data=ct, env=plugin_env) == plain,
          "plugin recipient/identity roundtrip")
    _, err, _ = run_err("decrypt", "-i", mock_id, data=ct, env=plugin_env)
    check(b"plugins are disabled" in err, "plugin identity on decrypt still requires --allow-plugins")
    ct2 = run("encrypt", "--allow-plugins", "--allow-legacy", "-i", mock_id, data=plain, env=plugin_env)
    check(run("decrypt", "--allow-plugins", "-i", mock_id, data=ct2, env=plugin_env) == plain,
          "plugin identity as recipient (encrypt -i, add-identity)")
    _, err, _ = run_err("encrypt", "--allow-plugins", "-r", mock_rec, data=plain, env=plugin_env)
    check(b"classical encryption requires explicit opt-in" in err, "classical plugin requires --allow-legacy")
    _, err, _ = run_err("encrypt", "--allow-plugins", "--allow-legacy", "-r", mock_rec, "-r", pq_pub, data=plain,
                        env=plugin_env)
    check(b"incompatible recipients" in err, "classical plugin cannot be mixed with hybrid recipient")
    ct_mix = run("encrypt", "--allow-plugins", "--allow-legacy", "-r", mock_rec, "-r", legacy_pub, data=plain,
                 env=plugin_env)
    check(run("decrypt", "--allow-plugins", "-i", mock_id, data=ct_mix, env=plugin_env) == plain and
          run("decrypt", "-i", legacy_id, data=ct_mix) == plain, "classical plugin mixes with X25519")
    # Wrong identity payload is a clean no-match.
    wrong_mock = tmp / "mock_wrong.id"
    wrong_mock.write_text(plugin_identity("mock", b"other-payload") + "\n")
    run("decrypt", "--allow-plugins", "-i", wrong_mock, data=ct, env=plugin_env, ok=False)
    check(True, "plugin identity with different payload is a no-match")

    # Inspector decided the environment/cwd were clean and grease was ignored.
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    check(entries and all("AGE_PLUGIN_MOCK_LOG" in e["env_keys"] for e in entries) and
          all("SECRET_SHOULD_NOT_LEAK" not in e["env_keys"] for e in entries),
          "plugin receives a controlled environment (per-plugin allowlisted variables kept, unrelated variables dropped)")
    check(all(os.path.realpath(e["cwd"]) == os.path.realpath(D) for e in entries),
          "plugin working directory is the temporary directory, not the caller's cwd")
    check(all(all(u.startswith("grease-") for u in e["unknown"]) for e in entries),
          "plugin client sends only grease as unknown commands")

    # A plugin-declared "postquantum" label is never trusted: it does not waive
    # explicit opt-in, cannot satisfy a PQ-only policy, and cannot mix with
    # verified native hybrid recipients.
    pq_rec = plugin_recipient("mockpq", payload)
    pq_mock_id = tmp / "mockpq.id"
    pq_mock_id.write_text(plugin_identity("mockpq", payload) + "\n")
    _, err, _ = run_err("encrypt", "--allow-plugins", "-r", pq_rec, data=plain, env=plugin_env)
    check(b"classical encryption requires explicit opt-in" in err,
          "plugin postquantum label alone does not waive --allow-legacy")
    _, err, _ = run_err("encrypt", "--allow-plugins", "--allow-legacy", "-r", pq_rec, "-r", pq_pub, data=plain, env=plugin_env)
    check(b"can't mix post-quantum and classic recipients" in err,
          "PQ-labelled plugin recipient cannot be mixed with native hybrid recipients")
    _, err, _ = run_err("encrypt", "--profile", "hybrid-only", "--allow-plugins", "-r", pq_rec, data=plain,
                        env=plugin_env)
    check(b"hybrid-only policy" in err, "hybrid-only rejects plugin recipients even with a postquantum label")
    ct_pq_only = run("encrypt", "--allow-plugins", "--allow-legacy", "-r", pq_rec, data=plain, env=plugin_env)
    check(run("decrypt", "--allow-plugins", "-i", pq_mock_id, data=ct_pq_only, env=plugin_env) == plain,
          "plugin labelled postquantum round-trips under explicit compatibility opt-in")
    _, err, _ = run_err("decrypt", "--allow-plugins", "--require-pq", "-i", pq_mock_id, data=ct_pq_only,
                        env=plugin_env)
    check(b"hybrid-only policy" in err, "require-pq on decrypt rejects unknown plugin stanzas")

    # Labels must be identical sets across recipients.
    label_a = plugin_recipient("mocklabel", b"lk")
    label_b = plugin_recipient("mocklabelb", b"lk")
    label_diff = plugin_recipient("mocklabelsdiff", b"lk")
    label_dup = plugin_recipient("mockduplabels", b"lk")
    id_a = tmp / "label_a.id"
    id_b = tmp / "label_b.id"
    id_a.write_text(plugin_identity("mocklabel", b"lk") + "\n")
    id_b.write_text(plugin_identity("mocklabelb", b"lk") + "\n")
    ct_label = run("encrypt", "--allow-plugins", "--allow-legacy", "-r", label_a, "-r", label_b, data=plain,
                   env=plugin_env)
    check(run("decrypt", "--allow-plugins", "-i", id_a, data=ct_label, env=plugin_env) == plain and
          run("decrypt", "--allow-plugins", "-i", id_b, data=ct_label, env=plugin_env) == plain,
          "plugins with the same label set can be combined")
    _, err, _ = run_err("encrypt", "--allow-plugins", "--allow-legacy", "-r", label_a, "-r", label_diff, data=plain,
                        env=plugin_env)
    check(b"labels cannot be combined" in err, "plugins with different label sets cannot be combined")
    _, err, _ = run_err("encrypt", "--allow-plugins", "--allow-legacy", "-r", label_diff, "-r", pq_pub, data=plain,
                        env=plugin_env)
    check(b"can't mix post-quantum and classic recipients" in err, "non-PQ labelled plugin cannot mix with hybrid")
    _, err, _ = run_err("encrypt", "--allow-plugins", "--allow-legacy", "-r", label_dup, data=plain, env=plugin_env)
    check(b"duplicate labels" in err, "plugin duplicate labels rejected")

    # Unknown bi-directional plugin commands (including plugin grease) receive
    # "unsupported" and the state machine continues; plugin stderr is inherited.
    unk_rec = plugin_recipient("mockunknown", payload)
    unk_id = tmp / "mockunknown.id"
    unk_id.write_text(plugin_identity("mockunknown", payload) + "\n")
    ct_unk = run("encrypt", "--allow-plugins", "--allow-legacy", "-r", unk_rec, data=plain, env=plugin_env)
    check(run("decrypt", "--allow-plugins", "-i", unk_id, data=ct_unk, env=plugin_env) == plain,
          "unknown bi-directional plugin commands answered with unsupported and ignored")
    e = dict(os.environ)
    e["TMPDIR"] = d
    e.update(plugin_env)
    r = subprocess.run([str(EXE), "encrypt", "--allow-plugins", "--allow-legacy", "-r",
                        plugin_recipient("mockstderr", payload)], input=plain, capture_output=True, env=e, timeout=60)
    check(r.returncode == 0 and b"mock plugin diagnostic" in r.stderr,
          "plugin stderr is inherited and not mixed into the protocol")

    # Multiple stanzas from one plugin recipient.
    multi_rec = plugin_recipient("mockmulti", payload)
    multi_id = tmp / "mockmulti.id"
    multi_id.write_text(plugin_identity("mockmulti", payload) + "\n")
    ct_multi = run("encrypt", "--allow-plugins", "--allow-legacy", "-r", multi_rec, data=plain, env=plugin_env)
    info = json.loads(run("inspect", "--json", data=ct_multi))
    check(info["recipient_types"] == ["mock", "mock"] and
          run("decrypt", "--allow-plugins", "-i", multi_id, data=ct_multi, env=plugin_env) == plain,
          "plugin recipient may return multiple stanzas")

    # Protocol error paths: missing/failing/malformed/slow plugins.
    for variant, needle, label in (("mockerr", b"mock failure message", "plugin error command surfaced"),
                                   ("mockexit", b"plugin", "plugin exiting early reported"),
                                   ("mockbadproto", b"malformed plugin stanza", "malformed plugin protocol rejected"),
                                   ("mockbigline", b"exceeds limit", "oversized plugin protocol line rejected")):
        rec = plugin_recipient(variant, payload)
        _, err, _ = run_err("encrypt", "--allow-plugins", "--allow-legacy", "-r", rec, data=plain, env=plugin_env)
        check(needle in err, label)
    out = tmp / "hang_out"
    _, err, _ = run_err("encrypt", "--allow-plugins", "--allow-legacy", "-r", plugin_recipient("mockhang", payload),
                        "-o", out, data=plain,
                        env={**plugin_env, "BLOOM_SEAL_PLUGIN_TIMEOUT_MS": "300"})
    check(b"timed out" in err and not out.exists(), "hanging plugin times out without publishing output")
    # identity-v1 error paths.
    for variant, needle, label in (("mockerr", b"mock failure message", "identity plugin error command surfaced"),
                                   ("mockexit", b"plugin", "identity plugin early exit reported"),
                                   ("mockbadproto", b"malformed plugin stanza", "identity malformed protocol rejected"),
                                   ("mockwronglen", b"invalid file key length", "plugin wrong file key length rejected"),
                                   ("mockdupkey", b"duplicate file-key", "plugin duplicate file-key rejected")):
        bad_id = tmp / f"{variant}.id"
        bad_id.write_text(plugin_identity(variant, payload) + "\n")
        out = tmp / f"{variant}_out"
        _, err, _ = run_err("decrypt", "--allow-plugins", "-i", bad_id, "-o", out, data=ct, env=plugin_env)
        check(needle in err and not out.exists(), label)
    _, err, _ = run_err("encrypt", "--allow-plugins", "--allow-legacy", "-r",
                        plugin_recipient("nonexistentplugin", b""), data=plain, env=plugin_env)
    check(b"not found" in err, "missing plugin binary reported clearly")

    # Interactive plugin UI (msg, confirm, request-secret) over /dev/tty.
    ui_rec = plugin_recipient("mockui", payload)
    ui_id = tmp / "mockui.id"
    ui_id.write_text(plugin_identity("mockui", payload) + "\n")
    ui_ct = tmp / "ui.age"
    rc, out, err, tty = run_pty(["encrypt", "--allow-plugins", "--allow-legacy", "-r", ui_rec, "-o", ui_ct, plain_file],
                                ["yes", "1234"], env=plugin_env)
    check(rc == 0 and b"mock message for user" in err and "[Yes/No]" in tty and "Enter mock PIN" in tty,
          "plugin msg/confirm/request-secret handled via terminal prompts")
    rc, out, err, tty = run_pty(["decrypt", "--allow-plugins", "-i", ui_id, "-o", "-", ui_ct], ["token"],
                                env=plugin_env)
    check(rc == 0 and out == plain and "Enter mock token" in tty and b"mock decrypt message" in err,
          "plugin UI encryption output decrypts via interactive plugin identity")
    ui_bad = tmp / "ui_bad.age"
    rc, out, err, tty = run_pty(["encrypt", "--allow-plugins", "--allow-legacy", "-r", ui_rec, "-o", ui_bad, plain_file],
                                ["no"], env=plugin_env)
    check(rc != 0 and b"confirmation declined" in err and not ui_bad.exists(),
          "plugin confirm with 'no' rejects encryption")
    rc, out, err, tty = run_pty(["encrypt", "--allow-plugins", "--allow-legacy", "-r", ui_rec, "-o", ui_bad, plain_file],
                                ["yes", "0000"], env=plugin_env)
    check(rc != 0 and b"incorrect mock PIN" in err and not ui_bad.exists(),
          "plugin request-secret wrong value rejects encryption")
    # Interactive identity-v1 request-public prompt also works.
    pty_ct = run("encrypt", "--allow-plugins", "--allow-legacy", "-r", plugin_recipient("mock", payload), data=plain,
                 env=plugin_env)
    pub_ui_rec = plugin_recipient("mockui", payload)
    rc, out, err, tty = run_pty(["encrypt", "--allow-plugins", "--allow-legacy", "-r", pub_ui_rec, "-o",
                                 tmp / "ui2.age", plain_file], ["yes", "1234"], env=plugin_env)
    ui_ct2 = (tmp / "ui2.age").read_bytes()
    rc, out, err, tty = run_pty(["decrypt", "--allow-plugins", "-i", ui_id, "-o", "-", tmp / "ui2.age"], ["token"],
                                env=plugin_env)
    check(rc == 0 and out == plain and "Enter mock token" in tty,
          "plugin identity request-public prompt via /dev/tty")
    # Non-interactive decrypt of a mockui stanza fails cleanly (no terminal).
    r = subprocess.run([str(EXE), "decrypt", "--allow-plugins", "-i", str(ui_id), str(tmp / "ui2.age")],
                       capture_output=True, env={**os.environ, **plugin_env, "TMPDIR": d}, timeout=60,
                       stdin=subprocess.DEVNULL, start_new_session=True)
    check(r.returncode != 0 and b"no terminal" in r.stderr or b"confirmation" in r.stderr or b"plugin" in r.stderr,
          "plugin UI without a terminal fails cleanly")

    # Relative PATH entries and the current working directory are never searched.
    evil_dir = tmp / "evil"
    evil_dir.mkdir()
    marker = tmp / "pwned"
    evil_script = evil_dir / "bloom-seal-plugin-mock"
    evil_script.write_text("#!/bin/sh\n: > " + shlex_quote(str(marker)) + "\nexit 0\n")
    evil_script.chmod(0o755)
    safe_path = str(tmp / "emptybin")
    os.makedirs(safe_path, exist_ok=True)
    _, err, _ = run_err("encrypt", "--allow-plugins", "--allow-legacy", "-r", mock_rec, data=plain,
                        cwd=evil_dir, env={"PATH": f".:{safe_path}"})
    check(not marker.exists() and b"not found" in err,
          "plugin search ignores relative PATH entries and the current working directory")
    # An executable plugin on an absolute PATH entry is found and executed.
    marker.unlink(missing_ok=True)
    evil_script.write_text("#!/bin/sh\n: > " + shlex_quote(str(marker)) + "\nexit 1\n")
    _, err, _ = run_err("encrypt", "--allow-plugins", "--allow-legacy", "-r", mock_rec, data=plain,
                        env={"PATH": f"{evil_dir}:{safe_path}"})
    check(marker.exists() and b"plugin" in err, "absolute PATH entry plugin is executed")
    # Clean environment check via the mock log (run without unrelated env variables).
    log2 = tmp / "mock2.log"
    run("encrypt", "--allow-plugins", "--allow-legacy", "-r", mock_rec, data=plain,
        env={**plugin_env_log, "AGE_PLUGIN_MOCK_LOG": str(log2), "SECRET_SHOULD_NOT_LEAK": "leak-me"})
    entries = [json.loads(line) for line in log2.read_text().splitlines()]
    check(entries and all("SECRET_SHOULD_NOT_LEAK" not in e["env_keys"] for e in entries) and
          all("AGE_PLUGIN_MOCK_LOG" in e["env_keys"] for e in entries),
          "unrelated environment variables are not passed to plugins")
    check(entries and all(os.path.realpath(e["cwd"]) == os.path.realpath(D) for e in entries),
          "plugin cwd is controlled by the client")

print(f"{count} checks passed, {skipped} skipped")
