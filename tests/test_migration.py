#!/usr/bin/env python3
"""Migration/rekey CLI tests: passphrase sources and targets, recipient and
identity files, policy evaluation after authenticated verification, inventory
and dry-run reporting, explicit no-clobber outputs, fresh keys/nonces, output
verification and plugins with explicit consent.

Usage: test_migration.py <bloom-seal>
"""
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

TAG_CLASSIC = "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"
TAG_HYBRID = "age1tagpq1m3e4wvp6hzcrn9exhy0ae3xfx2sjymp594k3tg7j4dpmj922we65vtnmrt2pyallax8669zqkr2pmfchptr4n38kug2xmcmp3adk2lnjqu00x5kxz5pvhmrltvfh9wuq973pcx35cnq8syn9qd3tzpehgztl4xpzr3tpd67g8af9trnjpc05gh7wu536aq4qt2y8zhsm4tvrfpsfl36qs5fpzysnk3sp9w77qzeg49357xex40v4s2lvt620swyys7u8yxdcnu4rkkwxdmt55gsuc3h5c5swahnegjgqwc60hn085ec3sjztwm45l44y3j2at9t6v9zra4ek3kek6waecqm98yaxl37w0d2zra626nz63jdm5sg59w7lyptw83zm6fntd8d0x03a9z6h9prfgpygzar6zrxjcrt4cdctk2mhf95s4a6v4zklfd49xhpsaeujm57thx2x3e3hwzc86ftfhmq5mkxxz3d6r8ws24xj4qfn73eyezg2wy094e3why592pghz27ruq3vkyegrv80eftnw9wqzwgvnwyseaus0yt84fylzrpzp6x2fguxuqjmgudr8xd33qm30evdpxd3jvjg8qh4q60kyq80jgff369k7nrepdc38grd2dava520excqp0ey0x39khx8ry03yffcatgv84fsx5j49djpapedsy693zute5xv5g2ewzrlj5se7akvkc4g4vmzhputpq8eyj9wz5dz6qtn7g3cfpd95nahw4ytspan0feyye04dcylv24ege7zkaj004gjwcxqxfqu2quawa83sx452jqjn8t48czp0xspwgnmvjyhttzzy6nhq8xzkdwnvsfefkwva6asrqc93zjn4rly5gnlv93xy3uzmr39szvjnf63426qzyeyvguc4vdcquwgsxgq236afcpqz866ny4tn7ckc0umefj242rt5vtvwqzzrvfev2mpvqcufp9pqvefyv4ftyuhgausfzuaadsczeykmft5wv3frzgrcp9ztr93h478ke4t86spp2uhyjkj73mp9g92ddk2fpv7v3njzsqgwhq3789sqrgkskehn0zjscckhwftyq4vet7vrlx2hs5kd9cwnq6t0djffhh3zquh4j3p0yaj9z2rc9wykg0usqw7983rrgur9jg8rnnqypwcz2lyclnnc705fc5g3an93ps60q6mxqp85u0ewtxdjlqcks84yduft0a0g6e7naew3v9u2d08knarvajn8q3gq9pgxde3s7nx94lus48wwvw2xjm7k82tvylec2393jdsuvch2xpe77w8hpv9nvsxfsrs270njpmfvpmgyk2cffl9tjp3qqcc4dfkf5rme2dg0x7ew8g39www5smm705q5da4eqvnqwrkavtq6xje9ss38hnkglz4eddz8f5qruvqmq2ff9l22gwkv8h432rdkysy0grkul8e2fedvkyyapfxt760udcgu92m54wl9yavmj4ga3ph9r5n99cjrq6wj5v33x33fe5vkjvfwnnt40wuv2hyexc9f4ylyqv9ldqq9epd4yuv8vrsfx2qy2kqz08kqhnzspy6s0x8fa5c2xkg5y2q0rvz4vnk7rp0acg6eksc3t7cxnn8y7glkjsqja3p56uz6vvhcw55d3ysad0hvsqxpjnc7svenf2gc5xn5kyr0et2vvyruxlnpqcdpqh9pzplumy5yzjxftyzh9ujfw0jq7ee60zx2x23p0jzyh9dvmly8p9h9ysptlqu7kwnejd65dnr75a0np2fvke8xen38r57w6z3wz3mycjmmn267wwxndfh9jdps7uxtct2wwfgamkpa5ap8s96lhfjztpwcm6fguhphu38yunu2v4vz3syzrvgwtqpemkewzp766nyu6texxvjlaemnhyyqutkcy6a42vqfsz49rw5wr4gt70r4vdaasehqjg46fnyts4sthrxadfllha3avu49wsj2c4jx"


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
                       timeout=180, env=base_env(env))
    if ok and r.returncode != 0:
        raise AssertionError(f"{args[0]} failed rc={r.returncode}: {r.stderr.decode(errors='replace')[:400]}")
    return r


def must(*args, **kw):
    return run(list(args), **kw)


def expect(args, code, needle=None, name=None, data=b"", stdout_empty=True, env=None):
    r = run(args, data=data, ok=False, env=env)
    label = name or f"{' '.join(map(str, args))[:70]} -> exit {code}"
    if r.returncode != code:
        raise AssertionError(f"{label}: expected exit {code}, got {r.returncode}; stderr={r.stderr.decode(errors='replace')[:400]}")
    if needle is not None and needle.encode() not in r.stderr:
        raise AssertionError(f"{label}: missing {needle!r} in stderr {r.stderr.decode(errors='replace')[:400]}")
    if stdout_empty and r.stdout:
        raise AssertionError(f"{label}: failure leaked stdout ({len(r.stdout)} bytes)")
    check(True, label)
    return r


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


def plain(n):
    return bytes((i * 73 + 19) & 0xff for i in range(n))


with tempfile.TemporaryDirectory(dir=os.environ.get("TEST_TMPDIR", str(EXE.parent))) as d:
    D = d
    os.environ["TMPDIR"] = d
    tmp = Path(d)
    pq_id, other_id, legacy_id = tmp / "pq.id", tmp / "other.id", tmp / "legacy.id"
    for path, extra in ((pq_id, []), (other_id, []), (legacy_id, ["--legacy"])):
        must("keygen", *extra, "-o", path)
    pq_pub = must("recipient", "-i", pq_id).stdout.decode().strip()
    other_pub = must("recipient", "-i", other_id).stdout.decode().strip()
    legacy_pub = must("recipient", "-i", legacy_id).stdout.decode().strip()

    body = plain(131195)  # three chunks: two full + short final
    plain_file = tmp / "plain.bin"
    plain_file.write_bytes(body)
    pq_source = tmp / "pq_source.age"
    must("encrypt", "-r", pq_pub, "-o", pq_source, plain_file)
    pq_source_bytes = pq_source.read_bytes()
    legacy_source = tmp / "legacy_source.age"
    must("encrypt", "--allow-legacy", "-r", legacy_pub, "-o", legacy_source, plain_file)
    legacy_bytes = legacy_source.read_bytes()

    src_pw, dst_pw, wrong_pw = tmp / "src.pw", tmp / "dst.pw", tmp / "wrong.pw"
    src_pw.write_text("migration-source-passphrase\n")
    dst_pw.write_text("migration-target-passphrase\n")
    wrong_pw.write_text("migration-wrong-passphrase\n")
    pass_source = tmp / "pass_source.age"
    must("encrypt", "--passphrase-file", src_pw, "-o", pass_source, plain_file)
    pass_source_bytes = pass_source.read_bytes()

    def decrypts(path, *cred):
        return must("decrypt", *cred, path).stdout == body

    # ------------------------------------------------------------------
    # Passphrase sources and targets; fresh encryption and source safety.
    # ------------------------------------------------------------------
    out = tmp / "pass_to_pq.age"
    r = must("rekey", "--passphrase-file", src_pw, "-r", pq_pub, "-o", out, pass_source)
    check(decrypts(out, "-i", pq_id) and b"Rekeyed" in r.stderr and
          b"not modified or revoked" in r.stderr and b"old copies remain decryptable" in r.stderr,
          "rekey from passphrase source to recipient succeeds and warns old copies are not revoked")
    check(pass_source.read_bytes() == pass_source_bytes and
          decrypts(pass_source, "--passphrase-file", src_pw),
          "rekey leaves the passphrase source untouched and still decryptable with the old passphrase")
    check(out.read_bytes() != pass_source_bytes and
          json.loads(must("inspect", "--json", out).stdout)["recipient_types"] == ["mlkem768x25519"],
          "rekey output uses fresh ciphertext and the target recipient stanza")

    out = tmp / "pq_to_pass.age"
    r = must("rekey", "-i", pq_id, "--to-passphrase-file", dst_pw, "-o", out, pq_source)
    check(pq_source.read_bytes() == pq_source_bytes, "rekey leaves the recipient-encrypted source untouched")
    check(decrypts(out, "--passphrase-file", dst_pw) and b"round-trip verified" in r.stderr and
          b"-> scrypt " in out.read_bytes()[:200],
          "rekey from recipient source to passphrase target is round-trip verified before publication")
    expect(["decrypt", "-i", pq_id, out], 3, "incorrect passphrase",
           "rekeyed passphrase output is not decryptable by the old recipient identity")
    expect(["decrypt", "--passphrase-file", src_pw, out], 3, "incorrect passphrase",
           "rekeyed passphrase output is not decryptable by an unrelated passphrase")
    out2 = tmp / "pq_to_pass2.age"
    must("rekey", "-i", pq_id, "--to-passphrase-file", dst_pw, "-o", out2, pq_source)
    def scrypt_salt(path):
        for line in path.read_bytes().split(b"\n"):
            if line.startswith(b"-> scrypt "):
                return line.split(b" ")[2]
        return None
    check(out.read_bytes() != out2.read_bytes() and scrypt_salt(out) != scrypt_salt(out2) and
          decrypts(out, "--passphrase-file", dst_pw) and decrypts(out2, "--passphrase-file", dst_pw),
          "separate passphrase rekeys use fresh scrypt salts, file keys and nonces")

    out = tmp / "pass_to_pass.age"
    must("rekey", "--passphrase-file", src_pw, "--to-passphrase-file", dst_pw, "-o", out, pass_source)
    check(pass_source.read_bytes() == pass_source_bytes and
          decrypts(out, "--passphrase-file", dst_pw) and b"-> scrypt " in out.read_bytes()[:200],
          "rekey from passphrase source to passphrase target works")
    expect(["decrypt", "--passphrase-file", src_pw, out], 3, "incorrect passphrase",
           "passphrase-to-passphrase rekey output rejects the old passphrase")
    check(decrypts(pass_source, "--passphrase-file", src_pw),
          "passphrase source still decrypts with the old passphrase after rotation")

    # Fresh recipient rekeys: different ephemeral/file key/salt every time.
    out1, out2 = tmp / "fresh1.age", tmp / "fresh2.age"
    must("rekey", "-i", pq_id, "-r", pq_pub, "-o", out1, pq_source)
    must("rekey", "-i", pq_id, "-r", pq_pub, "-o", out2, pq_source)
    check(out1.read_bytes() != out2.read_bytes() and
          out1.read_bytes() != pq_source_bytes and out2.read_bytes() != pq_source_bytes and
          decrypts(out1, "-i", pq_id) and decrypts(out2, "-i", pq_id) and
          pq_source.read_bytes() == pq_source_bytes,
          "repeated rekeys produce fresh ciphertexts that both decrypt and leave the source intact")

    # Passphrase option validation.
    expect(["rekey", "-p", "-i", pq_id, "-r", pq_pub, pq_source], 2, "passphrase cannot be mixed with keys",
           "rekey rejects source passphrase mixed with source identities")
    expect(["rekey", "-i", pq_id, "--to-passphrase", "-r", pq_pub, pq_source], 2,
           "target passphrase cannot be mixed with new recipients",
           "rekey rejects target passphrase mixed with new recipients")
    expect(["rekey", "-i", pq_id, "--to-passphrase-file", dst_pw, "-r", pq_pub, pq_source], 2,
           "target passphrase cannot be mixed with new recipients",
           "rekey rejects --to-passphrase-file mixed with new recipients")
    expect(["rekey", "-r", pq_pub, pq_source], 2, "old identity required",
           "rekey requires a source identity or passphrase")
    expect(["rekey", "-p", pq_source], 2, "new recipients required",
           "rekey requires new recipients or target passphrase")
    expect(["rekey", "-i", pq_id, "--to-passphrase-file", dst_pw, "--generate-passphrase", pq_source], 2,
           "--generate-passphrase is only valid with encrypt", "rekey rejects --generate-passphrase")
    expect(["rekey", "-i", pq_id, "--to-passphrase-file", dst_pw, "-o", tmp / "never.age",
            "--profile", "hybrid-only", pq_source], 4, "passphrase profile cannot satisfy hybrid-only policy",
           "hybrid-only refuses passphrase rekey target before deriving scrypt")
    check(not (tmp / "never.age").exists(), "refused hybrid-only passphrase rekey publishes nothing")
    expect(["rekey", "-i", pq_id, "--to-passphrase-file", dst_pw, "-o", tmp / "never.age",
            "--scrypt-max-log-n", 16, pq_source], 4, "scrypt work factor exceeds policy limit",
           "scrypt work factor limit refuses passphrase rekey target")
    check(not (tmp / "never.age").exists(), "refused scrypt-limited rekey publishes nothing")

    # ------------------------------------------------------------------
    # Explicit destinations and no-clobber.
    # ------------------------------------------------------------------
    existing = tmp / "existing.age"
    existing.write_bytes(b"keep-me")
    expect(["rekey", "-i", pq_id, "-r", pq_pub, "-o", existing, pq_source], 1,
           "existing files are never overwritten", "rekey never overwrites an existing output")
    check(existing.read_bytes() == b"keep-me", "existing output is unchanged after refused rekey")
    expect(["rekey", "-i", pq_id, "-r", pq_pub, "-o", pq_source, pq_source], 1,
           "input and output refer to the same file", "rekey refuses in-place output over the input")
    check(pq_source.read_bytes() == pq_source_bytes, "input is unchanged after in-place rekey refusal")
    dangling = tmp / "dangling.age"
    os.symlink(tmp / "nonexistent-target", dangling)
    expect(["rekey", "-i", pq_id, "-r", pq_pub, "-o", dangling, pq_source], 1,
           "existing files are never overwritten", "rekey refuses a dangling symlink output")
    check(not (tmp / "nonexistent-target").exists(), "dangling symlink target is not created")
    expect(["rekey", "-i", pq_id, "-r", pq_pub, "-o", tmp / "nodir" / "x.age", pq_source], 1,
           "output directory is not accessible", "rekey refuses a missing output directory")
    r = must("rekey", "-i", pq_id, "-r", pq_pub, pq_source)
    check(r.stdout.startswith(b"age-encryption.org/v1\n") and
          must("decrypt", "-i", pq_id, data=r.stdout).stdout == body and b"not modified or revoked" in r.stderr,
          "rekey to stdout stages ciphertext and prints the non-revocation notice to stderr")

    # ------------------------------------------------------------------
    # Authenticated policy evaluation and deferred warnings.
    # ------------------------------------------------------------------
    tampered = tmp / "tampered_legacy.age"
    bad = bytearray(legacy_bytes)
    bad[-1] ^= 1
    tampered.write_bytes(bytes(bad))
    r = expect(["rekey", "-i", legacy_id, "-r", pq_pub, "-o", tmp / "tampered_out.age", tampered], 3,
               "payload authentication failed", "tampered legacy source fails rekey authentication")
    check(b"deprecated classical recipient type" not in r.stderr and
          not (tmp / "tampered_out.age").exists(),
          "unauthenticated source header produces no policy/deprecation judgment and no output")
    expect(["rekey", "-i", legacy_id, "-r", legacy_pub, tampered], 3, "payload authentication failed",
           "tampered source fails authentication before target policy is evaluated (exit 3, not 4)")
    expect(["rekey", "-i", legacy_id, "-r", pq_pub, "--profile", "legacy-decrypt-only", tampered], 3,
           "payload authentication failed", "tampered source is authenticated before legacy-decrypt-only refusal")
    expect(["rekey", "-i", legacy_id, "-r", pq_pub, "--dry-run", tampered], 3,
           "payload authentication failed", "dry-run authenticates the source before reporting")
    expect(["rekey", "-i", legacy_id, "--inventory", "-r", pq_pub, tampered], 3,
           "payload authentication failed", "inventory authenticates the source and prints no partial report")

    # Valid legacy source: deprecation warning appears only after verification,
    # before the target policy refusal.
    r = expect(["rekey", "-i", legacy_id, "-r", legacy_pub, legacy_source], 4,
               "classical encryption requires explicit opt-in",
               "valid legacy source is authenticated before classical target refusal")
    check(b"deprecated classical recipient type(s): X25519" in r.stderr,
          "authenticated legacy source emits its deprecation warning before target refusal")
    r = must("rekey", "-i", legacy_id, "-r", pq_pub, "-o", tmp / "upgraded.age", legacy_source)
    check(b"deprecated classical recipient type(s): X25519" in r.stderr and
          decrypts(tmp / "upgraded.age", "-i", pq_id) and
          decrypts(legacy_source, "-i", legacy_id) and b"not modified or revoked" in r.stderr,
          "legacy-to-hybrid migration warns after authentication and leaves source decryptable")
    expect(["decrypt", "-i", legacy_id, tmp / "upgraded.age"], 3, "no matching identity",
           "migrated hybrid output cannot be decrypted by the old legacy identity")
    expect(["rekey", "-i", pq_id, "-r", pq_pub, "--profile", "legacy-decrypt-only",
            "-o", tmp / "ldo.age", pq_source], 4, "permits decryption only",
           "legacy-decrypt-only refuses rekey after authenticating the source")
    check(not (tmp / "ldo.age").exists(), "legacy-decrypt-only rekey publishes nothing")
    r = must("rekey", "-i", pq_id, "-r", pq_pub, "--profile", "hybrid-only", "-o", tmp / "ho.age", pq_source)
    check(decrypts(tmp / "ho.age", "--profile", "hybrid-only", "-i", pq_id),
          "rekey --profile hybrid-only produces hybrid-only output")
    expect(["rekey", "-i", pq_id, "-r", legacy_pub, "--allow-legacy", "--profile", "hybrid-only",
            "-o", tmp / "ho_legacy.age", pq_source], 4, "classical encryption requires explicit opt-in",
           "hybrid-only refuses classical target even with --allow-legacy")
    expect(["rekey", "-i", pq_id, "-r", legacy_pub, "-o", tmp / "classical_out.age", pq_source], 4,
           "classical encryption requires explicit opt-in", "classical target requires --allow-legacy")
    check(not (tmp / "classical_out.age").exists(), "refused classical target publishes nothing")

    # ------------------------------------------------------------------
    # Inventory mode (one and multiple inputs).
    # ------------------------------------------------------------------
    r = must("rekey", "-i", legacy_id, "-r", pq_pub, "--inventory", legacy_source)
    check(b"inventory:" in r.stdout and b"authenticated 131195 bytes" in r.stdout and
          b"deprecated: [X25519]" in r.stdout and b"all_hybrid_pq: false" in r.stdout and
          b"no output written" in r.stdout and
          b"deprecated classical recipient type(s): X25519" in r.stderr and
          legacy_source.read_bytes() == legacy_bytes,
          "inventory authenticates and classifies a legacy source without writing output")
    r = must("rekey", "-i", pq_id, "-r", pq_pub, "--inventory", "--json", pq_source)
    arr = json.loads(r.stdout)
    j = arr[0]
    check(isinstance(arr, list) and len(arr) == 1 and j["input"] == str(pq_source) and
          j["mode"] == "inventory" and j["authenticated"] is True and j["source_classified"] is True and
          j["source"]["recipient_types"] == ["mlkem768x25519"] and j["source"]["deprecated_recipient_types"] == [] and
          j["source"]["unknown_recipient_types"] == [] and j["source"]["all_hybrid_pq"] is True and
          j["plaintext_size"] == len(body) and j["target"]["type"] == "recipients" and
          j["target"]["recipient_count"] == 1 and
          j["target"]["recipients"] == [{"kind": "hybrid-xwing", "post_quantum": True, "deprecated": False}] and
          j["would_encrypt"] is True and j["output_written"] is False and
          pq_source.read_bytes() == pq_source_bytes,
          "inventory --json reports authenticated source classification and target plan")
    before = set(p.name for p in tmp.iterdir())
    r = must("rekey", "-i", pq_id, "-r", pq_pub, "--inventory", "--json", pq_source, pq_source)
    arr = json.loads(r.stdout)
    check(len(arr) == 2 and all(a["output_written"] is False and a["plaintext_size"] == len(body) for a in arr) and
          set(p.name for p in tmp.iterdir()) == before,
          "inventory accepts multiple INPUT files and writes no files")
    expect(["rekey", "-i", pq_id, "-r", pq_pub, "--inventory", "--json", pq_source, pq_source,
            "-"], 2, "stdin ('-') cannot be combined with other INPUT files",
           "inventory rejects stdin mixed with file inputs")
    expect(["rekey", "-i", pq_id, "-r", pq_pub, pq_source, pq_source], 2,
           "multiple INPUT files require --dry-run or --inventory",
           "real rekey rejects multiple inputs without --inventory/--dry-run")
    expect(["rekey", "-i", pq_id, "-r", pq_pub, "--inventory", "-o", tmp / "inv.age", pq_source], 2,
           "--output is not applicable to rekey --dry-run or --inventory", "inventory rejects --output")
    expect(["rekey", "-i", pq_id, "-r", pq_pub, "--dry-run", "--inventory", pq_source], 2,
           "--dry-run and --inventory cannot be combined", "dry-run and inventory are mutually exclusive")
    expect(["rekey", "-i", pq_id, "-r", pq_pub, "--json", pq_source], 2,
           "--json is only valid with inspect, range or rekey --inventory/--dry-run",
           "rekey --json requires --inventory or --dry-run")
    expect(["rekey", "-i", other_id, "-r", pq_pub, "--inventory", pq_source], 3, "no matching identity",
           "inventory with the wrong identity exits 3")

    # ------------------------------------------------------------------
    # Dry-run mode.
    # ------------------------------------------------------------------
    rec_file = tmp / "recipients.txt"
    rec_file.write_bytes(b"# target recipients\r\n\r\n" + pq_pub.encode() + b"\r\n")
    r = must("rekey", "-i", pq_id, "-R", rec_file, "--dry-run", pq_source)
    check(b"dry-run:" in r.stdout and b"authenticated 131195 bytes" in r.stdout and
          b"fresh re-encryption validated" in r.stdout and b"no output written" in r.stdout and
          pq_source.read_bytes() == pq_source_bytes and
          not any(p.name.startswith("dry") or p.name.endswith(".dry") for p in tmp.iterdir()),
          "dry-run validates fresh re-encryption with a recipient file and writes no output")
    r = must("rekey", "-i", pq_id, "-r", pq_pub, "--dry-run", "--json", pq_source)
    arr = json.loads(r.stdout)
    j = arr[0]
    check(j["mode"] == "dry-run" and j["authenticated"] is True and j["plaintext_size"] == len(body) and
          j["would_encrypt"] is True and j["output_written"] is False and j["source"]["all_hybrid_pq"] is True,
          "dry-run --json reports the validated plan without writing output")
    r = must("rekey", "-i", pq_id, "-r", pq_pub, "--dry-run", pq_source)
    check(b"dry-run:" in r.stdout and b"no output written" in r.stdout and r.stderr == b"" and
          pq_source.read_bytes() == pq_source_bytes,
          "dry-run without --json reports on stdout with empty stderr")
    expect(["rekey", "-i", pq_id, "-r", legacy_pub, "--dry-run", pq_source], 4,
           "classical encryption requires explicit opt-in",
           "dry-run still refuses policy-violating targets (exit 4)")
    expect(["rekey", "-i", legacy_id, "-r", legacy_pub, "--dry-run", tampered], 3,
           "payload authentication failed", "dry-run with tampered source fails authentication before target policy")
    expect(["rekey", "-i", pq_id, "-r", pq_pub, "--dry-run", "-o", tmp / "dry_nope.age", pq_source], 2,
           "--output is not applicable to rekey --dry-run or --inventory",
           "dry-run rejects --output and never creates it")
    check(not (tmp / "dry_nope.age").exists(), "refused dry-run --output creates no file")
    r = must("rekey", "-i", pq_id, "--to-passphrase", "--dry-run", pq_source)
    check(b"passphrase (policy valid; passphrase not requested in dry-run)" in r.stdout and
          b"no output written" in r.stdout,
          "dry-run with a passphrase target validates policy without prompting for the new passphrase")
    r = must("rekey", "-i", pq_id, "--to-passphrase-file", tmp / "missing-target-password", "--dry-run", pq_source)
    check(b"passphrase (policy valid; passphrase not requested in dry-run)" in r.stdout and
          not (tmp / "missing-target-password").exists(),
          "dry-run with --to-passphrase-file does not read or require the target passphrase file")
    expect(["rekey", "-i", pq_id, "--to-passphrase", "--profile", "hybrid-only", "--dry-run", pq_source], 4,
           "passphrase profile cannot satisfy hybrid-only policy",
           "dry-run refuses a passphrase target under hybrid-only after source authentication")
    r = must("rekey", "-i", pq_id, "--to-passphrase", "--inventory", "--json", pq_source)
    j = json.loads(r.stdout)[0]
    check(j["mode"] == "inventory" and j["target"]["type"] == "passphrase" and
          j["target"]["passphrase"] is True and j["target"]["scrypt_log_n"] == 18 and
          j["target"]["recipient_count"] == 0 and j["output_written"] is False,
          "inventory reports a passphrase target policy without deriving scrypt or prompting")
    expect(["rekey", "-i", pq_id, "--to-passphrase", "--profile", "hybrid-only", "--inventory", pq_source], 4,
           "passphrase profile cannot satisfy hybrid-only policy",
           "inventory refuses a passphrase target under hybrid-only after source authentication")

    # ------------------------------------------------------------------
    # Identity and recipient files; SSH, tagged and plugin recipients.
    # ------------------------------------------------------------------
    bundle = tmp / "bundle.id"
    bundle.write_bytes(b"# two identities, matching one second\n" + other_id.read_bytes() + pq_id.read_bytes())
    r = must("rekey", "-i", bundle, "-R", rec_file, "-o", tmp / "bundle_out.age", pq_source)
    check(decrypts(tmp / "bundle_out.age", "-i", pq_id), "rekey accepts an identity file with multiple identities")
    expect(["rekey", "-i", other_id, "-r", pq_pub, "-o", tmp / "wrong_out.age", pq_source], 3,
           "no matching identity", "rekey with a non-matching identity exits 3")
    check(not (tmp / "wrong_out.age").exists(), "failed rekey publishes nothing")
    # Armored source and armored output.
    armored_source = tmp / "armored_source.age"
    must("encrypt", "-r", pq_pub, "-a", "-o", armored_source, plain_file)
    r = must("rekey", "-i", pq_id, "-r", pq_pub, "-o", tmp / "from_armored.age", armored_source)
    check(decrypts(tmp / "from_armored.age", "-i", pq_id),
          "rekey accepts an armored source and writes binary output")
    r = must("rekey", "-i", pq_id, "-r", pq_pub, "-a", "-o", tmp / "armored_out.age", pq_source)
    check((tmp / "armored_out.age").read_bytes().startswith(b"-----BEGIN AGE ENCRYPTED FILE-----\n") and
          decrypts(tmp / "armored_out.age", "-i", pq_id),
          "rekey -a writes verified armored output that decrypts")
    r = must("rekey", "-i", pq_id, "-r", pq_pub, "-a", pq_source)
    check(r.stdout.startswith(b"-----BEGIN AGE ENCRYPTED FILE-----\n") and
          must("decrypt", "-i", pq_id, data=r.stdout).stdout == body,
          "rekey -a to stdout writes verified armor")

    ssh_keygen = shutil.which("ssh-keygen")
    if ssh_keygen is None:
        skip("SSH migration checks", "ssh-keygen not found on PATH")
    else:
        ssh_key = tmp / "ssh_ed25519"
        subprocess.run([ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-C", "migration@test",
                        "-f", str(ssh_key)], check=True, capture_output=True)
        ssh_pub = " ".join(Path(str(ssh_key) + ".pub").read_text().split()[:2])
        ssh_source = tmp / "ssh_source.age"
        must("encrypt", "--allow-legacy", "-r", ssh_pub, "-o", ssh_source, plain_file)
        r = must("rekey", "-i", ssh_key, "-r", pq_pub, "-o", tmp / "ssh_to_pq.age", ssh_source)
        check(b"deprecated classical recipient type(s): ssh-ed25519" in r.stderr and
              decrypts(tmp / "ssh_to_pq.age", "-i", pq_id),
              "rekey from an SSH identity source to a hybrid recipient works and warns after authentication")
        r = must("rekey", "-i", pq_id, "-r", ssh_pub, "--allow-legacy", "-o", tmp / "pq_to_ssh.age", pq_source)
        check(b"ssh-ed25519 is a deprecated classical recipient type" in r.stderr and
              decrypts(tmp / "pq_to_ssh.age", "-i", ssh_key),
              "rekey to an SSH recipient requires --allow-legacy, warns and round-trips")
        expect(["rekey", "-i", pq_id, "-r", ssh_pub, "-o", tmp / "ssh_refused.age", pq_source], 4,
               "classical encryption requires explicit opt-in", "SSH target without --allow-legacy is refused")
        expect(["rekey", "-i", pq_id, "-r", ssh_pub, "--allow-legacy", "--profile", "hybrid-only",
                "-o", tmp / "ssh_ho.age", pq_source], 4, "classical encryption requires explicit opt-in",
               "hybrid-only refuses SSH target even with --allow-legacy")
        check(not (tmp / "ssh_refused.age").exists() and not (tmp / "ssh_ho.age").exists(),
              "refused SSH target rekeys publish nothing")

    # Tagged hardware recipients (public encodings; no software identity).
    r = must("rekey", "-i", pq_id, "-r", TAG_HYBRID, "-o", tmp / "tag_hybrid.age", pq_source)
    check(json.loads(must("inspect", "--json", tmp / "tag_hybrid.age").stdout)["recipient_types"] ==
          ["mlkem768p256tagv2"],
          "rekey to a hybrid tagged recipient emits mlkem768p256tagv2")
    expect(["rekey", "-i", pq_id, "-r", TAG_CLASSIC, "-o", tmp / "tag_classic_refused.age", pq_source], 4,
           "classical encryption requires explicit opt-in", "classic tag target requires --allow-legacy")
    r = must("rekey", "-i", pq_id, "-r", TAG_CLASSIC, "--allow-legacy", "-o", tmp / "tag_classic.age", pq_source)
    check(json.loads(must("inspect", "--json", tmp / "tag_classic.age").stdout)["recipient_types"] ==
          ["p256tagv2"],
          "rekey to a classic tagged recipient with --allow-legacy emits p256tagv2")

    # Plugin sources and targets (explicit --allow-plugins consent).
    mock_src = ROOT / "mock_plugin.py"
    plugbin = tmp / "plugbin"
    plugbin.mkdir()
    for name in ("mock", "mockpq"):
        os.symlink(mock_src, plugbin / f"bloom-seal-plugin-{name}")
    plugin_env = {"PATH": f"{plugbin}:{os.environ.get('PATH', '')}"}
    plugin_env_log = {**plugin_env, "BLOOM_SEAL_PLUGIN_ENV_MOCKPQ": "AGE_PLUGIN_MOCK_LOG"}
    payload = b"migration-plugin-1"
    mock_rec = plugin_recipient("mock", payload)
    mockpq_rec = plugin_recipient("mockpq", payload)
    mock_id_file = tmp / "mock.id"
    mock_id_file.write_text(plugin_identity("mock", payload) + "\n")
    mockpq_id_file = tmp / "mockpq.id"
    mockpq_id_file.write_text(plugin_identity("mockpq", payload) + "\n")
    plugin_source = tmp / "plugin_source.age"
    must("encrypt", "--allow-plugins", "--allow-legacy", "-r", mock_rec, "-o", plugin_source, plain_file,
         env=plugin_env)
    expect(["rekey", "-i", mock_id_file, "-r", pq_pub, "-o", tmp / "plugin_denied.age", plugin_source],
           4, "plugins are disabled", "plugin identity source requires --allow-plugins")
    check(not (tmp / "plugin_denied.age").exists(), "refused plugin source rekey publishes nothing")
    r = must("rekey", "--allow-plugins", "-i", mock_id_file, "-r", pq_pub, "-o", tmp / "plugin_src.age",
             plugin_source, env=plugin_env)
    check(decrypts(tmp / "plugin_src.age", "-i", pq_id),
          "rekey from a plugin identity source with --allow-plugins works")
    expect(["rekey", "-i", pq_id, "-r", mockpq_rec, "-o", tmp / "plugin_tgt_denied.age", pq_source],
           4, "plugins are disabled", "plugin recipient target requires --allow-plugins")
    expect(["rekey", "-i", pq_id, "-r", mockpq_rec, "--allow-plugins", "-o", tmp / "plugin_tgt_noopt.age",
            pq_source], 4, "classical encryption requires explicit opt-in",
           "rekey to a PQ-labelled plugin recipient still requires explicit --allow-legacy", env=plugin_env)
    r = must("rekey", "-i", pq_id, "-r", mockpq_rec, "--allow-plugins", "--allow-legacy", "-o",
             tmp / "plugin_tgt.age", pq_source, env=plugin_env)
    check(b"structurally verified" in r.stderr and
          must("decrypt", "--allow-plugins", "-i", mockpq_id_file, tmp / "plugin_tgt.age",
               env=plugin_env).stdout == body,
          "rekey to a PQ-labelled plugin recipient requires explicit consent and decrypts with the plugin identity")
    # Inventory never spawns the plugin; dry-run does run it for full validation.
    log = tmp / "mock.log"
    r = must("rekey", "-i", pq_id, "-r", mockpq_rec, "--allow-plugins", "--inventory", "--json",
             pq_source, env={**plugin_env, "AGE_PLUGIN_MOCK_LOG": str(log)})
    j = json.loads(r.stdout)[0]
    check(j["target"]["plugins_present"] is True and not log.exists(),
          "inventory reports plugin targets without spawning the plugin")
    r = must("rekey", "-i", pq_id, "-r", mockpq_rec, "--allow-plugins", "--allow-legacy", "--dry-run", pq_source,
             env={**plugin_env_log, "AGE_PLUGIN_MOCK_LOG": str(log)})
    check(log.exists() and b"fresh re-encryption validated" in r.stdout,
          "dry-run validates plugin recipients by running the consented plugin without writing output")
    expect(["rekey", "-i", pq_id, "-r", mock_rec, "--allow-plugins", "--allow-legacy", "-r", pq_pub,
            "-o", tmp / "plugin_mix.age", pq_source], 4, "incompatible recipients",
           "classical plugin recipient cannot be mixed with hybrid recipients", env=plugin_env)
    expect(["rekey", "-i", pq_id, "-r", mock_rec, "--allow-plugins", "--allow-legacy",
            "--profile", "hybrid-only", "-o", tmp / "plugin_mix2.age", pq_source], 4,
           "hybrid-only policy", "hybrid-only refuses classical plugin target", env=plugin_env)

    leftovers = [p.name for p in tmp.iterdir() if p.name.startswith(".bloom-seal-")]
    check(not leftovers, "migration runs leave no staging files behind")
    leftovers = [p.name for p in Path(D).iterdir() if p.name.startswith("bloom-seal-")]
    check(not leftovers, "migration runs leave no temporary files behind")

    print(f"{count} migration checks passed, {skipped} skipped")
