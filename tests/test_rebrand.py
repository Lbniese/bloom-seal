#!/usr/bin/env python3
"""Regression tests for the bloom-seal naming: canonical bloomseal-* text
encodings, silent legacy input aliases, retired --format age value, plugin
executable resolution (bloom-seal-plugin-<name> primary, age-plugin-<name>
fallback), the C2SP wire encoding passed to plugins, and brand-free help,
completions and README.

Usage: test_rebrand.py <bloom-seal>
"""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

EXE = Path(sys.argv[1]).resolve()
ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
count = 0
skipped = 0

BRAND_RE = re.compile(
    r"(?i)(?<![a-z0-9])(age|age1|age-v1|age-encryption|age-plugin|age-secret-key|age-keygen)(?![a-z0-9])"
    r"|\.age(?![a-z0-9])|AGE-"
)
DISCLAIMER_RE = re.compile(r"(?i)not independently audited|not production-reviewed|do not use (it )?for production|"
                           r"not a qualified human|experimental; not")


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


def run(*args, data=b"", env=None, cwd=None):
    e = dict(os.environ)
    e["TMPDIR"] = str(WORK)
    if env:
        e.update(env)
    return subprocess.run([str(EXE), *map(str, args)], input=data, capture_output=True, timeout=120, env=e, cwd=cwd)


def must(*args, **kw):
    r = run(*args, **kw)
    if r.returncode != 0:
        raise AssertionError(f"{args[:2]} failed rc={r.returncode}: {r.stderr.decode(errors='replace')[:400]}")
    return r


def expect_fail(args, rc, needle, name):
    r = run(*args)
    check(r.returncode == rc and needle.encode() in r.stderr and not r.stdout, name)
    return r


CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]


def _polymod(values):
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= GEN[i]
    return chk


def bech32_encode(hrp, data):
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
    pm = _polymod(expanded + values + [0] * 6) ^ 1
    values += [(pm >> (5 * (5 - i))) & 31 for i in range(6)]
    return h + "1" + "".join(CHARSET[v] for v in values)


def parse_bech32(text):
    """Returns (lowercase hrp, payload bytes)."""
    text = text.strip()
    pos = text.rfind("1")
    hrp = text[:pos].lower()
    values = [CHARSET.index(c) for c in text[pos + 1:-6].lower()]
    acc = bits = 0
    out = bytearray()
    for v in values:
        acc = (acc << 5) | v
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    return hrp, bytes(out)


def reencode(text, new_hrp, upper=False):
    _, data = parse_bech32(text)
    s = bech32_encode(new_hrp, data)
    return s.upper() if upper else s


# Legacy HRP mapping for the default wire-compatible types.
LEGACY_RECIPIENT_HRP = {
    "bloomseal-pq": "age1pq",
    "bloomseal-legacy": "age",
    "bloomseal-tag": "age1tag",
    "bloomseal-tagpq": "age1tagpq",
}
CANONICAL_RECIPIENT_HRP = {v: k for k, v in LEGACY_RECIPIENT_HRP.items()}
LEGACY_IDENTITY_HRP = {
    "bloomseal-secret-key-pq-": "age-secret-key-pq-",
    "bloomseal-secret-key-": "age-secret-key-",
}


def legacy_identity(canonical):
    hrp, data = parse_bech32(canonical)
    return bech32_encode(LEGACY_IDENTITY_HRP[hrp], data).upper()


TAG_CLASSIC = "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"
TAG_HYBRID = ("age1tagpq1m3e4wvp6hzcrn9exhy0ae3xfx2sjymp594k3tg7j4dpmj922we65vtnmrt2pyallax8669zqkr2pmfchptr4n38kug2xm"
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

with tempfile.TemporaryDirectory(dir=os.environ.get("TEST_TMPDIR", str(EXE.parent))) as d:
    WORK = Path(d)

    # ---- 1. Canonical prefixes generated ---------------------------------
    pq_id, pq_pub = WORK / "pq.id", WORK / "pq.pub"
    r = must("keygen", "-o", pq_id)
    pq_pub_text = must("recipient", "-i", pq_id).stdout.decode().strip()
    pq_id_text = pq_id.read_text().splitlines()[-1]
    check(pq_id_text.startswith("BLOOMSEAL-SECRET-KEY-PQ-1"), "keygen writes BLOOMSEAL-SECRET-KEY-PQ- identity")
    check(pq_pub_text.startswith("bloomseal-pq1"), "hybrid recipient uses bloomseal-pq1 prefix")
    check(b"Public key: bloomseal-pq1" in r.stderr and not r.stderr.lower().count(b"age1pq"),
          "keygen reports the canonical public key and no legacy prefix")
    check(pq_id.read_text().startswith("# public key: " + pq_pub_text), "identity file comment names the canonical recipient")

    x_id = WORK / "x.id"
    must("keygen", "--legacy", "-o", x_id)
    x_pub_text = must("recipient", "-i", x_id).stdout.decode().strip()
    x_id_text = x_id.read_text().splitlines()[-1]
    check(x_id_text.startswith("BLOOMSEAL-SECRET-KEY-1") and x_pub_text.startswith("bloomseal-legacy1"),
          "legacy X25519 keygen uses BLOOMSEAL-SECRET-KEY-1 / bloomseal-legacy1")
    check(x_id_text != pq_id_text and not x_pub_text.startswith("bloomseal-pq"), "hybrid and legacy prefixes are distinct")

    blob_id = WORK / "bloomfmt.id"
    r = must("keygen", "--format", "bloom", "-o", blob_id)
    check(blob_id.read_text().splitlines()[-1].startswith("BLOOMSEAL-SECRET-KEY-PQ-1"),
          "keygen --format bloom generates the default wire-compatible identity")

    plain = b"bloom-seal rebrand regression payload\n" * 37
    ct = must("encrypt", "--format", "bloom", "-r", pq_pub_text, data=plain).stdout
    check(ct.startswith(b"age-encryption.org/v1\n-> mlkem768x25519 "),
          "wire format bytes are unchanged (magic and stanza type)")
    check(must("decrypt", "-i", pq_id, data=ct).stdout == plain, "--format bloom encrypt round-trips")
    armored = must("encrypt", "-a", "-r", pq_pub_text, data=plain).stdout
    check(armored.startswith(b"-----BEGIN AGE ENCRYPTED FILE-----\n") and
          must("decrypt", "-i", pq_id, data=armored).stdout == plain, "armor markers and decrypt are unchanged")

    # ---- 2. --format age is rejected everywhere; --format bloom accepted --
    out_never = WORK / "never.bloom"
    for argv, label in (
        (["encrypt", "--format", "age", "-r", pq_pub_text, "-o", out_never], "encrypt"),
        (["decrypt", "--format", "age", "-i", pq_id, "-o", out_never], "decrypt"),
        (["verify", "--format", "age", "-i", pq_id], "verify"),
        (["inspect", "--format", "age"], "inspect"),
        (["range", "--format", "age", "-i", pq_id], "range"),
        (["rekey", "--format", "age", "-i", pq_id, "-r", pq_pub_text, "-o", out_never], "rekey"),
        (["keygen", "--format", "age", "-o", out_never], "keygen"),
        (["archive", "create", "--format", "age", "-r", pq_pub_text, "-o", out_never, WORK], "archive create"),
        (["archive", "list", "--format", "age"], "archive list"),
        (["keyring", "export", "--format", "age", "--keyring", WORK / "none", "-o", out_never], "keyring export"),
    ):
        r = run(*argv, data=plain)
        check(r.returncode == 2 and b"usage error" in r.stderr and not out_never.exists() and not r.stdout,
              f"--format age is a usage error ({label})")
        check(b"expected bloom or native" in r.stderr or b"unsupported keyring export format" in r.stderr,
              f"--format age error names only the new values ({label})")
    for argv, label in (
        (["verify", "--format", "bloom", "-i", pq_id], "verify"),
        (["inspect", "--format", "bloom"], "inspect"),
        (["range", "--format", "bloom", "-i", pq_id], "range"),
    ):
        check(must(*argv, data=ct).returncode == 0, f"--format bloom accepted ({label})")
    check(must("encrypt", "--format", "bloom", "-r", x_pub_text, "--allow-legacy", data=plain).returncode == 0,
          "--format bloom accepted with legacy recipients")
    check(json.loads(must("inspect", "--json", data=ct).stdout)["format"] == "bloom-seal-v1",
          "inspect JSON reports bloom-seal-v1")
    check(b"Format: bloom-seal v1" in must("inspect", data=ct).stdout, "inspect text reports bloom-seal v1")
    check(json.loads(must("range", "--verify-all", "--json", "-i", pq_id, data=ct).stdout)["format"] == "bloom-seal-v1",
          "range JSON reports bloom-seal-v1")

    # ---- 3. Legacy prefix inputs are accepted silently --------------------
    legacy_pq_id = WORK / "legacy-pq.id"
    legacy_pq_id.write_text("# public key: " + reencode(pq_pub_text, "age1pq") + "\n" + legacy_identity(pq_id_text) + "\n")
    legacy_pq_pub = reencode(pq_pub_text, "age1pq")
    legacy_x_id = WORK / "legacy-x.id"
    legacy_x_id.write_text(legacy_identity(x_id_text) + "\n")
    legacy_x_pub = reencode(x_pub_text, "age")
    legacy_recipients = WORK / "legacy-recipients.txt"
    legacy_recipients.write_text(legacy_pq_pub + "\n")
    legacy_x_recipients = WORK / "legacy-x-recipients.txt"
    legacy_x_recipients.write_text("# old X25519 recipient\n" + legacy_x_pub + "\n")

    check(legacy_pq_pub.startswith("age1pq1") and legacy_x_pub.startswith("age1"),
          "converted legacy strings use the old age-era prefixes")
    check(must("recipient", "-i", legacy_pq_id).stdout.decode().strip() == pq_pub_text,
          "recipient -i canonicalizes a legacy AGE-SECRET-KEY-PQ identity file")
    check(must("recipient", "-i", legacy_x_id).stdout.decode().strip() == x_pub_text,
          "recipient -i canonicalizes a legacy AGE-SECRET-KEY identity file")
    ct_legacy = must("encrypt", "-R", legacy_recipients, data=plain).stdout
    ct_legacy_x = must("encrypt", "-R", legacy_x_recipients, "--allow-legacy", data=plain).stdout
    check(must("decrypt", "-i", legacy_pq_id, data=ct_legacy).stdout == plain and
          must("decrypt", "-i", pq_id, data=ct_legacy).stdout == plain and
          must("decrypt", "-i", legacy_x_id, data=ct_legacy_x).stdout == plain and
          must("decrypt", "-i", x_id, data=ct_legacy_x).stdout == plain,
          "legacy recipient strings encrypt and legacy or canonical identity files decrypt")
    check(ct_legacy_x.startswith(b"age-encryption.org/v1\n-> X25519 ") and
          ct_legacy.startswith(b"age-encryption.org/v1\n-> mlkem768x25519 "),
          "legacy recipient strings produce the unchanged wire stanzas")
    # Encrypting to the legacy-prefixed recipient yields the same recipient
    # semantics as the canonical string (inspect metadata identical).
    check(json.loads(must("inspect", "--json", data=must("encrypt", "-r", legacy_pq_pub, data=plain).stdout).stdout)
          ["recipient_types"] == ["mlkem768x25519"], "legacy hybrid recipient string encrypts as mlkem768x25519")
    # A legacy recipient string in an identity file is still rejected as such.
    bad_ids = WORK / "recipient-in-ids.txt"
    bad_ids.write_text(legacy_pq_pub + "\n")
    expect_fail(["decrypt", "-i", bad_ids], 1, "apparent recipient found in identities file",
                "legacy recipient string in an identity file is rejected")
    bad_rec = WORK / "identity-in-recipients.txt"
    bad_rec.write_text(legacy_identity(pq_id_text) + "\n")
    expect_fail(["encrypt", "-R", bad_rec], 1, "apparent identity found in recipients file",
                "legacy identity string in a recipients file is rejected")

    # Tagged recipients: legacy and canonical strings both work.
    tag_c = reencode(TAG_CLASSIC, "bloomseal-tag")
    tag_h = reencode(TAG_HYBRID, "bloomseal-tagpq")
    check(tag_c.startswith("bloomseal-tag1") and tag_h.startswith("bloomseal-tagpq1"),
          "canonical tagged recipient prefixes are bloomseal-tag1 / bloomseal-tagpq1")
    for label, rec, flags in (("legacy classic", TAG_CLASSIC, ["--allow-legacy"]), ("canonical classic", tag_c, ["--allow-legacy"]),
                              ("legacy hybrid", TAG_HYBRID, []), ("canonical hybrid", tag_h, [])):
        out = must("encrypt", *flags, "-r", rec, data=plain).stdout
        stanza = "p256tagv2" if "classic" in label else "mlkem768p256tagv2"
        check(f"-> {stanza} ".encode() in out, f"{label} tagged recipient encrypts as {stanza}")
    check(must("encrypt", "-r", tag_h, "-r", pq_pub_text, data=plain).returncode == 0,
          "canonical hybrid tagged recipient combines with canonical hybrid recipient")
    # Tagged vectors are canonicalized by keyring import.
    kr = WORK / "rebrand.kr"
    krpw = WORK / "rebrand.pw"
    krpw.write_text("rebrand-keyring-passphrase\n")
    must("keyring", "init", "--keyring", kr, "--passphrase-file", krpw)
    r = must("keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "--name", "legacy-pq", legacy_pq_id)
    entries = json.loads(must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw, "--json").stdout)
    check([e for e in entries if e["name"] == "legacy-pq"][0]["recipient"] == pq_pub_text,
          "keyring import of a legacy identity stores the canonical bloomseal-pq recipient")
    must("keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "--name", "tagc", "-r", TAG_CLASSIC)
    must("keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "--name", "tagh", "-r", tag_h)
    entries = {e["name"]: e for e in json.loads(
        must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw, "--json").stdout)}
    check(entries["tagc"]["recipient"] == tag_c and entries["tagh"]["recipient"] == tag_h,
          "keyring canonicalizes legacy tagged recipients to bloomseal-tag*/bloomseal-tagpq*")
    plain_out = WORK / "rebrand-plain.id"
    must("keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "plain",
         "--name", "legacy-pq", "-o", plain_out)
    exported = plain_out.read_text()
    check(pq_id_text in exported and "AGE-SECRET-KEY" not in exported and "BLOOMSEAL-SECRET-KEY-PQ-1" in exported,
          "plain keyring export writes the canonical BLOOMSEAL-SECRET-KEY identity")
    enc_out = WORK / "rebrand-enc.id"
    r = must("keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "encrypted",
             "--backup-passphrase-file", krpw, "--name", "legacy-pq", "-o", enc_out)
    check(enc_out.read_bytes().startswith(b"age-encryption.org/v1\n-> scrypt ") and b"Exported" in r.stderr,
          "keyring export --format encrypted writes a wire-compatible passphrase-encrypted file")
    expect_fail(["keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "encrypted",
                 "--name", "tagc", "-o", WORK / "again.id"], 1, "recipient, not an identity",
                "encrypted export of a recipient-only entry is refused")

    # ---- 4. Plugin names: canonical prefix, executable primary/fallback, wire encoding ----
    mock_src = ROOT / "mock_plugin.py"
    canon_bin, legacy_bin = WORK / "canon-bin", WORK / "legacy-bin"
    canon_bin.mkdir()
    legacy_bin.mkdir()
    os.symlink(mock_src, canon_bin / "bloom-seal-plugin-mock")
    os.symlink(mock_src, legacy_bin / "age-plugin-mock")  # legacy executable only
    logfile = WORK / "plugin.log"
    env_canon = {"PATH": f"{canon_bin}:{os.environ.get('PATH', '')}",
                 "BLOOM_SEAL_PLUGIN_ENV_MOCK": "AGE_PLUGIN_MOCK_LOG", "AGE_PLUGIN_MOCK_LOG": str(logfile)}
    env_legacy = {"PATH": f"{legacy_bin}:{os.environ.get('PATH', '')}",
                  "BLOOM_SEAL_PLUGIN_ENV_MOCK": "AGE_PLUGIN_MOCK_LOG", "AGE_PLUGIN_MOCK_LOG": str(logfile)}
    payload = b"plugin-key-7"
    can_rec = bech32_encode("bloomseal-plugin-mock", payload)
    can_id_text = bech32_encode("bloomseal-plugin-mock-", payload).upper()
    leg_rec = bech32_encode("age1mock", payload)
    leg_id_text = bech32_encode("age-plugin-mock-", payload).upper()
    check(can_rec.startswith("bloomseal-plugin-mock1") and can_id_text.startswith("BLOOMSEAL-PLUGIN-MOCK-1"),
          "canonical plugin recipient/identity prefixes")
    can_id, leg_id = WORK / "can.id", WORK / "leg.id"
    can_id.write_text(can_id_text + "\n")
    leg_id.write_text(leg_id_text + "\n")

    c = must("encrypt", "--allow-plugins", "--allow-legacy", "-r", can_rec, data=plain, env=env_canon).stdout
    check(b"-> mock " in c and must("decrypt", "--allow-plugins", "-i", can_id, data=c, env=env_canon).stdout == plain,
          "canonical plugin recipient/identity use bloom-seal-plugin-mock")
    entries = [json.loads(line) for line in logfile.read_text().splitlines()]
    sent = [cmd[1][0] for e in entries for cmd in e["commands"] if cmd[0] in ("add-recipient", "add-identity")]
    check(sent and all(s.startswith("age1mock1") or s.startswith("AGE-PLUGIN-MOCK-1") for s in sent),
          "plugins still receive the legacy C2SP wire encoding in add-recipient/add-identity")

    logfile.unlink()
    c = must("encrypt", "--allow-plugins", "--allow-legacy", "-r", can_rec, data=plain, env=env_legacy).stdout
    check(must("decrypt", "--allow-plugins", "-i", can_id, data=c, env=env_legacy).stdout == plain,
          "canonical strings work with a plugin installed only under the legacy age-plugin-<name> executable")
    os.symlink(mock_src, legacy_bin / "age-plugin-mockerr")
    err_rec = bech32_encode("bloomseal-plugin-mockerr", payload)
    r = run("encrypt", "--allow-plugins", "--allow-legacy", "-r", err_rec, data=plain, env=env_legacy)
    check(r.returncode != 0 and b"age-plugin-mockerr (" in r.stderr and
          str(legacy_bin / "age-plugin-mockerr").encode() in r.stderr,
          "provenance names the legacy executable that was actually resolved")

    c = must("encrypt", "--allow-plugins", "--allow-legacy", "-r", leg_rec, data=plain, env=env_canon).stdout
    check(b"-> mock " in c and must("decrypt", "--allow-plugins", "-i", leg_id, data=c, env=env_canon).stdout == plain,
          "legacy plugin recipient/identity strings work with the canonical bloom-seal-plugin-<name> executable")
    r = run("encrypt", "--allow-plugins", "--allow-legacy", "-r", can_rec, data=plain,
            env={"PATH": f"{WORK / 'empty'}:{os.environ.get('PATH', '')}"})
    check(r.returncode != 0 and b"expected bloom-seal-plugin-mock" in r.stderr and b"age-plugin" not in r.stderr,
          "missing-plugin error names only the canonical executable")
    r = must("keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "--name", "plugleg", leg_id)
    r = must("keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "plain",
             "--name", "plugleg", "-o", WORK / "plugleg.id")
    check(can_id_text in (WORK / "plugleg.id").read_text() and "AGE-PLUGIN" not in (WORK / "plugleg.id").read_text(),
          "keyring canonicalizes legacy plugin identities to BLOOMSEAL-PLUGIN-...")

    # ---- 5. Help, completions and README carry no age brand -----------------
    topics = ["keygen", "recipient", "encrypt", "decrypt", "verify", "inspect", "rekey", "migrate", "range",
              "keyring", "completions", "sign-keygen", "sign", "verify-signature", "archive", "help", "version"]
    surfaces = [("--help", must("--help").stdout.decode())]
    surfaces += [(f"help {t}", must("help", t).stdout.decode()) for t in topics]
    surfaces += [(f"completions {sh}", must("completions", sh).stdout.decode()) for sh in ("bash", "zsh", "fish")]
    for label, text in surfaces:
        hits = BRAND_RE.findall(text)
        check(not hits and not DISCLAIMER_RE.search(text),
              f"{label}: no age brand and no unaudited disclaimer ({hits[:3]})")
    readme = (REPO / "README.md").read_text()
    hits = BRAND_RE.findall(readme)
    check(not hits, f"README.md has no age brand or .age extension ({sorted(set(hits))[:5]})")
    check(not DISCLAIMER_RE.search(readme), "README.md has no unaudited/not-production-reviewed disclaimer")
    check(len(readme.splitlines()) <= 190 and len(readme.encode()) <= 15360,
          "README.md stays a concise landing page (<=190 lines, <=15 KiB)")
    check("bloomseal-pq1" in readme and "--format bloom" in readme,
          "README.md documents the canonical recipient prefix and --format bloom")
    check("bloomseal-plugin-" in readme and "BLOOMSEAL-PLUGIN-" in readme,
          "README.md documents canonical plugin recipient/identity prefixes")
    check("BLOOMSEAL-SECRET-KEY" in readme and "bloomseal-legacy1" in readme and "bloomseal-tag" in readme,
          "README.md documents canonical identity, legacy and tagged prefixes")

print(f"{count} rebrand checks passed, {skipped} skipped")
