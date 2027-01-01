#!/usr/bin/env python3
"""Security-hardening regression tests (CLI/plugin/keyring/publication).

Each test group runs independently so a failure in one does not hide others.
Several groups are written to fail against the pre-hardening 20c30e6 CLI and
pass after the fixes (plugin trust/policy, outgoing stanza validation, keyring
locking, temporary-publication race hardening, plugin deadlines/allowlists).

Usage: test_hardening.py <bloom-seal>
"""
import base64
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import termios
import time

EXE = Path(sys.argv[1]).resolve()
ROOT = Path(__file__).resolve().parent
D = None
passed = 0
failed = 0
skipped = 0


def check(condition, name):
    global passed
    if not condition:
        raise AssertionError(name)
    passed += 1
    print("PASS", name)


def skip(name, reason):
    global skipped
    skipped += 1
    print("SKIP", name, "-", reason)


def env_with(extra=None):
    e = dict(os.environ)
    for key in list(e):
        if key.startswith("BLOOM_SEAL_PLUGIN_ENV_") or key in (
                "AGE_PASSPHRASE", "AGE_PLUGIN_MOCK_LOG", "PLUGIN_CUSTOM_SECRET", "SECRET_SHOULD_NOT_LEAK"):
            del e[key]
    e["TMPDIR"] = D
    if extra:
        e.update(extra)
    return e


def run(*args, data=b"", env=None, timeout=120):
    return subprocess.run([str(EXE), *map(str, args)], input=data, capture_output=True,
                          timeout=timeout, env=env_with(env))


def must(*args, **kw):
    r = run(*args, **kw)
    if r.returncode != 0:
        raise AssertionError(f"{args[0]} failed rc={r.returncode}: {r.stderr.decode(errors='replace')[:400]}")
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


def run_pty(args, answers, env=None, timeout=10):
    """Runs the CLI with a pty as controlling terminal (for /dev/tty prompts)."""
    master, slave = pty.openpty()

    def preexec():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    out_file = tempfile.TemporaryFile()
    err_file = tempfile.TemporaryFile()
    p = subprocess.Popen([str(EXE), *map(str, args)], stdin=slave, stdout=out_file, stderr=err_file,
                         preexec_fn=preexec, env=env_with(env), close_fds=True)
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
        raise AssertionError("pty run timed out; tty output: " + seen.decode(errors="replace")[-300:])
    p.communicate(timeout=10)
    attrs = termios.tcgetattr(master)
    echo_restored = bool(attrs[3] & termios.ECHO)
    os.close(master)
    out_file.seek(0)
    out = out_file.read()
    err_file.seek(0)
    err = err_file.read()
    out_file.close()
    err_file.close()
    return p.returncode, out, err, seen.decode(errors="replace"), echo_restored


class Ctx:
    def __init__(self, tmp):
        self.tmp = tmp
        self.plain = b"hardening regression plaintext \x00\x01\x02" * 37
        self.plain_file = tmp / "plain.bin"
        self.plain_file.write_bytes(self.plain)
        self.pq_id = tmp / "pq.id"
        self.pq_pub = tmp / "pq.pub"
        must("keygen", "-o", self.pq_id)
        self.pq_pub.write_bytes(must("recipient", "-i", self.pq_id).stdout)
        self.pq_pub_text = self.pq_pub.read_text().strip()
        self.legacy_id = tmp / "legacy.id"
        self.legacy_pub = tmp / "legacy.pub"
        must("keygen", "--legacy", "-o", self.legacy_id)
        self.legacy_pub.write_bytes(must("recipient", "-i", self.legacy_id).stdout)
        self.legacy_pub_text = self.legacy_pub.read_text().strip()
        self.plugbin = tmp / "plugbin"
        self.plugbin.mkdir()
        for name in ("mock", "mockpq", "mockbadstanza", "mockdrip", "mocknoread", "batchpass", "mockui",
                     "mockscrypt", "a-b", "a_b"):
            os.symlink(ROOT / "mock_plugin.py", self.plugbin / f"bloom-seal-plugin-{name}")
        self.plugin_env = {"PATH": f"{self.plugbin}:{os.environ.get('PATH', '')}"}


def test_plugin_pq_label_not_trusted(ctx):
    tmp = ctx.tmp
    p = plugin_recipient("mockpq", b"plugin-key-pq")
    pid = tmp / "mockpq.id"
    pid.write_text(plugin_identity("mockpq", b"plugin-key-pq") + "\n")
    env = ctx.plugin_env
    for extra, label in ((["--profile", "hybrid-only"], "hybrid-only"),
                         (["--require-pq"], "--require-pq")):
        out = tmp / f"pq_plugin_{label}.age"
        r = run("encrypt", *extra, "--allow-plugins", "-r", p, "-o", out, ctx.plain_file, env=env)
        check(r.returncode == 4 and b"hybrid-only policy" in r.stderr and not out.exists(),
              f"plugin postquantum label is not trusted under {label} on encryption")
    r = run("encrypt", "--allow-plugins", "-r", p, "-o", tmp / "noopt.age", ctx.plain_file, env=env)
    check(r.returncode == 4 and b"classical encryption requires explicit opt-in" in r.stderr,
          "plugin postquantum label does not waive explicit --allow-legacy opt-in")
    r = run("encrypt", "--allow-plugins", "--allow-legacy", "-r", p, "-r", ctx.pq_pub_text,
            "-o", tmp / "mix.age", ctx.plain_file, env=env)
    check(r.returncode == 4 and b"can't mix post-quantum and classic recipients" in r.stderr,
          "opaque plugin stanza cannot be mixed with a verified hybrid recipient")
    ct = must("encrypt", "--allow-plugins", "--allow-legacy", "-r", p, data=ctx.plain, env=env).stdout
    check(must("decrypt", "--allow-plugins", "-i", pid, data=ct, env=env).stdout == ctx.plain,
          "plugin labelled postquantum still round-trips under explicit compatibility opt-in")
    legacy = must("encrypt", "--allow-legacy", "-r", ctx.legacy_pub_text, env=env).stdout
    check(run("decrypt", "--allow-plugins", "--profile", "hybrid-only", "-i", pid, data=legacy,
              env=env).returncode == 4, "hybrid-only decryption still rejects plugin identities/stanzas")


def test_outgoing_stanza_validation(ctx):
    tmp = ctx.tmp
    rec = plugin_recipient("mockbadstanza", b"kb")
    out = tmp / "badstanza.age"
    r = run("encrypt", "--allow-plugins", "--allow-legacy", "-r", rec, "-o", out, ctx.plain_file,
            env=ctx.plugin_env)
    check(r.returncode == 1 and not out.exists() and r.stdout == b"" and
          (b"invalid or mixed scrypt stanza" in r.stderr or b"malformed" in r.stderr),
          "invalid plugin-generated outgoing stanza is rejected before publication")


def test_keyring_concurrent_imports(ctx):
    tmp = ctx.tmp
    kr = tmp / "concurrent.kr"
    pw = tmp / "concurrent.pw"
    pw.write_text("concurrent-keyring-passphrase\n")
    must("keyring", "init", "--keyring", kr, "--passphrase-file", pw)
    recipients = []
    for i in range(4):
        ident = tmp / f"c{i}.id"
        must("keygen", "-o", ident)
        recipients.append(must("recipient", "-i", ident).stdout.decode().strip())
    procs = []
    for i, rec in enumerate(recipients):
        p = subprocess.Popen([str(EXE), "keyring", "import", "--keyring", str(kr),
                              "--passphrase-file", str(pw), "-r", rec],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_with())
        procs.append(p)
    results = []
    for p in procs:
        out, err = p.communicate(timeout=180)
        results.append((p.returncode, out, err))
    check(all(rc == 0 for rc, _, _ in results),
          f"all concurrent keyring imports succeed (got {[rc for rc, _, _ in results]})")
    listing = json.loads(must("keyring", "list", "--json", "--keyring", kr,
                              "--passphrase-file", pw).stdout)
    present = {e["recipient"] for e in listing}
    check(all(rec in present for rec in recipients),
          f"concurrent keyring imports do not lose updates (present {len(present & set(recipients))}/4)")
    check(len(listing) == 4, "concurrent keyring contains exactly the four imported entries")
    # Backup/restore still round-trips the concurrent result.
    backup = tmp / "concurrent.backup"
    must("keyring", "backup", "--keyring", kr, "--passphrase-file", pw,
         "--backup-passphrase-file", pw, "-o", backup)
    restored = tmp / "concurrent.restored"
    must("keyring", "restore", "--keyring", restored, "--backup-passphrase-file", pw,
         "--passphrase-file", pw, backup)
    check({e["recipient"] for e in json.loads(must("keyring", "list", "--json", "--keyring", restored,
                                                     "--passphrase-file", pw).stdout)} == set(recipients),
          "concurrently updated keyring restores completely")


def test_temp_publication_directory_swap(ctx):
    tmp = ctx.tmp
    outdir = tmp / "swap-out"
    outdir.mkdir()
    moved = tmp / "swap-moved"
    other = tmp / "swap-other"
    other.mkdir()
    p = subprocess.Popen([str(EXE), "encrypt", "-r", ctx.pq_pub_text, "-o", str(outdir / "out.age")],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env=env_with())
    p.stdin.write(b"s" * 70000)
    p.stdin.flush()
    seen = False
    for _ in range(200):
        if any(n.startswith(".bloom-seal-") for n in os.listdir(outdir)):
            seen = True
            break
        time.sleep(0.02)
    check(seen, "staging file appeared before directory swap")
    outdir.rename(moved)
    os.symlink(other, outdir)
    p.stdin.close()
    err = p.stderr.read()
    p.wait(timeout=30)
    published = moved / "out.age"
    leftovers = [n for n in os.listdir(moved) if n.startswith(".bloom-seal-")]
    check(p.returncode == 0 and not err and published.exists() and not leftovers,
          f"publication stays pinned to the original directory inode across a parent swap "
          f"(rc={p.returncode}, err={err.decode(errors='replace')[:160]})")
    check(os.listdir(other) == [], "swapped-in symlink directory receives nothing")
    if published.exists():
        check(stat.S_IMODE(published.stat().st_mode) == 0o600, "published file remains mode 0600 after swap")
        check(must("decrypt", "-i", ctx.pq_id, published).stdout == b"s" * 70000,
              "file published through pinned directory descriptor decrypts correctly")


def _read_log(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_plugin_environment_allowlist(ctx):
    tmp = ctx.tmp
    rec = plugin_recipient("mock", b"env-key")
    log = tmp / "env.log"
    base_env = {**ctx.plugin_env, "AGE_PLUGIN_MOCK_LOG": str(log), "AGE_PASSPHRASE": "leak-me",
                "PLUGIN_CUSTOM_SECRET": "custom-value", "SECRET_SHOULD_NOT_LEAK": "nope"}
    r = run("encrypt", "--allow-plugins", "--allow-legacy", "-r", rec, env=base_env)
    check(r.returncode == 0 and r.stdout,
          "plugin works without an environment allowlist")
    check(not log.exists(),
          "AGE_* and unrelated environment variables are not inherited by default")
    allow = {**base_env, "BLOOM_SEAL_PLUGIN_ENV_MOCK": "AGE_PLUGIN_MOCK_LOG,PLUGIN_CUSTOM_SECRET"}
    ct = must("encrypt", "--allow-plugins", "--allow-legacy", "-r", rec, env=allow).stdout
    entries = _read_log(log)
    keys = entries[0]["env_keys"] if entries else []
    check(entries and "AGE_PLUGIN_MOCK_LOG" in keys and "PLUGIN_CUSTOM_SECRET" in keys,
          "per-plugin allowlist passes explicitly named variables")
    check(entries and "AGE_PASSPHRASE" not in keys and "SECRET_SHOULD_NOT_LEAK" not in keys and
          "BLOOM_SEAL_PLUGIN_ENV_MOCK" not in keys,
          "per-plugin allowlist excludes non-allowlisted, unrelated and control variables")
    # Built-in allowlist for the reviewed reference plugin batchpass.
    log2 = tmp / "batchpass.log"
    bp_rec = plugin_recipient("batchpass", b"bp-key")
    env_bp = {**ctx.plugin_env, "AGE_PLUGIN_MOCK_LOG": str(log2), "AGE_PASSPHRASE": "bp-pass",
              "BLOOM_SEAL_PLUGIN_ENV_BATCHPASS": "AGE_PLUGIN_MOCK_LOG"}
    must("encrypt", "--allow-plugins", "--allow-legacy", "-r", bp_rec, env=env_bp)
    bp_entries = _read_log(log2)
    bp_keys = bp_entries[0]["env_keys"] if bp_entries else []
    check("AGE_PASSPHRASE" in bp_keys and "AGE_PLUGIN_MOCK_LOG" in bp_keys,
          "batchpass receives AGE_PASSPHRASE plus its explicit per-plugin allowlist")


def test_plugin_absolute_deadline(ctx):
    tmp = ctx.tmp
    rec = plugin_recipient("mockdrip", b"drip-key")
    out = tmp / "drip.age"
    env = {**ctx.plugin_env, "BLOOM_SEAL_PLUGIN_TIMEOUT_MS": "300"}
    start = time.monotonic()
    r = run("encrypt", "--allow-plugins", "--allow-legacy", "-r", rec, "-o", out, ctx.plain_file,
            env=env, timeout=30)
    elapsed = time.monotonic() - start
    check(r.returncode == 1 and b"timed out" in r.stderr and not out.exists() and elapsed < 2.0,
          f"absolute plugin deadline fires on drip-fed output (rc={r.returncode}, elapsed={elapsed:.2f}s)")
    # Nonblocking write path: a plugin that never reads stdin must not block a
    # large identity-v1 write past the deadline (header ~500 KiB > pipe buffer).
    header = "age-encryption.org/v1\n-> bigstanza\n" + ("A" * 64 + "\n") * 5500 + "AAAA\n--- " + "A" * 43 + "\n"
    big_ct = header.encode() + b"\x00" * 16
    nid = tmp / "noread.id"
    nid.write_text(plugin_identity("mocknoread", b"noread-key") + "\n")
    out2 = tmp / "noread.out"
    start = time.monotonic()
    timed_out = False
    try:
        r2 = run("decrypt", "--allow-plugins", "-i", nid, "-o", out2, data=big_ct,
                 env={**ctx.plugin_env, "BLOOM_SEAL_PLUGIN_TIMEOUT_MS": "300"}, timeout=5)
    except subprocess.TimeoutExpired:
        timed_out = True
        r2 = None
    elapsed2 = time.monotonic() - start
    check(not timed_out and r2 is not None and r2.returncode in (1, 3) and b"timed out" in r2.stderr and
          not out2.exists() and elapsed2 < 2.0,
          f"plugin write path is nonblocking and bounded by the same deadline "
          f"(timeout={timed_out}, elapsed={elapsed2:.2f}s)")


def test_windows_private_permissions(ctx):
    if os.name != "nt":
        skip("Windows private ACL test", "not running on Windows (Windows ACL code is cross-compiled only)")
        return
    tmp = ctx.tmp
    ident = tmp / "win.id"
    must("keygen", "-o", ident)
    ct = must("encrypt", "-r", ctx.pq_pub_text, ctx.plain_file).stdout
    pt = tmp / "win-plain.bin"
    must("decrypt", "-i", ctx.pq_id, "-o", pt, data=ct)
    out = subprocess.run(["icacls", str(ident)], capture_output=True, text=True).stdout
    out_plain = subprocess.run(["icacls", str(pt)], capture_output=True, text=True).stdout
    allowed = ("NT AUTHORITY\\SYSTEM", "BUILTIN\\Administrators")
    for text, label in ((out, "generated identity"), (out_plain, "decrypted plaintext")):
        lines = [ln.strip() for ln in text.splitlines() if ":" in ln and "Successfully" not in ln and
                 not ln.strip().startswith("Successfully")]
        entries = [ln for ln in lines[1:] if ln]
        check(entries and all(any(a in ln for a in allowed) or "OWNER RIGHTS" in ln or
                              os.environ.get("USERNAME", "\0") in ln for ln in entries),
              f"Windows private ACL on {label} grants only the owner/system")


TAG_CLASSIC = "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"
TAG_HYBRID = "age1tagpq1m3e4wvp6hzcrn9exhy0ae3xfx2sjymp594k3tg7j4dpmj922we65vtnmrt2pyallax8669zqkr2pmfchptr4n38kug2xmcmp3adk2lnjqu00x5kxz5pvhmrltvfh9wuq973pcx35cnq8syn9qd3tzpehgztl4xpzr3tpd67g8af9trnjpc05gh7wu536aq4qt2y8zhsm4tvrfpsfl36qs5fpzysnk3sp9w77qzeg49357xex40v4s2lvt620swyys7u8yxdcnu4rkkwxdmt55gsuc3h5c5swahnegjgqwc60hn085ec3sjztwm45l44y3j2at9t6v9zra4ek3kek6waecqm98yaxl37w0d2zra626nz63jdm5sg59w7lyptw83zm6fntd8d0x03a9z6h9prfgpygzar6zrxjcrt4cdctk2mhf95s4a6v4zklfd49xhpsaeujm57thx2x3e3hwzc86ftfhmq5mkxxz3d6r8ws24xj4qfn73eyezg2wy094e3why592pghz27ruq3vkyegrv80eftnw9wqzwgvnwyseaus0yt84fylzrpzp6x2fguxuqjmgudr8xd33qm30evdpxd3jvjg8qh4q60kyq80jgff369k7nrepdc38grd2dava520excqp0ey0x39khx8ry03yffcatgv84fsx5j49djpapedsy693zute5xv5g2ewzrlj5se7akvkc4g4vmzhputpq8eyj9wz5dz6qtn7g3cfpd95nahw4ytspan0feyye04dcylv24ege7zkaj004gjwcxqxfqu2quawa83sx452jqjn8t48czp0xspwgnmvjyhttzzy6nhq8xzkdwnvsfefkwva6asrqc93zjn4rly5gnlv93xy3uzmr39szvjnf63426qzyeyvguc4vdcquwgsxgq236afcpqz866ny4tn7ckc0umefj242rt5vtvwqzzrvfev2mpvqcufp9pqvefyv4ftyuhgausfzuaadsczeykmft5wv3frzgrcp9ztr93h478ke4t86spp2uhyjkj73mp9g92ddk2fpv7v3njzsqgwhq3789sqrgkskehn0zjscckhwftyq4vet7vrlx2hs5kd9cwnq6t0djffhh3zquh4j3p0yaj9z2rc9wykg0usqw7983rrgur9jg8rnnqypwcz2lyclnnc705fc5g3an93ps60q6mxqp85u0ewtxdjlqcks84yduft0a0g6e7naew3v9u2d08knarvajn8q3gq9pgxde3s7nx94lus48wwvw2xjm7k82tvylec2393jdsuvch2xpe77w8hpv9nvsxfsrs270njpmfvpmgyk2cffl9tjp3qqcc4dfkf5rme2dg0x7ew8g39www5smm705q5da4eqvnqwrkavtq6xje9ss38hnkglz4eddz8f5qruvqmq2ff9l22gwkv8h432rdkysy0grkul8e2fedvkyyapfxt760udcgu92m54wl9yavmj4ga3ph9r5n99cjrq6wj5v33x33fe5vkjvfwnnt40wuv2hyexc9f4ylyqv9ldqq9epd4yuv8vrsfx2qy2kqz08kqhnzspy6s0x8fa5c2xkg5y2q0rvz4vnk7rp0acg6eksc3t7cxnn8y7glkjsqja3p56uz6vvhcw55d3ysad0hvsqxpjnc7svenf2gc5xn5kyr0et2vvyruxlnpqcdpqh9pzplumy5yzjxftyzh9ujfw0jq7ee60zx2x23p0jzyh9dvmly8p9h9ysptlqu7kwnejd65dnr75a0np2fvke8xen38r57w6z3wz3mycjmmn267wwxndfh9jdps7uxtct2wwfgamkpa5ap8s96lhfjztpwcm6fguhphu38yunu2v4vz3syzrvgwtqpemkewzp766nyu6texxvjlaemnhyyqutkcy6a42vqfsz49rw5wr4gt70r4vdaasehqjg46fnyts4sthrxadfllha3avu49wsj2c4jx"


def test_strict_pq_refuses_before_spawn(ctx):
    tmp = ctx.tmp
    rec = plugin_recipient("mock", b"pq-precheck")
    mock_id = tmp / "pq_precheck_mock.id"
    mock_id.write_text(plugin_identity("mock", b"pq-precheck") + "\n")
    log = tmp / "pq_precheck.log"
    env = {**ctx.plugin_env, "BLOOM_SEAL_PLUGIN_ENV_MOCK": "AGE_PLUGIN_MOCK_LOG",
           "AGE_PLUGIN_MOCK_LOG": str(log)}
    for extra, label in ((["--profile", "hybrid-only"], "hybrid-only"),
                         (["--require-pq"], "--require-pq")):
        out = tmp / f"pq_precheck_{label}.age"
        r = run("encrypt", *extra, "--allow-plugins", "-r", rec, "-o", out, ctx.plain_file, env=env)
        check(r.returncode == 4 and b"hybrid-only policy" in r.stderr and not out.exists(),
              f"strict PQ ({label}) refuses plugin recipient before spawning")
    out = tmp / "pq_precheck_identity_recipient.age"
    r = run("encrypt", "--profile", "hybrid-only", "--allow-plugins", "-i", mock_id, "-o", out, ctx.plain_file,
            env=env)
    check(r.returncode == 4 and b"hybrid-only policy" in r.stderr and not out.exists(),
          "strict PQ refuses plugin identity-as-recipient before spawning")
    native_ct = must("encrypt", "-r", ctx.pq_pub_text, data=ctx.plain).stdout
    native_file = tmp / "pq_precheck_native.age"
    native_file.write_bytes(native_ct)
    r = run("decrypt", "--profile", "hybrid-only", "--allow-plugins", "-i", mock_id, data=native_ct, env=env)
    check(r.returncode == 4 and b"hybrid-only policy" in r.stderr,
          "strict PQ refuses plugin identity decryption before spawning")
    r = run("rekey", "--inventory", "-i", ctx.pq_id, "--profile", "hybrid-only", "--allow-plugins",
            "-r", rec, native_file, env=env)
    check(r.returncode == 4 and b"hybrid-only policy" in r.stderr,
          "strict PQ inventory/static target policy refuses plugin recipients before spawning")
    kr = tmp / "pq_precheck.kr"
    krpw = tmp / "pq_precheck.pw"
    krpw.write_text("pq-precheck-keyring-passphrase\n")
    must("keyring", "init", "--keyring", kr, "--passphrase-file", krpw)
    must("keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "--name", "pq", ctx.pq_id)
    r = run("keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--profile", "hybrid-only",
            "--allow-plugins", "-r", rec, native_file, env=env)
    check(r.returncode == 4 and b"hybrid-only policy" in r.stderr,
          "keyring rekey with strict PQ plugin target refuses before spawning")
    check(not log.exists(), "no plugin subprocess was launched and no file-key material was transmitted")


def test_plugin_env_allowlist_collision_free(ctx):
    tmp = ctx.tmp
    rec_dash = plugin_recipient("a-b", b"k")
    rec_under = plugin_recipient("a_b", b"k")
    # Old lossy mapping: '-' and '_' both collapsed to '_' -> A_B.
    log0 = tmp / "collision_legacy.log"
    env0 = {**ctx.plugin_env, "BLOOM_SEAL_PLUGIN_ENV_A_B": "AGE_PLUGIN_MOCK_LOG",
            "AGE_PLUGIN_MOCK_LOG": str(log0)}
    check(run("encrypt", "--allow-plugins", "--allow-legacy", "-r", rec_dash, env=env0).returncode == 0 and
          run("encrypt", "--allow-plugins", "--allow-legacy", "-r", rec_under, env=env0).returncode == 0 and
          not log0.exists(),
          "ambiguous legacy allowlist identifier does not match colliding plugin names")
    # Exact encoded allowlist names: '-' -> _2D, '_' -> _5F.
    log_dash = tmp / "collision_dash.log"
    env_dash = {**ctx.plugin_env, "BLOOM_SEAL_PLUGIN_ENV_A_2DB": "AGE_PLUGIN_MOCK_LOG",
                "AGE_PLUGIN_MOCK_LOG": str(log_dash)}
    check(run("encrypt", "--allow-plugins", "--allow-legacy", "-r", rec_dash, env=env_dash).returncode == 0 and
          log_dash.exists(), "collision-free allowlist identifier A_2DB reaches bloom-seal-plugin-a-b")
    other_log = tmp / "collision_other.log"
    env_for_under = {**ctx.plugin_env, "BLOOM_SEAL_PLUGIN_ENV_A_2DB": "AGE_PLUGIN_MOCK_LOG",
                     "AGE_PLUGIN_MOCK_LOG": str(other_log)}
    check(run("encrypt", "--allow-plugins", "--allow-legacy", "-r", rec_under, env=env_for_under).returncode == 0 and
          not other_log.exists(), "allowlist for bloom-seal-plugin-a-b does not apply to bloom-seal-plugin-a_b")
    log_under = tmp / "collision_under.log"
    env_under = {**ctx.plugin_env, "BLOOM_SEAL_PLUGIN_ENV_A_5FB": "AGE_PLUGIN_MOCK_LOG",
                 "AGE_PLUGIN_MOCK_LOG": str(log_under)}
    check(run("encrypt", "--allow-plugins", "--allow-legacy", "-r", rec_under, env=env_under).returncode == 0 and
          log_under.exists(), "collision-free allowlist identifier A_5FB reaches bloom-seal-plugin-a_b")
    other_log2 = tmp / "collision_other2.log"
    env_for_dash = {**ctx.plugin_env, "BLOOM_SEAL_PLUGIN_ENV_A_5FB": "AGE_PLUGIN_MOCK_LOG",
                    "AGE_PLUGIN_MOCK_LOG": str(other_log2)}
    check(run("encrypt", "--allow-plugins", "--allow-legacy", "-r", rec_dash, env=env_for_dash).returncode == 0 and
          not other_log2.exists(), "allowlist for bloom-seal-plugin-a_b does not apply to bloom-seal-plugin-a-b")


def test_plugin_prompt_provenance_and_deadline(ctx):
    tmp = ctx.tmp
    ui_rec = plugin_recipient("mockui", b"ui-key")
    out = tmp / "provenance.age"
    rc, stdout, stderr, tty, echo_ok = run_pty(
        ["encrypt", "--allow-plugins", "--allow-legacy", "-r", ui_rec, "-o", out, ctx.plain_file],
        ["yes", "1234"], env=ctx.plugin_env)
    expected_provenance = str(ctx.plugbin / "bloom-seal-plugin-mockui")
    check(rc == 0 and out.exists() and echo_ok,
          "plugin UI encryption succeeds and restores terminal echo")
    check(b"bloom-seal-plugin-mockui (" in stderr and expected_provenance.encode() in stderr,
          "plugin msg output shows plugin name and resolved executable path")
    check(tty.count("[bloom-seal-plugin-mockui (") >= 2 and expected_provenance in tty and "Enter mock PIN" in tty,
          "confirm and request-secret prompts display plugin provenance (name and path)")
    ui_id = tmp / "mockui.id"
    ui_id.write_text(plugin_identity("mockui", b"ui-key") + "\n")
    rc, stdout, stderr, tty, echo_ok = run_pty(
        ["decrypt", "--allow-plugins", "-i", ui_id, "-o", "-", out], ["token"], env=ctx.plugin_env)
    check(rc == 0 and stdout == ctx.plain and "[bloom-seal-plugin-mockui (" in tty and expected_provenance in tty and
          "Enter mock token" in tty, "request-public prompt displays plugin provenance (name and path)")

    # Unanswered plugin prompt must fail at the absolute execution deadline.
    out2 = tmp / "prompt_timeout.age"
    env = {**ctx.plugin_env, "BLOOM_SEAL_PLUGIN_TIMEOUT_MS": "400"}
    start = time.monotonic()
    rc, stdout, stderr, tty, echo_ok = run_pty(
        ["encrypt", "--allow-plugins", "--allow-legacy", "-r", ui_rec, "-o", out2, ctx.plain_file],
        [], env=env, timeout=4)
    elapsed = time.monotonic() - start
    check(rc != 0 and not out2.exists() and b"timed out" in stderr and elapsed < 2.5,
          f"unanswered interactive plugin prompt is bounded by the absolute deadline "
          f"(rc={rc}, elapsed={elapsed:.2f}s)")
    check(echo_ok, "terminal echo is restored after an interactive prompt deadline timeout")


def test_policy_symmetry_scrypt_unknown_tags(ctx):
    tmp = ctx.tmp
    # Outgoing plugin-generated scrypt stanza respects scrypt_max_log_n.
    scrypt_rec = plugin_recipient("mockscrypt", b"ks")
    out16 = tmp / "mockscrypt16.age"
    r = run("encrypt", "--allow-plugins", "--scrypt-max-log-n", "16", "-r", scrypt_rec, "-o", out16,
            ctx.plain_file, env=ctx.plugin_env)
    check(r.returncode == 4 and b"scrypt work factor exceeds policy limit" in r.stderr and not out16.exists(),
          "outgoing plugin scrypt stanza above scrypt_max_log_n is refused before publication")
    out18 = tmp / "mockscrypt18.age"
    r = run("encrypt", "--allow-plugins", "-r", scrypt_rec, "-o", out18, ctx.plain_file, env=ctx.plugin_env)
    check(r.returncode == 0 and out18.exists() and b"-> scrypt " in out18.read_bytes() and
          json.loads(must("inspect", "--json", out18).stdout)["recipient_types"] == ["scrypt"],
          "outgoing plugin scrypt stanza at or below scrypt_max_log_n is accepted")

    # Incoming scrypt cost is enforced before any plugin identity is spawned,
    # even when no password is supplied.
    salt = base64.b64encode(b"\x00" * 16).decode().rstrip("=")
    body32 = base64.b64encode(b"\x42" * 32).decode().rstrip("=")
    mac = base64.b64encode(b"\x00" * 32).decode().rstrip("=")
    over = (f"age-encryption.org/v1\n-> scrypt {salt} 19\n{body32}\n--- {mac}\n").encode() + b"\x00" * 16
    mock_id = tmp / "scrypt_sym_mock.id"
    mock_id.write_text(plugin_identity("mock", b"k") + "\n")
    log = tmp / "scrypt_sym.log"
    env = {**ctx.plugin_env, "BLOOM_SEAL_PLUGIN_ENV_MOCK": "AGE_PLUGIN_MOCK_LOG",
           "AGE_PLUGIN_MOCK_LOG": str(log)}
    r = run("decrypt", "--allow-plugins", "--scrypt-max-log-n", "16", "-i", mock_id, data=over, env=env)
    check(r.returncode == 4 and b"scrypt work factor exceeds policy limit" in r.stderr and not log.exists(),
          "incoming over-limit scrypt header is refused before spawning a plugin identity")

    # Tagged hybrid recipients are PQ on both encryption and decryption.
    tag_ho = tmp / "tag_hybrid_ho.age"
    r = run("encrypt", "--profile", "hybrid-only", "-r", TAG_HYBRID, "-o", tag_ho, ctx.plain_file)
    info = json.loads(must("inspect", "--json", tag_ho).stdout) if tag_ho.exists() else {}
    check(r.returncode == 0 and tag_ho.exists() and info.get("recipient_types") == ["mlkem768p256tagv2"] and
          info.get("all_hybrid_pq") is True,
          "hybrid tagged recipient encrypts under hybrid-only as PQ (mlkem768p256tagv2)")
    upper = TAG_HYBRID.upper()
    tag_upper = tmp / "tag_hybrid_upper.age"
    r = run("encrypt", "--require-pq", "-r", upper, "-o", tag_upper, ctx.plain_file)
    check(r.returncode == 0 and tag_upper.exists() and
          json.loads(must("inspect", "--json", tag_upper).stdout)["recipient_types"] == ["mlkem768p256tagv2"],
          "uppercase hybrid tagged recipient is accepted symmetrically and satisfies --require-pq")
    mixed = tmp / "tag_hybrid_mixed_pq.age"
    r = run("encrypt", "-r", TAG_HYBRID, "-r", ctx.pq_pub_text, "-o", mixed, ctx.plain_file)
    types = sorted(json.loads(must("inspect", "--json", mixed).stdout)["recipient_types"]) if mixed.exists() else []
    check(r.returncode == 0 and types == ["mlkem768p256tagv2", "mlkem768x25519"],
          "hybrid tagged recipient combines with native hybrid X-Wing recipients")
    r = run("encrypt", "--allow-legacy", "-r", TAG_HYBRID, "-r", ctx.legacy_pub_text,
            "-o", tmp / "tag_hybrid_mix_classic.age", ctx.plain_file)
    check(r.returncode == 4 and b"incompatible recipients" in r.stderr,
          "hybrid tagged recipient cannot be mixed with classical X25519")
    r = run("encrypt", "--profile", "hybrid-only", "--allow-legacy", "-r", TAG_CLASSIC,
            "-o", tmp / "tag_classic_ho.age", ctx.plain_file)
    check(r.returncode == 4 and b"classical encryption requires explicit opt-in" in r.stderr,
          "classic P-256 tag is refused under hybrid-only even with --allow-legacy")
    r = run("encrypt", "--profile", "legacy-decrypt-only", "-r", TAG_HYBRID,
            "-o", tmp / "tag_hybrid_ldo.age", ctx.plain_file)
    check(r.returncode == 4 and b"legacy-decrypt-only profile permits decryption only" in r.stderr,
          "legacy-decrypt-only refuses encryption to hybrid tagged recipients")
    tag_classic_file = tmp / "tag_classic_verify.age"
    must("encrypt", "--allow-legacy", "-r", TAG_CLASSIC, "-o", tag_classic_file, ctx.plain_file)
    r = run("verify", "--require-pq", "-i", ctx.pq_id, tag_classic_file)
    check(r.returncode == 4 and b"hybrid-only policy" in r.stderr,
          "incoming classic tagged stanza is refused by --require-pq")
    r = run("verify", "--require-pq", "-i", ctx.pq_id, tag_ho)
    check(r.returncode == 3 and b"no matching identity" in r.stderr,
          "incoming hybrid tagged stanza passes --require-pq policy (fails only for lack of identity)")


def test_concurrent_keyring_private_import_rotate_remove(ctx):
    tmp = ctx.tmp
    pw = tmp / "concurrent_more.pw"
    pw.write_text("concurrent-more-passphrase\n")
    # 1. Concurrent private identity imports.
    kr = tmp / "concurrent_private.kr"
    must("keyring", "init", "--keyring", kr, "--passphrase-file", pw)
    ids, recs, cis, plains = [], [], [], []
    for i in range(3):
        ident = tmp / f"priv_import_{i}.id"
        must("keygen", "-o", ident)
        ids.append(ident)
        rec = must("recipient", "-i", ident).stdout.decode().strip()
        recs.append(rec)
        data = f"private-import-secret-{i}".encode()
        plains.append(data)
        ct = tmp / f"priv_import_{i}.age"
        must("encrypt", "-r", rec, "-o", ct, data=data)
        cis.append(ct)
    procs = [subprocess.Popen([str(EXE), "keyring", "import", "--keyring", str(kr),
                               "--passphrase-file", str(pw), str(ident)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_with())
             for ident in ids]
    results = []
    for p in procs:
        out, err = p.communicate(timeout=180)
        results.append((p.returncode, out, err))
    check(all(rc == 0 for rc, _, _ in results),
          f"all concurrent private identity imports succeed (got {[rc for rc, _, _ in results]})")
    listing = json.loads(must("keyring", "list", "--json", "--keyring", kr, "--passphrase-file", pw).stdout)
    check(len(listing) == 3 and {e["recipient"] for e in listing} == set(recs) and
          all(e["entry"] == "identity" for e in listing),
          "concurrent private identity imports retain all identities without lost updates")
    plain_export = tmp / "concurrent_private_export.id"
    must("keyring", "export", "--keyring", kr, "--passphrase-file", pw, "--format", "plain",
         "-o", plain_export)
    check(all(must("decrypt", "-i", plain_export, ci).stdout == pt for ci, pt in zip(cis, plains)),
          "exported concurrent private identities still decrypt their ciphertexts")

    # 2. Concurrent rotation of distinct identities with --retire-old.
    kr_rot = tmp / "concurrent_rotate.kr"
    must("keyring", "init", "--keyring", kr_rot, "--passphrase-file", pw)
    names = ["alpha", "beta", "gamma"]
    for i, name in enumerate(names):
        must("keyring", "import", "--keyring", kr_rot, "--passphrase-file", pw, "--name", name, ids[i])
    procs = [subprocess.Popen([str(EXE), "keyring", "rotate", "--keyring", str(kr_rot),
                               "--passphrase-file", str(pw), "--name", name, "--retire-old"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_with())
             for name in names]
    results = []
    for p in procs:
        out, err = p.communicate(timeout=180)
        results.append((p.returncode, out, err))
    check(all(rc == 0 for rc, _, _ in results),
          f"all concurrent keyring rotations succeed (got {[rc for rc, _, _ in results]})")
    rotated = json.loads(must("keyring", "list", "--json", "--keyring", kr_rot, "--passphrase-file", pw).stdout)
    rotated_names = {e["name"] for e in rotated}
    check(rotated_names == {n + "-next" for n in names} and len(rotated) == 3,
          f"concurrent rotations retain every rotated identity and no lost updates (got {sorted(rotated_names)})")

    # 3. Concurrent removal of every entry.
    kr_rem = tmp / "concurrent_remove.kr"
    must("keyring", "init", "--keyring", kr_rem, "--passphrase-file", pw)
    for i, name in enumerate(names):
        must("keyring", "import", "--keyring", kr_rem, "--passphrase-file", pw, "--name", name, ids[i])
    procs = [subprocess.Popen([str(EXE), "keyring", "remove", "--keyring", str(kr_rem),
                               "--passphrase-file", str(pw), "--name", name],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_with())
             for name in names]
    results = []
    for p in procs:
        out, err = p.communicate(timeout=180)
        results.append((p.returncode, out, err))
    check(all(rc == 0 for rc, _, _ in results),
          f"all concurrent keyring removals succeed (got {[rc for rc, _, _ in results]})")
    remaining = json.loads(must("keyring", "list", "--json", "--keyring", kr_rem, "--passphrase-file", pw).stdout)
    check(remaining == [], f"concurrent removals leave no resurrected entries (got {len(remaining)})")


TESTS = [
    ("plugin_pq_label_not_trusted", test_plugin_pq_label_not_trusted),
    ("outgoing_stanza_validation", test_outgoing_stanza_validation),
    ("keyring_concurrent_imports", test_keyring_concurrent_imports),
    ("temp_publication_directory_swap", test_temp_publication_directory_swap),
    ("plugin_environment_allowlist", test_plugin_environment_allowlist),
    ("plugin_absolute_deadline", test_plugin_absolute_deadline),
    ("windows_private_permissions", test_windows_private_permissions),
    ("strict_pq_refuses_before_spawn", test_strict_pq_refuses_before_spawn),
    ("plugin_env_allowlist_collision_free", test_plugin_env_allowlist_collision_free),
    ("plugin_prompt_provenance_and_deadline", test_plugin_prompt_provenance_and_deadline),
    ("policy_symmetry_scrypt_unknown_tags", test_policy_symmetry_scrypt_unknown_tags),
    ("concurrent_keyring_private_import_rotate_remove", test_concurrent_keyring_private_import_rotate_remove),
]


def main():
    global D
    with tempfile.TemporaryDirectory(dir=os.environ.get("TEST_TMPDIR", str(EXE.parent))) as d:
        D = d
        ctx = Ctx(Path(d))
        for name, fn in TESTS:
            try:
                fn(ctx)
            except Exception as e:  # noqa: BLE001
                global failed
                failed += 1
                print(f"FAIL {name}: {e}")
    print(f"{passed} hardening checks passed, {failed} failed, {skipped} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
