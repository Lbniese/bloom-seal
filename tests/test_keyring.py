#!/usr/bin/env python3
"""Policy profile and local keyring tests (password and OS keychain providers).

Usage: test_keyring.py <bloom-seal>

Runs with isolated temporary directories only. OS keychain tests use a temporary
keychain file on macOS (never the user's login keychain or its search list) or a
fake secret-tool on Linux, and skip explicitly when no isolated provider exists.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import resource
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
count = 0
skipped = 0
WORK = None
TMP_PATH = None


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


def base_env(env=None):
    e = dict(os.environ)
    if TMP_PATH:
        e["TMPDIR"] = str(TMP_PATH)
    if env:
        e.update(env)
    return e


def run(*args, data=b"", env=None, cwd=None, preexec=None):
    def pre():
        if preexec:
            preexec()
    r = subprocess.run([str(EXE), *map(str, args)], input=data, capture_output=True, timeout=240,
                       env=base_env(env), cwd=cwd or WORK, preexec_fn=pre if preexec else None)
    return r


def must(*args, **kw):
    r = run(*args, **kw)
    if r.returncode != 0:
        raise AssertionError(f"{args[:3]} failed rc={r.returncode}: "
                             f"{r.stderr.decode(errors='replace')[:500]}")
    return r


def expect(args, code, needle=None, label=None, env=None, cwd=None, preexec=None, data=b"", stdout_empty=True):
    r = run(*args, env=env, cwd=cwd, preexec=preexec, data=data)
    if r.returncode != code:
        raise AssertionError(f"{label}: expected exit {code}, got {r.returncode}; "
                             f"stderr={r.stderr.decode(errors='replace')[:400]}")
    if needle is not None and needle.encode() not in r.stderr:
        raise AssertionError(f"{label}: stderr missing {needle!r}: {r.stderr.decode(errors='replace')[:400]}")
    if stdout_empty and r.stdout:
        raise AssertionError(f"{label}: unexpected stdout {r.stdout[:200]!r}")
    check(True, label or " ".join(str(a) for a in args[:4]))
    return r


def _drive_pty(p, master, answers, timeout):
    flags = fcntl.fcntl(master, fcntl.F_GETFL)
    fcntl.fcntl(master, fcntl.F_SETFL, flags | os.O_NONBLOCK)
    pending = list(answers)
    answered = 0
    seen = b""
    last_prompt_len = -1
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
        while not seen.endswith(b": "):
            more, _, _ = select.select([master], [], [], 0.05)
            if not more:
                break
            try:
                c2 = os.read(master, 4096)
            except OSError:
                c2 = b""
            if not c2:
                break
            seen += c2
        if seen.endswith(b": ") and len(seen) != last_prompt_len and answered < len(pending):
            last_prompt_len = len(seen)
            item = pending[answered]
            answered += 1
            text = seen.decode(errors="replace")
            answer = item(p, text) if callable(item) else item
            if answer is not None:
                try:
                    os.write(master, (answer + "\n").encode())
                except OSError:
                    pass
    if p.poll() is None:
        p.kill()
        p.wait(timeout=10)
        raise AssertionError("pty run timed out; tty output: " + seen.decode(errors="replace")[-400:])
    p.wait(timeout=10)
    attrs = termios.tcgetattr(master)
    return p.returncode, seen.decode(errors="replace"), attrs


def run_pty(args, answers, env=None, cwd=None, timeout=120, preexec=None):
    """Runs bloom-seal with a pty as controlling terminal for /dev/tty prompts.
    answers items are str, callable(popen, seen_tty_text) -> str, or None."""
    master, slave = pty.openpty()

    def setup():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        if preexec:
            preexec()

    out_file = tempfile.TemporaryFile()
    err_file = tempfile.TemporaryFile()
    p = subprocess.Popen([str(EXE), *map(str, args)], stdin=slave, stdout=out_file, stderr=err_file,
                         preexec_fn=setup, env=base_env(env), cwd=cwd or WORK, close_fds=True)
    os.close(slave)
    try:
        rc, seen, attrs = _drive_pty(p, master, answers, timeout)
    finally:
        os.close(master)
    out_file.seek(0)
    err_file.seek(0)
    out, err = out_file.read(), err_file.read()
    out_file.close()
    err_file.close()
    return rc, out, err, seen, attrs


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


def mode_of(path):
    return stat.S_IMODE(Path(path).stat().st_mode)


def no_leftovers(label):
    bad = [p.name for p in WORK.iterdir() if p.name.startswith(".bloom-seal-")]
    tbad = [p.name for p in TMP_PATH.iterdir()] if TMP_PATH.exists() else []
    if bad or tbad:
        raise AssertionError(f"{label}: leftover temporary files work={bad} tmp={tbad}")
    check(True, label)


def umask_zero():
    os.umask(0)


with tempfile.TemporaryDirectory(dir=os.environ.get("TEST_TMPDIR")) as d:
    WORK = Path(d)
    TMP_PATH = WORK / "tmp"
    TMP_PATH.mkdir()
    os.environ["TMPDIR"] = str(TMP_PATH)

    # ------------------------------------------------------------------
    # Shared fixtures.
    # ------------------------------------------------------------------
    pq_id, other_id, legacy_id, extra_id = WORK / "pq.id", WORK / "other.id", WORK / "legacy.id", WORK / "extra.id"
    pq_pub = must("keygen", "-o", pq_id).stderr.decode().split("Public key: ")[1].split()[0]
    other_pub = must("keygen", "-o", other_id).stderr.decode().split("Public key: ")[1].split()[0]
    legacy_pub = must("keygen", "--legacy", "-o", legacy_id).stderr.decode().split("Public key: ")[1].split()[0]
    extra_pub = must("keygen", "-o", extra_id).stderr.decode().split("Public key: ")[1].split()[0]
    plain = b"keyring and policy test payload\n" * 5
    plain_file = WORK / "plain.bin"
    plain_file.write_bytes(plain)
    krpw = WORK / "krpw.txt"
    krpw2 = WORK / "krpw2.txt"
    exppw = WORK / "exppw.txt"
    krpw.write_text("keyring-pass-1\n")
    krpw2.write_text("keyring-pass-2\n")
    exppw.write_text("export-pass-3\n")
    pq_age, legacy_age = WORK / "pq.age", WORK / "legacy.age"
    must("encrypt", "-r", pq_pub, "-o", pq_age, plain_file)
    must("encrypt", "--allow-legacy", "-r", legacy_pub, "-o", legacy_age, plain_file)
    scrypt_age = WORK / "scrypt.age"
    must("encrypt", "--passphrase-file", krpw, "-o", scrypt_age, plain_file)

    # Help and completion surface for profiles and the keyring.
    help_main = must("--help").stdout.decode()
    check("keyring" in help_main and "--profile" in help_main and "--scrypt-max-log-n" in help_main,
          "main help documents the keyring command and policy profile options")
    help_kr = must("help", "keyring").stdout.decode()
    check(help_kr.startswith("Usage: bloom-seal keyring <SUBCOMMAND>") and
          "no custom encrypted keyring format" in help_kr and "--consent-keychain" in help_kr and
          "Fingerprints" in help_kr, "help keyring documents the format, consent and fingerprints")
    check(must("keyring", "--help").stdout == must("help", "keyring").stdout and
          must("keyring", "init", "--help").stdout == must("help", "keyring").stdout,
          "keyring --help and keyring SUBCOMMAND --help show the keyring help")
    for shell in ("bash", "zsh", "fish"):
        comp = must("completions", shell).stdout.decode()
        check("keyring" in comp and "consent-keychain" in comp and "scrypt-max-log-n" in comp,
              f"{shell} completions mention keyring and policy options")

    # ==================================================================
    # A. Immutable policy profiles, deprecation, unknown stanzas, scrypt.
    # ==================================================================
    ct = must("encrypt", "--profile", "hybrid-only", "-r", pq_pub, data=plain).stdout
    r = must("decrypt", "--profile", "hybrid-only", "-i", pq_id, data=ct)
    check(r.stdout == plain and r.stderr == b"", "hybrid-only profile encrypts and decrypts hybrid X-Wing")
    expect(["encrypt", "--profile", "hybrid-only", "--allow-legacy", "-r", legacy_pub, plain_file], 4,
           "classical encryption requires explicit opt-in",
           "hybrid-only refuses classical encryption even with --allow-legacy")
    expect(["encrypt", "--profile", "hybrid-only", "--allow-legacy", "-r", legacy_pub, "-r", pq_pub, plain_file], 4,
           "classical encryption requires explicit opt-in", "hybrid-only refuses mixed recipients")
    expect(["encrypt", "--profile", "hybrid-only", "--passphrase-file", krpw, plain_file], 4,
           "passphrase profile cannot satisfy hybrid-only policy", "hybrid-only refuses passphrase encryption")
    expect(["decrypt", "--profile", "hybrid-only", "-i", legacy_id, legacy_age], 4, "hybrid-only policy",
           "hybrid-only refuses legacy X25519 ciphertext", stdout_empty=False)
    expect(["verify", "--profile", "hybrid-only", "-i", legacy_id, legacy_age], 4, "hybrid-only policy",
           "hybrid-only verify refuses legacy ciphertext")
    expect(["inspect", "--profile", "hybrid-only", "--json", pq_age], 0, label="inspect accepts --profile (syntactic)", stdout_empty=False)

    r = must("encrypt", "--profile", "compatibility", "--allow-legacy", "-r", legacy_pub, data=plain)
    check(b"deprecated classical recipient type" in r.stderr and b"legacy-x25519" in r.stderr and
          b"warning:" in r.stderr, "compatibility classical encryption prints an explicit deprecation warning")
    check(r.stdout.startswith(b"age-encryption.org/v1\n-> X25519 ") and
          must("decrypt", "-i", legacy_id, data=r.stdout).stdout == plain,
          "compatibility classical encryption emits legacy ciphertext that decrypts")
    r = must("decrypt", "--profile", "compatibility", "-i", legacy_id, legacy_age)
    check(r.stdout == plain and b"deprecated classical recipient type(s): X25519" in r.stderr,
          "compatibility decrypts legacy ciphertext and warns about deprecation")
    r = must("decrypt", "-i", pq_id, pq_age)
    check(r.stdout == plain and b"deprecated" not in r.stderr, "compatibility hybrid decrypt has no deprecation warning")
    r = must("decrypt", "--profile", "legacy-decrypt-only", "-i", legacy_id, legacy_age)
    check(r.stdout == plain and b"deprecated classical recipient type(s): X25519" in r.stderr,
          "legacy-decrypt-only decrypts legacy ciphertext with deprecation warning")
    r = must("decrypt", "--profile", "legacy-decrypt-only", "-i", pq_id, pq_age)
    check(r.stdout == plain, "legacy-decrypt-only can still decrypt hybrid ciphertext")
    expect(["encrypt", "--profile", "legacy-decrypt-only", "-r", pq_pub, plain_file], 4, "permits decryption only",
           "legacy-decrypt-only refuses hybrid encryption")
    expect(["encrypt", "--profile", "legacy-decrypt-only", "--passphrase-file", krpw, plain_file], 4,
           "permits decryption only", "legacy-decrypt-only refuses passphrase encryption")
    expect(["rekey", "--profile", "legacy-decrypt-only", "-i", pq_id, "-r", pq_pub, "-o", WORK / "never.age", pq_age],
           4, "permits decryption only", "legacy-decrypt-only refuses rekey")
    check(not (WORK / "never.age").exists(), "refused rekey publishes nothing")
    expect(["encrypt", "--profile", "legacy-decrypt-only", "--require-pq", "-r", pq_pub, plain_file], 2,
           "cannot be combined with --profile legacy-decrypt-only", "conflicting --require-pq and legacy-decrypt-only")
    expect(["keygen", "--profile", "hybrid-only"], 2, "--profile is not applicable", "--profile rejected on keygen")
    expect(["recipient", "-i", pq_id, "--profile", "hybrid-only"], 2, "--profile is not applicable",
           "--profile rejected on recipient")
    r = expect(["encrypt", "--profile", "bogus", "-r", pq_pub, plain_file], 2, "unsupported --profile value",
               "--profile with unknown value is a usage error")
    check(b"bogus" not in r.stderr, "unknown profile value is not echoed")

    # Unknown / grease stanzas and plugins (mock plugin).
    plugbin = WORK / "plugbin"
    plugbin.mkdir()
    os.symlink(ROOT / "mock_plugin.py", plugbin / "bloom-seal-plugin-mock")
    plugbin_pq = WORK / "plugbin-pq"
    plugbin_pq.mkdir()
    os.symlink(ROOT / "mock_plugin.py", plugbin_pq / "bloom-seal-plugin-mockpq")
    plugin_env = {"PATH": f"{plugbin}:{os.environ.get('PATH', '')}"}
    mock_rec = plugin_recipient("mock", b"plugin-key-1")
    mock_id_text = plugin_identity("mock", b"plugin-key-1")
    mock_id = WORK / "mock.id"
    mock_id.write_text(mock_id_text + "\n")
    pq_mock_rec = plugin_recipient("mockpq", b"plugin-key-pq")
    pq_mock_id = WORK / "mockpq.id"
    pq_mock_id.write_text(plugin_identity("mockpq", b"plugin-key-pq") + "\n")
    pq_mock_env = {"PATH": f"{plugbin_pq}:{os.environ.get('PATH', '')}"}

    mock_ct = must("encrypt", "--allow-plugins", "--allow-legacy", "-r", mock_rec, plain_file, env=plugin_env).stdout
    check(b"-> mock " in mock_ct, "mock plugin ciphertext has unknown 'mock' stanza")
    check(must("decrypt", "--allow-plugins", "-i", mock_id, data=mock_ct, env=plugin_env).stdout == plain,
          "compatibility profile ignores the unknown plugin stanza and decrypts")
    info = json.loads(must("inspect", "--json", data=mock_ct).stdout)
    check(info["unknown_recipient_types"] == ["mock"] and info["deprecated_recipient_types"] == [] and
          info["all_hybrid_pq"] is False, "inspect reports unknown stanza types explicitly")
    info_legacy = json.loads(must("inspect", "--json", legacy_age).stdout)
    check(info_legacy["deprecated_recipient_types"] == ["X25519"] and info_legacy["unknown_recipient_types"] == [],
          "inspect reports deprecated stanza types explicitly")
    info_pq = json.loads(must("inspect", "--json", pq_age).stdout)
    check(info_pq["deprecated_recipient_types"] == [] and info_pq["unknown_recipient_types"] == [] and
          info_pq["all_hybrid_pq"] is True, "inspect of hybrid file lists neither unknown nor deprecated types")
    r = expect(["decrypt", "--profile", "hybrid-only", "--allow-plugins", "-i", mock_id],
               4, "unknown", "hybrid-only rejects headers with unknown/grease/plugin stanzas", env=plugin_env,
               data=mock_ct, stdout_empty=False)
    check(b"hybrid-only policy" in r.stderr, "hybrid-only unknown-stanza refusal cites the hybrid-only policy")
    expect(["decrypt", "--require-pq", "--allow-plugins", "-i", mock_id], 4, "hybrid-only policy",
           "--require-pq also rejects unknown/plugin stanzas", env=plugin_env, data=mock_ct)
    # A plugin-declared postquantum label is untrusted: hybrid-only refuses
    # plugin recipients on encryption symmetrically with decryption.
    expect(["encrypt", "--profile", "hybrid-only", "--allow-plugins", "-r", pq_mock_rec, plain_file],
           4, "hybrid-only policy",
           "hybrid-only rejects PQ-labelled plugin recipients on encryption (labels are untrusted)",
           env=pq_mock_env)
    # Legacy ciphertext with a plugin stanza still decrypts only under compatibility.
    compat_plug_ct = must("encrypt", "--allow-plugins", "--allow-legacy", "-r", pq_mock_rec, plain_file,
                          env=pq_mock_env).stdout
    expect(["decrypt", "--profile", "hybrid-only", "--allow-plugins", "-i", pq_mock_id],
           4, "hybrid-only policy", "hybrid-only rejects plugin stanzas on decryption", env=pq_mock_env,
           data=compat_plug_ct)
    expect(["encrypt", "--profile", "hybrid-only", "--allow-plugins", "--allow-legacy", "-r", mock_rec, plain_file],
           4, "hybrid-only policy",
           "hybrid-only refuses classical/opaque plugin recipients even with opt-in", env=plugin_env)
    r = must("decrypt", "--profile", "legacy-decrypt-only", "--allow-plugins", "-i", mock_id, data=mock_ct,
             env=plugin_env)
    check(r.stdout == plain, "legacy-decrypt-only decrypts old plugin ciphertext under compatibility rules")

    # scrypt resource limits and tuning.
    r = must("decrypt", "--scrypt-max-log-n", "20", "--passphrase-file", krpw, scrypt_age)
    check(r.stdout == plain, "compatibility allows raising scrypt max log N to 20 for decryption")
    # Public CCTV vector with scrypt work factor 10 and passphrase "password".
    low_cost_meta = ROOT / "fixtures" / "scrypt"
    low_cost = WORK / "cctv-scrypt.age"
    low_cost.write_bytes(low_cost_meta.read_bytes().split(b"\n\n", 1)[1])
    pw10 = WORK / "pw10.txt"
    pw10.write_text("password\n")
    r = must("decrypt", "--profile", "compatibility", "--scrypt-max-log-n", "10", "--passphrase-file", pw10, low_cost)
    check(len(r.stdout) > 0, "explicit lower scrypt limit accepts a work-factor-10 public fixture")
    expect(["decrypt", "--scrypt-max-log-n", "9", "--passphrase-file", pw10, low_cost], 4,
           "scrypt work factor exceeds policy limit", "scrypt fixture above the tuned limit is a policy refusal")
    expect(["decrypt", "--scrypt-max-log-n", "17", "--passphrase-file", krpw, scrypt_age], 4,
           "scrypt work factor exceeds policy limit", "scrypt decryption above the tuned limit is a policy refusal")
    expect(["encrypt", "--passphrase-file", krpw, "--scrypt-max-log-n", "17", "-o", WORK / "low.age", plain_file],
           4, "scrypt work factor exceeds policy limit", "passphrase encryption above the tuned limit is refused")
    check(not (WORK / "low.age").exists(), "refused scrypt encryption publishes nothing")
    expect(["encrypt", "--profile", "hybrid-only", "--scrypt-max-log-n", "17", "-r", pq_pub, plain_file], 2,
           "exceeds the profile limit (max 16)", "hybrid-only rejects scrypt tuning above its cap")
    expect(["decrypt", "--profile", "legacy-decrypt-only", "--scrypt-max-log-n", "19", "-i", pq_id, pq_age], 2,
           "exceeds the profile limit (max 18)", "legacy-decrypt-only rejects scrypt tuning above its cap")
    expect(["decrypt", "--profile", "compatibility", "--scrypt-max-log-n", "21", "-i", pq_id, pq_age], 2,
           "must be an integer between 1 and 20", "scrypt limit above hard max 20 is a usage error")
    expect(["decrypt", "--profile", "compatibility", "--scrypt-max-log-n", "0", "-i", pq_id, pq_age], 2,
           "must be an integer between 1 and 20", "scrypt limit zero is a usage error")
    expect(["decrypt", "--profile", "compatibility", "--scrypt-max-log-n", "abc", "-i", pq_id, pq_age], 2,
           "must be an integer between 1 and 20", "non-numeric scrypt limit is a usage error")
    must("decrypt", "--profile", "hybrid-only", "--scrypt-max-log-n", "16", "-i", pq_id, pq_age)
    check(True, "hybrid-only accepts scrypt tuning at or below its cap")

    # ==================================================================
    # B. Keyring: password provider, init, prompts, failure handling.
    # ==================================================================
    kr = WORK / "kr.age"
    r = must("keyring", "init", "--keyring", kr, "--passphrase-file", krpw, preexec=umask_zero)
    check(mode_of(kr) == 0o600, "keyring init creates a 0600 file even with umask 0")
    raw0 = kr.read_bytes()
    check(raw0.startswith(b"age-encryption.org/v1\n-> scrypt ") and b"AGE-SECRET-KEY" not in raw0,
          "keyring file is a standard age scrypt passphrase file with no plaintext identity")
    r = must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw, "--json")
    check(json.loads(r.stdout) == [], "new keyring has no entries")
    r = must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw)
    check(r.stdout == b"", "text list of an empty keyring is empty")
    expect(["keyring", "init", "--keyring", kr, "--passphrase-file", krpw], 1, "existing files are never overwritten",
           "keyring init never overwrites an existing file")
    check(kr.read_bytes() == raw0, "refused keyring init leaves the existing file unchanged")
    expect(["keyring", "list", "--keyring", kr, "--passphrase-file", krpw2], 3, "cannot unlock keyring",
           "wrong keyring passphrase fails with authentication exit code 3")
    wrong_unchanged = WORK / "wrong.age"
    wrong_unchanged.write_bytes(raw0)
    expect(["keyring", "import", "--keyring", wrong_unchanged, "--passphrase-file", krpw2, pq_id], 3,
           "cannot unlock keyring", "wrong passphrase refuses modification")
    check(wrong_unchanged.read_bytes() == raw0, "failed unlock leaves keyring bytes unchanged")
    r = run("keyring", "list", "--keyring", kr)
    check(r.returncode == 1 and b"no terminal" in r.stderr and not r.stdout,
          "keyring password prompt without a terminal fails clearly")
    expect(["keyring"], 2, "requires a subcommand", "keyring without subcommand is a usage error")
    expect(["keyring", "bogus", "--keyring", kr], 2, "unknown keyring subcommand", "unknown keyring subcommand rejected")
    expect(["keyring", "list"], 2, "--keyring FILE is required", "keyring requires --keyring")
    expect(["keyring", "list", "--keyring", kr, "--json=yes"], 2, "does not take a value",
           "keyring flag with =value rejected")
    expect(["keyring", "list", "--keyring", kr, "--passphrase=secret-value"], 2, "never accepted in argv",
           "keyring rejects secret argv values without echo")
    expect(["keyring", "list", "--keyring", kr, "--provider", "keychain", "--consent-keychain",
            "--passphrase-file", krpw], 2, "--passphrase-file is only valid with --provider password",
           "keychain provider refuses --passphrase-file")
    expect(["keyring", "list", "--keyring", kr, "--consent-keychain"], 2, "requires --provider keychain",
           "--consent-keychain requires --provider keychain")
    expect(["keyring", "list", "--keyring", kr, "--keychain-account", "x"], 2, "requires --provider keychain",
           "--keychain-account requires --provider keychain")
    expect(["keyring", "list", "--keyring", kr, "--keychain-path", "/tmp/x"], 2, "requires --provider keychain",
           "--keychain-path requires --provider keychain")
    expect(["keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "encrypted"], 2,
           "-o FILE is required", "encrypted export requires -o FILE")
    expect(["keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "age", "-o", WORK / "x.age"], 2,
           "unsupported keyring export format", "--format age is rejected for keyring export")
    expect(["keyring", "backup", "--keyring", kr, "--passphrase-file", krpw], 2, "-o FILE is required",
           "backup requires -o FILE")
    expect(["keyring", "backup", "--keyring", kr, "--passphrase-file", krpw, "-o", WORK / "b.age",
            "--generate-recovery-code", "--backup-passphrase-file", krpw], 2, "cannot be combined",
           "--generate-recovery-code conflicts with --backup-passphrase-file")
    expect(["keyring", "remove", "--keyring", kr, "--passphrase-file", krpw], 2, "--name is required",
           "keyring remove requires --name")

    # Interactive keyring passphrase prompts and mismatch.
    pty_kr = WORK / "pty.age"
    rc, out, err, tty, attrs = run_pty(["keyring", "init", "--keyring", pty_kr], ["pty-pass-1", "pty-pass-1"])
    check(rc == 0 and not out and pty_kr.exists() and "New keyring passphrase: " in tty and
          "Confirm keyring passphrase: " in tty and "pty-pass-1" not in tty and "pty-pass-1" not in err.decode(),
          "keyring init prompts twice with echo disabled and does not echo the passphrase")
    expect(["keyring", "list", "--keyring", pty_kr, "--passphrase-file", krpw], 3, "cannot unlock keyring",
           "interactively chosen keyring passphrase is required")
    rc, out, err, tty, attrs = run_pty(["keyring", "list", "--keyring", pty_kr, "--json"], ["pty-pass-1"])
    check(rc == 0 and out.strip() == b"[]" and "Enter keyring passphrase: " in tty,
          "keyring open prompts for the passphrase on the terminal")
    bad_pty_kr = WORK / "pty-mismatch.age"
    rc, out, err, tty, attrs = run_pty(["keyring", "init", "--keyring", bad_pty_kr], ["pass-a", "pass-b"])
    check(rc == 1 and b"passphrases differ" in err and not bad_pty_kr.exists(),
          "keyring init passphrase confirmation mismatch aborts without creating a file")

    # ==================================================================
    # C. Import, list, fingerprints and per-recipient policy.
    # ==================================================================
    r = must("keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "--name", "work", pq_id,
             preexec=umask_zero)
    check(b"Added 'work'" in r.stderr and mode_of(kr) == 0o600, "keyring import adds a named identity and keeps 0600")
    r = must("keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "--name", "old", legacy_id)
    check(b"Added 'old'" in r.stderr, "keyring import adds a legacy identity")
    r = must("keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "--name", "friend", "-r", other_pub)
    check(b"Added 'friend'" in r.stderr, "keyring import adds a recipient contact entry (-r)")
    entries = json.loads(must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw, "--json").stdout)
    by_name = {e["name"]: e for e in entries}
    check(set(by_name) == {"work", "old", "friend"} and len(entries) == 3, "keyring list reports imported entries")
    work = by_name["work"]
    check(work["entry"] == "identity" and work["type"] == "native-hybrid" and work["recipient"] == pq_pub and
          work["protection"] == "hybrid-pq" and work["deprecated"] is False and
          re.fullmatch(r"[0-9a-f]{32}", work["fingerprint"]) is not None,
          "hybrid identity entry has canonical recipient, hybrid-pq protection and 32-hex fingerprint")
    check(by_name["old"]["type"] == "native-legacy" and by_name["old"]["recipient"] == legacy_pub and
          by_name["old"]["protection"] == "classical" and by_name["old"]["deprecated"] is True,
          "legacy identity entry is tagged classical/deprecated")
    check(by_name["friend"]["entry"] == "recipient" and by_name["friend"]["recipient"] == other_pub and
          by_name["friend"]["protection"] == "hybrid-pq", "recipient contact entry is tagged hybrid-pq")
    check(len({e["fingerprint"] for e in entries}) == 3, "entries have distinct fingerprints")
    text = must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw).stdout.decode()
    check("Name: work" in text and "Protection: hybrid-pq" in text and f"Fingerprint: {work['fingerprint']}" in text and
          "Deprecated: yes" in text, "text keyring list shows name, fingerprint and protection")
    check("AGE-SECRET-KEY" not in text and pq_pub in text,
          "keyring list shows public recipients but no private identity material")

    before = kr.read_bytes()
    expect(["keyring", "import", "--keyring", kr, "--passphrase-file", krpw, pq_id], 1, "already contains",
           "duplicate identity import is refused without changes")
    expect(["keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "--name", "work", extra_id], 1,
           "already has an entry named", "duplicate entry name import is refused")
    expect(["keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "--name", "new", pq_id, extra_id], 2,
           "--name can only be used with a single imported entry", "--name with multiple input sources is a usage error")
    bad_file = WORK / "garbage.txt"
    bad_file.write_text("this is not an identity or recipient\n")
    expect(["keyring", "import", "--keyring", kr, "--passphrase-file", krpw, bad_file], 1, "unsupported entry",
           "unsupported import content is refused")
    expect(["keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "-r", "not-a-recipient"], 1,
           "unsupported recipient type", "invalid recipient import is refused")
    expect(["keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "-r", legacy_pub, "-r", legacy_pub], 1,
           "already contains", "duplicate recipients in one import are refused")
    check(kr.read_bytes() == before, "failed imports leave keyring bytes unchanged")
    no_leftovers("no temporary files remain after keyring import failures")

    # Multiple identities in one commented file get generated names.
    multi = WORK / "multi.id"
    multi.write_text(f"# personal keys\n# note: this comment is ignored\n{pq_id.read_text()}\n\n{other_id.read_text()}")
    auto_kr = WORK / "auto.age"
    must("keyring", "init", "--keyring", auto_kr, "--passphrase-file", krpw)
    r = must("keyring", "import", "--keyring", auto_kr, "--passphrase-file", krpw, multi)
    auto_entries = json.loads(must("keyring", "list", "--keyring", auto_kr, "--passphrase-file", krpw, "--json").stdout)
    check(len(auto_entries) == 2 and {e["name"] for e in auto_entries} == {"native-hybrid-1", "native-hybrid-2"} and
          {e["recipient"] for e in auto_entries} == {pq_pub, other_pub},
          "importing a multi-identity file auto-names entries deterministically")
    # Comments in a plain age identity file (no # name:) are ignored.
    commented = WORK / "commented.id"
    commented.write_text(f"# created: today\n# public key: {legacy_pub}\n{legacy_id.read_text()}")
    r = must("keyring", "import", "--keyring", auto_kr, "--passphrase-file", krpw, commented)
    check(b"native-legacy-1" in r.stderr, "comments in plain identity files are ignored on import")

    # Encrypted identity file import (terminal passphrase prompt), failure and success.
    enc_other = WORK / "enc-other.age"
    must("encrypt", "--passphrase-file", exppw, "-o", enc_other, extra_id)
    before_enc = auto_kr.read_bytes()
    rc, out, err, tty, attrs = run_pty(["keyring", "import", "--keyring", auto_kr, "--passphrase-file", krpw,
                                        "--name", "wrongpw", enc_other], ["not-the-passphrase"])
    check(rc == 3 and b"failed to decrypt identity file" in err and auto_kr.read_bytes() == before_enc and
          "not-the-passphrase" not in tty and "not-the-passphrase" not in err.decode(),
          "encrypted identity import with wrong passphrase fails with exit 3 and no changes")
    rc, out, err, tty, attrs = run_pty(["keyring", "import", "--keyring", auto_kr, "--passphrase-file", krpw,
                                        "--name", "encrypted-contact", enc_other], ["export-pass-3"])
    check(rc == 0 and b"Added 'encrypted-contact'" in err and
          json.loads(must("keyring", "list", "--keyring", auto_kr, "--passphrase-file", krpw, "--json").stdout)[-1]
          ["recipient"] == extra_pub, "age-encrypted identity file imports after terminal passphrase prompt")

    # SSH key import/export (optional tool).
    have_ssh = shutil.which("ssh-keygen") is not None
    if have_ssh:
        ssh_key = WORK / "id_ed25519"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh_key)], check=True)
        ssh_pub = (WORK / "id_ed25519.pub").read_text().strip()
        r = must("keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "--name", "laptop", ssh_key)
        check(b"Added 'laptop'" in r.stderr, "SSH private key imports into the keyring")
        ssh_entries = json.loads(must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw, "--json").stdout)
        laptop = [e for e in ssh_entries if e["name"] == "laptop"][0]
        check(laptop["type"] == "ssh" and laptop["protection"] == "classical" and laptop["deprecated"] is True and
              laptop["recipient"] == " ".join(ssh_pub.split()[:2]), "SSH entry is tagged classical/deprecated with canonical recipient")
        enc_ssh = WORK / "ssh.age"
        must("encrypt", "--allow-legacy", "-r", ssh_pub, "-o", enc_ssh, plain_file)
        plain_export = WORK / "plain-export.id"
        r = must("keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "plain",
                 "-o", plain_export, preexec=umask_zero)
        check(mode_of(plain_export) == 0o600 and b"unencrypted identity export" in r.stderr and
              b"-----BEGIN OPENSSH PRIVATE KEY-----" in plain_export.read_bytes(),
              "plain export writes commented bundle with PEM block at 0600 and warns")
        check(must("decrypt", "-i", plain_export, enc_ssh).stdout == plain,
              "plain keyring export with SSH key decrypts an SSH ciphertext directly")
        check(must("decrypt", "-i", plain_export, legacy_age).stdout == plain,
              "plain keyring export decrypts legacy ciphertext with the bundled legacy identity")
        check(must("decrypt", "-i", plain_export, pq_age).stdout == plain,
              "plain keyring export decrypts hybrid ciphertext with the bundled hybrid identity")
    else:
        skip("SSH keyring import/export", "ssh-keygen not found on PATH")

    # Plugin identity and plugin recipient entries: conservative policy class.
    mock_id_file = WORK / "mockid.txt"
    mock_id_file.write_text(mock_id_text + "\n")
    must("keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "--name", "mockid", mock_id_file)
    must("keyring", "import", "--keyring", kr, "--passphrase-file", krpw, "--name", "mockrcpt", "-r", mock_rec)
    entries = json.loads(must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw, "--json").stdout)
    by_name = {e["name"]: e for e in entries}
    check(by_name["mockid"]["type"] == "plugin" and by_name["mockid"]["protection"] == "plugin-unknown" and
          by_name["mockid"]["recipient"] == "", "plugin identity entry has no recipient and plugin-unknown protection")
    check(by_name["mockrcpt"]["entry"] == "recipient" and by_name["mockrcpt"]["protection"] == "plugin-unknown" and
          by_name["mockrcpt"]["deprecated"] is False, "plugin recipient entry is plugin-unknown protection")
    # Exporting recipients: policy enforcement and flags.
    expect(["keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "recipients"], 4,
           "classical encryption requires explicit opt-in", "recipients export refuses classical entries by default")
    expect(["keyring", "recipients", "--keyring", kr, "--passphrase-file", krpw, "--profile", "hybrid-only"], 4,
           "classical encryption requires explicit opt-in", "hybrid-only recipients export refuses classical entries")
    r = must("keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "recipients",
             "--allow-legacy", "--name", "work")
    check(r.stdout.decode().strip() == pq_pub and b"warning" not in r.stderr,
          "recipients export --name work prints only the hybrid recipient without warnings")
    r = must("keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "recipients",
             "--profile", "hybrid-only", "--name", "work")
    check(r.stdout.decode().strip() == pq_pub, "recipients export --profile hybrid-only accepts hybrid entries")
    expect(["keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "recipients",
            "--allow-legacy", "--name", "mockrcpt"], 4, "plugins are disabled",
           "plugin recipient export requires explicit --allow-plugins")
    expect(["keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "recipients",
            "--allow-legacy", "--allow-plugins", "--profile", "hybrid-only", "--name", "mockrcpt"], 4,
           "unknown protection class", "hybrid-only refuses plugin recipients conservatively")
    r = must("keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "recipients",
             "--allow-legacy", "--allow-plugins")
    lines = r.stdout.decode().splitlines()
    expected_lines = [pq_pub, legacy_pub, other_pub] + ([by_name["laptop"]["recipient"]] if have_ssh else []) + \
                     [by_name["mockrcpt"]["recipient"]]
    check("skipping plugin identity 'mockid'" in r.stderr.decode() and lines == expected_lines,
          "recipients export skips plugin identities with a warning and lists recipients in keyring order")
    check(b"deprecated classical recipient type" in r.stderr and
          b"legacy-x25519" in r.stderr, "recipients export warns about accepted classical recipients")
    r = must("keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "recipients",
             "--allow-legacy", "--allow-plugins", "--json")
    jr = json.loads(r.stdout)
    jr_by_name = {e["name"]: e for e in jr}
    check([e["name"] for e in jr] == ["work", "old", "friend"] + (["laptop"] if have_ssh else []) + ["mockrcpt"] and
          jr_by_name["old"]["post_quantum"] is False and jr_by_name["old"]["deprecated"] is True and
          jr_by_name["old"]["protection"] == "classical" and jr_by_name["mockrcpt"]["protection"] == "plugin-unknown" and
          jr_by_name["work"]["post_quantum"] is True,
          "recipients export --json tags each recipient with its derived protection class")
    expect(["keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "recipients",
            "--json", "--profile", "legacy-decrypt-only"], 4, "permits decryption only",
           "legacy-decrypt-only refuses to export encryption recipients")
    expect(["keyring", "recipients", "--keyring", kr, "--passphrase-file", krpw, "--name", "mockid", "--allow-legacy",
            "--allow-plugins"], 1, "no derivable recipient", "selecting a plugin identity as a recipient is an error")

    # ==================================================================
    # D. Export (recipients/plain/age), no-clobber, permissions.
    # ==================================================================
    rec_out = WORK / "recipients.txt"
    r = must("keyring", "recipients", "--keyring", kr, "--passphrase-file", krpw, "--allow-legacy", "--allow-plugins",
             "--name", "work", "--name", "old", "-o", rec_out, preexec=umask_zero)
    check(rec_out.read_text().splitlines() == [pq_pub, legacy_pub] and mode_of(rec_out) == 0o600 and not r.stdout,
          "recipients export to -o FILE writes canonical recipients at 0600")
    expect(["keyring", "recipients", "--keyring", kr, "--passphrase-file", krpw, "--allow-legacy",
            "-o", rec_out], 1, "existing files are never overwritten", "keyring output never overwrites existing files")
    check(rec_out.read_text().splitlines() == [pq_pub, legacy_pub], "refused recipients export leaves existing file intact")
    r = must("keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "plain",
             "--name", "work", "-o", WORK / "work.id", preexec=umask_zero)
    plain_work = WORK / "work.id"
    check(mode_of(plain_work) == 0o600 and plain_work.read_text().splitlines()[:2] == [
        "# bloom-seal keyring bundle v1",
        "# Plain identity bundle: always store it inside a passphrase-encrypted file."] and
          pq_id.read_text().splitlines()[-1] in plain_work.read_text() and
          legacy_id.read_text().splitlines()[-1] not in plain_work.read_text(),
          "plain export --name work contains only the selected identity with 0600 permissions")
    check(must("decrypt", "-i", plain_work, pq_age).stdout == plain, "plain exported identity decrypts hybrid ciphertext")
    expect(["keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "plain",
            "--name", "friend", "-o", WORK / "friend.id"], 1, "is a recipient, not an identity",
           "plain export of a recipient-only entry is an error")
    expect(["keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "plain",
            "-o", plain_work], 1, "existing files are never overwritten", "plain export never overwrites")
    expect(["keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "plain",
            "-o", "-"], 2, "-o FILE is required", "plain export refuses stdout")

    exp_age = WORK / "export.age"
    r = must("keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "-o", exp_age,
             "--backup-passphrase-file", exppw, preexec=umask_zero)
    check(mode_of(exp_age) == 0o600 and exp_age.read_bytes().startswith(b"age-encryption.org/v1\n-> scrypt ") and
          b"BLOOMSEAL-SECRET-KEY" not in exp_age.read_bytes() and b"Exported" in r.stderr,
          "default keyring export is a passphrase-encrypted identities file at 0600")
    # Import the encrypted export into a fresh keyring via terminal passphrase.
    imp_kr = WORK / "imported.age"
    must("keyring", "init", "--keyring", imp_kr, "--passphrase-file", krpw)
    rc, out, err, tty, attrs = run_pty(["keyring", "import", "--keyring", imp_kr, "--passphrase-file", krpw,
                                        exp_age], ["export-pass-3"])
    imported = json.loads(must("keyring", "list", "--keyring", imp_kr, "--passphrase-file", krpw, "--json").stdout)
    expected_ids = {"work", "old", "mockid"} | ({"laptop"} if have_ssh else set())
    check(rc == 0 and {e["name"] for e in imported} == expected_ids and
          all(e["entry"] == "identity" for e in imported) and
          {e["fingerprint"] for e in imported} == {e["fingerprint"] for e in entries if e["entry"] == "identity"},
          "encrypted export imports identities (not recipient contacts) with identical fingerprints")
    rc, out, err, tty, attrs = run_pty(["keyring", "import", "--keyring", imp_kr, "--passphrase-file", krpw,
                                        exp_age], ["wrong-export-pass"])
    check(rc == 3 and b"failed to decrypt identity file" in err, "encrypted export import with wrong passphrase exits 3")
    expect(["keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "-o", exp_age,
            "--backup-passphrase-file", exppw], 1, "existing files are never overwritten",
           "encrypted export refuses an existing output file")
    armored = WORK / "export-armored.age"
    must("keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "-o", armored, "--armor",
         "--name", "work", "--backup-passphrase-file", exppw)
    check(armored.read_bytes().startswith(b"-----BEGIN AGE ENCRYPTED FILE-----\n"),
          "keyring export --armor writes ASCII armor")
    expect(["keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "-o", WORK / "never.age",
            "--format", "recipients", "--armor"], 2, "not valid with --format recipients",
           "--armor with recipients export is a usage error")

    # ==================================================================
    # E. Backup, recovery codes, restore, corruption handling.
    # ==================================================================
    backup = WORK / "backup.age"
    state = {}

    def answer_recovery(p, seen_text):
        m = re.search(r"Generated recovery code: ([A-Z2-7]{26})\r?\n", seen_text)
        if m:
            state["code"] = m.group(1)
        return state.get("code", "")

    rc, out, err, tty, attrs = run_pty(["keyring", "backup", "--keyring", kr, "--passphrase-file", krpw,
                                        "--generate-recovery-code", "-o", backup, "--armor"], [answer_recovery])
    code = state.get("code", "")
    check(rc == 0 and re.fullmatch(r"[A-Z2-7]{26}", code) is not None and mode_of(backup) == 0o600 and
          backup.read_bytes().startswith(b"-----BEGIN AGE ENCRYPTED FILE-----\n"),
          "backup with --generate-recovery-code prints a 128-bit code and writes a 0600 armored age file")
    check(("Generated recovery code: " + code) in tty and tty.count(code) == 1 and
          "Retype generated recovery code to confirm: " in tty and
          code.encode() not in err and code.encode() not in out,
          "generated recovery code is shown once on the terminal only, never stdout/stderr")
    code_file = WORK / "recovery.txt"
    code_file.write_text(code + "\n")
    before_entries = json.loads(must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw, "--json").stdout)
    restored = WORK / "restored.age"
    r = must("keyring", "restore", backup, "--keyring", restored, "--backup-passphrase-file", code_file,
             "--passphrase-file", krpw2, preexec=umask_zero)
    check(mode_of(restored) == 0o600 and b"Restored" in r.stderr, "restore creates a new 0600 keyring")
    restored_entries = json.loads(must("keyring", "list", "--keyring", restored, "--passphrase-file", krpw2,
                                       "--json").stdout)
    check(restored_entries == before_entries, "restored keyring matches the original entries and fingerprints")
    r = must("keyring", "export", "--keyring", restored, "--passphrase-file", krpw2, "--format", "recipients",
             "--allow-legacy", "--allow-plugins")
    orig_recipients = must("keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "recipients",
                           "--allow-legacy", "--allow-plugins").stdout
    check(r.stdout == orig_recipients, "restored keyring exports the same recipient set")
    # Wrong recovery code / corrupted backup: exit 3 and no output file.
    bad_code = WORK / "bad-code.txt"
    bad_code.write_text("A" * 26 + "\n")
    fresh1 = WORK / "fresh1.age"
    expect(["keyring", "restore", backup, "--keyring", fresh1, "--backup-passphrase-file", bad_code,
            "--passphrase-file", krpw2], 3, "cannot unlock backup", "wrong recovery code exits 3")
    check(not fresh1.exists(), "failed restore creates no keyring file")
    corrupt = WORK / "corrupt-backup.age"
    corrupt.write_bytes(backup.read_bytes()[:-40] + b"AAAA" + backup.read_bytes()[-36:])
    r = expect(["keyring", "restore", corrupt, "--keyring", fresh1, "--backup-passphrase-file", code_file,
                "--passphrase-file", krpw2], 3, None, "corrupted armored backup is rejected with exit 3")
    check(b"backup" in r.stderr, "corrupted backup error names the backup")
    truncated = WORK / "truncated-backup.age"
    truncated.write_bytes(backup.read_bytes()[:-200])
    expect(["keyring", "restore", truncated, "--keyring", fresh1, "--backup-passphrase-file", code_file,
            "--passphrase-file", krpw2], 3, None, "truncated backup is rejected with exit 3")
    check(not fresh1.exists(), "failed restores leave no destination keyring")
    # Binary backup + recovery mismatch in the generator flow.
    bad_backup = WORK / "bad-backup.age"
    rc, out, err, tty, attrs = run_pty(["keyring", "backup", "--keyring", kr, "--passphrase-file", krpw,
                                        "--generate-recovery-code", "-o", bad_backup],
                                       ["AAAAAAAAAAAAAAAAAAAAAAAAAA"])
    check(rc == 1 and b"does not match" in err and not bad_backup.exists(),
          "recovery code confirmation mismatch aborts without writing a backup")
    def detach_session():
        os.setsid()
    r = run("keyring", "backup", "--keyring", kr, "--passphrase-file", krpw, "--generate-recovery-code",
            "-o", bad_backup, preexec=detach_session)
    check(r.returncode == 1 and b"no terminal" in r.stderr and b"Generated recovery code" not in r.stderr and
          not bad_backup.exists(), "backup recovery-code generation without a terminal fails safely")

    bin_backup = WORK / "bin-backup.age"
    must("keyring", "backup", "--keyring", kr, "--passphrase-file", krpw, "--backup-passphrase-file", exppw,
         "-o", bin_backup, preexec=umask_zero)
    check(mode_of(bin_backup) == 0o600 and bin_backup.read_bytes().startswith(b"age-encryption.org/v1\n-> scrypt "),
          "binary backup is a standard age scrypt file at 0600")
    expect(["keyring", "backup", "--keyring", kr, "--passphrase-file", krpw, "-o", bin_backup,
            "--backup-passphrase-file", exppw], 1, "existing files are never overwritten", "backup never overwrites")
    # Backup passphrase prompted twice on the terminal must actually be the key
    # that encrypts the backup (catches prompt-buffer cleanup regressions).
    pty_backup = WORK / "pty-backup.age"
    rc, out, err, tty, attrs = run_pty(["keyring", "backup", "--keyring", kr, "--passphrase-file", krpw,
                                        "-o", pty_backup], ["backup-pass-a", "backup-pass-a"])
    check(rc == 0 and pty_backup.exists() and "Backup passphrase: " in tty and
          "Confirm backup passphrase: " in tty and "backup-pass-a" not in tty and "backup-pass-a" not in err.decode(),
          "backup prompts twice for its passphrase with echo disabled")
    pty_backup_pw = WORK / "pty-backup-pw.txt"
    pty_backup_pw.write_text("backup-pass-a\n")
    pty_restored = WORK / "pty-restored.age"
    must("keyring", "restore", pty_backup, "--keyring", pty_restored, "--backup-passphrase-file", pty_backup_pw,
         "--passphrase-file", krpw2)
    check(json.loads(must("keyring", "list", "--keyring", pty_restored, "--passphrase-file", krpw2,
                          "--json").stdout) == before_entries,
          "backup encrypted with the prompted passphrase restores to the original entries")
    rc, out, err, tty, attrs = run_pty(["keyring", "backup", "--keyring", kr, "--passphrase-file", krpw,
                                        "-o", WORK / "pty-backup-bad.age"], ["pass-a", "pass-b"])
    check(rc == 1 and b"passphrases differ" in err and not (WORK / "pty-backup-bad.age").exists(),
          "backup passphrase confirmation mismatch aborts without writing a backup")
    existing_dest = WORK / "existing-restore.age"
    existing_dest.write_bytes(b"keep-me")
    expect(["keyring", "restore", bin_backup, "--keyring", existing_dest, "--backup-passphrase-file", exppw,
            "--passphrase-file", krpw2], 1, "existing files are never overwritten",
           "restore refuses an existing destination before prompting")
    check(existing_dest.read_bytes() == b"keep-me", "refused restore leaves existing destination unchanged")
    expect(["keyring", "restore", WORK / "no-such-backup.age", "--keyring", WORK / "fresh2.age",
            "--backup-passphrase-file", code_file, "--passphrase-file", krpw2], 1, "cannot open backup file",
           "restore with missing backup exits 1")
    # Restore with the new keyring passphrase prompted twice.
    fresh_pw = WORK / "fresh-pw.age"
    fresh_pw_pw = WORK / "fresh-pw.txt"
    fresh_pw_pw.write_text("new-pass-a\n")
    rc, out, err, tty, attrs = run_pty(["keyring", "restore", bin_backup, "--keyring", fresh_pw,
                                        "--backup-passphrase-file", exppw], ["new-pass-a", "new-pass-a"])
    check(rc == 0 and fresh_pw.exists() and "new-pass-a" not in tty and
          json.loads(must("keyring", "list", "--keyring", fresh_pw, "--passphrase-file", fresh_pw_pw, "--json").stdout)
          == before_entries,
          "restore with prompted new keyring passphrase creates the same content")
    # Restore with keychain-stored new keyring passphrase is in the keychain section.

    # ==================================================================
    # F. Rotation, rekey, retire, failures and recovery.
    # ==================================================================
    work_id_file = WORK / "work.id"
    doc = WORK / "doc.age"
    must("encrypt", "-r", pq_pub, "-o", doc, plain_file)
    doc_bytes = doc.read_bytes()
    r = must("keyring", "rotate", "--keyring", kr, "--passphrase-file", krpw, "--name", "work")
    check(b"Rotated 'work' to new identity 'work-next'" in r.stderr and b"Old identity 'work' was kept" in r.stderr and
          mode_of(kr) == 0o600, "rotate adds a new identity and keeps the old one by default")
    m = re.search(rb"New recipient: (bloomseal-pq1\S+)", r.stderr)
    new_recipient = m.group(1).decode() if m else ""
    entries_after = json.loads(must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw, "--json").stdout)
    after_by_name = {e["name"]: e for e in entries_after}
    check("work-next" in after_by_name and after_by_name["work-next"]["recipient"] == new_recipient and
          new_recipient != pq_pub and after_by_name["work-next"]["fingerprint"] != work["fingerprint"] and
          after_by_name["work"]["fingerprint"] == work["fingerprint"],
          "rotated entry has a fresh recipient/fingerprint while the old entry is unchanged")
    new_id_file = WORK / "work-next.id"
    must("keyring", "export", "--keyring", kr, "--passphrase-file", krpw, "--format", "plain",
         "--name", "work-next", "-o", new_id_file)
    check(must("decrypt", "-i", work_id_file, doc).stdout == plain and
          run("decrypt", "-i", new_id_file, doc).returncode == 3,
          "old ciphertext stays decryptable with the kept old identity and not with the new one")
    doc2 = WORK / "doc2.age"
    must("encrypt", "-r", new_recipient, "-o", doc2, plain_file)
    check(must("decrypt", "-i", new_id_file, doc2).stdout == plain, "new identity decrypts ciphertext encrypted to it")
    rekeyed = WORK / "rekeyed.age"
    r = must("keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "work-next",
             "-o", rekeyed, doc, preexec=umask_zero)
    check(mode_of(rekeyed) == 0o600 and b"Rekeyed" in r.stderr and
          b"round-trip verified with a private target keyring identity" in r.stderr and
          b"not modified or revoked" in r.stderr and doc.read_bytes() == doc_bytes and
          must("decrypt", "-i", new_id_file, rekeyed).stdout == plain and
          run("decrypt", "-i", work_id_file, rekeyed).returncode == 3,
          "keyring rekey writes a fresh round-trip-verified no-clobber ciphertext and leaves the source intact")
    expect(["keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "work-next", "-o", rekeyed, doc],
           1, "existing files are never overwritten", "keyring rekey never overwrites its output")
    expect(["keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "old", "-o", WORK / "to-old.age",
            doc], 4, "classical encryption requires explicit opt-in", "rekey to a classical keyring entry is refused")
    check(not (WORK / "to-old.age").exists(), "refused rekey publishes nothing")
    r = must("keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "old", "--allow-legacy",
             "-o", WORK / "to-old.age", doc)
    check(b"deprecated classical recipient type" in r.stderr and
          must("decrypt", "-i", legacy_id, WORK / "to-old.age").stdout == plain,
          "rekey to a classical keyring entry requires --allow-legacy and warns")
    expect(["keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--profile", "hybrid-only", "--to", "old",
            "--allow-legacy", "-o", WORK / "to-old2.age", doc], 4, "classical encryption requires explicit opt-in",
           "hybrid-only keyring rekey refuses classical targets even with --allow-legacy")
    expect(["keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--profile", "legacy-decrypt-only",
            "--to", "work-next", "-o", WORK / "never2.age", doc], 4, "permits decryption only",
           "legacy-decrypt-only keyring rekey is refused")
    check(not (WORK / "to-old2.age").exists() and not (WORK / "never2.age").exists(),
          "refused keyring rekey runs publish nothing")
    legacy_new = WORK / "legacy-new.age"
    must("keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "work-next",
         "-o", legacy_new, legacy_age)
    check(must("decrypt", "-i", new_id_file, legacy_new).stdout == plain,
          "keyring rekey migrates a legacy source file to a hybrid keyring entry")
    r = must("keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "work-next",
             "--dry-run", doc)
    check(r.stdout == b"" and b"Dry run" in r.stderr and b"no output written" in r.stderr and
          doc.read_bytes() == doc_bytes,
          "keyring rekey --dry-run authenticates and validates the target without writing output")
    expect(["keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "work-next",
            "--dry-run", "-o", WORK / "dry-rekey.age", doc], 2, "--output is not applicable",
           "keyring rekey --dry-run rejects --output")
    expect(["keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "work-next",
            "--dry-run", "--armor", doc], 2, "--armor is not applicable",
           "keyring rekey --dry-run rejects --armor")
    check(not (WORK / "dry-rekey.age").exists(), "refused keyring rekey --dry-run --output writes nothing")
    tampered_doc = WORK / "tampered-doc.age"
    td = bytearray(doc_bytes)
    td[-1] ^= 1
    tampered_doc.write_bytes(bytes(td))
    expect(["keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "old",
            "-o", WORK / "tampered-rekey.age", tampered_doc], 3, "payload authentication failed",
           "keyring rekey authenticates a tampered source before evaluating the target policy")
    check(not (WORK / "tampered-rekey.age").exists(), "tampered keyring rekey publishes nothing")
    r = must("keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "friend",
             "-o", WORK / "friend-rekey.age", doc)
    check(b"structurally verified" in r.stderr and (WORK / "friend-rekey.age").exists(),
          "keyring rekey to a contact-only recipient reports structural (not round-trip) verification")
    armored_rekey = WORK / "a.age"
    must("keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "work-next", "-o",
         armored_rekey, "--profile", "hybrid-only", "-a", doc)
    check(armored_rekey.read_bytes().startswith(b"-----BEGIN AGE ENCRYPTED FILE-----\n") and
          must("decrypt", "--profile", "hybrid-only", "-i", new_id_file, armored_rekey).stdout == plain,
          "keyring rekey --profile hybrid-only --armor produces hybrid-only armored output")
    expect(["keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "missing-entry", "-o",
            WORK / "none.age", doc], 1, "no keyring entry named", "rekey to an unknown keyring entry fails")
    expect(["keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "mockid", "-o",
            WORK / "none.age", doc], 1, "no derivable recipient", "rekey to a plugin identity is refused")
    expect(["keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "work-next", "-o",
            WORK / "none.age", WORK / "no-such-input.age"], 1, "cannot open input file", "rekey with missing input exits 1")
    # Keyring identities with plugins: if no earlier identity matches and the
    # keyring holds a plugin identity, explicit plugin consent is required.
    other_age = WORK / "other-only.age"
    must("encrypt", "-r", other_pub, "-o", other_age, plain_file)
    expect(["keyring", "rekey", "--keyring", kr, "--passphrase-file", krpw, "--to", "work-next", "-o",
            WORK / "none.age", other_age], 4, "plugins are disabled",
           "rekey with a keyring holding a plugin identity requires --allow-plugins when reached")
    check(not (WORK / "none.age").exists(), "plugin consent refusal publishes nothing")

    # Retire-old: old decrypt capability is dropped as explicitly configured.
    kret = WORK / "retire.age"
    shutil.copyfile(kr, kret)
    r = must("keyring", "rotate", "--keyring", kret, "--passphrase-file", krpw, "--name", "work-next",
             "--new-name", "work-final", "--retire-old")
    retired = json.loads(must("keyring", "list", "--keyring", kret, "--passphrase-file", krpw, "--json").stdout)
    names = [e["name"] for e in retired]
    check("work-final" in names and "work-next" not in names and "work" in names and
          b"was removed from the keyring" in r.stderr, "rotate --retire-old removes the old entry and warns")
    final_id = WORK / "final.id"
    must("keyring", "export", "--keyring", kret, "--passphrase-file", krpw, "--format", "plain",
         "--name", "work-final", "-o", final_id)
    expect(["keyring", "rekey", "--keyring", kret, "--passphrase-file", krpw, "--allow-plugins",
            "--to", "work-final", "-o", WORK / "retired-out.age", doc2], 3, "no matching identity",
           "ciphertext for a retired identity is no longer decryptable from that keyring", env=plugin_env)
    check(not (WORK / "retired-out.age").exists(), "failed rekey with retired identity publishes nothing")
    check(run("decrypt", "-i", final_id, doc2).returncode == 3,
          "retired key cannot decrypt old ciphertext with new key")
    r = must("keyring", "rotate", "--keyring", kret, "--passphrase-file", krpw, "--name", "old",
             "--new-name", "old-legacy", "--kind", "legacy")
    check(b"--kind legacy creates a deprecated classical X25519 identity" in r.stderr, "rotate --kind legacy warns about deprecation")
    entries_kret = json.loads(must("keyring", "list", "--keyring", kret, "--passphrase-file", krpw, "--json").stdout)
    old_legacy = [e for e in entries_kret if e["name"] == "old-legacy"][0]
    check(old_legacy["type"] == "native-legacy" and old_legacy["protection"] == "classical" and old_legacy["deprecated"],
          "rotated legacy identity is classified classical/deprecated")
    expect(["keyring", "rotate", "--keyring", kret, "--passphrase-file", krpw, "--name", "friend"], 1,
           "only bloom-seal identities can be rotated", "rotating a recipient entry is refused")
    expect(["keyring", "rotate", "--keyring", kret, "--passphrase-file", krpw, "--name", "work",
            "--new-name", "work-final"], 1, "already has an entry named", "rotate to an existing name is refused")
    expect(["keyring", "rotate", "--keyring", kret, "--passphrase-file", krpw, "--name", "work",
            "--new-name", "work"], 1, "--new-name must differ", "rotate with the same new name is refused")
    expect(["keyring", "rotate", "--keyring", kret, "--passphrase-file", krpw, "--name", "missing"], 1,
           "no keyring entry named", "rotating an unknown entry is refused")
    # Interrupted/failed rotation: RLIMIT_FSIZE makes the staged rewrite fail
    # before rename. The original keyring must remain byte-identical and usable,
    # no staging file may remain, and a retry must succeed.
    kr_before = kr.read_bytes()
    def tiny_limit():
        resource.setrlimit(resource.RLIMIT_FSIZE, (64, 64))
    r = run("keyring", "rotate", "--keyring", kr, "--passphrase-file", krpw, "--name", "work",
            "--new-name", "interrupted", preexec=tiny_limit)
    check(r.returncode == 1 and kr.read_bytes() == kr_before and
          b"interrupted" not in must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw, "--json").stdout,
          "failed/interrupted rotation leaves the original keyring byte-identical")
    no_leftovers("failed rotation leaves no staging files behind")
    r = must("keyring", "rotate", "--keyring", kr, "--passphrase-file", krpw, "--name", "work",
             "--new-name", "retry-ok")
    check(b"Rotated 'work' to new identity 'retry-ok'" in r.stderr and
          "retry-ok" in must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw, "--json").stdout.decode(),
          "rotation succeeds cleanly on retry after an interrupted attempt")
    # Remove: failure and success.
    before_remove = kr.read_bytes()
    expect(["keyring", "remove", "--keyring", kr, "--passphrase-file", krpw, "--name", "no-such-entry"], 1,
           "no keyring entry named", "removing a missing entry is refused")
    check(kr.read_bytes() == before_remove, "failed remove leaves keyring unchanged")
    r = must("keyring", "remove", "--keyring", kr, "--passphrase-file", krpw, "--name", "retry-ok")
    entries_removed = json.loads(must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw, "--json").stdout)
    check("retry-ok" not in {e["name"] for e in entries_removed} and b"Removed 'retry-ok'" in r.stderr,
          "keyring remove deletes an entry")

    # Corrupted / malformed keyring files and recovery.
    good_bytes = kr.read_bytes()
    corrupt_kr = WORK / "corrupt.age"
    flipped = bytearray(good_bytes)
    flipped[-5] ^= 0x01
    corrupt_kr.write_bytes(bytes(flipped))
    expect(["keyring", "list", "--keyring", corrupt_kr, "--passphrase-file", krpw], 3, "cannot unlock keyring",
           "corrupted keyring ciphertext fails with exit 3")
    expect(["keyring", "import", "--keyring", corrupt_kr, "--passphrase-file", krpw, "-r", pq_pub], 3,
           "cannot unlock keyring", "corrupted keyring refuses modification")
    check(corrupt_kr.read_bytes() == bytes(flipped), "failed open of corrupted keyring leaves it unchanged")
    truncated_kr = WORK / "truncated.age"
    truncated_kr.write_bytes(good_bytes[:len(good_bytes) // 2])
    expect(["keyring", "list", "--keyring", truncated_kr, "--passphrase-file", krpw], 3, "cannot unlock keyring",
           "truncated keyring fails with exit 3")
    garbage_kr = WORK / "garbage.age"
    garbage_kr.write_bytes(b"definitely not an age file\n")
    expect(["keyring", "list", "--keyring", garbage_kr, "--passphrase-file", krpw], 3, "cannot unlock keyring",
           "non-age keyring file fails with exit 3")
    expect(["keyring", "list", "--keyring", pq_id, "--passphrase-file", krpw], 3, "cannot unlock keyring",
           "plaintext identity file is not accepted as a keyring")
    expect(["keyring", "list", "--keyring", WORK / "absent.age", "--passphrase-file", krpw], 1, "cannot open keyring file",
           "missing keyring file exits 1")
    must("keyring", "list", "--keyring", kr, "--passphrase-file", krpw, "--json")
    check(True, "original keyring remains usable after corrupt-file tests")
    # Symlink keyring path cannot be replaced in place.
    real_link_target = WORK / "link-target.age"
    shutil.copyfile(kr, real_link_target)
    link_path = WORK / "link.age"
    os.symlink(real_link_target, link_path)
    link_before = real_link_target.read_bytes()
    expect(["keyring", "import", "--keyring", link_path, "--passphrase-file", krpw, "-r", pq_pub, "--name", "viasym"],
           1, "must not be a symlink", "in-place keyring rewrite refuses a symlink path")
    check(real_link_target.read_bytes() == link_before, "symlinked keyring target is unchanged after refusal")
    d = WORK / "adir"
    d.mkdir()
    expect(["keyring", "init", "--keyring", d, "--passphrase-file", krpw], 1, "never overwritten",
           "keyring init refuses a directory path")
    r = run("keyring", "list", "--keyring", d, "--passphrase-file", krpw)
    check(r.returncode in (1, 3) and not r.stdout, "keyring list on a directory fails cleanly")
    no_leftovers("no temporary files remain after failure/recovery tests")

    # ==================================================================
    # G. OS keychain provider (isolated temporary keychain only).
    # ==================================================================
    if sys.platform == "darwin" and shutil.which("security"):
        kc_dir = WORK / "kc"
        kc_dir.mkdir()
        kc_path = kc_dir / "test.keychain-db"
        subprocess.run(["security", "create-keychain", "-p", "testpw", str(kc_path)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["security", "unlock-keychain", "-p", "testpw", str(kc_path)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        kc_kr = WORK / "kc-keyring.age"
        base = ["--provider", "keychain", "--keychain-path", str(kc_path), "--keychain-account", "acct1"]
        expect(["keyring", "init", "--keyring", kc_kr, *base], 4, "explicit consent",
               "macOS keychain init without --consent-keychain is refused (exit 4)")
        check(not kc_kr.exists(), "consent refusal creates no keyring file")
        # A consented init with the same account succeeds, proving the refused
        # attempt did not create a keychain item either.
        r = must("keyring", "init", "--keyring", kc_kr, *base, "--consent-keychain", preexec=umask_zero)
        check(mode_of(kc_kr) == 0o600 and b"provider: keychain" in r.stderr,
              "macOS keychain-backed keyring init succeeds with explicit consent and creates no extra item on refusal")
        check(kc_kr.read_bytes().startswith(b"age-encryption.org/v1\n-> scrypt "),
              "keychain-backed keyring file is still a standard age scrypt file")
        must("keyring", "import", "--keyring", kc_kr, *base, "--consent-keychain", "--name", "work", pq_id)
        must("keyring", "import", "--keyring", kc_kr, *base, "--consent-keychain", "--name", "old", legacy_id)
        kc_entries = json.loads(must("keyring", "list", "--keyring", kc_kr, *base, "--consent-keychain",
                                     "--json").stdout)
        fp_of = {e["name"]: e["fingerprint"] for e in entries}
        check({e["name"]: e["fingerprint"] for e in kc_entries} == {"work": fp_of["work"], "old": fp_of["old"]},
              "keychain-backed keyring lists the same fingerprints as the password keyring")
        expect(["keyring", "list", "--keyring", kc_kr, *base], 4, "explicit consent",
               "macOS keychain list without --consent-keychain is refused (exit 4)")
        expect(["keyring", "list", "--keyring", kc_kr, "--provider", "keychain", "--keychain-path", str(kc_path),
                "--keychain-account", "missing-acct", "--consent-keychain"], 1, "not found",
               "missing keychain item fails with exit 1")
        expect(["keyring", "import", "--keyring", kc_kr, "--provider", "keychain", "--keychain-path", str(kc_path),
                "--keychain-account", "missing-acct", "--consent-keychain", "-r", pq_pub], 1, "not found",
               "missing keychain item refuses modification")
        # Wrong keychain file (empty keychain) for the same account.
        kc2_path = kc_dir / "second.keychain-db"
        subprocess.run(["security", "create-keychain", "-p", "testpw", str(kc2_path)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        expect(["keyring", "list", "--keyring", kc_kr, "--provider", "keychain", "--keychain-path", str(kc2_path),
                "--keychain-account", "acct1", "--consent-keychain"], 1, "not found",
               "wrong isolated keychain file has no item for the account")
        # Adding the same account again is refused and leaves no file behind.
        kc_dup = WORK / "kc-dup.age"
        expect(["keyring", "init", "--keyring", kc_dup, *base, "--consent-keychain"], 1, "already has an item",
               "keychain item creation is no-clobber (duplicate account refused)")
        check(not kc_dup.exists(), "duplicate keychain init writes no keyring file")
        must("keyring", "list", "--keyring", kc_kr, *base, "--consent-keychain", "--json")
        check(True, "existing keychain item survives a refused duplicate init")
        # rotate + rekey + export through the keychain provider.
        r = must("keyring", "rotate", "--keyring", kc_kr, *base, "--consent-keychain", "--name", "work",
                 "--new-name", "work2")
        kc_rotated = json.loads(must("keyring", "list", "--keyring", kc_kr, *base, "--consent-keychain",
                                     "--json").stdout)
        check({"work", "old", "work2"} <= {e["name"] for e in kc_rotated}, "keychain-backed keyring rotation keeps old and adds new")
        kc_doc = WORK / "kc-doc.age"
        must("encrypt", "-r", pq_pub, "-o", kc_doc, plain_file)
        must("keyring", "rekey", "--keyring", kc_kr, *base, "--consent-keychain", "--to", "work2",
             "-o", WORK / "kc-doc-new.age", kc_doc)
        kc_work2 = WORK / "kc-work2.id"
        must("keyring", "export", "--keyring", kc_kr, *base, "--consent-keychain", "--format", "plain",
             "--name", "work2", "-o", kc_work2)
        check(must("decrypt", "-i", kc_work2, WORK / "kc-doc-new.age").stdout == plain,
              "keychain-backed keyring rotation/rekey produces a working new identity")
        # Keychain backup + restore into both password and a fresh keychain item.
        kc_backup = WORK / "kc-backup.age"
        must("keyring", "backup", "--keyring", kc_kr, *base, "--consent-keychain",
             "--backup-passphrase-file", exppw, "-o", kc_backup)
        kc_restored_pw = WORK / "kc-restored-pw.age"
        must("keyring", "restore", kc_backup, "--keyring", kc_restored_pw, "--backup-passphrase-file", exppw,
             "--passphrase-file", krpw2)
        check(json.loads(must("keyring", "list", "--keyring", kc_restored_pw, "--passphrase-file", krpw2,
                              "--json").stdout) == kc_rotated,
              "keychain-backed keyring backup restores into a password keyring")
        kc_restored_kc = WORK / "kc-restored-kc.age"
        must("keyring", "restore", kc_backup, "--keyring", kc_restored_kc, "--provider", "keychain",
             "--keychain-path", str(kc_path), "--keychain-account", "acct2", "--consent-keychain",
             "--backup-passphrase-file", exppw)
        check(json.loads(must("keyring", "list", "--keyring", kc_restored_kc, "--provider", "keychain",
                              "--keychain-path", str(kc_path), "--keychain-account", "acct2", "--consent-keychain",
                              "--json").stdout) == kc_rotated,
              "keychain backup restores into a new keychain account with explicit consent")
        expect(["keyring", "restore", kc_backup, "--keyring", WORK / "kc-never.age", "--provider", "keychain",
                "--keychain-path", str(kc_path), "--keychain-account", "acct3", "--backup-passphrase-file", exppw],
               4, "explicit consent", "keychain restore without consent is refused")
        check(not (WORK / "kc-never.age").exists(), "consent-refused keychain restore writes nothing")
        # The user's keychain search list must never contain our temporary keychain.
        listing = subprocess.run(["security", "list-keychains", "-d", "user"], capture_output=True, text=True)
        check(str(kc_path) not in listing.stdout, "tests never modified the user's keychain search list")
    elif sys.platform.startswith("linux"):
        # Exercise the libsecret secret-tool backend with a fake isolated tool.
        fakebin = WORK / "fakebin"
        fakebin.mkdir()
        store_dir = WORK / "fake-secret-store"
        store_dir.mkdir()
        fake = fakebin / "secret-tool"
        fake.write_text("""#!/usr/bin/env python3
import os, sys
store = os.environ["FAKE_SECRET_TOOL_STORE"]
args = sys.argv[1:]
cmd = args[0] if args else ""
attrs = args[1:]
account = ""
for i, a in enumerate(attrs):
    if a == "account" and i + 1 < len(attrs):
        account = attrs[i + 1]
path = os.path.join(store, account)
if cmd == "store":
    data = sys.stdin.buffer.read().rstrip(b"\\r\\n")
    with open(path, "wb") as f:
        f.write(data)
    sys.exit(0)
if cmd == "lookup":
    if account and os.path.exists(path):
        sys.stdout.buffer.write(open(path, "rb").read() + b"\\n")
        sys.exit(0)
    sys.exit(1)
if cmd == "clear":
    if account and os.path.exists(path):
        os.unlink(path)
        sys.exit(0)
    sys.exit(1)
sys.exit(2)
""")
        fake.chmod(0o755)
        kc_env = {"PATH": f"{fakebin}:{os.environ.get('PATH', '')}",
                  "FAKE_SECRET_TOOL_STORE": str(store_dir)}
        kc_kr = WORK / "ss-keyring.age"
        base = ["--provider", "keychain", "--keychain-account", "acct1"]
        expect(["keyring", "init", "--keyring", kc_kr, *base], 4, "explicit consent",
               "Secret Service init without --consent-keychain is refused (exit 4)", env=kc_env)
        check(not kc_kr.exists() and not any(store_dir.iterdir()), "consent refusal creates no keyring or keychain item")
        r = must("keyring", "init", "--keyring", kc_kr, *base, "--consent-keychain", env=kc_env)
        check((store_dir / "acct1").exists() and kc_kr.read_bytes().startswith(b"age-encryption.org/v1\n-> scrypt "),
              "fake secret-tool stores a generated passphrase for the standard age keyring file")
        must("keyring", "import", "--keyring", kc_kr, *base, "--consent-keychain", "--name", "work", pq_id, env=kc_env)
        ss_entries = json.loads(must("keyring", "list", "--keyring", kc_kr, *base, "--consent-keychain", "--json",
                                     env=kc_env).stdout)
        check(ss_entries[0]["name"] == "work" and ss_entries[0]["recipient"] == pq_pub,
              "secret-tool-backed keyring lists entries")
        expect(["keyring", "list", "--keyring", kc_kr, "--provider", "keychain", "--keychain-account", "nope",
                "--consent-keychain"], 1, "not found", "missing Secret Service item fails with exit 1", env=kc_env)
        expect(["keyring", "init", "--keyring", WORK / "ss-dup.age", *base, "--consent-keychain"], 1,
               "already has an item", "duplicate secret-tool item is refused", env=kc_env)
        check(not (WORK / "ss-dup.age").exists(), "duplicate secret-tool init writes no keyring file")
        expect(["keyring", "list", "--keyring", kc_kr, *base], 4, "explicit consent",
               "secret-tool-backed keyring without consent is refused", env=kc_env)
        rc, out, err, tty, attrs = run_pty(["keyring", "rotate", "--keyring", kc_kr, *base, "--consent-keychain",
                                            "--name", "work", "--new-name", "work2"], [], env=kc_env)
        check(rc == 0 and b"work2" in err, "secret-tool-backed keyring rotation succeeds without a passphrase prompt")
    else:
        skip("OS keychain provider", "no isolated OS keychain test backend on this platform")

    print(f"{count} keyring/policy checks passed, {skipped} skipped")
