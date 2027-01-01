#!/usr/bin/env python3
"""CLI argument parsing, help, exit codes, completions, terminal prompt safety,
filesystem publication, streaming and pipe tests.

Usage: test_cli_safety.py <bloom-seal>

Runs on POSIX (the pty, permission, rlimit and descriptor tests rely on POSIX
semantics). Every check is counted; optional shell validators (zsh, fish) that
are not installed are reported as explicit SKIP lines and never counted.
"""
import fcntl
import os
from pathlib import Path
import pty
import re
import resource
import select
import shutil
import signal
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
TMPDIR_PATH = None

COMMANDS = ("keygen", "recipient", "encrypt", "decrypt", "verify", "inspect", "rekey", "migrate",
            "range", "keyring", "completions", "help", "version")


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
    e["TMPDIR"] = str(TMPDIR_PATH)
    if extra:
        e.update(extra)
    return e


def run(args, data=b"", ok=True, env=None, cwd=None, preexec=None, timeout=120):
    r = subprocess.run([str(EXE), *map(str, args)], input=data, capture_output=True, timeout=timeout,
                       env=base_env(env), cwd=cwd, preexec_fn=preexec)
    if ok and r.returncode != 0:
        raise AssertionError(f"{args[0]} failed rc={r.returncode}: {r.stderr.decode(errors='replace')[:400]}")
    return r


def run_no_tty(args, data=None, env=None):
    """Run detached from any controlling terminal (stdin is /dev/null or a pipe)."""
    kwargs = {"stdin": subprocess.DEVNULL} if data is None else {"input": data}
    return subprocess.run([str(EXE), *map(str, args)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=60, env=base_env(env), start_new_session=True, **kwargs)


def expect(args, code, needle=None, name=None, data=b"", stdout_empty=True, env=None, cwd=None, preexec=None):
    r = run(args, data=data, ok=False, env=env, cwd=cwd, preexec=preexec)
    label = name or f"{' '.join(map(str, args))[:70]} -> exit {code}"
    if r.returncode != code:
        raise AssertionError(f"{label}: expected exit {code}, got {r.returncode}; stderr={r.stderr.decode(errors='replace')[:300]}")
    if needle is not None and needle.encode() not in r.stderr:
        raise AssertionError(f"{label}: stderr missing {needle!r}: {r.stderr.decode(errors='replace')[:300]}")
    if stdout_empty and r.stdout:
        raise AssertionError(f"{label}: unexpected stdout {r.stdout[:80]!r}")
    check(True, label)
    return r


def no_temp_leftovers(name):
    bad = [p.name for p in WORK.iterdir() if p.name.startswith(".bloom-seal-")]
    tbad = os.listdir(TMPDIR_PATH)
    if bad or tbad:
        raise AssertionError(f"{name}: leftover temporary files work={bad} tmp={tbad}")
    check(True, name)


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
        raise AssertionError("pty run timed out; terminal output: " + seen.decode(errors="replace")[-300:])
    p.wait(timeout=10)
    attrs = termios.tcgetattr(master)
    return p.returncode, seen.decode(errors="replace"), attrs


def run_pty(args, answers, env=None, timeout=60, cwd=None):
    """Runs bloom-seal with a pty as controlling terminal. answers items are str,
    callable(popen, seen_tty_text) -> str or None, or None (leave unanswered)."""
    master, slave = pty.openpty()

    def preexec():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    out_file = tempfile.TemporaryFile()
    err_file = tempfile.TemporaryFile()
    p = subprocess.Popen([str(EXE), *map(str, args)], stdin=slave, stdout=out_file, stderr=err_file,
                         preexec_fn=preexec, env=base_env(env), cwd=cwd, close_fds=True)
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


def run_pty_piped_stdin(args, answers, data, env=None, timeout=60):
    """Like run_pty, but stdin/stdout/stderr are pipes/files while /dev/tty is the pty."""
    master, slave = pty.openpty()
    out_file = tempfile.TemporaryFile()
    err_file = tempfile.TemporaryFile()
    slave_fd = slave

    def preexec():
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

    p = subprocess.Popen([str(EXE), *map(str, args)], stdin=subprocess.PIPE, stdout=out_file, stderr=err_file,
                         preexec_fn=preexec, pass_fds=(slave,), env=base_env(env), close_fds=True)
    os.close(slave)
    p.stdin.write(data)
    p.stdin.close()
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


def start_slow_encrypt(pub, out, umask_value=None, limit=None):
    def pre():
        if umask_value is not None:
            os.umask(umask_value)
        if limit is not None:
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
    return subprocess.Popen([str(EXE), "encrypt", "-r", pub, "-o", str(out)], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=base_env(),
                            preexec_fn=pre if (umask_value is not None or limit is not None) else None)


def wait_for_temp_file(timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        found = [p for p in WORK.iterdir() if p.name.startswith(".bloom-seal-")]
        if found:
            return found[0]
        time.sleep(0.02)
    return None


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


def sh_run(script, *args, env=None):
    return subprocess.run(["sh", "-c", script, "sh", str(EXE), *map(str, args)], input=b"", capture_output=True,
                          timeout=60, env=base_env(env))


with tempfile.TemporaryDirectory(dir=os.environ.get("TEST_TMPDIR", str(EXE.parent))) as d:
    root = Path(d)
    WORK = root / "work"
    TMPDIR_PATH = root / "tmp"
    WORK.mkdir(mode=0o700)
    TMPDIR_PATH.mkdir(mode=0o700)

    pq_id = WORK / "pq.id"
    legacy_id = WORK / "legacy.id"
    run(["keygen", "-o", pq_id])
    run(["keygen", "--legacy", "-o", legacy_id])
    pq_pub = run(["recipient", "-i", pq_id]).stdout.decode().strip()
    legacy_pub = run(["recipient", "-i", legacy_id]).stdout.decode().strip()
    plain = bytes(range(256)) * 1024  # exactly four 64 KiB payload chunks
    plain_file = WORK / "plain.bin"
    plain_file.write_bytes(plain)
    ct = run(["encrypt", "-r", pq_pub], data=plain).stdout
    ct_file = WORK / "ct.age"
    ct_file.write_bytes(ct)
    legacy_ct = run(["encrypt", "--allow-legacy", "-r", legacy_pub], data=plain).stdout
    pw_file = WORK / "pass.txt"
    pw_file.write_text("test-only-passphrase\n")
    pass_ct = run(["encrypt", "--passphrase-file", pw_file], data=plain).stdout
    pass_ct_file = WORK / "pass.age"
    pass_ct_file.write_bytes(pass_ct)

    # ------------------------------------------------------------------
    # Help, version and shell completions.
    # ------------------------------------------------------------------
    for args, label in ((["--help"], "--help"), (["-h"], "-h"), (["help"], "help"), ([], "no arguments")):
        r = run(args)
        text = r.stdout.decode()
        check(r.returncode == 0 and "Usage:" in text and "Commands:" in text and "Exit codes:" in text and
              "Output, staging and redirection:" in text and "Examples:" in text and
              "--generate-passphrase" in text and "--stream" in text and "never overwrites" in text and
              "0600" in text and "never accepted in argv" in text and "controlling terminal" in text,
              f"{label} prints full help with redirection, exit-code and secret guidance")
    check(run(["--help"]).stdout == run(["help"]).stdout, "help output is deterministic")
    enc_help = run(["encrypt", "--help"]).stdout
    check(b"Usage:\n  bloom-seal encrypt" in enc_help and b"-r, --recipient" in enc_help and b"Exit codes:" in enc_help,
          "encrypt --help shows command help")
    check(run(["help", "encrypt"]).stdout == enc_help, "help encrypt equals encrypt --help")
    check(run(["-e", "--help"]).stdout == enc_help, "-e --help shows encrypt help")
    dec_help = run(["decrypt", "--help"]).stdout
    check(b"Usage:\n  bloom-seal decrypt" in dec_help and b"--stream" in dec_help and b"never overwrites" in dec_help,
          "decrypt --help documents --stream and no-clobber output")
    for topic, needle in (("keygen", b"Usage: bloom-seal keygen"), ("recipient", b"Usage: bloom-seal recipient"),
                          ("verify", b"Usage:\n  bloom-seal verify"), ("inspect", b"Usage: bloom-seal inspect"),
                          ("rekey", b"Usage: bloom-seal rekey"), ("migrate", b"Usage: bloom-seal rekey"),
                          ("range", b"Usage:\n  bloom-seal range"),
                          ("completions", b"Usage: bloom-seal completions")):
        r = run(["help", topic])
        check(r.returncode == 0 and needle in r.stdout and b"Usage:" in r.stdout, f"help {topic} works")
    expect(["help", "bogus"], 2, "unknown help topic", "help with unknown topic is a usage error")
    check(b"bogus" not in run(["help", "bogus"], ok=False).stderr, "unknown help topic is not echoed")
    expect(["--help", "extra"], 2, "unexpected argument", "--help with extra arguments is a usage error")
    expect(["help", "a", "b"], 2, "too many arguments", "help with too many arguments is a usage error")
    r = run(["--version"])
    check(r.returncode == 0 and r.stdout.startswith(b"bloom-seal 0.1 (") and r.stdout.endswith(b")\n"),
          "--version prints product version 0.1")
    check(run(["version"]).stdout == r.stdout, "version alias matches --version")
    check(run(["-V"]).stdout == r.stdout, "-V alias matches --version")
    expect(["--version", "extra"], 2, "unexpected argument", "--version rejects extra arguments")

    completion_outputs = {}
    for shell in ("bash", "zsh", "fish"):
        r = run(["completions", shell])
        text = r.stdout.decode()
        completion_outputs[shell] = text
        check(r.returncode == 0 and "bloom-seal" in text and all(c in text for c in COMMANDS) and
              all(opt.lstrip("-") in text for opt in ("--recipient", "--identity", "--output", "--armor",
                                                      "--passphrase", "--passphrase-file", "--allow-legacy",
                                                      "--allow-plugins", "--require-pq", "--profile",
                                                      "--scrypt-max-log-n", "--consent-keychain", "--stream",
                                                      "--generate-passphrase", "--format", "--to-passphrase",
                                                      "--to-passphrase-file", "--dry-run", "--inventory",
                                                      "--offset", "--length", "--verify-all")),
              f"{shell} completion mentions every command and option")
        check(run(["completions", shell]).stdout == r.stdout, f"{shell} completion output is deterministic")
    check(completion_outputs["zsh"].startswith("#compdef bloom-seal\n"), "zsh completion starts with compdef")
    check("_bloom_seal" in completion_outputs["zsh"] and "_arguments" in completion_outputs["zsh"],
          "zsh completion defines a completion function")
    check("complete -F _bloom_seal bloom-seal" in completion_outputs["bash"] or
          "complete -o default -F _bloom_seal bloom-seal" in completion_outputs["bash"],
          "bash completion registers the function")
    expect(["completions"], 2, "requires a shell name", "completions without shell is a usage error")
    expect(["completions", "powershell"], 2, "unsupported shell", "completions with unknown shell is a usage error")
    check(b"powershell" not in run(["completions", "powershell"], ok=False).stderr,
          "unsupported shell name is not echoed")
    expect(["completions", "bash", "extra"], 2, "too many positional", "completions rejects extra arguments")
    expect(["completions", "-o", "x", "bash"], 2, "completions accepts only a shell name",
           "completions rejects options")
    expect(["completions", "--bogus"], 2, "unknown option", "completions rejects unknown options")

    bash = shutil.which("bash")
    if bash is None:
        skip("bash completion validation", "bash not found on PATH")
    else:
        script = WORK / "completion.bash"
        script.write_text(completion_outputs["bash"])
        r = subprocess.run([bash, "-n", str(script)], capture_output=True)
        check(r.returncode == 0, "bash completion passes bash -n")
        probe = 'source "$1"; COMP_WORDS=(bloom-seal dec); COMP_CWORD=1; _bloom_seal; printf "%s\\n" "${COMPREPLY[@]}"'
        r = subprocess.run([bash, "-c", probe, "bash", str(script)], capture_output=True, text=True)
        check(r.returncode == 0 and "decrypt" in r.stdout.split(), "bash completion offers decrypt for 'bloom-seal dec'")
        probe = 'source "$1"; COMP_WORDS=(bloom-seal decrypt --str); COMP_CWORD=2; _bloom_seal; printf "%s\\n" "${COMPREPLY[@]}"'
        r = subprocess.run([bash, "-c", probe, "bash", str(script)], capture_output=True, text=True)
        check(r.returncode == 0 and "--stream" in r.stdout.split(), "bash completion offers --stream for decrypt")
        probe = 'source "$1"; COMP_WORDS=(bloom-seal keygen --leg); COMP_CWORD=2; _bloom_seal; printf "%s\\n" "${COMPREPLY[@]}"'
        r = subprocess.run([bash, "-c", probe, "bash", str(script)], capture_output=True, text=True)
        check(r.returncode == 0 and "--legacy" in r.stdout.split(), "bash completion offers --legacy for keygen")
        probe = 'source "$1"; COMP_WORDS=(bloom-seal completions ""); COMP_CWORD=2; _bloom_seal; printf "%s\\n" "${COMPREPLY[@]}"'
        r = subprocess.run([bash, "-c", probe, "bash", str(script)], capture_output=True, text=True)
        check(r.returncode == 0 and set(r.stdout.split()) == {"bash", "zsh", "fish"},
              "bash completion offers the supported shells")
        probe = 'eval "$("$1" completions bash)"; COMP_WORDS=(bloom-seal encrypt -); COMP_CWORD=2; _bloom_seal; printf "%s\\n" "${COMPREPLY[@]}"'
        r = subprocess.run([bash, "-c", probe, "bash", str(EXE)], capture_output=True, text=True)
        check(r.returncode == 0 and "--recipient" in r.stdout.split() and "--generate-passphrase" in r.stdout.split() and
              "--legacy" not in r.stdout.split(), "eval-loaded bash completion lists encrypt options")
    zsh = shutil.which("zsh")
    if zsh is None:
        skip("zsh completion syntax validation", "zsh not found on PATH")
    else:
        script = WORK / "completion.zsh"
        script.write_text(completion_outputs["zsh"])
        r = subprocess.run([zsh, "-n", str(script)], capture_output=True)
        check(r.returncode == 0, "zsh completion passes zsh -n")
    fish = shutil.which("fish")
    if fish is None:
        skip("fish completion syntax/functional validation", "fish not found on PATH")
    else:
        script = WORK / "completion.fish"
        script.write_text(completion_outputs["fish"])
        r = subprocess.run([fish, "-n", str(script)], capture_output=True)
        check(r.returncode == 0, "fish completion passes fish -n")
        r = subprocess.run([fish, "-c", 'source $argv[1]; complete -C "bloom-seal dec"', str(script)],
                           capture_output=True, text=True)
        check(r.returncode == 0 and "decrypt" in r.stdout, "fish completion offers decrypt")

    # ------------------------------------------------------------------
    # Argument parser, usage errors (exit 2) and no secret argv.
    # ------------------------------------------------------------------
    expect(["bogus"], 2, "unknown command", "unknown command is a usage error")
    check(b"bogus" not in run(["bogus"], ok=False).stderr, "unknown command text is not echoed")
    expect(["--bogus"], 2, "unknown command", "unknown leading option is a usage error")
    for cmd_args, needle, label in (
        (["encrypt", "-r", pq_pub, "--bogus"], "unknown option", "unknown long option"),
        (["encrypt", "-r", pq_pub, "-z"], "unknown option", "unknown short option"),
        (["encrypt", "-r", pq_pub, "-ap"], "unknown option", "combined short options rejected"),
        (["encrypt", "-r"], "missing value", "missing value for -r"),
        (["encrypt", "-r", pq_pub, "-o"], "missing value", "missing value for -o"),
        (["encrypt", "--recipient=" + pq_pub, "--output"], "missing value", "missing value for --output"),
        (["encrypt", "--recipient=" + pq_pub, "--armor=yes"], "does not take a value", "flag with =value rejected"),
        (["encrypt", "-r", pq_pub, "-o", str(WORK / "a"), "-o", str(WORK / "b")], "duplicate --output",
         "duplicate --output rejected"),
        (["encrypt", "-r", pq_pub, "--passphrase-file", str(pw_file), "--passphrase-file", str(pw_file)],
         "duplicate --passphrase-file", "duplicate --passphrase-file rejected"),
        (["encrypt"], "no recipients specified", "encrypt without recipients is a usage error"),
        (["decrypt"], "identity or passphrase required", "decrypt without identity/passphrase is a usage error"),
        (["verify"], "identity or passphrase required", "verify without identity/passphrase is a usage error"),
        (["recipient"], "identity required", "recipient without identity is a usage error"),
        (["rekey", "-r", pq_pub], "old identity required", "rekey without old identity is a usage error"),
        (["rekey", "-i", pq_id], "new recipients required", "rekey without new recipients is a usage error"),
        (["decrypt", "-i", pq_id, "-a"], "--armor is only valid", "--armor rejected on decrypt"),
        (["decrypt", "-i", pq_id, "-r", pq_pub], "--recipient is only valid", "-r rejected on decrypt"),
        (["decrypt", "-i", pq_id, "--allow-legacy"], "--allow-legacy is only valid",
         "--allow-legacy rejected on decrypt"),
        (["inspect", "--json", "-i", pq_id], "--identity is not applicable", "-i rejected on inspect"),
        (["inspect", "--json", "--output", "x"], "--output is not applicable", "--output rejected on inspect"),
        (["keygen", "--legacy", "--require-pq"], "--require-pq is not applicable", "keygen rejects --require-pq"),
        (["keygen", "extra"], "unexpected positional", "keygen rejects positional input"),
        (["keygen", "--allow-plugins"], "--allow-plugins is not applicable", "keygen rejects --allow-plugins"),
        (["decrypt", "--legacy", "-i", pq_id], "--legacy is only valid", "--legacy rejected on decrypt"),
        (["encrypt", "-r", pq_pub, "--json"], "--json is only valid", "--json rejected on encrypt"),
        (["encrypt", "-r", pq_pub, "--passphrase-file", str(pw_file)], "passphrase cannot be mixed with keys",
         "passphrase file with recipients rejected"),
        (["encrypt", "-p", "-r", pq_pub], "passphrase cannot be mixed with keys", "-p with recipients rejected"),
        (["encrypt", "--stream", "-r", pq_pub], "--stream is only valid with decrypt", "--stream rejected on encrypt"),
        (["verify", "--stream", "-i", pq_id], "--stream is only valid with decrypt", "--stream rejected on verify"),
        (["decrypt", "--stream", "-o", str(WORK / "s"), "-i", pq_id],
         "--stream is only valid when writing plaintext to stdout", "--stream with -o file rejected"),
        (["encrypt", "--generate-passphrase", "-r", pq_pub], "passphrase cannot be mixed with keys",
         "--generate-passphrase with recipients rejected"),
        (["encrypt", "--generate-passphrase", "--passphrase-file", str(pw_file)],
         "cannot be combined with --passphrase-file", "--generate-passphrase with --passphrase-file rejected"),
        (["decrypt", "--generate-passphrase", "-i", pq_id], "--generate-passphrase is only valid with encrypt",
         "--generate-passphrase rejected on decrypt"),
        (["encrypt", "-r", pq_pub, "--to-passphrase"], "--to-passphrase is only valid with rekey or migrate",
         "--to-passphrase rejected on encrypt"),
        (["encrypt", "-r", pq_pub, "--dry-run"], "--dry-run is only valid with rekey or migrate",
         "--dry-run rejected on encrypt"),
        (["decrypt", "-i", pq_id, "--inventory"], "--inventory is only valid with rekey or migrate",
         "--inventory rejected on decrypt"),
        (["decrypt", "-i", pq_id, "--offset", "1"], "--offset is only valid with range",
         "--offset rejected on decrypt"),
        (["decrypt", "-i", pq_id, "--verify-all"], "--verify-all is only valid with range",
         "--verify-all rejected on decrypt"),
        (["rekey", "-p", "-i", pq_id, "-r", pq_pub], "passphrase cannot be mixed with keys",
         "rekey rejects source passphrase with identities"),
        (["rekey", "-i", pq_id, "--to-passphrase", "-r", pq_pub], "target passphrase cannot be mixed",
         "rekey rejects target passphrase with recipients"),
        (["range", "--offset"], "missing value", "missing value for --offset"),
        (["range", "-i", pq_id, "--length", "-5"], "64-bit decimal integer", "negative --length rejected"),
        (["range", "-i", pq_id, "--verify-all", "--length", "5"], "cannot be combined with --offset or --length",
         "range --verify-all rejects --length"),
        (["encrypt", "--help", "--bogus"], "unknown option", "--help does not hide unknown options"),
    ):
        if needle is None:
            continue
        expect(cmd_args, 2, needle, label)
    # Prompt 08 behavior change: --format native is implemented as an explicit
    # opt-in, but age recipients are never accepted for the native format.
    expect(["encrypt", "-r", pq_pub, "--format", "native"], 2, "--format native requires native recipients",
           "--format native with an age recipient is a usage error")
    expect(["encrypt", "-r", pq_pub, "--format", "frobnicate"], 2, "unsupported --format value",
           "unknown --format value is a usage error")
    check(b"frobnicate" not in run(["encrypt", "-r", pq_pub, "--format", "frobnicate"], ok=False).stderr,
          "unknown --format value is not echoed as an unknown command")
    expect(["encrypt", "-r", pq_pub, "--output="], 2, "non-empty path", "empty --output value is a usage error")
    expect(["decrypt", "-i", pq_id, "-dash.age"], 2, "unknown option", "leading-dash input without -- is an option error")
    expect(["encrypt", "--require-pq", "--allow-legacy", "-r", legacy_pub], 4,
           "classical encryption requires explicit opt-in", "satisfying --require-pq via legacy opt-in refused (policy 4)")
    # Usage diagnostics name the help command and emit nothing on stdout.
    r = run(["encrypt", "--bogus"], ok=False)
    check(r.returncode == 2 and r.stderr.startswith(b"bloom-seal: usage error: ") and
          b"Try 'bloom-seal --help'" in r.stderr and not r.stdout, "usage error format is stable")

    # Secrets are never accepted in argv and never echoed back.
    for form in ("--passphrase=super-secret-value-1", "--password=super-secret-value-2",
                 "--pass=super-secret-value-3", "-p=super-secret-value-4", "-psuper-secret-value-5"):
        r = run(["encrypt", form, "-o", str(WORK / "leak.age"), plain_file], ok=False)
        secret = form.split("=", 1)[1] if "=" in form else "super-secret-value-5"
        message_ok = b"never accepted in argv" in r.stderr if form.startswith("--") else b"unknown option" in r.stderr
        check(r.returncode == 2 and message_ok and secret.encode() not in r.stderr and
              secret.encode() not in r.stdout and not (WORK / "leak.age").exists(),
              f"secret argv form {form.split('=')[0][:12]} rejected without echo or output")
    r = run(["encrypt", "--bogus=also-secret-value", "-o", str(WORK / "leak.age"), plain_file], ok=False)
    check(r.returncode == 2 and b"also-secret-value" not in r.stderr and not (WORK / "leak.age").exists(),
          "value attached to unknown option is not echoed")

    # Option forms, aliases, '--' and positional placement.
    r = run(["encrypt", "--recipient=" + pq_pub, "--output=" + str(WORK / "eq.age"), "--armor", plain_file])
    check(r.returncode == 0 and (WORK / "eq.age").read_bytes().startswith(b"-----BEGIN AGE ENCRYPTED FILE-----\n") and
          not r.stdout, "--recipient=/--output=/--armor= forms work")
    r = run(["decrypt", "--identity=" + str(pq_id), "--output=" + str(WORK / "eq.out"), str(WORK / "eq.age")])
    check(r.returncode == 0 and (WORK / "eq.out").read_bytes() == plain, "--identity=/--output= forms work")
    r = run(["encrypt", "-r", pq_pub, "--output=-", plain_file])
    check(r.returncode == 0 and run(["decrypt", "-i", pq_id], data=r.stdout).stdout == plain,
          "--output=- explicitly writes stdout")
    r = run(["-e", "-r", pq_pub, plain_file])
    check(r.returncode == 0 and run(["-d", "-i", pq_id], data=r.stdout).stdout == plain, "-e/-d aliases work")
    r = run(["--encrypt", "--recipient", pq_pub, plain_file])
    check(r.returncode == 0 and run(["--decrypt", "--identity", pq_id], data=r.stdout).stdout == plain,
          "--encrypt/--decrypt aliases work")
    r = run(["decrypt", str(ct_file), "-i", str(pq_id)])
    check(r.returncode == 0 and r.stdout == plain, "options after positional input are accepted")
    dash_input = WORK / "-dash.age"
    dash_input.write_bytes(ct)
    r = run(["decrypt", "-i", pq_id, "--", "-dash.age"], cwd=WORK)
    check(r.returncode == 0 and r.stdout == plain, "'--' allows leading-dash file names")
    r = run(["encrypt", "-r", pq_pub, "-a", plain_file])
    check(r.returncode == 0 and run(["decrypt", "-i", pq_id], data=r.stdout).stdout == plain,
          "armored roundtrip through stdout")
    check(b"format:" not in r.stdout[:40], "armor starts with BEGIN marker")

    # ------------------------------------------------------------------
    # Exit codes: policy (4), runtime (1), authentication/decryption (3).
    # ------------------------------------------------------------------
    expect(["encrypt", "-r", legacy_pub, plain_file], 4, "classical encryption requires explicit opt-in",
           "legacy recipient refusal exits 4")
    expect(["encrypt", "--allow-legacy", "-r", legacy_pub, "-r", pq_pub, plain_file], 4, "incompatible recipients",
           "mixed PQ/classical recipients refuse with exit 4")
    expect(["encrypt", "--require-pq", "-r", legacy_pub, plain_file], 4, "classical encryption requires explicit opt-in",
           "--require-pq with classical recipient exits 4")
    expect(["encrypt", "--require-pq", "--passphrase-file", pw_file, plain_file], 4,
           "passphrase profile cannot satisfy hybrid-only policy", "--require-pq with passphrase exits 4")
    expect(["decrypt", "--require-pq", "-i", legacy_id], 4, "header does not satisfy hybrid-only policy",
           "--require-pq on legacy ciphertext exits 4", data=legacy_ct)
    expect(["verify", "--require-pq", "-i", legacy_id], 4, "header does not satisfy hybrid-only policy",
           "--require-pq verify on legacy ciphertext exits 4", data=legacy_ct)
    expect(["decrypt", "-i", pq_id, "-o", str(WORK / "pol.out"), "no-such-input.age"], 1, "cannot open input file",
           "missing input file exits 1", cwd=WORK)
    expect(["decrypt", "-i", str(WORK / "no-such-id"), str(ct_file)], 1, "cannot open key file",
           "missing identity file exits 1")
    bad_id = WORK / "bad.id"
    bad_id.write_text("not-an-identity\n")
    expect(["decrypt", "-i", bad_id, str(ct_file)], 1, "unknown identity type", "invalid identity file exits 1")
    expect(["encrypt", "-r", "not-a-recipient", plain_file], 1, "unsupported recipient type",
           "malformed recipient exits 1")
    expect(["encrypt", "--passphrase-file", str(WORK / "no-pass"), plain_file], 1, "cannot open passphrase file",
           "missing passphrase file exits 1")
    expect(["encrypt", "--passphrase-file", "-", plain_file], 1, "passphrase file cannot be '-'",
           "passphrase file named '-' rejected")
    expect(["encrypt", "-r", pq_pub, "-o", str(WORK / "nodir" / "x.age"), plain_file], 1,
           "output directory is not accessible", "missing output directory exits 1")
    expect(["inspect", str(WORK / "plain.bin")], 1, "unsupported format", "inspect of malformed input exits 1")
    expect(["decrypt", "-i", legacy_id], 3, "no matching identity", "wrong identity exits 3", data=ct)
    expect(["verify", "-i", legacy_id], 3, "no matching identity", "verify with wrong identity exits 3", data=ct)
    expect(["migrate", "-i", legacy_id, "-r", pq_pub], 3, "no matching identity",
           "migrate with wrong identity exits 3", data=ct)
    tampered = bytearray(ct)
    tampered[-1] ^= 1
    expect(["decrypt", "-i", pq_id], 3, "payload authentication failed", "tampered payload exits 3",
           data=bytes(tampered))
    expect(["decrypt", "-i", pq_id], 3, "payload authentication failed", "truncated final chunk exits 3",
           data=ct[:-1])
    header_len = len(ct) - 16 - 4 * (65536 + 16)
    expect(["decrypt", "-i", pq_id], 3, "missing or truncated final chunk",
           "ciphertext cut at a chunk boundary exits 3", data=ct[:header_len + 16 + 65552])
    expect(["decrypt", "-i", pq_id], 3, "unterminated", "empty ciphertext exits 3", data=b"")
    expect(["decrypt", "-i", pq_id], 3, "unsupported format", "garbage ciphertext exits 3",
           data=b"not an age file at all\n")
    expect(["decrypt", "-i", pq_id], 3, "unterminated", "truncated header exits 3", data=ct[:20])
    mac_at = ct.find(b"\n--- ") + 5
    mac_tampered = bytearray(ct)
    mac_tampered[mac_at] = ord("A") if mac_tampered[mac_at] != ord("A") else ord("B")
    tampered_header_ct = bytes(mac_tampered)
    expect(["decrypt", "-i", pq_id], 3, "header authentication failed", "tampered header MAC exits 3",
           data=tampered_header_ct)
    expect(["decrypt", "-i", pq_id], 3, "no matching identity", "unknown recipient stanza type exits 3",
           data=ct.replace(b"mlkem768x25519", b"mlkem768x25520", 1))
    expect(["decrypt", "-i", pq_id], 3, "trailing data", "trailing data after payload exits 3", data=ct + b"junk")
    armored_ct = run(["encrypt", "-r", pq_pub, "-a"], data=plain).stdout
    expect(["decrypt", "-i", pq_id], 3, "invalid armored", "malformed armor exits 3", data=armored_ct[:-30] + b"\n")
    wrong_pw = WORK / "wrong.txt"
    wrong_pw.write_text("wrong-passphrase\n")
    expect(["decrypt", "--passphrase-file", wrong_pw], 3, "incorrect passphrase", "wrong passphrase exits 3",
           data=pass_ct)
    expect(["verify", "--passphrase-file", wrong_pw], 3, "incorrect passphrase", "verify with wrong passphrase exits 3",
           data=pass_ct)
    r = run(["verify", "--passphrase-file", pw_file, str(pass_ct_file)])
    check(r.returncode == 0 and r.stdout == b"" and b"Ciphertext authentication succeeded" in r.stderr,
          "verify with correct passphrase succeeds without stdout")
    expect(["migrate", "-i", legacy_id, "-r", legacy_pub], 4, "classical encryption requires explicit opt-in",
           "migrate to classical recipient without opt-in exits 4", data=legacy_ct)
    r = run(["migrate", "--allow-legacy", "-i", legacy_id, "-r", legacy_pub], data=legacy_ct)
    check(r.returncode == 0 and run(["decrypt", "-i", legacy_id], data=r.stdout).stdout == plain,
          "migrate --allow-legacy to classical recipient re-encrypts successfully")

    # Plugin policy is a policy refusal (exit 4) before any process is spawned.
    plugin_rec = bech32_encode("age1nosuchplugin", b"payload")
    expect(["encrypt", "--allow-legacy", "-r", plugin_rec, plain_file], 4, "plugins are disabled",
           "plugin recipient without --allow-plugins exits 4")

    # ------------------------------------------------------------------
    # Passphrase prompting, secure generation and signal cleanup.
    # ------------------------------------------------------------------
    prompt_age = WORK / "prompt.age"
    r = run_pty(["encrypt", "-p", "-o", prompt_age, plain_file], ["s3cret-pass-1", "s3cret-pass-1"])
    rc, out, err, tty, attrs = r
    check(rc == 0 and "Passphrase: " in tty and "Confirm passphrase: " in tty and "s3cret-pass-1" not in tty and
          "s3cret-pass-1" not in err.decode(errors="replace") and out == b"",
          "interactive encrypt prompts twice with echo disabled")
    check(bool(attrs[3] & termios.ECHO) and bool(attrs[3] & termios.ICANON),
          "terminal mode is restored after interactive encrypt")
    saved_pw = WORK / "saved-pass.txt"
    saved_pw.write_text("s3cret-pass-1\n")
    check(run(["decrypt", "--passphrase-file", saved_pw, str(prompt_age)]).stdout == plain,
          "passphrase-prompted ciphertext decrypts with the typed passphrase")
    prompt_mismatch = WORK / "prompt-mismatch.age"
    rc, out, err, tty, attrs = run_pty(["encrypt", "-p", "-o", prompt_mismatch, plain_file], ["abc", "def"])
    check(rc == 1 and b"passphrases differ" in err and not prompt_mismatch.exists(),
          "passphrase confirmation mismatch aborts without output")
    rc, out, err, tty, attrs = run_pty(["encrypt", "-p", "-o", prompt_mismatch, plain_file], ["", ""])
    check(rc == 1 and b"empty" in err and not prompt_mismatch.exists(), "empty passphrase prompt is rejected")
    rc, out, err, tty, attrs = run_pty(["decrypt", "-p", str(prompt_age)], ["s3cret-pass-1"])
    check(rc == 0 and out == plain and "s3cret-pass-1" not in tty, "interactive decrypt succeeds with echo disabled")
    rc, out, err, tty, attrs = run_pty(["decrypt", "-p", str(prompt_age)], ["wrong-pass"])
    check(rc == 3 and out == b"" and b"no matching identity or incorrect passphrase" in err,
          "interactive decrypt with wrong passphrase exits 3 without output")

    # Rekey prompt safety: source passphrase once, target passphrase twice.
    rekey_from_prompt = WORK / "rekey-from-prompt.age"
    rc, out, err, tty, attrs = run_pty(["rekey", "-p", "-r", pq_pub, "-o", rekey_from_prompt, str(prompt_age)],
                                       ["s3cret-pass-1"])
    check(rc == 0 and out == b"" and "Passphrase: " in tty and "s3cret-pass-1" not in tty and
          b"s3cret-pass-1" not in err and
          run(["decrypt", "-i", pq_id, str(rekey_from_prompt)]).stdout == plain,
          "rekey -p prompts once for the source passphrase and publishes encrypted output")
    rekey_to_prompt = WORK / "rekey-to-prompt.age"
    rc, out, err, tty, attrs = run_pty(["rekey", "-i", pq_id, "--to-passphrase", "-o", rekey_to_prompt, str(ct_file)],
                                       ["new-rekey-pass", "new-rekey-pass"])
    check(rc == 0 and out == b"" and "New passphrase: " in tty and "Confirm new passphrase: " in tty and
          "new-rekey-pass" not in tty and b"new-rekey-pass" not in err and
          bool(attrs[3] & termios.ECHO) and bool(attrs[3] & termios.ICANON),
          "rekey --to-passphrase prompts twice with echo disabled and restores the terminal")
    rekey_to_pw_file = WORK / "rekey-to-pass.txt"
    rekey_to_pw_file.write_text("new-rekey-pass\n")
    check(run(["decrypt", "--passphrase-file", rekey_to_pw_file, str(rekey_to_prompt)]).stdout == plain,
          "rekey --to-passphrase output decrypts with the new passphrase")
    both_out = WORK / "rekey-both-prompt.age"
    rc, out, err, tty, attrs = run_pty(["rekey", "-p", "--to-passphrase", "-o", both_out, str(prompt_age)],
                                       ["s3cret-pass-1", "both-new-pass", "both-new-pass"])
    check(rc == 0 and out == b"" and "Passphrase: " in tty and "New passphrase: " in tty and
          "Confirm new passphrase: " in tty and "both-new-pass" not in tty and
          "s3cret-pass-1" not in tty and "both-new-pass" not in err.decode(errors="replace") and
          "s3cret-pass-1" not in err.decode(errors="replace"),
          "rekey from prompted source passphrase to prompted target passphrase prompts safely")
    both_pw_file = WORK / "both-pass.txt"
    both_pw_file.write_text("both-new-pass\n")
    check(run(["decrypt", "--passphrase-file", both_pw_file, str(both_out)]).stdout == plain,
          "passphrase-to-passphrase prompted rekey decrypts with the new passphrase")
    mismatch_out = WORK / "rekey-mismatch.age"
    rc, out, err, tty, attrs = run_pty(["rekey", "-i", pq_id, "--to-passphrase", "-o", mismatch_out, str(ct_file)],
                                       ["aaa-pass", "bbb-pass"])
    check(rc == 1 and b"passphrases differ" in err and not mismatch_out.exists(),
          "target passphrase confirmation mismatch aborts without output")
    r = run_no_tty(["rekey", "-i", pq_id, "--to-passphrase", "-o", str(WORK / "rekey-notty.age"), str(ct_file)])
    check(r.returncode == 1 and b"no terminal" in r.stderr and not (WORK / "rekey-notty.age").exists() and not r.stdout,
          "rekey --to-passphrase without a terminal fails clearly")
    r = run_no_tty(["rekey", "-p", "-r", pq_pub, "-o", str(WORK / "rekey-src-notty.age"), str(prompt_age)])
    check(r.returncode == 1 and b"no terminal" in r.stderr and not (WORK / "rekey-src-notty.age").exists() and not r.stdout,
          "rekey -p without a terminal fails clearly")
    no_temp_leftovers("rekey prompt tests leave no temporary files")

    # Prompts use /dev/tty while plaintext arrives on a stdin pipe.
    pipe_pw = WORK / "pipe-pass.txt"
    pipe_pw.write_text("pipe-prompt-pass\n")
    pipe_out = WORK / "pipe-prompt.age"
    rc, out, err, tty, attrs = run_pty_piped_stdin(["encrypt", "-p", "-o", pipe_out],
                                                   ["pipe-prompt-pass", "pipe-prompt-pass"], b"from-stdin-pipeline")
    check(rc == 0 and out == b"" and "pipe-prompt-pass" not in tty and b"pipe-prompt-pass" not in err and
          run(["decrypt", "--passphrase-file", pipe_pw, str(pipe_out)]).stdout == b"from-stdin-pipeline",
          "prompt reads from /dev/tty, plaintext from stdin pipe")

    # No controlling terminal: clear failure, no output, no passphrase generated.
    r = run_no_tty(["encrypt", "-p", "-o", str(WORK / "notty.age"), str(plain_file)])
    check(r.returncode == 1 and b"no terminal" in r.stderr and not (WORK / "notty.age").exists() and not r.stdout,
          "encrypt -p without a terminal fails clearly")
    r = run_no_tty(["decrypt", "-p", str(prompt_age)])
    check(r.returncode == 1 and b"no terminal" in r.stderr and not r.stdout,
          "decrypt -p without a terminal fails clearly")
    r = run_no_tty(["encrypt", "--generate-passphrase", "-o", str(WORK / "notty.age"), str(plain_file)])
    check(r.returncode == 1 and b"no terminal" in r.stderr and b"Generated passphrase" not in r.stderr and
          not (WORK / "notty.age").exists(), "--generate-passphrase without a terminal refuses safely")

    # Secure passphrase generation.
    gen_out = WORK / "generated.age"
    state = {}

    def answer_generated(p, text):
        m = re.search(r"Generated passphrase: ([A-Z2-7]{26})\r?\n", text)
        if m and "pw" not in state:
            state["pw"] = m.group(1)
        if "pw" not in state:
            return ""
        return state["pw"]

    rc, out, err, tty, attrs = run_pty(["encrypt", "--generate-passphrase", "-o", gen_out, plain_file],
                                        [answer_generated])
    pw = state.get("pw", "")
    check(rc == 0 and re.fullmatch(r"[A-Z2-7]{26}", pw) is not None and not out and not err,
          "--generate-passphrase produces a 26-character base32 passphrase")
    check(("Generated passphrase: " + pw) in tty and "Retype generated passphrase to confirm: " in tty and
          tty.count(pw) == 1, "--generate-passphrase shows the passphrase once on the terminal only")
    check(pw.encode() not in err and pw.encode() not in out, "generated passphrase never appears on stdout/stderr")
    gen_pw_file = WORK / "generated-pass.txt"
    gen_pw_file.write_text(pw + "\n")
    check(run(["decrypt", "--passphrase-file", gen_pw_file, str(gen_out)]).stdout == plain,
          "generated passphrase decrypts its ciphertext")
    state2 = {}

    def answer_generated2(p, text):
        m = re.search(r"Generated passphrase: ([A-Z2-7]{26})\r?\n", text)
        if m:
            state2["pw"] = m.group(1)
        return state2.get("pw", "")

    rc, out, err, tty, attrs = run_pty(["encrypt", "--generate-passphrase", "-o", str(WORK / "generated2.age"),
                                         plain_file], [answer_generated2])
    check(rc == 0 and state2.get("pw") and state2["pw"] != pw, "each generated passphrase is fresh")
    gen_bad = WORK / "generated-bad.age"
    rc, out, err, tty, attrs = run_pty(["encrypt", "--generate-passphrase", "-o", gen_bad, plain_file],
                                        ["AAAAAAAAAAAAAAAAAAAAAAAAAA"])
    check(rc == 1 and b"does not match" in err and not gen_bad.exists(),
          "generated passphrase confirmation mismatch aborts without output")

    # Terminating signals during a prompt restore terminal echo and clean up.
    for sig in (signal.SIGINT, signal.SIGTERM):
        def kill_on_prompt(p, text, sig=sig):
            os.kill(p.pid, sig)
            return None
        sig_out = WORK / f"signal-{sig.name}.out"
        rc, out, err, tty, attrs = run_pty(["decrypt", "-p", "-o", sig_out, str(prompt_age)], [kill_on_prompt])
        check(rc == -sig and out == b"" and bool(attrs[3] & termios.ECHO) and not sig_out.exists(),
              f"{sig.name} during prompt restores terminal echo and publishes nothing")
        rc, out, err, tty, attrs = run_pty(["encrypt", "-p", "-o", str(sig_out), plain_file], [kill_on_prompt])
        check(rc == -sig and out == b"" and bool(attrs[3] & termios.ECHO) and not sig_out.exists(),
              f"{sig.name} during encrypt prompt restores echo and removes staging")
    no_temp_leftovers("no temporary files remain after prompt signal tests")

    # ------------------------------------------------------------------
    # Permissions, temp-file visibility, atomic publication.
    # ------------------------------------------------------------------
    umask_zero = lambda: os.umask(0)  # noqa: E731
    r = run(["keygen", "-o", str(WORK / "umask0.id")], preexec=umask_zero)
    check(r.returncode == 0 and stat.S_IMODE((WORK / "umask0.id").stat().st_mode) == 0o600,
          "keygen -o creates a 0600 file even with umask 0")
    r = run(["encrypt", "-r", pq_pub, "-o", str(WORK / "umask0.age"), plain_file], preexec=umask_zero)
    check(r.returncode == 0 and stat.S_IMODE((WORK / "umask0.age").stat().st_mode) == 0o600,
          "encrypt -o creates a 0600 file even with umask 0")
    r = run(["decrypt", "-i", pq_id, "-o", str(WORK / "umask0.bin"), str(ct_file)], preexec=umask_zero)
    check(r.returncode == 0 and stat.S_IMODE((WORK / "umask0.bin").stat().st_mode) == 0o600 and
          (WORK / "umask0.bin").read_bytes() == plain, "decrypt -o creates a 0600 plaintext file even with umask 0")

    slow_out = WORK / "slow.age"
    p = start_slow_encrypt(pq_pub, slow_out, umask_value=0)
    p.stdin.write(b"a" * 70000)
    p.stdin.flush()
    seen_temp = wait_for_temp_file()
    check(seen_temp is not None and seen_temp.name.startswith(".bloom-seal-"),
          "named output is staged in a hidden temp file in the destination directory")
    check(seen_temp is not None and stat.S_IMODE(seen_temp.stat().st_mode) == 0o600,
          "staging temp file is mode 0600 even with umask 0")
    check(not slow_out.exists(), "destination is not visible before publication")
    p.stdin.close()
    err = p.stderr.read()
    p.wait(timeout=15)
    check(p.returncode == 0 and b"" == err and slow_out.exists() and
          stat.S_IMODE(slow_out.stat().st_mode) == 0o600,
          "named output is published with mode 0600 after completion")
    check(run(["decrypt", "-i", pq_id, str(slow_out)]).stdout == b"a" * 70000, "slow encrypted output decrypts")
    no_temp_leftovers("temp file is removed after successful publication")

    # Anonymous stdout staging: nothing stays in TMPDIR even while running.
    p = subprocess.Popen([str(EXE), "encrypt", "-r", pq_pub], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=base_env())
    p.stdin.write(b"b" * 70000)
    p.stdin.flush()
    time.sleep(0.3)
    check(os.listdir(TMPDIR_PATH) == [], "stdout staging uses an already-unlinked temp file in TMPDIR")
    p.stdin.close()
    ct_stdout = p.stdout.read()
    p.wait(timeout=15)
    check(p.returncode == 0 and run(["decrypt", "-i", pq_id], data=ct_stdout).stdout == b"b" * 70000,
          "stdout staging produces valid ciphertext")
    no_temp_leftovers("TMPDIR is empty after stdout staging")

    # Terminating signal during encryption removes staging and publishes nothing.
    for sig in (signal.SIGTERM, signal.SIGINT):
        sig_dest = WORK / f"sig-encrypt-{sig.name}.age"
        p = start_slow_encrypt(pq_pub, sig_dest)
        p.stdin.write(b"c" * 70000)
        p.stdin.flush()
        seen_temp = wait_for_temp_file()
        check(seen_temp is not None, f"{sig.name} slow encrypt created a staging file")
        os.kill(p.pid, sig)
        p.stdin.close()
        p.wait(timeout=15)
        check(p.returncode == -sig and not sig_dest.exists(), f"{sig.name} during encrypt exits by signal without output")
        no_temp_leftovers(f"{sig.name} during encrypt removes the staging temp file")
    # Output already exists -> refused before any staging or prompting.
    existing = WORK / "existing.bin"
    existing.write_bytes(b"keep-me")
    expect(["encrypt", "-r", pq_pub, "-o", existing, plain_file], 1, "existing files are never overwritten",
           "existing output file is never overwritten")
    check(existing.read_bytes() == b"keep-me", "existing output content is unchanged")
    expect(["decrypt", "-i", pq_id, "-o", existing, ct_file], 1, "existing files are never overwritten",
           "decrypt refuses to overwrite an existing file")
    check(existing.read_bytes() == b"keep-me", "existing plaintext destination is unchanged")
    expect(["keygen", "-o", existing], 1, "existing files are never overwritten", "keygen refuses to overwrite")
    check(existing.read_bytes() == b"keep-me", "keygen leaves existing file unchanged")
    no_temp_leftovers("no staging files after collision refusals")

    # Symlinks: outputs (existing and dangling) are never followed for publication.
    target = WORK / "target.bin"
    target.write_bytes(b"target-content")
    outlink = WORK / "outlink.age"
    os.symlink(target, outlink)
    expect(["encrypt", "-r", pq_pub, "-o", outlink, plain_file], 1, "existing files are never overwritten",
           "output symlink to an existing file is refused")
    check(outlink.is_symlink() and os.readlink(outlink) == str(target) and target.read_bytes() == b"target-content",
          "symlinked destination target and link are unchanged")
    dangling_target = WORK / "dangling-target.age"
    dangling = WORK / "dangling.age"
    os.symlink(dangling_target, dangling)
    expect(["encrypt", "-r", pq_pub, "-o", dangling, plain_file], 1, "existing files are never overwritten",
           "dangling output symlink is refused")
    check(dangling.is_symlink() and not dangling_target.exists(), "dangling symlink is preserved and target not created")
    no_temp_leftovers("no staging files after symlink refusals")

    real_dir = WORK / "real-dir"
    real_dir.mkdir(mode=0o700)
    link_dir = WORK / "link-dir"
    os.symlink(real_dir, link_dir)
    r = run(["encrypt", "-r", pq_pub, "-o", link_dir / "via-link.age", plain_file])
    check(r.returncode == 0 and (real_dir / "via-link.age").exists() and
          stat.S_IMODE((real_dir / "via-link.age").stat().st_mode) == 0o600 and
          run(["decrypt", "-i", pq_id, str(real_dir / "via-link.age")]).stdout == plain,
          "destination parent directory symlink is followed (trusted parent) and output is 0600")
    inlink = WORK / "inlink.bin"
    os.symlink(plain_file, inlink)
    r = run(["encrypt", "-r", pq_pub, str(inlink)])
    check(r.returncode == 0 and run(["decrypt", "-i", pq_id], data=r.stdout).stdout == plain,
          "symlinked input file is read normally")
    no_temp_leftovers("no staging files after symlink parent / input tests")

    # Path collisions and invalid destinations.
    same = WORK / "same-file.bin"
    same.write_bytes(b"same-src")
    expect(["encrypt", "-r", pq_pub, "-o", same, same], 1, "refer to the same file",
           "input == output is refused with a clear message")
    check(same.read_bytes() == b"same-src", "same-file input is preserved")
    same_alias = WORK / "same-alias.bin"
    os.link(same, same_alias)
    expect(["encrypt", "-r", pq_pub, "-o", same_alias, same], 1, "refer to the same file",
           "hard-linked alias colliding with input is refused")
    check(same.read_bytes() == b"same-src" and same_alias.read_bytes() == b"same-src", "hard-link alias is preserved")
    a_dir = WORK / "outdir"
    a_dir.mkdir()
    expect(["encrypt", "-r", pq_pub, "-o", a_dir, plain_file], 1, "existing files are never overwritten",
           "directory as output is refused")
    expect(["encrypt", "-r", pq_pub, "-o", str(a_dir) + "/", plain_file], 1, "must name a file, not a directory",
           "output path with trailing slash is refused")
    check(os.listdir(a_dir) == [], "directory destination is untouched")
    no_temp_leftovers("no staging files after path collision tests")
    ro_dir = WORK / "ro-dir"
    ro_dir.mkdir()
    os.chmod(ro_dir, 0o500)
    try:
        if os.geteuid() == 0:
            skip("read-only destination directory", "running as root")
        else:
            expect(["encrypt", "-r", pq_pub, "-o", ro_dir / "out.age", plain_file], 1, "cannot create private temporary file",
                   "read-only destination directory fails cleanly")
            check(os.listdir(ro_dir) == [], "read-only directory gains no temporary file")
    finally:
        os.chmod(ro_dir, 0o700)

    # ------------------------------------------------------------------
    # Disk full / file-size limit, bad standard descriptors, broken pipes.
    # ------------------------------------------------------------------
    def fsize_limit(n):
        def pre():
            resource.setrlimit(resource.RLIMIT_FSIZE, (n, n))
        return pre

    limit = 150000  # smaller than the 256 KiB plaintext
    fs_out = WORK / "fs-limit.age"
    expect(["encrypt", "-r", pq_pub, "-o", fs_out, plain_file], 1, "output write failed",
           "file-size limit during named encryption reports a write failure", preexec=fsize_limit(limit))
    check(not fs_out.exists(), "file-size-limited encryption publishes nothing")
    no_temp_leftovers("file-size-limited named encryption removes staging")
    expect(["encrypt", "-r", pq_pub, plain_file], 1, "output write failed",
           "file-size limit during stdout encryption reports a write failure", preexec=fsize_limit(limit))
    no_temp_leftovers("file-size-limited stdout encryption leaves no temp in TMPDIR")
    fs_plain = WORK / "fs-limit.bin"
    expect(["decrypt", "-i", pq_id, "-o", fs_plain, ct_file], 1, "output write failed",
           "file-size limit during decrypt to file reports a write failure", preexec=fsize_limit(limit))
    check(not fs_plain.exists(), "file-size-limited decrypt publishes no plaintext file")
    no_temp_leftovers("file-size-limited decrypt to file removes staging")
    expect(["decrypt", "-i", pq_id, ct_file], 1, "output write failed",
           "file-size limit during decrypt to stdout reports a write failure", preexec=fsize_limit(limit))
    no_temp_leftovers("file-size-limited decrypt to stdout leaves no temp in TMPDIR")

    missing_tmp = WORK / "no-such-tmpdir"
    expect(["encrypt", "-r", pq_pub, plain_file], 1, "cannot create private temporary file",
           "unusable TMPDIR fails stdout staging cleanly", env={"TMPDIR": str(missing_tmp)})
    no_temp_leftovers("unusable TMPDIR left no files behind")

    # Closed standard descriptors.
    r = sh_run('exec 1>&-; exec "$1" encrypt -r "$2"', pq_pub)
    check(r.returncode == 1 and b"standard output is closed" in r.stderr and r.stdout == b"",
          "closed stdout with stdout output fails cleanly")
    closed_out = WORK / "closed-stdout.age"
    r = sh_run('exec 1>&-; exec "$1" encrypt -r "$2" -o "$3" "$4"', pq_pub, closed_out, plain_file)
    check(r.returncode == 0 and closed_out.exists() and
          run(["decrypt", "-i", pq_id, str(closed_out)]).stdout == plain,
          "closed stdout does not disturb named-file output (no temp fd collision)")
    r = sh_run('exec 1>&-; exec "$1" --help')
    check(r.returncode == 1 and b"standard output is closed" in r.stderr, "closed stdout with help fails cleanly")
    r = sh_run('exec 1>&-; exec "$1" completions bash')
    check(r.returncode == 1 and b"standard output is closed" in r.stderr, "closed stdout with completions fails cleanly")
    r = sh_run('exec 0<&-; exec "$1" decrypt -i "$2"', pq_id)
    check(r.returncode == 1 and b"standard input is closed" in r.stderr and r.stdout == b"",
          "closed stdin with stdin input fails cleanly")
    closed_in_out = WORK / "closed-stdin.out"
    r = sh_run('exec 0<&-; exec "$1" decrypt -i "$2" "$3" -o "$4"', pq_id, ct_file, closed_in_out)
    check(r.returncode == 0 and closed_in_out.read_bytes() == plain,
          "closed stdin does not disturb named-file decrypt")
    stderr_closed = WORK / "stderr-closed.id"
    r = sh_run('exec 2>&-; exec "$1" keygen -o "$2"', stderr_closed)
    check(r.returncode == 0 and stderr_closed.exists() and
          stat.S_IMODE(stderr_closed.stat().st_mode) == 0o600 and
          run(["recipient", "-i", stderr_closed]).stdout.startswith(b"bloomseal-pq1"),
          "closed stderr does not break keygen")
    r = sh_run('exec 2>&-; exec "$1" decrypt -i "$2" "$3"', pq_id, WORK / "missing.age")
    check(r.returncode == 1 and r.stdout == b"", "closed stderr with a failing command still exits 1")
    all_closed_id = WORK / "all-closed.id"
    r = sh_run('exec 0<&- 1>&- 2>&-; exec "$1" keygen -o "$2"', all_closed_id)
    check(r.returncode == 0 and all_closed_id.exists() and
          stat.S_IMODE(all_closed_id.stat().st_mode) == 0o600,
          "all standard descriptors closed: keygen still creates a 0600 identity")
    all_closed_ct = WORK / "all-closed.age"
    r = sh_run('exec 0<&- 1>&- 2>&-; exec "$1" encrypt -r "$2" -o "$3" "$4"', pq_pub, all_closed_ct, plain_file)
    check(r.returncode == 0 and all_closed_ct.exists() and
          run(["decrypt", "-i", pq_id, str(all_closed_ct)]).stdout == plain,
          "all standard descriptors closed: named encryption still works")
    no_temp_leftovers("closed-descriptor tests leave no temporary files")

    # Broken pipe: a deterministic exit 1 and no leftover staging.
    big = (b"0123456789abcdef" * 65536) * 3  # 3 MiB
    big_ct_file = WORK / "big.age"
    run(["encrypt", "-r", pq_pub, "-o", big_ct_file], data=big)
    p = subprocess.Popen([str(EXE), "decrypt", "-i", str(pq_id), str(big_ct_file)], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=base_env())
    first = p.stdout.read(4096)
    p.stdout.close()
    err = p.stderr.read()
    rc = p.wait(timeout=30)
    check(rc == 1 and len(first) == 4096 and b"stdout write failed" in err and
          (b"Broken pipe" in err or b"broken pipe" in err.lower()),
          "broken stdout pipe exits 1 with a stdout write error (not SIGPIPE)")
    check(big.startswith(first) or big[:4096] == first, "bytes written before the broken pipe are authenticated plaintext")
    no_temp_leftovers("broken pipe leaves no temporary files")
    # Broken pipe with --stream also exits 1 (I/O failure, not auth failure).
    p = subprocess.Popen([str(EXE), "decrypt", "--stream", "-i", str(pq_id), str(big_ct_file)], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=base_env())
    first = p.stdout.read(4096)
    p.stdout.close()
    err = p.stderr.read()
    rc = p.wait(timeout=30)
    check(rc == 1 and b"stdout write failed" in err,
          "broken stdout pipe with --stream exits 1 with a stdout write error")
    no_temp_leftovers("broken pipe with --stream leaves no temporary files")

    # ------------------------------------------------------------------
    # Opt-in authenticated-prefix streaming (--stream).
    # ------------------------------------------------------------------
    chunk = 65536
    first_three = plain[:3 * chunk]
    bad_end = bytearray(ct)
    bad_end[-1] ^= 1
    r = expect(["decrypt", "-i", pq_id, "--stream"], 3, "streaming decrypt failed before full verification",
               "stream decrypt of tampered final chunk exits 3", data=bytes(bad_end), stdout_empty=False)
    check(r.stdout == first_three, "--stream emits exactly the authenticated prefix chunks before the failure")
    check(b"warning: --stream" in r.stderr and b"payload authentication failed" in r.stderr,
          "--stream prints a warning and the underlying failure")
    r = expect(["decrypt", "-i", pq_id], 3, "payload authentication failed",
               "default decrypt of tampered final chunk exits 3 without output", data=bytes(bad_end))
    check(r.stdout == b"", "default decrypt remains transactional (no prefix output)")
    truncated_two = ct[:len(ct) - 2 * (chunk + 16) - 100]
    r = expect(["decrypt", "-i", pq_id, "--stream"], 3, "streaming decrypt failed before full verification",
               "stream decrypt of a ciphertext truncated in the second chunk exits 3", data=truncated_two,
               stdout_empty=False)
    check(r.stdout == plain[:chunk] and plain.startswith(r.stdout),
          "--stream emits only complete authenticated chunks before truncation failure")
    r = expect(["decrypt", "-i", legacy_id, "--stream"], 3, "no matching identity",
               "stream decrypt with wrong identity exits 3 before output", data=ct, stdout_empty=False)
    check(r.stdout == b"", "--stream with wrong identity emits nothing")
    r = expect(["decrypt", "-i", pq_id, "--stream"], 3, "streaming decrypt failed before full verification",
               "stream decrypt of a tampered header MAC exits 3", data=tampered_header_ct, stdout_empty=False)
    check(r.stdout == b"" and b"header authentication failed" in r.stderr,
          "--stream with header MAC failure emits nothing")
    r = expect(["decrypt", "--require-pq", "-i", legacy_id, "--stream"], 4, "header does not satisfy hybrid-only policy",
               "stream decrypt policy refusal exits 4", data=legacy_ct, stdout_empty=False)
    check(r.stdout == b"", "--stream policy refusal happens before any plaintext output")
    r = run(["decrypt", "-i", pq_id, "--stream", str(ct_file)])
    check(r.returncode == 0 and r.stdout == plain and b"warning: --stream" in r.stderr,
          "--stream decrypt of a valid file emits the full plaintext and succeeds")
    r = run(["decrypt", "--stream", "--passphrase-file", pw_file, str(pass_ct_file)])
    check(r.returncode == 0 and r.stdout == plain, "--stream works with passphrase decryption")
    armored_file = WORK / "armored.age"
    run(["encrypt", "-r", pq_pub, "-a", "-o", armored_file, plain_file])
    r = run(["decrypt", "-i", pq_id, "--stream", str(armored_file)])
    check(r.returncode == 0 and r.stdout == plain, "--stream works with armored input")
    r = run(["decrypt", "-i", pq_id, "--stream", "-o", "-", str(ct_file)])
    check(r.returncode == 0 and r.stdout == plain, "--stream -o - is accepted")
    no_temp_leftovers("--stream runs leave no temporary files")

    # ------------------------------------------------------------------
    # Encrypted identity files keep transactional behavior on auth failures.
    # ------------------------------------------------------------------
    enc_id = WORK / "encrypted.id.age"
    run(["encrypt", "--passphrase-file", pw_file, "-o", enc_id, pq_id])
    wrong_id_out = WORK / "wrong-id.out"
    rc, out, err, tty, attrs = run_pty(["decrypt", "-i", enc_id, "-o", wrong_id_out, str(ct_file)],
                                       ["definitely-wrong"])
    check(rc == 3 and b"failed to decrypt identity file" in err and not wrong_id_out.exists() and out == b"",
          "wrong encrypted-identity passphrase exits 3 without output")
    rc, out, err, tty, attrs = run_pty(["decrypt", "-i", enc_id, "--stream", str(ct_file)], ["test-only-passphrase"])
    check(rc == 0 and out == plain, "encrypted identity file works with --stream decrypt")
    no_temp_leftovers("encrypted identity tests leave no temporary files")

print(f"{count} checks passed, {skipped} skipped")
