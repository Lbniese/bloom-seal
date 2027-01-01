#!/usr/bin/env python3
"""Equivalent-workload CLI benchmarks: bloom-seal vs official Go age v1.4.0.

Usage:
  bench_compare.py [--bloom PATH] [--age PATH] [--preset quick|default|full]
                   [--samples N] [--warmup N] [--json FILE] [--md FILE]
                   [--seed N] [--keep-temp]

Methodology (see the Prompt 11 benchmark report for full details):
  * Identical plaintext files, identical age recipients/identity files (keys are
    generated once with age-keygen and used by BOTH implementations), identical
    payload sizes and I/O modes per pair.
  * Each run is a fresh CLI process measured with the parent wall clock
    (time.perf_counter) from just before fork/exec to wait4() reaping; peak RSS
    is wait4/getrusage ru_maxrss (bytes on macOS, KiB*1024 on Linux).
  * One warmup run per workload/implementation (excluded), then N timed samples;
    bloom-seal and age runs alternate (bloom, age, bloom, age, ...) to spread
    time-correlated noise across both sides.
  * bloom-seal `-o FILE` stages + fsyncs + atomically links (never overwrites);
    age `-o FILE` truncates/writes directly. The output path is removed before
    every bloom-seal run. In stdin/stdout mode both read stdin through a real
    pipe (-o - -); bloom-seal stages stdout privately and copies after success.
  * scrypt passphrase: age prompts on a pty (2 prompts encrypt, 1 decrypt, as
    its CLI requires); bloom-seal uses --passphrase-file (non-interactive).
    The scrypt work factor in both ciphertexts is parsed and compared.
  * Legacy X25519: bloom-seal needs --allow-legacy; age accepts the classical
    recipient with its own legacy warning/opt-in behaviour (recorded).
  * `verify` and `range` have no age CLI equivalent: those pairs are measured
    for context and marked equivalent=false with NO ratio.
  * Ratios: speedup = age_median_seconds / bloom_median_seconds (>1 means
    bloom-seal faster) with a 95% percentile-bootstrap CI (10,000 resamples
    with replacement over each side's independent samples, fixed seed).
"""
import argparse
import fcntl
import hashlib
import json
import math
import os
import pty
import resource
import select
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BLOOM = None
AGE = None
AGE_KEYGEN = None
BASE_ENV = None
SHA_BOOT = 0x243F6A8885A308D3


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def run_capture(argv, env=None, timeout=120):
    return subprocess.run([str(a) for a in argv], capture_output=True, timeout=timeout, env=env or BASE_ENV)


def must(argv, env=None):
    r = run_capture(argv, env=env)
    if r.returncode != 0:
        raise RuntimeError(f"command failed rc={r.returncode}: {argv}\n{r.stderr.decode(errors='replace')[:800]}")
    return r


# ---------------------------------------------------------------------------
# Statistics: bootstrap percentile CIs (mirrors tests/bench.cpp)
# ---------------------------------------------------------------------------
def percentile_sorted(s, p):
    if not s:
        return 0.0
    if len(s) == 1:
        return s[0]
    idx = p * (len(s) - 1)
    lo = int(math.floor(idx))
    hi = min(len(s) - 1, lo + 1)
    return s[lo] + (s[hi] - s[lo]) * (idx - lo)


def splitmix_next(state):
    state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    z ^= z >> 31
    return state, z


def fnv1a(s):
    h = 0xCBF29CE484222325
    for b in s.encode():
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def summarize(values, seed):
    n = len(values)
    if n == 0:
        return None
    mean = sum(values) / n
    srt = sorted(values)
    med = percentile_sorted(srt, 0.5)
    sd = statistics.stdev(values) if n > 1 else 0.0
    B = 10000
    state = seed & 0xFFFFFFFFFFFFFFFF
    means, medians = [], []
    for _ in range(B):
        res = []
        for _i in range(n):
            state, r = splitmix_next(state)
            res.append(values[r % n])
        means.append(sum(res) / n)
        medians.append(percentile_sorted(sorted(res), 0.5))
    means.sort()
    medians.sort()
    return {
        "n": n, "mean": mean, "median": med, "stddev": sd, "min": srt[0], "max": srt[-1],
        "ci95_mean": [percentile_sorted(means, 0.025), percentile_sorted(means, 0.975)],
        "ci95_median": [percentile_sorted(medians, 0.025), percentile_sorted(medians, 0.975)],
    }


def ratio_stats(bloom_secs, age_secs, seed):
    """Bootstrap CI for speedup = age_time / bloom_time (medians and means)."""
    def stat(samples, use_median):
        s = sorted(samples)
        return percentile_sorted(s, 0.5) if use_median else sum(s) / len(s)
    b_med, a_med = stat(bloom_secs, True), stat(age_secs, True)
    b_mean, a_mean = stat(bloom_secs, False), stat(age_secs, False)
    B = 10000
    state = seed & 0xFFFFFFFFFFFFFFFF
    med_ratios, mean_ratios = [], []
    nb, na = len(bloom_secs), len(age_secs)
    for _ in range(B):
        bs, as_ = [], []
        for _i in range(nb):
            state, r = splitmix_next(state)
            bs.append(bloom_secs[r % nb])
        for _i in range(na):
            state, r = splitmix_next(state)
            as_.append(age_secs[r % na])
        med_ratios.append(stat(as_, True) / stat(bs, True))
        mean_ratios.append(stat(as_, False) / stat(bs, False))
    med_ratios.sort()
    mean_ratios.sort()
    return {
        "interpretation": "speedup = age_median_seconds / bloom_median_seconds; >1 means bloom-seal faster",
        "speedup_median": a_med / b_med,
        "speedup_median_ci95": [percentile_sorted(med_ratios, 0.025), percentile_sorted(med_ratios, 0.975)],
        "speedup_mean": a_mean / b_mean,
        "speedup_mean_ci95": [percentile_sorted(mean_ratios, 0.025), percentile_sorted(mean_ratios, 0.975)],
    }


# ---------------------------------------------------------------------------
# Measured process execution (wall clock + wait4 peak RSS)
# ---------------------------------------------------------------------------
def decode_status(status):
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return -os.WTERMSIG(status)
    return -999


def rss_bytes_from_ru(ru):
    if sys.platform == "darwin":
        return int(ru.ru_maxrss)
    return int(ru.ru_maxrss) * 1024


def read_head(path, n=600):
    try:
        with open(path, "rb") as f:
            return f.read(n).decode(errors="replace")
    except OSError:
        return ""


def run_measured(argv, stderr_path, env, stdin_path=None, stdout_path=None, cwd=None):
    """Run argv to completion; returns {seconds, peak_rss_bytes, exit_code}.

    If stdin_path is given, stdin is a real pipe fed from that file by this
    parent process (measured wall time includes feeding). stdout goes to
    stdout_path (truncated) or /dev/null.
    """
    out = open(stdout_path, "wb") if stdout_path else open(os.devnull, "wb")
    err = open(stderr_path, "wb")
    try:
        t0 = time.perf_counter()
        if stdin_path is not None:
            p = subprocess.Popen([str(a) for a in argv], stdin=subprocess.PIPE, stdout=out, stderr=err,
                                 env=env, cwd=cwd, bufsize=0)
            try:
                with open(stdin_path, "rb") as f:
                    while True:
                        chunk = f.read(1 << 20)
                        if not chunk:
                            break
                        p.stdin.write(chunk)
                p.stdin.close()
            except BrokenPipeError:
                pass
            _, status, ru = os.wait4(p.pid, 0)
            t1 = time.perf_counter()
        else:
            p = subprocess.Popen([str(a) for a in argv], stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                 env=env, cwd=cwd)
            _, status, ru = os.wait4(p.pid, 0)
            t1 = time.perf_counter()
        rc = decode_status(status)
        p.returncode = rc
    finally:
        out.close()
        err.close()
    if rc != 0:
        raise RuntimeError(f"command failed rc={rc}: {argv}\nstderr: {read_head(stderr_path, 800)}")
    return {"seconds": t1 - t0, "peak_rss_bytes": rss_bytes_from_ru(ru), "exit_code": rc}


def run_age_passphrase(argv, passphrase, responses, stderr_path, env, timeout=600):
    """Run age with stdin as a pty so it can prompt; measure with wait4."""
    master, slave = pty.openpty()
    err = open(stderr_path, "wb")
    devnull = open(os.devnull, "wb")
    t0 = time.perf_counter()
    p = subprocess.Popen([str(a) for a in argv], stdin=slave, stdout=devnull, stderr=err,
                         start_new_session=True, close_fds=True, env=env)
    os.close(slave)
    fcntl.fcntl(master, fcntl.F_SETFL, fcntl.fcntl(master, fcntl.F_GETFL) | os.O_NONBLOCK)
    buf = b""
    sent = 0
    status = None
    ru = None
    deadline = time.time() + timeout
    try:
        while time.time() < deadline:
            ready, _, _ = select.select([master], [], [], 0.02)
            if ready:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    chunk = b""
                buf += chunk
            if sent < responses and buf.rstrip().endswith(b":"):
                try:
                    os.write(master, passphrase + b"\n")
                except OSError:
                    pass
                sent += 1
                buf = b""
            pid, st, r = os.wait4(p.pid, os.WNOHANG)
            if pid == p.pid:
                status, ru = st, r
                break
        if status is None:
            p.kill()
            _, status, ru = os.wait4(p.pid, 0)
        t1 = time.perf_counter()
    finally:
        os.close(master)
        err.close()
        devnull.close()
    rc = decode_status(status)
    p.returncode = rc
    if rc != 0:
        raise RuntimeError(f"age passphrase command failed rc={rc}: {argv}\nstderr: {read_head(stderr_path, 800)}")
    return {"seconds": t1 - t0, "peak_rss_bytes": rss_bytes_from_ru(ru), "exit_code": rc}


# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------
def write_deterministic(path, size, seed):
    """Deterministic incompressible content generated in 1 MiB SHAKE-256 blocks."""
    with open(path, "wb") as f:
        remaining = size
        counter = 0
        while remaining > 0:
            n = min(1 << 20, remaining)
            block = hashlib.shake_256(seed + counter.to_bytes(8, "little")).digest(n)
            f.write(block)
            remaining -= n
            counter += 1


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_range(path, offset, length):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        f.seek(offset)
        left = length
        while left > 0:
            chunk = f.read(min(1 << 20, left))
            if not chunk:
                break
            h.update(chunk)
            left -= len(chunk)
    return h.hexdigest()


def unlink_quiet(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def scrypt_work_factor(path):
    """Parse the age scrypt stanza work factor (line '-> scrypt <salt> <logN>')."""
    with open(path, "rb") as f:
        for _ in range(64):
            line = f.readline()
            if not line:
                break
            if line.startswith(b"-> scrypt "):
                parts = line.decode(errors="replace").split()
                if len(parts) >= 4:
                    return int(parts[3])
                return None
            if line.startswith(b"---"):
                break
    return None


def age_public_from_keyfile(keyfile):
    r = must([AGE_KEYGEN, "-y", keyfile])
    return r.stdout.decode().strip()


def gen_age_key(path):
    must([AGE_KEYGEN, "-o", path])
    return age_public_from_keyfile(path)


def gen_age_legacy_key(path):
    must([AGE_KEYGEN, "-pq=false", "-o", path])
    return age_public_from_keyfile(path)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    global BLOOM, AGE, AGE_KEYGEN, BASE_ENV
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bloom", default="./build/bloom-seal")
    ap.add_argument("--age", default=os.environ.get("BLOOM_SEAL_AGE_BIN") or shutil.which("age") or "")
    ap.add_argument("--age-keygen", default=os.environ.get("BLOOM_SEAL_AGE_KEYGEN_BIN") or "")
    ap.add_argument("--preset", choices=["quick", "default", "full"], default="default")
    ap.add_argument("--samples", type=int, default=0)
    ap.add_argument("--warmup", type=int, default=1)
    ap.add_argument("--json", default="")
    ap.add_argument("--md", default="")
    ap.add_argument("--seed", type=int, default=20261230)
    ap.add_argument("--keep-temp", action="store_true")
    args = ap.parse_args()

    BLOOM = str(Path(args.bloom).resolve())
    if not Path(BLOOM).is_file():
        raise SystemExit(f"bloom-seal binary not found: {BLOOM}")
    if not args.age:
        raise SystemExit("age binary not found (pass --age or set BLOOM_SEAL_AGE_BIN/PATH)")
    AGE = str(Path(args.age).resolve())
    AGE_KEYGEN = args.age_keygen
    if not AGE_KEYGEN:
        sib = Path(AGE).with_name("age-keygen")
        AGE_KEYGEN = str(sib) if sib.is_file() else (shutil.which("age-keygen") or "")
    if not AGE_KEYGEN or not Path(AGE_KEYGEN).is_file():
        raise SystemExit("age-keygen not found next to age; pass --age-keygen")

    if args.preset == "quick":
        sizes = [1, 16]
        recip_counts = [1, 8]
        default_samples = 3
    elif args.preset == "full":
        sizes = [1, 64, 256, 1024]
        recip_counts = [1, 8, 64, 256]
        default_samples = 7
    else:
        sizes = [1, 64, 256]
        recip_counts = [1, 8, 64, 256]
        default_samples = 5
    samples = args.samples if args.samples > 0 else default_samples
    warmup = max(0, args.warmup)

    BASE_ENV = dict(os.environ)
    for k in ("AGE_PASSPHRASE", "AGE_IDENTITY", "AGE_RECIPIENTS", "AGE_PLUGINS", "AGE_NO_PLUGINS"):
        BASE_ENV.pop(k, None)

    bloom_version = must([BLOOM, "version"]).stdout.decode().strip()
    age_version = must([AGE, "--version"]).stdout.decode().strip() or must([AGE, "--version"]).stderr.decode().strip()
    keygen_version = (must([AGE_KEYGEN, "--version"]).stdout.decode().strip()
                      or must([AGE_KEYGEN, "--version"]).stderr.decode().strip())

    tmpdir = tempfile.mkdtemp(prefix="bloom-seal-compare-")
    env = dict(BASE_ENV)
    env["TMPDIR"] = tmpdir
    work = Path(tmpdir)
    log(f"bloom-seal: {bloom_version}")
    log(f"age: {age_version} ({AGE}); age-keygen: {keygen_version}")
    log(f"preset={args.preset} sizes={sizes} MiB samples={samples} warmup={warmup} temp={tmpdir}")

    try:
        report = run_all(args, sizes, recip_counts, samples, warmup, bloom_version, age_version, keygen_version, work, env)
    finally:
        if not args.keep_temp:
            shutil.rmtree(tmpdir, ignore_errors=True)
        else:
            log(f"kept temporary directory: {tmpdir}")

    md = render_markdown(report)
    if args.md and args.md != "-":
        Path(args.md).write_text(md)
    if args.json and args.json != "-":
        Path(args.json).write_text(json.dumps(report, indent=2) + "\n")
    if args.json == "-":
        print(json.dumps(report, indent=2))
    elif not args.md or args.md == "-":
        print(md)
    log(f"wrote comparison report ({len(report['workloads'])} workloads)")


def run_all(args, sizes, recip_counts, samples, warmup, bloom_version, age_version, keygen_version, work, env):
    # ---- keys ----
    pq_key, pq_pub = work / "age_pq.key", work / "age_pq.pub"
    x_key, x_pub = work / "age_x.key", work / "age_x.pub"
    pq_recipient = gen_age_key(pq_key)
    legacy_recipient = gen_age_legacy_key(x_key)
    pq_pub.write_text(pq_recipient + "\n")
    x_pub.write_text(legacy_recipient + "\n")
    passphrase = b"bloom-seal compare benchmark passphrase"
    pw_file = work / "passphrase.txt"
    pw_file.write_bytes(passphrase + b"\n")
    small_plain = work / "cross_plain.bin"
    write_deterministic(small_plain, 1 << 20, b"bloom-seal-compare-cross-check")

    multi_keys = [(pq_key, pq_recipient)]
    max_recips = max(recip_counts)
    for i in range(1, max_recips):
        kp = work / f"recipient_{i}.key"
        multi_keys.append((kp, gen_age_key(kp)))

    # ---- cross-checks (format equivalence) ----
    cross = []

    def cross_check(name, fn):
        fn()
        cross.append({"name": name, "ok": True})
        log(f"  cross-check ok: {name}")

    def cross_hybrid():
        c1 = work / "cc_bloom.age"
        unlink_quiet(c1)
        must([BLOOM, "encrypt", "-r", pq_recipient, "-o", c1, small_plain], env=env)
        r = must([AGE, "-d", "-i", pq_key, c1], env=env)
        assert r.stdout == small_plain.read_bytes(), "age could not decrypt bloom-seal hybrid ciphertext"
        c2 = work / "cc_age.age"
        must([AGE, "-r", pq_recipient, "-o", c2, small_plain], env=env)
        r = must([BLOOM, "decrypt", "-i", pq_key, c2], env=env)
        assert r.stdout == small_plain.read_bytes(), "bloom-seal could not decrypt age hybrid ciphertext"

    def cross_legacy():
        c1 = work / "cc_bloom_x.age"
        unlink_quiet(c1)
        must([BLOOM, "encrypt", "--allow-legacy", "-r", legacy_recipient, "-o", c1, small_plain], env=env)
        r = must([AGE, "-d", "-i", x_key, c1], env=env)
        assert r.stdout == small_plain.read_bytes()
        c2 = work / "cc_age_x.age"
        r = run_capture([AGE, "-r", legacy_recipient, "-o", c2, small_plain], env=env)
        if r.returncode != 0:
            raise RuntimeError("age refused legacy encryption: " + r.stderr.decode(errors="replace")[:300])
        r = must([BLOOM, "decrypt", "-i", x_key, c2], env=env)
        assert r.stdout == small_plain.read_bytes()

    def cross_armor():
        c1 = work / "cc_bloom_a.age"
        unlink_quiet(c1)
        must([BLOOM, "encrypt", "-a", "-r", pq_recipient, "-o", c1, small_plain], env=env)
        assert c1.read_bytes().startswith(b"-----BEGIN AGE ENCRYPTED FILE-----")
        r = must([AGE, "-d", "-i", pq_key, c1], env=env)
        assert r.stdout == small_plain.read_bytes()
        c2 = work / "cc_age_a.age"
        must([AGE, "-r", pq_recipient, "-a", "-o", c2, small_plain], env=env)
        r = must([BLOOM, "decrypt", "-i", pq_key, c2], env=env)
        assert r.stdout == small_plain.read_bytes()

    def cross_multi():
        recs = []
        for i in range(8):
            recs += ["-r", multi_keys[i][1]]
        c1 = work / "cc_bloom_m.age"
        unlink_quiet(c1)
        must([BLOOM, "encrypt", *recs, "-o", c1, small_plain], env=env)
        r = must([AGE, "-d", "-i", multi_keys[7][0], c1], env=env)
        assert r.stdout == small_plain.read_bytes()
        c2 = work / "cc_age_m.age"
        must([AGE, *recs, "-o", c2, small_plain], env=env)
        r = must([BLOOM, "decrypt", "-i", multi_keys[7][0], c2], env=env)
        assert r.stdout == small_plain.read_bytes()

    def cross_scrypt():
        c1 = work / "cc_bloom_p.age"
        unlink_quiet(c1)
        must([BLOOM, "encrypt", "--passphrase-file", pw_file, "-o", c1, small_plain], env=env)
        wf1 = scrypt_work_factor(c1)
        out = work / "cc_age_dec.bin"
        run_age_passphrase([AGE, "-d", "-o", out, c1], passphrase, 1, str(work / "cc_err.txt"), env)
        assert out.read_bytes() == small_plain.read_bytes()
        c2 = work / "cc_age_p.age"
        run_age_passphrase([AGE, "-p", "-o", c2, small_plain], passphrase, 2, str(work / "cc_err.txt"), env)
        wf2 = scrypt_work_factor(c2)
        out2 = work / "cc_bloom_dec.bin"
        unlink_quiet(out2)
        must([BLOOM, "decrypt", "--passphrase-file", pw_file, "-o", out2, c2], env=env)
        assert out2.read_bytes() == small_plain.read_bytes()
        if wf1 != wf2:
            raise RuntimeError(f"scrypt work factors differ: bloom-seal={wf1} age={wf2}")
        cross_meta["scrypt_work_factor_bloom"] = wf1
        cross_meta["scrypt_work_factor_age"] = wf2

    cross_meta = {}
    log("running cross-compatibility checks ...")
    cross_check("hybrid X-Wing both directions (1 MiB)", cross_hybrid)
    cross_check("legacy X25519 both directions (1 MiB)", cross_legacy)
    cross_check("ASCII armor both directions (1 MiB)", cross_armor)
    cross_check("8 recipients both directions (1 MiB)", cross_multi)
    cross_check("scrypt passphrase both directions (1 MiB) + work factor equality", cross_scrypt)
    log(f"  cross-check metadata: {cross_meta}")

    # ---- plaintext files and hashes ----
    plain_paths, plain_sha = {}, {}
    plain_sizes = sorted(set(sizes + [1, min(64, max(sizes)), min(256, max(sizes))]))
    for mib in plain_sizes:
        p = work / f"plain_{mib}mib.bin"
        write_deterministic(p, mib << 20, f"bloom-seal-compare-plaintext-{mib}".encode())
        plain_paths[mib] = p
        plain_sha[mib] = sha256_file(p)

    jobs = []

    def add_job(jid, category, direction, size_mib, io_mode, equivalent, notes, variants):
        jobs.append({
            "id": jid, "category": category, "direction": direction, "size_mib": size_mib,
            "io_mode": io_mode, "equivalent": equivalent, "notes": notes, "variants": variants,
        })

    # Generic file->file workload factory.
    def add_file_pair(jid_prefix, category, op, size_mib, enc_flags_bloom, enc_flags_age,
                      recipient_fn, keyfile_fn, notes):
        # op: encrypt | decrypt ; encrypt takes plain -> cipher ; decrypt takes cipher -> plain
        size = size_mib << 20
        keyfile = keyfile_fn()
        variants = {}
        if op == "encrypt":
            b_cmd = [BLOOM, "encrypt", *enc_flags_bloom, *recipient_fn(), "-o", "{ct}", "{plain}"]
            a_cmd = [AGE, *enc_flags_age, *recipient_fn(), "-o", "{ct}", "{plain}"]
            variants = {
                "bloom": {"cmd": b_cmd, "input": "plain", "output": "ct", "verify": "encrypt_size"},
                "age": {"cmd": a_cmd, "input": "plain", "output": "ct", "verify": "encrypt_size"},
            }
        else:
            b_cmd = [BLOOM, "decrypt", "-i", keyfile, "-o", "{out}", "{ct}"]
            a_cmd = [AGE, "-d", "-i", keyfile, "-o", "{out}", "{ct}"]
            variants = {
                "bloom": {"cmd": b_cmd, "input": "ct", "output": "out", "verify": "plain_exact"},
                "age": {"cmd": a_cmd, "input": "ct", "output": "out", "verify": "plain_exact"},
            }
        add_job(jid_prefix, category, op, size_mib, "file_to_file", True, notes, variants)

    # 1. Hybrid X-Wing file->file: encrypt + decrypt at every size.
    for mib in sizes:
        add_file_pair(f"age_hybrid.file_to_file.encrypt.{mib}mib", "age_hybrid", "encrypt", mib,
                      [], [], lambda: ["-r", pq_recipient], lambda: pq_key,
                      "Both use the same age1pq1 recipient (X-Wing, mlkem768x25519); identical plaintext file; -o FILE output.")
        add_file_pair(f"age_hybrid.file_to_file.decrypt.{mib}mib", "age_hybrid", "decrypt", mib,
                      [], [], lambda: ["-r", pq_recipient], lambda: pq_key,
                      "Same age1pq1 identity; ciphertext produced by age (same format; cross-checked both directions). bloom-seal default decrypt is transactional (stages plaintext in TMPDIR before publishing to -o FILE); age streams to -o FILE.")

    # 2. Hybrid stdin pipe -> stdout (-o - -), output redirected to a file.
    pipe_sizes = [m for m in sizes if m >= min(64, max(sizes))]
    if not pipe_sizes:
        pipe_sizes = [max(sizes)]
    for mib in pipe_sizes:
        size = mib << 20
        add_job(f"age_hybrid.pipe_in_stdout.encrypt.{mib}mib", "age_hybrid", "encrypt", mib,
                "stdin_pipe->stdout_file", True,
                "stdin is a real pipe fed by the benchmark parent; stdout is redirected to a file via '-o - -'. bloom-seal stages stdout privately (anonymous TMPDIR file) and copies it out after encryption; age writes plaintext directly to stdout.",
                {
                    "bloom": {"cmd": [BLOOM, "encrypt", "-r", pq_recipient, "-o", "-", "-"], "input": "plain", "output": "ct", "verify": "encrypt_size", "stdin_pipe": True},
                    "age": {"cmd": [AGE, "-r", pq_recipient, "-o", "-", "-"], "input": "plain", "output": "ct", "verify": "encrypt_size", "stdin_pipe": True},
                })
        add_job(f"age_hybrid.pipe_in_stdout.decrypt.{mib}mib", "age_hybrid", "decrypt", mib,
                "stdin_pipe->stdout_file", True,
                "stdin is a real pipe fed by the benchmark parent; stdout is redirected to a file via '-o - -'. bloom-seal stages stdout privately and publishes only after full authentication; age streams plaintext to stdout.",
                {
                    "bloom": {"cmd": [BLOOM, "decrypt", "-i", pq_key, "-o", "-", "-"], "input": "ct", "output": "out", "verify": "plain_exact", "stdin_pipe": True},
                    "age": {"cmd": [AGE, "-d", "-i", pq_key, "-o", "-", "-"], "input": "ct", "output": "out", "verify": "plain_exact", "stdin_pipe": True},
                })

    # 3. ASCII armor (file->file) at min(64, max size).
    armor_mib = min(64, max(sizes))
    add_file_pair(f"age_hybrid_armor.file_to_file.encrypt.{armor_mib}mib", "age_hybrid_armor", "encrypt", armor_mib,
                  ["-a"], ["-a"], lambda: ["-r", pq_recipient], lambda: pq_key,
                  "ASCII-armored age output (-a / --armor); same recipient/plaintext.")
    add_file_pair(f"age_hybrid_armor.file_to_file.decrypt.{armor_mib}mib", "age_hybrid_armor", "decrypt", armor_mib,
                  [], [], lambda: ["-r", pq_recipient], lambda: pq_key,
                  "Input is the age-produced armored ciphertext for this size; both CLIs auto-detect armor.")

    # 4. Legacy X25519 (file->file) at min(64, max size).
    legacy_mib = min(64, max(sizes))
    add_file_pair(f"age_legacy_x25519.file_to_file.encrypt.{legacy_mib}mib", "age_legacy_x25519", "encrypt", legacy_mib,
                  ["--allow-legacy"], [], lambda: ["-r", legacy_recipient], lambda: x_key,
                  "Classical X25519 recipient (age1...): bloom-seal requires --allow-legacy; age v1.4 encrypts with its own legacy diagnostic (recorded in anomalies if present).")
    add_file_pair(f"age_legacy_x25519.file_to_file.decrypt.{legacy_mib}mib", "age_legacy_x25519", "decrypt", legacy_mib,
                  [], [], lambda: ["-r", legacy_recipient], lambda: x_key,
                  "Decrypt of the age-produced X25519 ciphertext with the shared legacy identity.")

    # 5. scrypt passphrase (file->file, 1 MiB payload).
    scrypt_mib = 1
    add_job(f"age_scrypt.file_to_file.encrypt.{scrypt_mib}mib", "age_scrypt", "encrypt", scrypt_mib,
            "file_to_file", True,
            "Passphrase encryption (scrypt). age prompts on a pty twice (enter + confirm); bloom-seal reads --passphrase-file (non-interactive automation path). The scrypt logN in both ciphertexts is parsed and compared (recorded in extra).",
            {
                "bloom": {"cmd": [BLOOM, "encrypt", "--passphrase-file", pw_file, "-o", "{ct}", "{plain}"], "input": "plain", "output": "ct", "verify": "encrypt_size"},
                "age": {"cmd": [AGE, "-p", "-o", "{ct}", "{plain}"], "input": "plain", "output": "ct", "verify": "encrypt_size", "pty_passphrase": True, "responses": 2},
            })
    add_job(f"age_scrypt.file_to_file.decrypt.{scrypt_mib}mib", "age_scrypt", "decrypt", scrypt_mib,
            "file_to_file", True,
            "Passphrase decryption (scrypt). age prompts once on a pty; bloom-seal reads --passphrase-file. Same passphrase; ciphertexts produced by age.",
            {
                "bloom": {"cmd": [BLOOM, "decrypt", "--passphrase-file", pw_file, "-o", "{out}", "{ct}"], "input": "ct", "output": "out", "verify": "plain_exact"},
                "age": {"cmd": [AGE, "-d", "-o", "{out}", "{ct}"], "input": "ct", "output": "out", "verify": "plain_exact", "pty_passphrase": True, "responses": 1},
            })

    # 6. Multi-recipient (1 MiB payload, encrypt + decrypt with first identity).
    multi_mib = 1
    for n in recip_counts:
        recips = []
        for i in range(n):
            recips += ["-r", multi_keys[i][1]]
        add_job(f"age_multi_recipient.file_to_file.encrypt.n{n}.{multi_mib}mib", "age_multi_recipient", "encrypt", multi_mib,
                "file_to_file", True,
                f"Encrypt 1 MiB to {n} distinct age1pq1 (X-Wing) recipients passed with repeated -r; header contains {n} stanzas; same recipient list for both CLIs.",
                {
                    "bloom": {"cmd": [BLOOM, "encrypt", *recips, "-o", "{ct}", "{plain}"], "input": "plain", "output": "ct", "verify": "encrypt_size"},
                    "age": {"cmd": [AGE, *recips, "-o", "{ct}", "{plain}"], "input": "plain", "output": "ct", "verify": "encrypt_size"},
                })
        add_job(f"age_multi_recipient.file_to_file.decrypt.n{n}.{multi_mib}mib", "age_multi_recipient", "decrypt", multi_mib,
                "file_to_file", True,
                f"Decrypt the age-produced {n}-recipient ciphertext with the first recipient's identity (first-stanza match).",
                {
                    "bloom": {"cmd": [BLOOM, "decrypt", "-i", multi_keys[0][0], "-o", "{out}", "{ct}"], "input": "ct", "output": "out", "verify": "plain_exact"},
                    "age": {"cmd": [AGE, "-d", "-i", multi_keys[0][0], "-o", "{out}", "{ct}"], "input": "ct", "output": "out", "verify": "plain_exact"},
                })

    # 7. Non-equivalent context: verify-only and range (age has no such CLI mode).
    ctx_mib = min(256, max(sizes))
    if ctx_mib < 256:
        ctx_mib = max(sizes)
    range_off = ((ctx_mib << 20) // 2 // 65536) * 65536
    range_len = min(1 << 20, (ctx_mib << 20) - range_off)
    add_job(f"context.bloom_verify_vs_age_decrypt.{ctx_mib}mib", "context_only", "verify/decrypt", ctx_mib,
            "file_to_file", False,
            "NOT EQUIVALENT (no ratio): bloom-seal `verify` authenticates the ciphertext without writing plaintext (transactional, discards); age has no verify-only command, so the age side is a full decrypt to a file. Context only.",
            {
                "bloom": {"cmd": [BLOOM, "verify", "-i", pq_key, "{ct}"], "input": "ct", "output": None, "verify": "no_output"},
                "age": {"cmd": [AGE, "-d", "-i", pq_key, "-o", "{out}", "{ct}"], "input": "ct", "output": "out", "verify": "plain_exact"},
            })
    add_job(f"context.bloom_range_1mib_vs_age_decrypt.{ctx_mib}mib", "context_only", "range/decrypt", ctx_mib,
            "file_to_file", False,
            f"NOT EQUIVALENT (no ratio): bloom-seal `range --offset {range_off} --length {range_len}` authenticates only the final chunk, header and chunks touched by a {range_len >> 20} MiB slice (partial read); age has no range CLI, so the age side decrypts the whole file to a file. Context only.",
            {
                "bloom": {"cmd": [BLOOM, "range", "-i", pq_key, "--offset", str(range_off), "--length", str(range_len), "-o", "{out}", "{ct}"],
                          "input": "ct", "output": "out", "verify": "range_slice", "range_off": range_off, "range_len": range_len},
                "age": {"cmd": [AGE, "-d", "-i", pq_key, "-o", "{out}", "{ct}"], "input": "ct", "output": "out", "verify": "plain_exact"},
            })

    # ---- shared ciphertext files per category ----
    ciphertexts = {}

    def ct_for(kind, mib):
        key = (kind, mib)
        if key in ciphertexts:
            return ciphertexts[key]
        path = work / f"ct_{kind}_{mib}mib.age"
        flags, recips = [], ["-r", pq_recipient]
        if kind == "age_hybrid":
            pass
        elif kind == "age_hybrid_armor":
            flags = ["-a"]
        elif kind == "age_legacy_x25519":
            flags, recips = [], ["-r", legacy_recipient]
        else:
            raise ValueError(kind)
        env_run = dict(env)
        r = run_measured([AGE, *flags, *recips, "-o", path, plain_paths[mib]], str(work / "enc_err.txt"), env_run)
        assert r["exit_code"] == 0
        ciphertexts[key] = path
        return path

    # ---- execute workloads ----
    results = []
    anomalies = []
    hash_cache = {}

    def verify_output(verify, out_path, mib, variant, first_sample):
        size = mib << 20
        if verify == "encrypt_size":
            got = out_path.stat().st_size
            if got <= size:
                raise RuntimeError(f"ciphertext output too small ({got} <= {size}): {out_path}")
            return
        if verify == "plain_exact":
            got = out_path.stat().st_size
            if got != size:
                raise RuntimeError(f"plaintext output size mismatch ({got} != {size}): {out_path}")
            if size <= (64 << 20) or first_sample:
                h = hash_cache.get(out_path)
                if h is None:
                    h = sha256_file(out_path)
                    hash_cache[out_path] = h
                if h != plain_sha[mib]:
                    raise RuntimeError(f"plaintext output hash mismatch for {out_path}")
            return
        if verify == "range_slice":
            off, ln = variant["range_off"], variant["range_len"]
            got = out_path.stat().st_size
            if got != ln:
                raise RuntimeError(f"range output size mismatch ({got} != {ln})")
            if first_sample:
                want = sha256_range(plain_paths[mib], off, ln)
                if sha256_file(out_path) != want:
                    raise RuntimeError("range slice hash mismatch")
            return
        if verify == "no_output":
            return
        raise ValueError(verify)

    for jidx, job in enumerate(jobs):
        mib = job["size_mib"]
        size = mib << 20
        n_samples = samples if mib <= 256 else min(samples, 4)
        log(f"[{jidx + 1}/{len(jobs)}] {job['id']} (n={n_samples}, warmup={warmup})")
        # prepare ciphertext for decrypt jobs
        ct_path = None
        cat = job["category"]
        if job["direction"] in ("decrypt",) or cat == "context_only":
            if cat == "age_hybrid":
                ct_path = ct_for("age_hybrid", mib)
            elif cat == "age_hybrid_armor":
                ct_path = ct_for("age_hybrid_armor", mib)
            elif cat == "age_legacy_x25519":
                ct_path = ct_for("age_legacy_x25519", mib)
            elif cat == "age_scrypt":
                ct_path = work / f"ct_age_scrypt_{mib}mib.age"
                if not ct_path.exists():
                    run_age_passphrase([AGE, "-p", "-o", ct_path, plain_paths[mib]], passphrase, 2,
                                       str(work / "enc_err.txt"), env)
            elif cat == "age_multi_recipient":
                n = int(job["id"].split(".n")[1].split(".")[0])
                ct_path = work / f"ct_age_multi_n{n}.age"
                if not ct_path.exists():
                    recips = []
                    for i in range(n):
                        recips += ["-r", multi_keys[i][1]]
                    must([AGE, *recips, "-o", ct_path, plain_paths[mib]], env=env)
            elif cat == "context_only":
                ct_path = ct_for("age_hybrid", mib)
        # method note: for encrypt/decrypt pairs with identical commands per impl we
        # reuse the same shared plaintext/ciphertext inputs across both impls.
        entry = {
            "id": job["id"], "category": cat, "direction": job["direction"], "size_mib": mib,
            "io_mode": job["io_mode"], "equivalent": job["equivalent"], "notes": job["notes"],
            "samples_planned": n_samples, "warmup": warmup,
            "commands": {}, "results": {}, "ratio": None, "extra": {},
        }
        per_impl_secs = {}
        # alternate bloom and age per sample index
        impl_state = {}
        for impl in ("bloom", "age"):
            variant = job["variants"][impl]
            cmd_tpl = variant["cmd"]
            per_impl_secs[impl] = []
            impl_state[impl] = {"samples": [], "stderr": str(work / f"stderr_{jidx}_{impl}.txt"),
                                "cmd": [str(x) for x in cmd_tpl]}
        # output path helpers
        def fill_cmd(impl, variant, suffix):
            inp = ct_path if (job["direction"] == "decrypt" or job["direction"] == "verify/decrypt" or job["direction"] == "range/decrypt") and variant["input"] == "ct" else plain_paths[mib]
            out = None
            cmd = []
            for tok in variant["cmd"]:
                t = str(tok)
                if t == "{plain}":
                    t = str(plain_paths[mib])
                elif t == "{ct}":
                    t = str(ct_path if ct_path is not None and variant["input"] == "ct" else (work / f"tmp_ct_{jidx}_{impl}_{suffix}.age"))
                elif t == "{out}":
                    t = str(work / f"out_{jidx}_{impl}_{suffix}.bin")
                cmd.append(t)
            # For stdin/stdout pipe mode the CLI is invoked with `-o -`; its
            # stdout is redirected to a benchmark-owned temp file (never the
            # literal path "-").
            if variant["output"] == "ct":
                if "-o" not in cmd:
                    out = None
                elif cmd[cmd.index("-o") + 1] == "-":
                    out = work / f"stdout_ct_{jidx}_{impl}_{suffix}.age"
                else:
                    out = Path(cmd[cmd.index("-o") + 1])
            elif variant["output"] == "out":
                if cmd[cmd.index("-o") + 1] == "-":
                    out = work / f"stdout_out_{jidx}_{impl}_{suffix}.bin"
                else:
                    out = Path(cmd[cmd.index("-o") + 1])
            return cmd, inp, out

        def run_one(impl, suffix, sample_index):
            variant = job["variants"][impl]
            cmd, inp, out = fill_cmd(impl, variant, suffix)
            if impl == "bloom" and out is not None and variant.get("verify") != "no_output":
                unlink_quiet(out)
            if impl == "age" and out is not None:
                unlink_quiet(out)
            stdin_path = inp if variant.get("stdin_pipe") else None
            if variant.get("pty_passphrase"):
                r = run_age_passphrase(cmd, passphrase, variant.get("responses", 1), impl_state[impl]["stderr"], env)
            else:
                r = run_measured(cmd, impl_state[impl]["stderr"], env, stdin_path=stdin_path,
                                 stdout_path=str(out) if (out is not None and variant.get("stdin_pipe")) else None)
            if out is not None:
                verify_output(variant["verify"], out, mib, variant, sample_index == 0)
            return r

        # warmup (both implementations get a warmup run; not recorded)
        for w in range(warmup):
            for impl in ("bloom", "age"):
                try:
                    run_one(impl, f"warm{w}", -1)
                except Exception as e:
                    raise RuntimeError(f"warmup failed for {job['id']} [{impl}]: {e}")
        # timed samples, alternating order
        for sidx in range(n_samples):
            order = ("bloom", "age") if sidx % 2 == 0 else ("age", "bloom")
            for impl in order:
                try:
                    r = run_one(impl, f"s{sidx}", sidx)
                except Exception as e:
                    raise RuntimeError(f"sample {sidx} failed for {job['id']} [{impl}]: {e}")
                impl_state[impl]["samples"].append(r)
                per_impl_secs[impl].append(r["seconds"])
        # scrypt work-factor check on first sample ciphertexts
        if cat == "age_scrypt" and job["direction"] == "encrypt":
            wb = scrypt_work_factor(work / f"tmp_ct_{jidx}_bloom_s0.age")
            wa = scrypt_work_factor(work / f"tmp_ct_{jidx}_age_s0.age")
            entry["extra"]["scrypt_work_factor_bloom"] = wb
            entry["extra"]["scrypt_work_factor_age"] = wa
            if wb != wa:
                anomalies.append(f"{job['id']}: scrypt work factor differs bloom={wb} age={wa}")
                entry["equivalent"] = False
        # scrypt encrypt in age takes a pty prompt; note it in the entry
        if cat == "age_scrypt":
            entry["extra"]["prompt_note"] = ("age prompts on a pty (2 prompts encrypt, 1 decrypt), included in its wall time; "
                                             "bloom-seal uses --passphrase-file (no prompt).")
        # legacy age warning text (once)
        if cat == "age_legacy_x25519" and job["direction"] == "encrypt":
            err = read_head(impl_state["age"]["stderr"], 400).strip()
            entry["extra"]["age_stderr"] = err
            if "warning" in err.lower() or "quantum" in err.lower() or "legacy" in err.lower():
                anomalies.append(f"{job['id']}: age emitted legacy diagnostic: {err.splitlines()[0] if err else ''}")

        for impl in ("bloom", "age"):
            st = impl_state[impl]
            secs = [s["seconds"] for s in st["samples"]]
            rss = [s["peak_rss_bytes"] for s in st["samples"]]
            thr = [(size / (1024.0 * 1024.0)) / s for s in secs]
            entry["commands"][impl] = st["cmd"]
            entry["results"][impl] = {
                "samples": st["samples"],
                "stats": {
                    "seconds": summarize(secs, SHA_BOOT ^ fnv1a(job["id"] + impl) ^ 0x11),
                    "throughput_mib_s": summarize(thr, SHA_BOOT ^ fnv1a(job["id"] + impl) ^ 0x22),
                    "peak_rss_bytes_max": max(rss),
                    "peak_rss_bytes_mean": sum(rss) / len(rss),
                },
            }
        if job["equivalent"]:
            seed_ratio = SHA_BOOT ^ fnv1a(job["id"]) ^ 0x33
            entry["ratio"] = ratio_stats(per_impl_secs["bloom"], per_impl_secs["age"], seed_ratio)
        results.append(entry)

    env_info = {}
    for label, cmd in (("uname", ["uname", "-a"]), ("sw_vers", ["sw_vers"]),
                       ("sysctl_cpu", ["sysctl", "-n", "machdep.cpu.brand_string"]),
                       ("sysctl_memsize", ["sysctl", "-n", "hw.memsize"]),
                       ("sysctl_ncpu", ["sysctl", "-n", "hw.ncpu"])):
        try:
            r = run_capture(cmd, env=BASE_ENV)
            if r.returncode == 0:
                env_info[label] = r.stdout.decode(errors="replace").strip()
        except OSError:
            pass
    report = {
        "schema": "bloom-seal-bench-compare/v1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "preset": args.preset,
        "samples": samples,
        "large_size_sample_cap": "sizes > 256 MiB use min(samples, 4)",
        "warmup": warmup,
        "environment": {
            "bloom_seal_binary": BLOOM,
            "bloom_seal_version_output": bloom_version,
            "age_binary": AGE,
            "age_version": age_version,
            "age_keygen_version": keygen_version,
            "python": sys.version.split()[0],
            **env_info,
        },
        "methodology": {
            "timing": "parent wall clock (time.perf_counter) from just before Popen to wait4 reaping; each sample is a fresh CLI process; process startup is included",
            "memory": "wait4/getrusage ru_maxrss per CLI process (bytes on macOS, KiB*1024 on Linux)",
            "order": "warmup run per implementation, then samples alternating bloom-seal/age (order reversed on odd sample indices)",
            "confidence_intervals": "95% percentile bootstrap (10,000 resamples with replacement, fixed seed) for mean/median seconds and throughput; ratios use independent bootstrap resampling of both sides",
            "ratio": "speedup = age_median_seconds / bloom_median_seconds (>1 = bloom-seal faster); only for equivalent=true workloads",
            "inputs": "same deterministic plaintext files; same age-keygen recipients/identity files used by both CLIs; same payload sizes and I/O modes",
        },
        "cross_checks": cross,
        "cross_check_meta": cross_meta,
        "anomalies": anomalies,
        "workloads": results,
    }
    return report


def fmt_num(v, digits=2):
    return f"{v:.{digits}f}"


def render_markdown(report):
    L = []
    L.append("### bloom-seal vs Go age: equivalent-workload CLI comparison\n")
    L.append(f"- Generated (UTC): {report['generated_utc']}")
    L.append(f"- Preset: `{report['preset']}`, samples: {report['samples']} (sizes > 256 MiB capped at 4), warmup: {report['warmup']}")
    env = report["environment"]
    L.append(f"- bloom-seal: `{env['bloom_seal_version_output']}`")
    L.append(f"- age: `{env['age_version']}` (`{env['age_binary']}`), age-keygen: `{env['age_keygen_version']}`")
    for k in ("sysctl_cpu", "sysctl_memsize", "sysctl_ncpu", "sw_vers", "uname"):
        if k in env:
            L.append(f"- {k}: `{env[k]}`")
    L.append("")
    L.append("**Cross-checks:** " + ", ".join(f"{c['name']}: {'ok' if c['ok'] else 'FAILED'}" for c in report["cross_checks"]))
    if report["cross_check_meta"].get("scrypt_work_factor_bloom") is not None:
        L.append(f"\nScrypt work factor parsed from both ciphertexts: logN = {report['cross_check_meta'].get('scrypt_work_factor_bloom')} (bloom-seal), {report['cross_check_meta'].get('scrypt_work_factor_age')} (age).")
    L.append("")
    L.append("| workload | eq. | n | bloom median s (95% CI) | age median s (95% CI) | bloom MiB/s (median) | age MiB/s (median) | speedup age/bloom median (95% CI) | bloom RSS MiB | age RSS MiB |")
    L.append("|---|---|---:|---|---|---:|---:|---|---:|---:|")
    for w in report["workloads"]:
        bs = w["results"]["bloom"]["stats"]
        as_ = w["results"]["age"]["stats"]
        bsec, asec = bs["seconds"], as_["seconds"]
        bthr, athr = bs["throughput_mib_s"], as_["throughput_mib_s"]
        bci = f"[{fmt_num(bsec['ci95_median'][0], 4)}, {fmt_num(bsec['ci95_median'][1], 4)}]"
        aci = f"[{fmt_num(asec['ci95_median'][0], 4)}, {fmt_num(asec['ci95_median'][1], 4)}]"
        if w["ratio"]:
            r = w["ratio"]
            ratio_txt = (f"{fmt_num(r['speedup_median'], 3)} "
                         f"[{fmt_num(r['speedup_median_ci95'][0], 3)}, {fmt_num(r['speedup_median_ci95'][1], 3)}]")
        else:
            ratio_txt = "not comparable"
        L.append(f"| `{w['id']}` | {'yes' if w['equivalent'] else 'no'} | {w['samples_planned']} | "
                 f"{fmt_num(bsec['median'], 4)} {bci} | {fmt_num(asec['median'], 4)} {aci} | "
                 f"{fmt_num(bthr['median'], 1)} | {fmt_num(athr['median'], 1)} | {ratio_txt} | "
                 f"{bs['peak_rss_bytes_max'] / (1024*1024):.1f} | {as_['peak_rss_bytes_max'] / (1024*1024):.1f} |")
    L.append("")
    L.append("Notes on equivalence and known differences:")
    seen = set()
    for w in report["workloads"]:
        key = (w["category"], w["equivalent"])
        if key in seen:
            continue
        seen.add(key)
        L.append(f"- **{w['category']}** ({'equivalent' if w['equivalent'] else 'NOT equivalent'}): {w['notes']}")
    if report["anomalies"]:
        L.append("")
        L.append("Anomalies / diagnostics:")
        for a in report["anomalies"]:
            L.append(f"- {a}")
    L.append("")
    L.append("Ratio definition: speedup = age median seconds / bloom-seal median seconds; values > 1 mean bloom-seal was faster for that measured workload only. "
             "Confidence intervals are percentile-bootstrap intervals from the recorded CLI samples; they describe run-to-run variability on this host, not a universal guarantee. "
             "See the JSON report for raw samples, commands, and full statistics.")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f"bench_compare failed: {e}", file=sys.stderr)
        sys.exit(1)
