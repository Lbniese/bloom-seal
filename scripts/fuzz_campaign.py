#!/usr/bin/env python3
"""Bounded sustained standalone mutation campaign for the bloom-seal fuzz targets.

The repository prefers genuine libFuzzer runs (CMake `-DBLOOM_SEAL_FUZZ=ON`), but
hosts without `libclang_rt.fuzzer` (for example Apple Command Line Tools) cannot
link those binaries. This driver keeps a real, reproducible campaign available
there: it mutates the committed public corpus (tests/fixtures/fuzz/<target>/seed)
with a deterministic PRNG, a per-target token dictionary, structured length and
field mutations, and feeds every input to the ASan/UBSan-instrumented standalone
target through `tests/fuzz_standalone.cpp --batch` (4-byte little-endian length
prefix + input bytes). Every target runs in its own child process; a non-zero
exit, sanitizer report or timeout marks a crash and the offending input is
isolated and saved outside the repository.

This is not coverage-guided fuzzing. It complements libFuzzer; it does not
replace it.

Usage:
  scripts/fuzz_campaign.py --repo . --build-dir build --seconds-per-target 60
  scripts/fuzz_campaign.py --targets header,armor --seconds-per-target 20 --json out.json
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent.parent

# target -> (max generated input bytes, tokens)
COMMON_TOKENS = [b"\x00" * 8, b"\xff" * 8, b"\x7f\xff\xff\xff", b"-> ", b"\n", b"\r\n", b"--- ", b"==",
                 b"age-encryption.org/v1\n", b"age-encryption.org/v1\n-> ", b"bloom-seal/format/v1\n",
                 b"bloomseal-xw1", b"bloomseal-p2561", b"BLOOMSEAL-SK-XW1", b"BLOOMSEAL-SK-P2561",
                 b"-----BEGIN AGE ENCRYPTED FILE-----", b"-----END AGE ENCRYPTED FILE-----",
                 b"bloom-seal-archive/v1\n", b"BLOOMSEAL-SIG-", b"bloomseal-sig-"]
TARGETS = {
    "header": (65536, COMMON_TOKENS + [
        b"-> X25519 ", b"-> mlkem768x25519 ", b"-> scrypt ", b"-> ssh-ed25519 ", b"-> ssh-rsa ",
        b"-> p256tagv2 ", b"-> mlkem768p256tagv2 ", b"-> unknown-grease ", b"18", b"20", b"999999",
        b"theta=", b"qF", b"yQ", b"v1", b"16", b"32"]),
    "armor": (65536, COMMON_TOKENS + [
        b"-----BEGIN AGE ENCRYPTED FILE-----", b"-----END AGE ENCRYPTED FILE-----", b"YWdl",
        b"QUFB", b"====", b"A", b"\\n", b"\n", b"\r\n", b" \n", b"-----BEGIN WRONG-----"]),
    "recipient": (16384, COMMON_TOKENS + [
        b"bloomseal-pq1", b"bloomseal-legacy1", b"bloomseal-tag1", b"bloomseal-tagpq1", b"bloomseal-plugin-mock1",
        b"BLOOMSEAL-SECRET-KEY-1", b"BLOOMSEAL-SECRET-KEY-PQ-1", b"BLOOMSEAL-PLUGIN-MOCK-1",
        b"age1", b"age1pq1", b"age1tag1", b"age1tagpq1", b"age1yubikey1", b"AGE-SECRET-KEY-1",
        b"AGE-SECRET-KEY-PQ-1", b"AGE-PLUGIN-MOCK-1", b"ssh-ed25519 ", b"ssh-rsa ", b"ssh-",
        b"-----BEGIN OPENSSH PRIVATE KEY-----", b"-----BEGIN AGE SECRET KEY-----", b"plugin", b"x25519"]),
    "encoding": (16384, COMMON_TOKENS + [
        b"bloomseal-pq1", b"bloomseal-legacy1", b"bloomseal-plugin-mock-1", b"BLOOMSEAL-SECRET-KEY-1",
        b"age1", b"age1pq1", b"AGE-SECRET-KEY-1", b"bloomseal-xw1", b"bloomseal-p2561",
        b"BLOOMSEAL-SK-XW1-", b"qpzry9x8gf2tvdw0s3jn54khce6mua7l", b"1", b"l", b"=", b"==", b"\x00\x01\x00\x00"]),
    "stream": (65536, COMMON_TOKENS + [
        b"-> X25519 ", b"-> mlkem768x25519 ", b"-> scrypt ", b"18", b"16", b"\x00" * 16, b"\x01" * 16,
        b"\x00" * 64, b"\xff" * 11 + b"\x00", b"\x00" * 11 + b"\x01"]),
    "native_header": (65536, COMMON_TOKENS + [
        b"bloom-seal/format/v1\n", b"\x00\x01", b"\x00\x02", b"\x64\x7a", b"\x00\x50", b"\xff\xff",
        b"\x00\x00\x00\x00", b"\xff\xff\xff\xff", b"\x00\x01\x00\x00", b"\x00\x00\x01\x00"]),
    "native_unwrap": (65536, COMMON_TOKENS + [
        b"bloomseal-xw1", b"bloomseal-p2561", b"BLOOMSEAL-SK-XW1-", b"BLOOMSEAL-SK-P2561-",
        b"bloom-seal/format/v1\n", b"\x00\x01", b"\x00\x02", b"\x00" * 32, b"\xff" * 32]),
    "native_stream": (65536, COMMON_TOKENS + [
        b"bloom-seal/format/v1\n", b"\x00" * 16, b"\xff" * 16, b"\x00" * 64 * 1024, b"\x01", b"\x02"]),
    "sig": (8192, COMMON_TOKENS + [
        b"BLOOMSEAL-SIG-ED25519-", b"BLOOMSEAL-SIG-MLDSA65-", b"BLOOMSEAL-SIG-MLDSA87-",
        b"bloomseal-sig-ed25519", b"bloomseal-sig-mldsa65", b"bloomseal-sig-mldsa87",
        b"# trusted signers\n", b"\r\n", b"\n", b"not-a-key"]),
    "archive": (16384, COMMON_TOKENS + [
        b"bloom-seal-archive/v1\n", b"\x00\x00\x00\x00", b"\xff\xff\xff\xff", b"../", b"/etc/passwd",
        b"..\\", b"CON", b"NUL", b"a/", b".", b"\x00", b"dir/file.txt", b"\xed\xa0\x80"]),
    "archive_fs": (4096, COMMON_TOKENS + [b"a.txt", b"sub/c.txt", b"symlink", b"hardlink", b"empty"]),
}
INPUT_CAP = 1024 * 1024  # batch protocol / target hard cap


def mutate(rng: random.Random, seeds: list[bytes], tokens: list[bytes], max_len: int) -> bytes:
    if seeds and rng.random() < 0.92:
        buf = bytearray(rng.choice(seeds))
    else:
        buf = bytearray()
    # Occasionally start from a random blob of varying length.
    r = rng.random()
    if r < 0.08:
        buf = bytearray(rng.randbytes(rng.choice([0, 1, 2, 4, 8, 16, 32, 64, 256, 1024, 4096])))
    elif r < 0.14:
        continue_blob = rng.randbytes(rng.randint(1, max_len))
        buf.extend(continue_blob[: max_len - len(buf)])
    ops = rng.randint(1, 6)
    for _ in range(ops):
        if not buf or rng.random() < 0.08:
            op = 3
        else:
            op = rng.randrange(0, 10)
        if len(buf) > max_len:
            del buf[max_len:]
        if op == 0:  # bit flip
            i = rng.randrange(len(buf))
            buf[i] ^= 1 << rng.randrange(8)
        elif op == 1:  # interesting byte overwrite
            i = rng.randrange(len(buf))
            buf[i] = rng.choice([0, 1, 2, 0x0A, 0x0D, 0x20, 0x2D, 0x3D, 0x3E, 0x7F, 0x80, 0xFF, rng.randrange(256)])
        elif op == 2:  # delete range
            if len(buf) > 1:
                i = rng.randrange(len(buf))
                n = rng.randint(1, min(len(buf) - i, max(1, len(buf) // 2)))
                del buf[i:i + n]
        elif op == 3:  # insert token
            tok = rng.choice(tokens)
            i = rng.randint(0, len(buf))
            buf[i:i] = tok
        elif op == 4:  # overwrite with token
            tok = rng.choice(tokens)
            if tok:
                i = rng.randrange(len(buf))
                buf[i:i + len(tok)] = tok
        elif op == 5:  # duplicate range
            if buf:
                i = rng.randrange(len(buf))
                n = rng.randint(1, min(len(buf) - i, 512))
                buf[i:i] = buf[i:i + n]
        elif op == 6:  # splice second seed
            if seeds:
                other = rng.choice(seeds)
                if other:
                    cut1 = rng.randrange(len(buf) + 1) if buf else 0
                    cut2 = rng.randrange(len(other))
                    buf[cut1:] = other[cut2:]
        elif op == 7:  # random overwrite bytes
            if buf:
                i = rng.randrange(len(buf))
                n = rng.randint(1, min(len(buf) - i, 64))
                buf[i:i + n] = rng.randbytes(n)
        elif op == 8:  # ascii integer tweak
            if buf:
                i = rng.randrange(len(buf))
                digits = b"0123456789"
                j = i
                while j < len(buf) and buf[j] in digits and j - i < 12:
                    j += 1
                if j > i:
                    buf[i:j] = str(rng.choice([0, 1, 9, 10, 16, 18, 20, 21, 255, 256, 4096, 65535, 65536,
                                               1048576, 4294967295, rng.randint(0, 100000)])).encode()[:12]
                    del buf[max_len:]
                else:
                    buf[i:i] = str(rng.randint(0, 100000)).encode()
        else:  # truncate / append
            if rng.random() < 0.5 and buf:
                buf = buf[: rng.randrange(len(buf) + 1)]
            else:
                buf.extend(rng.randbytes(rng.randint(1, 64)))
    if len(buf) > max_len:
        del buf[max_len:]
    return bytes(buf)


def sample_rss(pid: int, stop: threading.Event, peak: list[int], buckets: list[int], t0: float) -> None:
    while not stop.is_set():
        try:
            out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, timeout=2)
            value = int(out.stdout.strip() or 0)
            if value > peak[0]:
                peak[0] = value
            idx = int((time.monotonic() - t0) // 5)
            while len(buckets) <= idx:
                buckets.append(0)
            buckets[idx] = max(buckets[idx], value)
        except Exception:
            pass
        stop.wait(0.25)


def isolate_crash(binary: Path, inputs: list[bytes], workdir: Path, env: dict) -> str | None:
    """Find the first input of the last batch that fails, save it and return its path."""
    for idx, data in enumerate(inputs):
        p = workdir / f"candidate-{idx}.bin"
        p.write_bytes(data)
        try:
            proc = subprocess.run([str(binary), str(p)], env=env, capture_output=True, timeout=120)
        except subprocess.TimeoutExpired:
            saved = workdir / "crash-timeout.bin"
            saved.write_bytes(data)
            return str(saved)
        if proc.returncode != 0:
            saved = workdir / f"crash-{idx}.bin"
            saved.write_bytes(data)
            (workdir / f"crash-{idx}.stderr.txt").write_bytes(proc.stderr[-8000:])
            return str(saved)
        p.unlink(missing_ok=True)
    return None


def run_target(name: str, binary: Path, seeds: list[bytes], seconds: float, seed_base: int, crash_root: Path,
               results: list[dict]) -> None:
    max_len, tokens = TARGETS[name]
    rng = random.Random(int(hashlib.sha256(f"{seed_base}:{name}".encode()).hexdigest()[:16], 16))
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "halt_on_error=1"
    workdir = crash_root / name
    workdir.mkdir(parents=True, exist_ok=True)
    result = {"target": name, "binary": str(binary), "seeds": len(seeds), "seconds_requested": seconds,
              "inputs": 0, "bytes": 0, "batches": 0, "wall_seconds": 0.0, "rate_inputs_per_s": 0.0,
              "peak_rss_kb": 0, "returncode": None, "status": "ok", "crash_input": None, "stderr": ""}
    stderr_path = workdir / "child.stderr.log"
    start_all = time.monotonic()
    deadline = start_all + seconds
    last_inputs: list[bytes] = []
    total_inputs = 0
    total_bytes = 0
    peak_rss = [0]
    rss_buckets: list[int] = []
    try:
        with open(stderr_path, "wb") as errf:
            proc = subprocess.Popen([str(binary), "--batch"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                    stderr=errf, env=env)
            stop = threading.Event()
            sampler = threading.Thread(target=sample_rss, args=(proc.pid, stop, peak_rss, rss_buckets, time.monotonic()), daemon=True)
            sampler.start()
            try:
                while time.monotonic() < deadline and proc.poll() is None:
                    batch = bytearray()
                    last_inputs = []
                    for _ in range(256):
                        data = mutate(rng, seeds, tokens, max_len)
                        if len(data) > INPUT_CAP:
                            data = data[:INPUT_CAP]
                        last_inputs.append(data)
                        batch += len(data).to_bytes(4, "little") + data
                        if len(batch) >= 512 * 1024:
                            break
                    proc.stdin.write(batch)
                    proc.stdin.flush()
                    total_inputs += len(last_inputs)
                    total_bytes += sum(len(x) for x in last_inputs)
                    result["batches"] += 1
                if proc.poll() is None:
                    proc.stdin.close()
                rc = proc.wait(timeout=120)
            except BrokenPipeError:
                rc = proc.wait(timeout=120)
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = proc.wait()
                result["status"] = "timeout"
            finally:
                stop.set()
                sampler.join(timeout=2)
    except Exception as exc:  # driver error
        result["status"] = "driver_error"
        result["stderr"] = f"{type(exc).__name__}: {exc}"
        rc = -999
    wall = time.monotonic() - start_all
    result["inputs"] = total_inputs
    result["bytes"] = total_bytes
    result["wall_seconds"] = round(wall, 3)
    result["rate_inputs_per_s"] = round(total_inputs / wall, 1) if wall > 0 else 0.0
    result["peak_rss_kb"] = peak_rss[0]
    result["rss_5s_buckets_kb"] = rss_buckets
    result["returncode"] = rc
    if rc != 0 and result["status"] == "ok":
        result["status"] = "crash" if rc > 0 else "signal"
        result["crash_input"] = isolate_crash(binary, last_inputs, workdir, env)
    try:
        tail = stderr_path.read_bytes()[-4000:].decode("utf-8", "replace")
    except OSError:
        tail = ""
    if rc != 0:
        result["stderr"] = tail
    else:
        stderr_path.unlink(missing_ok=True)
    results.append(result)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=str(ROOT))
    ap.add_argument("--build-dir", default=None, help="directory with fuzz_*_standalone binaries (default <repo>/build)")
    ap.add_argument("--seconds-per-target", type=float, default=30.0)
    ap.add_argument("--targets", default="all", help="comma-separated target names or 'all'")
    ap.add_argument("--jobs", type=int, default=0, help="concurrent targets (default: min(8, targets))")
    ap.add_argument("--seed", type=int, default=0x0B100512, help="campaign PRNG base seed")
    ap.add_argument("--crash-dir", default=None, help="directory for isolated crash inputs (default: temp dir)")
    ap.add_argument("--json", default=None, help="write machine-readable summary JSON here")
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    build = Path(args.build_dir).resolve() if args.build_dir else repo / "build"
    names = list(TARGETS) if args.targets == "all" else [t.strip() for t in args.targets.split(",") if t.strip()]
    unknown = [n for n in names if n not in TARGETS]
    if unknown:
        print(f"unknown targets: {unknown}; known: {list(TARGETS)}", file=sys.stderr)
        return 2
    jobs = args.jobs if args.jobs > 0 else min(8, len(names))
    crash_dir = Path(args.crash_dir).resolve() if args.crash_dir else None
    tmp_crash = None
    if crash_dir is None:
        tmp_crash = tempfile.TemporaryDirectory(prefix="bloom-seal-fuzz-crashes-")
        crash_dir = Path(tmp_crash.name)
    crash_dir.mkdir(parents=True, exist_ok=True)

    results: list[dict] = []
    pending = list(names)
    lock = threading.Lock()
    started = time.monotonic()

    def worker() -> None:
        while True:
            with lock:
                if not pending:
                    return
                name = pending.pop(0)
            binary = build / f"fuzz_{name}_standalone"
            seed_dir = repo / "tests" / "fixtures" / "fuzz" / name / "seed"
            seeds = [p.read_bytes() for p in sorted(seed_dir.iterdir()) if p.is_file()] if seed_dir.is_dir() else []
            if not binary.is_file():
                with lock:
                    results.append({"target": name, "status": "missing_binary", "binary": str(binary), "inputs": 0,
                                    "bytes": 0, "wall_seconds": 0.0, "rate_inputs_per_s": 0.0, "peak_rss_kb": 0,
                                    "returncode": None, "crash_input": None, "stderr": "", "seeds": len(seeds),
                                    "seconds_requested": args.seconds_per_target, "batches": 0})
                continue
            run_target(name, binary, seeds, args.seconds_per_target, args.seed, crash_dir, results)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(jobs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    results.sort(key=lambda r: names.index(r["target"]))
    wall = time.monotonic() - started
    total_inputs = sum(r["inputs"] for r in results)
    total_bytes = sum(r["bytes"] for r in results)
    failures = [r for r in results if r["status"] != "ok"]
    summary = {
        "tool": "scripts/fuzz_campaign.py",
        "mode": "standalone ASan/UBSan --batch deterministic mutation campaign (not coverage-guided)",
        "seed": args.seed,
        "seconds_per_target": args.seconds_per_target,
        "jobs": jobs,
        "wall_seconds": round(wall, 3),
        "totals": {"inputs": total_inputs, "bytes": total_bytes,
                   "rate_inputs_per_s": round(total_inputs / wall, 1) if wall > 0 else 0.0,
                   "failures": len(failures)},
        "results": results,
    }
    print(f"{'target':15s} {'inputs':>9s} {'bytes':>11s} {'wall_s':>7s} {'in/s':>7s} {'peak_rss_kb':>11s}  status")
    for r in results:
        print(f"{r['target']:15s} {r['inputs']:9d} {r['bytes']:11d} {r['wall_seconds']:7.2f} "
              f"{r['rate_inputs_per_s']:7.1f} {r['peak_rss_kb']:11d}  {r['status']}")
    print(f"total: {total_inputs} inputs, {total_bytes} bytes, {wall:.1f}s wall, "
          f"{summary['totals']['rate_inputs_per_s']} inputs/s, {len(failures)} failure(s)")
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(summary, indent=2) + "\n")
    for r in failures:
        print(f"FAIL {r['target']}: status={r['status']} rc={r['returncode']} crash_input={r['crash_input']}", file=sys.stderr)
        if r.get("stderr"):
            sys.stderr.write(r["stderr"][-2000:] + "\n")
    if tmp_crash is not None:
        tmp_crash.cleanup()
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
