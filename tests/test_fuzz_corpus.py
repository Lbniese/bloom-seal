#!/usr/bin/env python3
"""Replay the committed public fuzz seed corpus through every standalone
ASan/UBSan fuzz binary (built by `make fuzz-standalone` / `make fuzz-corpus`).

This is a fast regression gate (not a fuzzing campaign): each target parses its
own seed files in one process, and any crash, sanitizer finding, non-zero exit
or timeout fails the test. Seeds live in tests/fixtures/fuzz/<name>/seed/ and
their provenance is recorded in tests/fixtures/fuzz/PROVENANCE.txt.

Usage: test_fuzz_corpus.py [build_dir]
"""
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BUILD = ROOT / "build"

# target name -> (input cap in bytes, category exercised)
TARGETS = {
    "header": (1024 * 1024, "age v1 binary header/recipient stanza parser"),
    "armor": (1024 * 1024, "strict ASCII-armor + Base64 body parser"),
    "recipient": (256 * 1024, "age/SSH/tagged/plugin recipient and identity strings"),
    "encoding": (256 * 1024, "Base64, age Bech32, native Bech32m and TLV extension decoding"),
    "stream": (1024 * 1024, "age v1 header/unwrap/STREAM payload + random access"),
    "native_header": (1024 * 1024, "native v1 binary header/extensions/layout arithmetic"),
    "native_unwrap": (1024 * 1024, "native v1 recipient unwrap (X-Wing, MLKEM768-P256)"),
    "native_stream": (1024 * 1024, "native v1 payload stream + random access"),
    "sig": (1024 * 1024, "detached signature envelope, key text and trust-store parsing"),
    "archive": (1024 * 1024, "archive header/manifest/path validation"),
    "archive_fs": (4096, "archive writer -> manifest -> transactional extraction harness"),
}


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    build = Path(args[0]).resolve() if args else DEFAULT_BUILD
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "halt_on_error=1"
    total_seeds = 0
    total_bytes = 0
    failures = 0
    started = time.monotonic()
    for name, (cap, what) in TARGETS.items():
        binary = build / f"fuzz_{name}_standalone"
        seed_dir = ROOT / "tests" / "fixtures" / "fuzz" / name / "seed"
        seeds = sorted(p for p in seed_dir.iterdir() if p.is_file()) if seed_dir.is_dir() else []
        if not seeds:
            print(f"FAIL fuzz_{name}: no seeds in {seed_dir.relative_to(ROOT)}")
            failures += 1
            continue
        if not binary.is_file():
            print(f"FAIL fuzz_{name}: missing binary {binary} (run `make fuzz-standalone`)")
            failures += 1
            continue
        oversize = [p.name for p in seeds if p.stat().st_size > cap]
        if oversize:
            print(f"FAIL fuzz_{name}: seeds exceed {cap}-byte input cap: {oversize}")
            failures += 1
            continue
        seed_bytes = sum(p.stat().st_size for p in seeds)
        total_seeds += len(seeds)
        total_bytes += seed_bytes
        t0 = time.monotonic()
        try:
            proc = subprocess.run([str(binary), *[str(p) for p in seeds]], env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
        except subprocess.TimeoutExpired:
            print(f"FAIL fuzz_{name}: timeout after 180 s ({what})")
            failures += 1
            continue
        dt = time.monotonic() - t0
        if proc.returncode != 0 or proc.stderr.strip():
            failures += 1
            print(f"FAIL fuzz_{name}: rc={proc.returncode} ({len(seeds)} seeds, {seed_bytes} bytes, {dt:.2f}s)")
            sys.stderr.write(proc.stderr.decode("utf-8", "replace")[-4000:])
        else:
            print(f"ok   fuzz_{name}: {len(seeds):2d} seeds / {seed_bytes:6d} bytes / cap {cap} / {dt:.2f}s — {what}")
    dt = time.monotonic() - started
    print(f"fuzz corpus regression: {total_seeds} seeds, {total_bytes} bytes across {len(TARGETS)} targets in {dt:.1f}s; "
          f"{failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
