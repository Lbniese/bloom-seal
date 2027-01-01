#!/usr/bin/env python3
"""CLI tests for the encrypted archive container (bloom-seal/archive/v1).

Covers archive create/list/extract/range with age v1 (default; armor and
passphrase) and native v1 (--format native), encrypted metadata, selective
extraction, random access and honest partial-verification status, no-clobber
and symlink-safe transactional extraction, and malicious archives (path
traversal variants, absolute/UNC/drive paths, control characters, duplicates,
case collisions, file/dir conflicts, malformed manifests, oversized limits,
hash mismatches, truncation, trailing bytes).

Usage: test_archive_cli.py <bloom-seal>
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

EXE = Path(sys.argv[1]).resolve()
count = 0
skipped = 0
D = None
AMAGIC = b"bloom-seal-archive/v1\n"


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


def run(args, data=b"", ok=True, env=None):
    r = subprocess.run([str(EXE), *map(str, args)], input=data, capture_output=True, timeout=240, env=base_env(env))
    if ok and r.returncode != 0:
        raise AssertionError(f"{args[0]} failed rc={r.returncode}: {r.stderr.decode(errors='replace')[:600]}")
    return r


def must(*args, **kw):
    return run(list(args), **kw)


def expect(args, code, needle=None, name=None, data=b"", stdout_empty=True):
    r = run(args, data=data, ok=False)
    label = name or f"{' '.join(map(str, args))[:70]} -> exit {code}"
    if r.returncode != code:
        raise AssertionError(f"{label}: expected exit {code}, got {r.returncode}; stderr={r.stderr.decode(errors='replace')[:400]}")
    if needle is not None and needle.encode() not in r.stderr:
        raise AssertionError(f"{label}: missing {needle!r} in stderr {r.stderr.decode(errors='replace')[:400]}")
    if stdout_empty and r.stdout:
        raise AssertionError(f"{label}: failure leaked stdout ({len(r.stdout)} bytes)")
    check(True, label)


# ---- independent archive plaintext builders (from DESIGN.md section 2) ----
def u16(n):
    return n.to_bytes(2, "big")


def u32(n):
    return n.to_bytes(4, "big")


def u64(n):
    return n.to_bytes(8, "big")


ZERO32 = b"\x00" * 32


def sha(content):
    return hashlib.sha256(content).digest()


def manifest_bytes(entries):
    """entries: list of (type:int, mode:int, size:int, sha:bytes(32), path:bytes)."""
    out = u32(len(entries))
    for typ, mode, size, digest, path in entries:
        if isinstance(path, str):
            path = path.encode()
        assert len(digest) == 32
        out += bytes([typ]) + u16(mode) + u64(size) + digest + u32(len(path)) + path
    return out


def fe(path, content=b"", mode=0o644):
    if isinstance(path, str):
        path = path.encode()
    return (1, mode, len(content), sha(content), path)


def de(path, mode=0o755):
    if isinstance(path, str):
        path = path.encode()
    return (2, mode, 0, ZERO32, path)


def plain_archive(entries, data_by_index=None, header_magic=AMAGIC, flags=0, manifest_len_override=None,
                  manifest_override=None, trailing=b"", data_override=None, fill_data=True):
    m = manifest_override if manifest_override is not None else manifest_bytes(entries)
    ml = len(m) if manifest_len_override is None else manifest_len_override
    out = header_magic + u32(ml) + u32(flags) + m
    for i, (typ, mode, size, digest, path) in enumerate(entries):
        if typ == 1 and data_override is None and fill_data:
            content = (data_by_index or {}).get(i, b"\x00" * size)
            out += content
    if data_override is not None:
        out += data_override
    return out + trailing


def main():
    global D, count, skipped
    with tempfile.TemporaryDirectory(prefix="bloom-archive-cli-") as d:
        D = d
        W = Path(d)

        check(must("version").stdout.decode().startswith("bloom-seal 0.1 "), "product version stays 0.1")

        # ---- keys -------------------------------------------------------------
        must("keygen", "-o", W / "id.txt")
        rec = must("recipient", "-i", W / "id.txt").stdout.decode().strip()
        must("keygen", "-o", W / "id2.txt")
        must("keygen", "--format", "native", "-o", W / "xw.id")
        xw_rec = [l for l in (W / "xw.id").read_text().splitlines() if l.startswith("# public key: ")][0].split(": ", 1)[1]
        must("keygen", "--format", "native", "-o", W / "xw2.id")
        (W / "pw.txt").write_text("correct horse battery staple\n")

        # ---- source tree ------------------------------------------------------
        src = W / "src"
        (src / "sub" / "deeper").mkdir(parents=True)
        (src / "emptydir").mkdir()
        files = {
            "a.txt": (b"alpha\n", 0o644),
            "run.sh": (b"#!/bin/sh\necho hi\n", 0o755),
            "sub/caf\u00e9.txt": ("unicode caf\u00e9\n".encode(), 0o644),
            "sub/deeper/big.bin": (bytes((i * 131 + 17) & 0xFF for i in range(1_500_000)), 0o644),
            "sub/deeper/tail.txt": (b"tail-entry\n", 0o644),
            "empty.txt": (b"", 0o644),
            "world.txt": (b"group/world rw\n", 0o666),
            "secretname-q7z9.txt": (b"unique filename marker\n", 0o644),
        }
        for rel, (content, mode) in files.items():
            p = src / rel
            p.write_bytes(content)
            os.chmod(p, mode)
        total_file_bytes = sum(len(c) for c, _ in files.values())
        file_count = len(files)
        dir_count = 3  # sub, sub/deeper, emptydir
        total_entries = file_count + dir_count

        # ---- create (age, default) -------------------------------------------
        r = must("archive", "create", "-r", rec, "-o", W / "arc.age", src)
        check(b"Archived" in r.stderr and b"bloom-seal v1" in r.stderr, "archive create reports summary on stderr")
        ct = (W / "arc.age").read_bytes()
        check(ct.startswith(b"age-encryption.org/v1\n"), "archive create default output is age v1")
        check(b"secretname-q7z9" not in ct and b"big.bin" not in ct and b"caf\xc3\xa9" not in ct and AMAGIC not in ct,
              "filenames and archive plaintext are not visible in the encrypted archive bytes")
        check(stat.S_IMODE((W / "arc.age").stat().st_mode) == 0o600, "archive output staged/published privately (0600)")
        expect(["archive", "create", "-r", rec, "-o", W / "arc.age", src], 1, "never overwritten", "archive create no-clobber")
        check((W / "arc.age").read_bytes() == ct, "existing archive unchanged after no-clobber refusal")
        # create to stdout.
        r = must("archive", "create", "-r", rec, src)
        check(r.stdout.startswith(b"age-encryption.org/v1\n") and (W / "arc.age").read_bytes() != r.stdout,
              "archive create to stdout produces fresh ciphertext")
        # create from stdin directory is rejected; missing/non-directory sources rejected.
        expect(["archive", "create", "-r", rec, "-"], 2, "directory path", "archive create rejects '-' source")
        expect(["archive", "create", "-r", rec, "-o", W / "x.age", W / "no-such-dir"], 1, "not an accessible directory", "missing source dir rejected")
        expect(["archive", "create", "-r", rec, "-o", W / "x.age", W / "id.txt"], 1, "not an accessible directory", "file source rejected")
        expect(["archive", "create", "-r", rec, "-o", W / "x.age"], 2, "requires a source directory", "archive create without source rejected")
        expect(["archive", "create", "-o", W / "x.age", src], 2, "no recipients specified", "archive create without recipients rejected")
        expect(["archive", "create", "-p", "-r", rec, "-o", W / "x.age", src], 2, "cannot be mixed", "archive create passphrase+recipient rejected")
        expect(["archive", "create", "-r", rec, "--json", "-o", W / "x.age", src], 2, None, "archive create rejects --json")
        expect(["archive", "create", "-r", rec, "--entry", "a.txt", "-o", W / "x.age", src], 2, None, "archive create rejects --entry")
        check(not (W / "x.age").exists(), "no output published for failed create")
        # source with a symlink is rejected.
        staging_src = W / "src_symlink"
        shutil.copytree(src, staging_src)
        os.symlink("a.txt", staging_src / "link.txt")
        expect(["archive", "create", "-r", rec, "-o", W / "x.age", staging_src], 1, "unsupported file type", "symlink in source rejected")
        check(not (W / "x.age").exists(), "no archive output after source symlink rejection")
        os.unlink(staging_src / "link.txt")
        os.mkfifo(staging_src / "pipe")
        expect(["archive", "create", "-r", rec, "-o", W / "x.age", staging_src], 1, "unsupported file type", "FIFO in source rejected")
        os.unlink(staging_src / "pipe")
        os.link(staging_src / "a.txt", staging_src / "hardlink.txt")
        expect(["archive", "create", "-r", rec, "-o", W / "x.age", staging_src], 1, "hard link", "hard-linked source file rejected")
        check(not (W / "x.age").exists(), "no archive output after hard-link source rejection")
        shutil.rmtree(staging_src)

        # ---- list ------------------------------------------------------------
        r = must("archive", "list", "-i", W / "id.txt", W / "arc.age")
        lines = r.stdout.decode().splitlines()
        check(len(lines) == total_entries, "archive list prints one line per entry")
        check(any(l.startswith("file 0644 ") and l.endswith(" a.txt") for l in lines) and
              any(l.startswith("file 0755 ") and l.endswith(" run.sh") for l in lines) and
              any(l.startswith("dir  0755 ") and l.endswith(" emptydir") for l in lines) and
              any(l.endswith(" sub/caf\u00e9.txt") for l in lines), "archive list text format (type, mode, size, hash, path)")
        r = must("archive", "list", "-i", W / "id.txt", "--json", W / "arc.age")
        j = json.loads(r.stdout)
        check(j["format"] == "bloom-seal-archive-v1" and j["cipher_format"] == "bloom-seal-v1" and j["whole_file_verified"] is True and
              j["entry_hashes_verified"] is False and j["entry_count"] == total_entries and
              j["total_file_bytes"] == total_file_bytes, "archive list --json header fields (entry_hashes_verified:false)")
        by_path = {e["path"]: e for e in j["entries"]}
        check(sorted(by_path) == sorted(list(files) + ["sub", "sub/deeper", "emptydir"]), "archive list reports every entry (unicode, empty dir, nested)")
        check([e["path"] for e in j["entries"]] == sorted(by_path, key=lambda s: s.encode()), "archive list entries are in canonical bytewise order")
        for rel, (content, mode) in files.items():
            e = by_path[rel]
            if e["type"] != "file" or e["size"] != len(content) or e["sha256"] != hashlib.sha256(content).hexdigest():
                raise AssertionError(f"manifest entry mismatch for {rel}: {e}")
            if rel not in ("world.txt",):
                if e["mode"] != f"{mode:04o}":
                    raise AssertionError(f"mode mismatch for {rel}: {e['mode']} vs {mode:04o}")
        count += 1
        print("PASS archive list metadata (type, size, SHA-256, modes) matches source tree")
        check(by_path["emptydir"]["type"] == "directory" and by_path["emptydir"]["sha256"] == "" and by_path["emptydir"]["size"] == 0,
              "empty directory listed as directory entry")
        check(by_path["empty.txt"]["sha256"] == hashlib.sha256(b"").hexdigest() and by_path["empty.txt"]["size"] == 0, "empty file hash listed")
        check(by_path["world.txt"]["mode"] == "0666", "stored mode is mode & 0777 before extraction masking")
        # list from stdin.
        r = must("archive", "list", "-i", W / "id.txt", "--json", data=ct)
        check(json.loads(r.stdout)["entry_count"] == total_entries, "archive list reads stdin")
        # wrong identity / tampered / truncated.
        expect(["archive", "list", "-i", W / "id2.txt", W / "arc.age"], 3, None, "archive list with wrong identity fails (exit 3)")
        bad_ct = bytearray(ct)
        bad_ct[len(bad_ct) // 2] ^= 0x01
        (W / "arc_tampered.age").write_bytes(bytes(bad_ct))
        expect(["archive", "list", "-i", W / "id.txt", W / "arc_tampered.age"], 3, None, "tampered archive ciphertext rejected")
        (W / "arc_trunc.age").write_bytes(ct[:-10])
        expect(["archive", "list", "-i", W / "id.txt", W / "arc_trunc.age"], 3, None, "truncated archive ciphertext rejected")
        expect(["archive", "list", W / "arc.age"], 2, "identity or passphrase required", "archive list requires credentials")

        # ---- extract (full) ---------------------------------------------------
        dest = W / "out"
        dest.mkdir()
        r = must("archive", "extract", "-i", W / "id.txt", "-o", dest, W / "arc.age")
        check(b"Extracted" in r.stderr and b"entries" in r.stderr and r.stdout == b"", "archive extract prints summary to stderr")
        for rel, (content, mode) in files.items():
            p = dest / rel
            if not p.is_file() or p.read_bytes() != content:
                raise AssertionError(f"extracted content mismatch for {rel}")
        count += 1
        print("PASS archive extract restores all files byte-exactly")
        check((dest / "emptydir").is_dir() and list((dest / "emptydir").iterdir()) == [], "empty directory restored")
        check(stat.S_IMODE((dest / "run.sh").stat().st_mode) == 0o755, "executable mode restored (0755)")
        check(stat.S_IMODE((dest / "a.txt").stat().st_mode) == 0o644, "regular mode restored (0644)")
        check(stat.S_IMODE((dest / "world.txt").stat().st_mode) == 0o644, "group/other-writable mode masked on extraction (0666 -> 0644)")
        check(not any(p.name.startswith(".bloom-seal-archive-stage-") for p in dest.iterdir()), "no staging directory left after extraction")
        # JSON extract summary into a fresh directory.
        dest_json = W / "out_json"
        dest_json.mkdir()
        r = must("archive", "extract", "-i", W / "id.txt", "-o", dest_json, "--json", W / "arc.age")
        j = json.loads(r.stdout)
        check(j["format"] == "bloom-seal-archive-v1" and j["whole_file_verified"] is True and j["extracted_entries"] == total_entries and
              j["total_entries"] == total_entries and j["verified_entries"] == file_count and
              all((e["sha256_verified"] is True) == (e["type"] == "file") for e in j["entries"]),
              "archive extract --json reports counts and per-entry hash verification")
        # no-clobber: second extraction fails and changes nothing.
        before = sorted(str(p.relative_to(dest)) for p in dest.rglob("*"))
        expect(["archive", "extract", "-i", W / "id.txt", "-o", dest, W / "arc.age"], 1, "never overwritten", "archive extract no-clobber on existing files")
        check(sorted(str(p.relative_to(dest)) for p in dest.rglob("*")) == before, "no files changed on no-clobber failure")
        # Pre-existing conflicting entry deep in the tree: nothing new is published.
        dest_conf = W / "out_conflict"
        dest_conf.mkdir()
        (dest_conf / "sub" / "deeper").mkdir(parents=True)
        (dest_conf / "sub" / "deeper" / "tail.txt").write_text("keep me")
        expect(["archive", "extract", "-i", W / "id.txt", "-o", dest_conf, W / "arc.age"], 1, "never overwritten", "existing nested entry causes failure")
        check(sorted(str(p.relative_to(dest_conf)) for p in dest_conf.rglob("*")) == ["sub", "sub/deeper", "sub/deeper/tail.txt"],
              "failed extraction publishes nothing before the conflict")
        check((dest_conf / "sub" / "deeper" / "tail.txt").read_text() == "keep me", "existing conflicting file untouched")
        check(not any(p.name.startswith(".bloom-seal-archive-stage-") for p in dest_conf.iterdir()), "no staging directory after conflict")
        # destination errors.
        expect(["archive", "extract", "-i", W / "id.txt", W / "arc.age"], 2, "-o DEST", "archive extract requires -o DEST")
        expect(["archive", "extract", "-i", W / "id.txt", "-o", "-", W / "arc.age"], 2, "naming a directory", "archive extract rejects -o -")
        expect(["archive", "extract", "-i", W / "id.txt", "-o", W / "missing_dest", W / "arc.age"], 1, "existing directory", "missing destination rejected")
        (W / "dest_is_file").write_text("x")
        expect(["archive", "extract", "-i", W / "id.txt", "-o", W / "dest_is_file", W / "arc.age"], 1, "existing directory", "file destination rejected")
        out_wrong = W / "out_wrong"
        out_wrong.mkdir()
        expect(["archive", "extract", "-i", W / "id2.txt", "-o", out_wrong, W / "arc.age"], 3, None, "archive extract with wrong identity fails")
        check(list(out_wrong.iterdir()) == [], "wrong identity extraction publishes nothing")
        # destination symlink attacks.
        outside = W / "outside"
        outside.mkdir()
        dsym = W / "out_symlink"
        dsym.mkdir()
        os.symlink(outside, dsym / "sub")
        expect(["archive", "extract", "-i", W / "id.txt", "-o", dsym, W / "arc.age"], 1, None, "symlinked directory in destination rejected")
        check(list(outside.iterdir()) == [] and not (dsym / "a.txt").exists(), "nothing written through destination symlink; nothing else published")
        dsym2 = W / "out_symlink_file"
        dsym2.mkdir()
        target = W / "symlink-target.txt"
        target.write_text("original")
        os.symlink(target, dsym2 / "a.txt")
        expect(["archive", "extract", "-i", W / "id.txt", "-o", dsym2, W / "arc.age"], 1, None, "symlink at entry path in destination rejected")
        check(target.read_text() == "original" and not (dsym2 / "sub").exists(), "symlink target untouched and nothing else published")

        # ---- selective extraction --------------------------------------------
        sel = W / "out_sel"
        sel.mkdir()
        r = must("archive", "extract", "-i", W / "id.txt", "-o", sel, "--entry", "sub/deeper/big.bin", "--json", W / "arc.age")
        j = json.loads(r.stdout)
        check(j["extracted_entries"] == 1 and j["total_entries"] == total_entries and j["verified_entries"] == 1 and
              j["entries"][0]["path"] == "sub/deeper/big.bin" and j["entries"][0]["sha256_verified"] is True,
              "selective extraction of one entry reports counts")
        check((sel / "sub" / "deeper" / "big.bin").read_bytes() == files["sub/deeper/big.bin"][0] and
              not (sel / "a.txt").exists() and not (sel / "run.sh").exists(), "only selected entry extracted")
        sel2 = W / "out_sel_dir"
        sel2.mkdir()
        r = must("archive", "extract", "-i", W / "id.txt", "-o", sel2, "--entry", "sub", W / "arc.age")
        check((sel2 / "sub" / "deeper" / "big.bin").exists() and (sel2 / "sub" / "caf\u00e9.txt").exists() and
              not (sel2 / "a.txt").exists() and not (sel2 / "emptydir").exists(), "selecting a directory extracts its subtree only")
        sel3 = W / "out_sel_multi"
        sel3.mkdir()
        r = must("archive", "extract", "-i", W / "id.txt", "-o", sel3, "--entry", "a.txt", "--entry", "run.sh", "--entry", "empty.txt", "--json", W / "arc.age")
        j = json.loads(r.stdout)
        check(sorted(e["path"] for e in j["entries"]) == ["a.txt", "empty.txt", "run.sh"] and j["verified_entries"] == 3, "multiple --entry selections")
        sel4 = W / "out_sel_unknown"
        sel4.mkdir()
        expect(["archive", "extract", "-i", W / "id.txt", "-o", sel4, "--entry", "no/such", W / "arc.age"], 3, "not found", "unknown --entry rejected")
        check(list(sel4.iterdir()) == [], "unknown selection publishes nothing")
        # --entry selecting a file inside a directory that exists as a symlink is still safe.
        sel5 = W / "out_sel_symlink"
        sel5.mkdir()
        os.symlink(outside, sel5 / "sub")
        expect(["archive", "extract", "-i", W / "id.txt", "-o", sel5, "--entry", "sub/caf\u00e9.txt", W / "arc.age"], 1, None,
               "selective extraction refuses symlinked destination component")
        check(list(outside.iterdir()) == [], "selective extraction wrote nothing through symlink")

        # ---- random access (archive range) ------------------------------------
        big_content = files["sub/deeper/big.bin"][0]
        r = must("archive", "range", "-i", W / "id.txt", "--entry", "a.txt", W / "arc.age")
        check(r.stdout == b"alpha\n", "archive range returns the full entry bytes")
        r = must("archive", "range", "-i", W / "id.txt", "--entry", "sub/deeper/big.bin", "--offset", "70000", "--length", "100000", W / "arc.age")
        check(r.stdout == big_content[70000:170000], "archive range returns a cross-chunk partial range")
        r = must("archive", "range", "-i", W / "id.txt", "--entry", "empty.txt", W / "arc.age")
        check(r.stdout == b"", "archive range of an empty entry returns no bytes")
        r = must("archive", "range", "-i", W / "id.txt", "--entry", "a.txt", "--json", W / "arc.age")
        j = json.loads(r.stdout)
        check(j["format"] == "bloom-seal-archive-v1" and j["cipher_format"] == "bloom-seal-v1" and j["entry"] == "a.txt" and
              j["entry_size"] == 6 and j["offset"] == 0 and j["length"] == 6 and
              j["manifest_authenticated"] is True and j["authenticated"] is True and j["entry_sha256_verified"] is True and
              j["verify_all"] is False and j["plaintext_written"] is False, "archive range --json full entry reports entry hash verified")
        r = must("archive", "range", "-i", W / "id.txt", "--entry", "sub/deeper/big.bin", "--offset", "10", "--length", "20", "--json", W / "arc.age")
        j = json.loads(r.stdout)
        check(j["entry_sha256_verified"] is False and j["offset"] == 10 and j["length"] == 20, "archive range --json partial range does not claim entry hash verification")
        check(j["chunk_count"] > 1 and j["authenticated_chunks"] < j["chunk_count"] and j["whole_file_verified"] is False and j["partial"] is True,
              "archive range --json multi-chunk partial read reports partial verification honestly")
        r = must("archive", "range", "-i", W / "id.txt", "--verify-all", "--json", W / "arc.age")
        j = json.loads(r.stdout)
        check(j["whole_file_verified"] is True and j["verify_all"] is True and j["partial"] is False and j["authenticated_chunks"] == j["chunk_count"],
              "archive range --verify-all authenticates every outer chunk")
        check(j.get("scope") == "ciphertext-only" and j.get("archive_header_parsed") is False and j.get("manifest_authenticated") is False,
              "archive range --verify-all --json states that no archive header/manifest was parsed (ciphertext-only scope)")
        r = must("archive", "range", "-i", W / "id.txt", "--verify-all", W / "arc.age")
        check(b"whole ciphertext was verified" in r.stderr and b"manifest was not parsed" in r.stderr and r.stdout == b"",
              "archive range --verify-all text report notes manifest was not parsed")
        # Non-archive age ciphertext: --verify-all succeeds as ciphertext authentication only and says so.
        (W / "notarchive.txt").write_bytes(b"this is not an archive plaintext")
        (W / "notarchive.age").write_bytes(must("encrypt", "-r", rec, W / "notarchive.txt").stdout)
        r = must("archive", "range", "-i", W / "id.txt", "--verify-all", "--json", W / "notarchive.age")
        jn = json.loads(r.stdout)
        check(jn["whole_file_verified"] is True and jn["verify_all"] is True and jn["scope"] == "ciphertext-only" and
              jn["archive_header_parsed"] is False and jn["manifest_authenticated"] is False and "entry" not in jn,
              "archive range --verify-all --json on non-archive ciphertext reports ciphertext-only scope without archive claims")
        r = must("archive", "range", "-i", W / "id.txt", "--verify-all", W / "notarchive.age")
        check(b"manifest was not parsed" in r.stderr and r.stdout == b"",
              "archive range --verify-all text on non-archive ciphertext states manifest was not parsed")
        # Output to file (no-clobber), stdin input.
        out_range = W / "range.out"
        must("archive", "range", "-i", W / "id.txt", "--entry", "a.txt", "-o", out_range, W / "arc.age")
        check(out_range.read_bytes() == b"alpha\n", "archive range -o writes entry bytes")
        expect(["archive", "range", "-i", W / "id.txt", "--entry", "a.txt", "-o", out_range, W / "arc.age"], 1, None, "archive range -o no-clobber")
        r = must("archive", "range", "-i", W / "id.txt", "--entry", "a.txt", data=ct)
        check(r.stdout == b"alpha\n", "archive range reads stdin archive")
        # range errors.
        expect(["archive", "range", "-i", W / "id.txt", "--entry", "nope", W / "arc.age"], 3, "not found", "archive range unknown entry rejected")
        expect(["archive", "range", "-i", W / "id.txt", "--entry", "sub", W / "arc.age"], 3, "directory", "archive range on a directory entry rejected")
        expect(["archive", "range", "-i", W / "id.txt", "--entry", "a.txt", "--offset", "6", "--length", "1", W / "arc.age"], 1, "exceeds", "archive range offset at end rejected")
        expect(["archive", "range", "-i", W / "id.txt", "--entry", "a.txt", "--length", "100", W / "arc.age"], 1, "exceeds", "archive range length beyond entry rejected")
        expect(["archive", "range", "-i", W / "id2.txt", "--entry", "a.txt", W / "arc.age"], 3, None, "archive range wrong identity rejected")
        expect(["archive", "range", "-i", W / "id.txt", W / "arc.age"], 2, "requires --entry", "archive range without --entry rejected")
        expect(["archive", "range", "-i", W / "id.txt", "--verify-all", "--entry", "a.txt", W / "arc.age"], 2, "cannot be combined", "--verify-all with --entry rejected")
        expect(["archive", "range", "-i", W / "id.txt", "--entry", "a.txt", "--json", "-o", W / "x", W / "arc.age"], 2, "not applicable", "archive range --json with -o rejected")
        expect(["archive", "range", "-i", W / "id.txt", "--entry", "a.txt", "--offset", "-1", W / "arc.age"], 2, None, "negative offset rejected")
        # Tampering in a middle chunk: partial reads that do not touch it still work
        # (and report partial), while a read touching it fails with exit 3 and no output.
        tampered_ct = W / "arc_mid_tampered.age"
        tampered_ct.write_bytes(bytes(bad_ct))
        r = must("archive", "range", "-i", W / "id.txt", "--entry", "a.txt", "--json", tampered_ct)
        j = json.loads(r.stdout)
        check(j["entry_sha256_verified"] is True and j["partial"] is True and j["whole_file_verified"] is False,
              "untouched entry range succeeds on tampered multi-chunk archive but reports partial verification")
        out_tamp = W / "range_tampered.out"
        expect(["archive", "range", "-i", W / "id.txt", "--entry", "sub/deeper/big.bin", "-o", out_tamp, tampered_ct], 3, None,
               "range touching a tampered chunk fails")
        check(not out_tamp.exists(), "failed range read publishes no output")
        expect(["archive", "range", "-i", W / "id.txt", "--verify-all", tampered_ct], 3, None, "verify-all detects tampered middle chunk")
        # Tampered ciphertext fails list/extract too.
        expect(["archive", "list", "-i", W / "id.txt", tampered_ct], 3, None, "list detects tampered chunk")

        # ---- armor and passphrase (age) ---------------------------------------
        must("archive", "create", "-r", rec, "-a", "-o", W / "arc.armor", src)
        check((W / "arc.armor").read_bytes().startswith(b"-----BEGIN AGE ENCRYPTED FILE-----"), "archive create -a writes age ASCII armor")
        r = must("archive", "list", "-i", W / "id.txt", "--json", W / "arc.armor")
        check(json.loads(r.stdout)["entry_count"] == total_entries, "armored archive list")
        dest_armor = W / "out_armor"
        dest_armor.mkdir()
        must("archive", "extract", "-i", W / "id.txt", "-o", dest_armor, W / "arc.armor")
        check((dest_armor / "sub" / "deeper" / "big.bin").read_bytes() == big_content, "armored archive extract")
        r = must("archive", "range", "-i", W / "id.txt", "--entry", "a.txt", W / "arc.armor")
        check(r.stdout == b"alpha\n", "armored archive range")
        must("archive", "create", "-p", "--passphrase-file", W / "pw.txt", "-o", W / "arc.pw", src)
        r = must("archive", "list", "-p", "--passphrase-file", W / "pw.txt", "--json", W / "arc.pw")
        check(json.loads(r.stdout)["entry_count"] == total_entries, "passphrase archive list")
        (W / "pw_wrong.txt").write_text("wrong passphrase\n")
        expect(["archive", "list", "-p", "--passphrase-file", W / "pw_wrong.txt", W / "arc.pw"], 3, None, "passphrase archive with wrong passphrase fails")
        dest_pw = W / "out_pw"
        dest_pw.mkdir()
        must("archive", "extract", "-p", "--passphrase-file", W / "pw.txt", "-o", dest_pw, W / "arc.pw")
        check((dest_pw / "a.txt").read_bytes() == b"alpha\n", "passphrase archive extract")
        r = must("archive", "range", "-p", "--passphrase-file", W / "pw.txt", "--entry", "run.sh", W / "arc.pw")
        check(r.stdout == files["run.sh"][0], "passphrase archive range")

        # ---- native format content (--format native) -----------------------------
        r = must("archive", "create", "--format", "native", "-r", xw_rec, "-o", W / "arc.native", src)
        nct = (W / "arc.native").read_bytes()
        check(nct.startswith(b"bloom-seal/format/v1\n") and b"secretname-q7z9" not in nct, "native archive uses native v1 outer format and hides filenames")
        r = must("archive", "list", "-i", W / "xw.id", "--json", W / "arc.native")
        j = json.loads(r.stdout)
        check(j["cipher_format"] == "bloom-seal-native-v1" and j["entry_count"] == total_entries and j["whole_file_verified"] is True,
              "native archive list --json")
        dest_native = W / "out_native"
        dest_native.mkdir()
        r = must("archive", "extract", "-i", W / "xw.id", "-o", dest_native, W / "arc.native")
        check((dest_native / "sub" / "deeper" / "big.bin").read_bytes() == big_content and (dest_native / "run.sh").stat().st_mode & 0o111,
              "native archive extract")
        r = must("archive", "range", "-i", W / "xw.id", "--entry", "a.txt", "--json", W / "arc.native")
        j = json.loads(r.stdout)
        check(j["cipher_format"] == "bloom-seal-native-v1" and j["entry_sha256_verified"] is True and j["manifest_authenticated"] is True,
              "native archive range works and reports native cipher format")
        r = must("archive", "range", "-i", W / "xw.id", "--entry", "sub/deeper/big.bin", "--offset", "65530", "--length", "12", W / "arc.native")
        check(r.stdout == big_content[65530:65542], "native archive cross-chunk range")
        expect(["archive", "list", "-i", W / "id.txt", W / "arc.native"], 3, None, "native archive requires native identity")
        nbad = bytearray(nct)
        nbad[len(nbad) // 2] ^= 0x01
        (W / "arc_native_bad.native").write_bytes(bytes(nbad))
        expect(["archive", "list", "-i", W / "xw.id", W / "arc_native_bad.native"], 3, None, "tampered native archive rejected")
        expect(["archive", "list", "-i", W / "id.txt", "--format", "age", W / "arc.native"], 2, "unsupported --format value", "--format age is rejected for archive commands")
        expect(["archive", "list", "-i", W / "id.txt", "--format", "bloom", W / "arc.native"], 2, "does not parse native files", "explicit --format bloom rejects native archive")
        expect(["archive", "create", "--format", "native", "-r", rec, "-o", W / "x.native", src], 2, "requires native recipients", "native archive rejects age recipients")
        expect(["archive", "create", "--format", "native", "-r", xw_rec, "--armor", "-o", W / "x.native", src], 2, "not applicable", "native archive rejects --armor")
        expect(["archive", "create", "--format", "native", "-p", "--passphrase-file", W / "pw.txt", "-o", W / "x.native", src], 2, "passphrase", "native archive rejects passphrase")
        expect(["archive", "create", "--format", "native", "-r", xw_rec, "--profile", "legacy-decrypt-only", "-o", W / "x.native", src], 4, None,
               "native archive refused under legacy-decrypt-only")
        expect(["archive", "create", "--profile", "legacy-decrypt-only", "-r", rec, "-o", W / "x.age", src], 4, None, "age archive refused under legacy-decrypt-only")

        # ---- malicious archives ------------------------------------------------
        bad_plain = W / "bad_plain"
        bad_ct = W / "bad.age"

        def make_bad(name, plain):
            bad_plain.write_bytes(plain)
            r = run(["encrypt", "-r", rec, bad_plain])
            if r.returncode != 0:
                raise AssertionError(f"encrypting crafted archive {name} failed: {r.stderr[:300]}")
            bad_ct.write_bytes(r.stdout)

        def check_rejected(name, plain, list_ok=False):
            make_bad(name, plain)
            d = W / ("bad_out_" + "".join(c if c.isalnum() else "_" for c in name)[:40])
            d.mkdir()
            rl = run(["archive", "list", "-i", W / "id.txt", "--json", bad_ct], ok=False)
            if list_ok:
                # Manifest and plaintext layout are valid here; only content hashes are wrong,
                # which list does not check (extract and full-entry range do).
                if rl.returncode != 0 or json.loads(rl.stdout)["whole_file_verified"] is not True:
                    raise AssertionError(f"malicious archive {name}: list rc={rl.returncode} stderr={rl.stderr.decode(errors='replace')[:200]}")
            elif rl.returncode != 3 or rl.stdout:
                raise AssertionError(f"malicious archive {name}: list rc={rl.returncode} stdout={len(rl.stdout)} stderr={rl.stderr.decode(errors='replace')[:200]}")
            re_ = run(["archive", "extract", "-i", W / "id.txt", "-o", d, bad_ct], ok=False)
            if re_.returncode != 3 or re_.stdout:
                raise AssertionError(f"malicious archive {name}: extract rc={re_.returncode} stdout={len(re_.stdout)} stderr={re_.stderr.decode(errors='replace')[:200]}")
            leftovers = list(d.iterdir())
            if leftovers:
                raise AssertionError(f"malicious archive {name}: extraction left {leftovers}")
            global count
            count += 1
            print("PASS malicious archive rejected with exit 3 and no published files:", name)

        Z = b"\x00"
        z3 = b"\x00\x00\x00"
        # Path traversal / unsafe paths (each in an otherwise valid archive).
        for label, badpath in [
            ("dotdot", b"../evil.txt"), ("nested_dotdot", b"sub/../../evil.txt"), ("absolute", b"/tmp/evil.txt"),
            ("backslash", b"sub\\evil.txt"), ("drive_letter", b"C:/evil.txt"), ("drive_relative", b"C:evil.txt"),
            ("colon_ads", b"a.txt:stream"), ("nul_char", b"a\x00b.txt"), ("newline", b"a\nb.txt"), ("tab", b"a\tb.txt"),
            ("del_char", b"a\x7fb.txt"), ("c1_control", b"a\xc2\x85b.txt"), ("invalid_utf8", b"a\xffb.txt"),
            ("overlong_utf8", b"a\xc0\xafb.txt"), ("surrogate_utf8", b"a\xed\xa0\x80b.txt"), ("trailing_dot", b"evil."),
            ("trailing_space", b"evil "), ("component_dot", b"a/./b"), ("empty_component", b"a//b"), ("trailing_slash", b"a/"),
            ("reserved_con", b"CON"), ("reserved_con_ext", b"sub/con.txt"), ("reserved_nul", b"nul"), ("reserved_com1", b"COM1.log"),
            ("reserved_lpt9", b"a/LPT9"), ("reserved_conin", b"CONIN$"), ("component_trailing_dot", b"a/b./c"),
            ("empty_path", b""),
        ]:
            check_rejected(label, plain_archive([fe(badpath, z3)]))
        # Duplicates, ordering, case collisions, conflicts.
        check_rejected("duplicate_path", plain_archive([fe(b"a.txt", z3), fe(b"a.txt", z3)]))
        check_rejected("unsorted_paths", plain_archive([fe(b"b.txt", z3), fe(b"a.txt", z3)]))
        check_rejected("case_collision", plain_archive([fe(b"A.txt", z3), fe(b"a.txt", z3)]))
        check_rejected("file_as_directory", plain_archive([fe(b"a", z3), fe(b"a/b", z3)]))
        # Entry structural violations.
        check_rejected("unknown_type", plain_archive([(3, 0o644, 0, ZERO32, b"a")]))
        check_rejected("type_zero", plain_archive([(0, 0o644, 0, ZERO32, b"a")]))
        check_rejected("dir_nonzero_size", plain_archive([(2, 0o755, 3, ZERO32, b"d")], data_override=z3))
        check_rejected("dir_nonzero_hash", plain_archive([(2, 0o755, 0, b"\x01" + b"\x00" * 31, b"d")]))
        check_rejected("mode_setuid", plain_archive([(1, 0o4644, 3, sha(z3), b"a")]))
        check_rejected("mode_sticky", plain_archive([(1, 0o1644, 3, sha(z3), b"a")]))
        check_rejected("mode_high_bits", plain_archive([(1, 0o100644, 3, sha(z3), b"a")]))
        # Header violations.
        check_rejected("bad_magic", plain_archive([fe(b"a", z3)], header_magic=b"bloom-seal-archive/v2\n"))
        check_rejected("flags_nonzero", plain_archive([fe(b"a", z3)], flags=1))
        check_rejected("huge_manifest_len", plain_archive([fe(b"a", z3)], manifest_len_override=0xFFFFFFFF))
        check_rejected("manifest_len_too_small", plain_archive([fe(b"a", z3)], manifest_len_override=5))
        check_rejected("truncated_manifest", plain_archive([fe(b"a", z3)], manifest_len_override=0x7FFFFFFF))
        check_rejected("trailing_manifest_byte", plain_archive([fe(b"a", z3)], manifest_override=manifest_bytes([fe(b"a", z3)]) + b"\x00", manifest_len_override=len(manifest_bytes([fe(b"a", z3)])) + 1))
        check_rejected("trailing_plaintext", plain_archive([fe(b"a", z3)], trailing=b"x"))
        check_rejected("truncated_entry_data", plain_archive([fe(b"a", z3)], data_override=b"\x00"))
        check_rejected("empty_plaintext", b"")
        check_rejected("short_header", AMAGIC + b"\x00\x00")
        # Resource-limit / zip-bomb-style manifests (no data; must fail before allocation).
        check_rejected("huge_entry_count", AMAGIC + u32(4) + u32(0) + u32(0x7FFFFFFF))
        check_rejected("entry_count_exceeds_manifest", plain_archive([], manifest_override=u32(100) + b"\x00" * 10))
        big_claim = plain_archive([(1, 0o644, 1 << 62, sha(b""), b"huge.bin")], fill_data=False)
        check_rejected("huge_entry_size_claim", big_claim)
        many_huge = [(1, 0o644, 1 << 36, sha(b""), f"f{i}".encode()) for i in range(5)]
        check_rejected("total_size_claim_over_cap", plain_archive(many_huge, fill_data=False))
        overflow_claim = [(1, 0o644, (1 << 64) - 20, sha(b""), b"f1"), (1, 0o644, 100, sha(b""), b"f2")]
        check_rejected("size_sum_overflow", plain_archive(overflow_claim, fill_data=False))
        check_rejected("path_too_long", plain_archive([fe(b"a" * 5000, z3)]))
        check_rejected("path_too_deep", plain_archive([fe(b"/".join([b"d"] * 65), z3)]))
        check_rejected("component_too_long", plain_archive([fe(b"a" * 256, z3)]))
        check_rejected("huge_path_len_field", plain_archive([(1, 0o644, 0, sha(b""), b"\x00")], manifest_override=u32(1) + bytes([1]) + u16(0o644) + u64(0) + sha(b"") + u32(0xFFFFFFF0)))
        # Valid manifest, but data does not match the manifest hash.
        good3 = b"abc"
        bad_hash = (1, 0o644, 3, sha(b"xyz"), b"a.txt")
        check_rejected("entry_hash_mismatch", plain_archive([bad_hash], data_by_index={0: good3}), list_ok=True)
        # A valid entry followed by a hash-mismatching entry: still nothing published.
        check_rejected("hash_mismatch_after_valid",
                       plain_archive([fe(b"a.txt", z3), (1, 0o644, 3, sha(b"xxx"), b"z.txt")], data_by_index={0: z3, 1: z3}), list_ok=True)
        # Range with the full entry also detects the mismatching content hash (exit 3, no output).
        make_bad("range_hash_mismatch", plain_archive([(1, 0o644, 3, sha(b"xyz"), b"a.txt")], data_by_index={0: good3}))
        r = run(["archive", "range", "-i", W / "id.txt", "--entry", "a.txt", "--json", bad_ct], ok=False)
        if r.returncode != 3 or r.stdout:
            raise AssertionError(f"range hash mismatch: rc={r.returncode} stdout={len(r.stdout)}")
        check(True, "archive range full-entry read detects content hash mismatch (exit 3, no output)")
        # Claimed size larger than available plaintext (plaintext size != manifest total).
        check_rejected("missing_entry_data", plain_archive([fe(b"a.txt", z3)], data_override=b""))
        # Sanity: the same builder with correct data is accepted (the harness can produce valid archives).
        make_bad("sanity", plain_archive([fe(b"a.txt", b"hello"), de(b"d")], data_by_index={0: b"hello"}))
        sanity_out = W / "sanity_out"
        sanity_out.mkdir()
        must("archive", "extract", "-i", W / "id.txt", "-o", sanity_out, bad_ct)
        check((sanity_out / "a.txt").read_bytes() == b"hello" and (sanity_out / "d").is_dir(), "crafted valid archive from the independent Python builder extracts")
        # Crafted archive with a nested directory + big data + unicode verifies via range.
        r = must("archive", "range", "-i", W / "id.txt", "--entry", "a.txt", bad_ct)
        check(r.stdout == b"hello", "crafted valid archive random-access read")

        # ---- case/normalization folding collisions (P9-03) ------------------------
        probe = W / "fold_probe"
        (probe / "ProbeDir").mkdir(parents=True)
        case_insensitive = (probe / "probedir").exists()
        (probe / "probe_\u00e9").write_bytes(b"x")
        norm_insensitive = (probe / "probe_e\u0301").exists()
        fold_label = "case-insensitive" if case_insensitive else "case-sensitive"
        # Implicit parent directories that collide only under case folding ("Ä/x" and "ä/y").
        fold_plain = plain_archive([fe("\u00c4/x", b"1"), fe("\u00e4/y", b"2")], data_by_index={0: b"1", 1: b"2"})
        (W / "fold.plain").write_bytes(fold_plain)
        (W / "fold.age").write_bytes(must("encrypt", "-r", rec, W / "fold.plain").stdout)
        rl = must("archive", "list", "-i", W / "id.txt", "--json", W / "fold.age")
        check(json.loads(rl.stdout)["entry_count"] == 2, "ASCII-only manifest validation accepts non-ASCII case variants (documented)")
        fold_dest = W / "fold_dest"
        fold_dest.mkdir()
        rf = run(["archive", "extract", "-i", W / "id.txt", "-o", fold_dest, W / "fold.age"], ok=False)
        if case_insensitive:
            check(rf.returncode == 3 and b"case/normalization collision" in rf.stderr and list(fold_dest.iterdir()) == [],
                  f"implicit dirs colliding under case folding are rejected with nothing published ({fold_label})")
        else:
            check(rf.returncode == 0 and (fold_dest / "\u00c4" / "x").read_bytes() == b"1" and (fold_dest / "\u00e4" / "y").read_bytes() == b"2",
                  f"implicit dirs with distinct non-ASCII names extract separately ({fold_label})")
        # Explicit directories colliding only under Unicode normalization (NFC "é" vs NFD "e\u0301").
        norm_entries = [de("e\u0301"), fe("e\u0301/y", b"2"), de("\u00e9"), fe("\u00e9/x", b"1")]
        (W / "norm.plain").write_bytes(plain_archive(norm_entries, data_by_index={1: b"2", 3: b"1"}))
        (W / "norm.age").write_bytes(must("encrypt", "-r", rec, W / "norm.plain").stdout)
        rn = must("archive", "list", "-i", W / "id.txt", "--json", W / "norm.age")
        check(json.loads(rn.stdout)["entry_count"] == 4, "manifest validation accepts NFC/NFD directory entries (ASCII folding only)")
        norm_dest = W / "norm_dest"
        norm_dest.mkdir()
        rnorm = run(["archive", "extract", "-i", W / "id.txt", "-o", norm_dest, W / "norm.age"], ok=False)
        if norm_insensitive or case_insensitive:
            check(rnorm.returncode == 3 and b"case/normalization collision" in rnorm.stderr and list(norm_dest.iterdir()) == [],
                  f"explicit dirs colliding under normalization folding are rejected with rollback ({'normalization-insensitive' if norm_insensitive else fold_label})")
        else:
            check(rnorm.returncode == 0 and (norm_dest / "e\u0301" / "y").read_bytes() == b"2" and (norm_dest / "\u00e9" / "x").read_bytes() == b"1",
                  f"explicit NFC/NFD dirs extract separately ({fold_label})")

        # ---- help/completions and option gating ---------------------------------
        for args in (["help", "archive"], ["archive", "--help"], ["archive", "create", "--help"], ["archive", "list", "--help"]):
            r = must(*args)
            check(b"Usage:" in r.stdout and b"bloom-seal/archive/v1" in r.stdout, f"{' '.join(args)} shows archive help")
        for shell in ("bash", "zsh", "fish"):
            r = must("completions", shell)
            check("archive" in r.stdout.decode() and "--entry" in r.stdout.decode() or "-l entry" in r.stdout.decode() or "l entry" in r.stdout.decode(),
                  f"{shell} completion includes archive commands")
        expect(["decrypt", "-i", W / "id.txt", "--entry", "a.txt", W / "arc.age"], 2, None, "existing decrypt rejects --entry")
        expect(["encrypt", "-r", rec, "--verify-all", W / "id.txt"], 2, None, "existing encrypt rejects --verify-all")
        expect(["archive", "bogus"], 2, "unknown archive subcommand", "unknown archive subcommand rejected")
        expect(["archive"], 2, "requires a subcommand", "archive without subcommand rejected")
        r = must("--help")
        check(b"archive" in r.stdout and b"sign-keygen" in r.stdout, "main help lists archive and signature commands")

        print(f"{count} archive CLI checks passed, {skipped} skipped")


if __name__ == "__main__":
    main()
