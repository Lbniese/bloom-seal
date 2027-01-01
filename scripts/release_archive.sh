#!/usr/bin/env bash
# Deterministic source archive for bloom-seal, with tree/integrity checks and
# optional owner-provided detached signatures.
#
#   scripts/release_archive.sh [--out DIR] [--commit REV]
#   scripts/release_archive.sh --sign gpg      --gpg-key KEYID [--out DIR]
#   scripts/release_archive.sh --sign minisign --minisign-seckey FILE
#   scripts/release_archive.sh --verify gpg      [--pubkey FILE]
#   scripts/release_archive.sh --verify minisign --pubkey FILE
#
# The archive is built from `git archive` of the committed tree (fixed member
# order, ownership, modes and mtime = commit time) and compressed with `gzip -n`
# (no name/timestamp in the gzip header), so the same commit always produces a
# byte-identical archive. It is written to out/release-artifacts/ by default
# (git-ignored) and never touches tags, releases, the Homebrew tap, or any
# previously published artifact.
#
# Signing is optional and owner-provided: this script never generates, stores
# or commits signing keys. Without a key, the archive and its SHA-256 are
# produced unsigned. `minisign`/`gpg` availability is checked at run time.
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
version="0.1"
out_dir="$repo_root/out/release-artifacts"
commit="HEAD"
mode="build"
sign_tool=""
gpg_key="${BLOOM_SEAL_GPG_KEY:-}"
minisign_seckey="${BLOOM_SEAL_MINISIGN_SECKEY:-}"
pubkey=""

usage() {
    sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --out) out_dir="$2"; shift 2 ;;
        --commit) commit="$2"; shift 2 ;;
        --sign) mode="sign"; sign_tool="$2"; shift 2 ;;
        --verify) mode="verify"; sign_tool="$2"; shift 2 ;;
        --gpg-key) gpg_key="$2"; shift 2 ;;
        --minisign-seckey) minisign_seckey="$2"; shift 2 ;;
        --pubkey) pubkey="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "release_archive.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

# Product version pin: stays 0.1 (independent of the C ABI 1.0).
cmake_version=$(sed -n 's/^project(bloom-seal VERSION \([0-9][0-9.]*\) LANGUAGES.*/\1/p' "$repo_root/CMakeLists.txt")
if [ "$cmake_version" != "$version" ]; then
    echo "release_archive.sh: CMakeLists.txt project version '$cmake_version' != pinned '$version'" >&2
    exit 1
fi

resolved_commit=$(git -C "$repo_root" rev-parse --verify "${commit}^{commit}")
name="bloom-seal-${version}"
archive="$out_dir/${name}.tar.gz"
sha_file="$archive.sha256"
prefix="${name}/"

if [ "$mode" = "build" ] || [ "$mode" = "sign" ]; then
    mkdir -p "$out_dir"
    tmp_archive="$out_dir/.${name}.tar.gz.tmp.$$"
    trap 'rm -f "$tmp_archive"' EXIT
    git -C "$repo_root" archive --format=tar --prefix="$prefix" "$resolved_commit" | gzip -n -9 > "$tmp_archive"
    mv -f "$tmp_archive" "$archive"
    trap - EXIT
    # Verify the archive contents before publishing the checksum.
    python3 - "$archive" "$prefix" "$version" <<'PY'
import gzip, io, re, sys, tarfile
archive, prefix, version = sys.argv[1], sys.argv[2], sys.argv[3]
pem = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{20,}")
forbidden_names = {".git", ".github", "build", "out", "__pycache__", ".DS_Store"}
bad_ext = (".pem", ".p12", ".pfx", ".jks", ".keystore", ".gpg", ".asc", ".sig", ".minisig", ".pyc")
members = 0
total = 0
markdown = []
problems = []
with tarfile.open(archive, "r:gz") as tf:
    for m in tf.getmembers():
        members += 1
        parts = m.name.split("/")
        if m.name not in (prefix, prefix.rstrip("/")) and not m.name.startswith(prefix):
            problems.append(f"member outside prefix: {m.name}")
        rel = "" if m.name in (prefix, prefix.rstrip("/")) else m.name[len(prefix):]
        if not rel:
            if not m.isdir():
                problems.append(f"root member must be a directory: {m.name}")
            continue
        rel_parts = rel.split("/")
        for part in rel_parts:
            if part in forbidden_names:
                problems.append(f"forbidden path component: {m.name}")
        if not m.isfile() and not m.isdir():
            problems.append(f"non-regular member (symlink/device/etc): {m.name}")
        low = rel.lower()
        if low.endswith(".md") or low.endswith(".markdown"):
            markdown.append(rel)
        if low.endswith(bad_ext) or low.startswith(".env"):
            problems.append(f"forbidden file type: {m.name}")
        if m.isfile():
            data = tf.extractfile(m).read()
            total += len(data)
            if len(data) > 8 * 1024 * 1024:
                problems.append(f"unexpectedly large file (>8 MiB): {m.name}")
            if pem.search(data):
                problems.append(f"PEM private-key block content: {m.name}")
if markdown != ["README.md"]:
    problems.append(f"Markdown files must be exactly ['README.md'], found {markdown}")
if problems:
    for p in problems:
        print(f"release_archive.sh: archive check failed: {p}", file=sys.stderr)
    sys.exit(1)
print(f"archive verified: {members} members, {total} file bytes, only README.md as Markdown, no private keys/build outputs")
PY
    if command -v shasum >/dev/null 2>&1; then
        sha=$(shasum -a 256 "$archive" | awk '{print $1}')
    else
        sha=$(sha256sum "$archive" | awk '{print $1}')
    fi
    printf '%s  %s\n' "$sha" "${name}.tar.gz" > "$sha_file"
    echo "commit:  $resolved_commit"
    echo "archive: $archive"
    echo "size:    $(wc -c < "$archive" | tr -d ' ') bytes"
    echo "sha256:  $sha"
    if [ "$mode" = "build" ] && [ -n "$sign_tool" ]; then
        mode="sign"
    fi
fi

if [ "$mode" = "sign" ]; then
    case "$sign_tool" in
        gpg)
            if ! command -v gpg >/dev/null 2>&1; then echo "release_archive.sh: gpg not found" >&2; exit 1; fi
            if [ -z "$gpg_key" ]; then echo "release_archive.sh: --sign gpg needs --gpg-key or BLOOM_SEAL_GPG_KEY" >&2; exit 1; fi
            gpg --batch --yes --armor --detach-sign --local-user "$gpg_key" --output "$archive.asc" "$archive"
            echo "signature (gpg, owner-provided key): $archive.asc"
            ;;
        minisign)
            if ! command -v minisign >/dev/null 2>&1; then echo "release_archive.sh: minisign not found" >&2; exit 1; fi
            if [ -z "$minisign_seckey" ]; then echo "release_archive.sh: --sign minisign needs --minisign-seckey or BLOOM_SEAL_MINISIGN_SECKEY" >&2; exit 1; fi
            minisign -S -s "$minisign_seckey" -m "$archive" -x "$archive.minisig"
            echo "signature (minisign, owner-provided key): $archive.minisig"
            ;;
        cosign)
            if ! command -v cosign >/dev/null 2>&1; then echo "release_archive.sh: cosign not installed; use gpg or minisign (owner-provided key)" >&2; exit 1; fi
            echo "release_archive.sh: cosign mode is not configured; use --sign gpg or --sign minisign" >&2; exit 1
            ;;
        *) echo "release_archive.sh: unknown signing tool '$sign_tool' (gpg|minisign)" >&2; exit 2 ;;
    esac
fi

if [ "$mode" = "verify" ]; then
    # Verify the recorded checksum first, then the detached signature if asked.
    if [ -f "$sha_file" ]; then
        expected=$(awk '{print $1}' "$sha_file")
        if command -v shasum >/dev/null 2>&1; then actual=$(shasum -a 256 "$archive" | awk '{print $1}'); else actual=$(sha256sum "$archive" | awk '{print $1}'); fi
        if [ "$expected" != "$actual" ]; then echo "release_archive.sh: SHA-256 mismatch" >&2; exit 1; fi
        echo "sha256 ok: $actual"
    fi
    case "$sign_tool" in
        gpg)
            [ -f "$archive.asc" ] || { echo "release_archive.sh: missing $archive.asc" >&2; exit 1; }
            if [ -n "$pubkey" ]; then
                home=$(mktemp -d "${TMPDIR:-/tmp}/bloom-seal-gpgv.XXXXXX")
                trap 'rm -rf "$home"' EXIT
                GNUPGHOME="$home" gpg --batch --quiet --import "$pubkey"
                GNUPGHOME="$home" gpg --batch --verify "$archive.asc" "$archive"
            else
                gpg --batch --verify "$archive.asc" "$archive"
            fi
            ;;
        minisign)
            [ -n "$pubkey" ] || { echo "release_archive.sh: --verify minisign needs --pubkey FILE" >&2; exit 1; }
            [ -f "$archive.minisig" ] || { echo "release_archive.sh: missing $archive.minisig" >&2; exit 1; }
            minisign -V -p "$pubkey" -m "$archive" -x "$archive.minisig"
            ;;
        *) echo "release_archive.sh: --verify needs gpg or minisign" >&2; exit 2 ;;
    esac
fi
