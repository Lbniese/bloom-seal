#!/usr/bin/env bash
# Local CI for bloom-seal — no hosted CI is configured (the owner has no
# GitHub Actions credits; there is deliberately no .github/ directory).
#
#   scripts/ci_local.sh [--macos]    native macOS gate (default)
#   scripts/ci_local.sh --linux      Ubuntu 24.04 Docker container gate
#   scripts/ci_local.sh --windows    MinGW-w64 cross-compile checks (not run)
#   scripts/ci_local.sh --all        all three sequentially
#
# macOS mode runs, in order:
#   pins/version recording -> Python/shell lint -> SBOM validation ->
#   reproducible archive self-check -> clang static analyzer ->
#   `make test` (includes fuzz-corpus replay and the adversarial suite) ->
#   CMake release preset + full CTest -> sanitizer preset + full CTest ->
#   `make fuzz-standalone` (ASan/UBSan corpus regression) -> libFuzzer target
#   compile check (`-fsanitize=fuzzer-no-link`).
# Linux mode runs the equivalent inside the pinned local Docker image
# (bloom-seal-linux:24.04, GCC 13.3, CMake 3.28, OpenSSL 4.1.1 at /opt/openssl),
# including full CTest and the ASan/UBSan fuzz corpus.
# Windows mode only cross-compiles (CLI, signature/archive test, all fuzz target
# translation units); nothing is executed on Windows.
#
# Logs and artifacts go to out/ci-logs/<mode>/ and out/ci-artifacts/ (both
# git-ignored). The script downloads nothing and does not install software.
# Optional environment:
#   BLOOM_SEAL_CI_EXTRA_PATH  colon-separated PATH prefix (Go age, batchpass)
#   OPENSSL_PREFIX            OpenSSL prefix on macOS (default /opt/homebrew/opt/openssl@4)
#   BLOOM_SEAL_LINUX_IMAGE    Docker image (default bloom-seal-linux:24.04)
#   MINGW_OPENSSL_DIR         static OpenSSL for MinGW (default /tmp/openssl-mingw)
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo_root"
# shellcheck source=ci/pins.env
. "$repo_root/scripts/ci/pins.env"

mode="macos"
linux_image="${BLOOM_SEAL_LINUX_IMAGE:-$LINUX_IMAGE}"
mingw_openssl="${MINGW_OPENSSL_DIR:-/tmp/openssl-mingw}"

while [ $# -gt 0 ]; do
    case "$1" in
        --macos) mode="macos"; shift ;;
        --linux) mode="linux"; shift ;;
        --windows) mode="windows"; shift ;;
        --all) mode="all"; shift ;;
        -h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "ci_local.sh: unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [ ! -f "$repo_root/CMakeLists.txt" ]; then
    echo "ci_local.sh: run from a bloom-seal checkout" >&2
    exit 1
fi

# ---- pinned project identity ------------------------------------------------
project_version=$(sed -n 's/^project(bloom-seal VERSION \([0-9][0-9.]*\) LANGUAGES.*/\1/p' CMakeLists.txt)
if [ "$project_version" != "$BLOOM_SEAL_VERSION" ]; then
    echo "ci_local.sh: project version '$project_version' != pinned '$BLOOM_SEAL_VERSION'" >&2
    exit 1
fi
abi_major=$(sed -n 's/^#define BLOOM_SEAL_ABI_VERSION_MAJOR \([0-9]*\)u.*/\1/p' include/bloom/seal/bloom_seal.h)
abi_minor=$(sed -n 's/^#define BLOOM_SEAL_ABI_VERSION_MINOR \([0-9]*\)u.*/\1/p' include/bloom/seal/bloom_seal.h)
if [ "${abi_major}.${abi_minor}" != "$BLOOM_SEAL_ABI_VERSION" ]; then
    echo "ci_local.sh: C ABI version '${abi_major}.${abi_minor}' != pinned '$BLOOM_SEAL_ABI_VERSION'" >&2
    exit 1
fi
if [ -d .github ]; then
    echo "ci_local.sh: .github/ must not exist (no hosted CI workflows by owner decision)" >&2
    exit 1
fi
md_count=$(git ls-files '*.md' '*.markdown' | wc -l | tr -d ' ')
md_only_readme=$(git ls-files '*.md' '*.markdown' | tr '\n' ' ')
if [ "$md_count" != "1" ] || [ "$md_only_readme" != "README.md " ]; then
    echo "ci_local.sh: only README.md may be Markdown in the repository (found: $md_only_readme)" >&2
    exit 1
fi

ver_cmp_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]; }
first_version() { "$@" 2>&1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n1 || true; }

logdir="$repo_root/out/ci-logs/$mode"
mkdir -p "$logdir"
versions_file="$logdir/versions.txt"
: > "$versions_file"

run_step() {
    local name="$1"; shift
    local safe log start rc
    safe=$(printf '%s' "$name" | tr -c 'A-Za-z0-9_.-' '_')
    log="$logdir/$safe.log"
    start=$SECONDS
    printf '==> %-46s ' "$name"
    if "$@" >"$log" 2>&1; then
        printf 'PASS (%ss)\n' "$((SECONDS - start))"
    else
        rc=$?
        printf 'FAIL rc=%s (%ss)\n' "$rc" "$((SECONDS - start))" >&2
        echo "---- tail of $log ----" >&2
        tail -n 40 "$log" >&2 || true
        exit "$rc"
    fi
}

# =============================================================================
# macOS native gate
# =============================================================================
ci_macos() {
    local openssl_prefix="${OPENSSL_PREFIX:-/opt/homebrew/opt/openssl@4}"
    export OPENSSL_ROOT_DIR="${OPENSSL_ROOT_DIR:-$openssl_prefix}"
    export BLOOM_SEAL_OPENSSL_BIN="${BLOOM_SEAL_OPENSSL_BIN:-$openssl_prefix/bin/openssl}"
    if [ -n "${BLOOM_SEAL_CI_EXTRA_PATH:-}" ]; then
        export PATH="$BLOOM_SEAL_CI_EXTRA_PATH:$PATH"
    fi
    local openssl_ver cmake_ver py_ver clang_ver go_ver age_ver
    openssl_ver=$("$BLOOM_SEAL_OPENSSL_BIN" version 2>/dev/null | awk '{print $2}' || true)
    cmake_ver=$(cmake --version 2>/dev/null | head -n1 | awk '{print $3}' || true)
    py_ver=$(python3 --version 2>&1 | awk '{print $2}' || true)
    clang_ver=$(clang++ --version 2>/dev/null | sed -n 's/.*clang version \([0-9][0-9.]*\).*/\1/p' | head -n1 || true)
    go_ver=$(go version 2>/dev/null | awk '{print $3}' | sed 's/^go//' || true)
    age_ver=$(age --version 2>/dev/null | head -n1 || echo "absent")
    {
        echo "mode=macos"
        echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "commit=$(git rev-parse HEAD)"
        echo "dirty=$(git status --porcelain | wc -l | tr -d ' ')"
        echo "uname=$(uname -srm)"
        echo "product_version=$project_version abi_version=${abi_major}.${abi_minor}"
        echo "openssl_bin=$BLOOM_SEAL_OPENSSL_BIN openssl_version=$openssl_ver (pinned $OPENSSL_PINNED, min $OPENSSL_MIN)"
        echo "cmake_version=$cmake_ver (pinned $CMAKE_PINNED, min $CMAKE_MIN)"
        echo "clang=$(clang++ --version 2>/dev/null | head -n1) (pinned AppleClang $APPLE_CLANG_PINNED)"
        echo "python_version=$py_ver (pinned $PYTHON_PINNED, min $PYTHON_MIN)"
        echo "go_version=$go_ver (pinned $GO_PINNED); age=$age_ver (pinned $GO_AGE_PINNED)"
        echo "age_plugin_batchpass=$(command -v age-plugin-batchpass || echo absent)"
        echo "gpg=$(command -v gpg || echo absent); minisign=$(command -v minisign || echo absent); cosign=$(command -v cosign || echo absent)"
        echo "syft=$(command -v syft || echo absent); cyclonedx-cli=$(command -v cyclonedx-cli || echo absent); clang-tidy=$(command -v clang-tidy || echo absent); cppcheck=$(command -v cppcheck || echo absent); llvm-cov=$(command -v llvm-cov || echo absent); scan-build=$(command -v scan-build || echo absent)"
    } >> "$versions_file"
    echo "macOS CI: commit=$(git rev-parse HEAD) openssl=$openssl_ver cmake=$cmake_ver python=$py_ver clang=$clang_ver age=$age_ver"
    if [ -z "$openssl_ver" ] || ! ver_cmp_ge "$openssl_ver" "$OPENSSL_MIN"; then
        echo "ci_local.sh: OpenSSL >= $OPENSSL_MIN required (found '$openssl_ver')" >&2; return 1
    fi
    if [ "$openssl_ver" != "$OPENSSL_PINNED" ]; then echo "WARN: OpenSSL $openssl_ver differs from pinned $OPENSSL_PINNED"; fi
    if [ -z "$cmake_ver" ] || ! ver_cmp_ge "$cmake_ver" "$CMAKE_MIN"; then
        echo "ci_local.sh: CMake >= $CMAKE_MIN required (found '$cmake_ver')" >&2; return 1
    fi
    if [ "$cmake_ver" != "$CMAKE_PINNED" ]; then echo "WARN: CMake $cmake_ver differs from pinned $CMAKE_PINNED"; fi
    if [ -z "$py_ver" ] || ! ver_cmp_ge "$py_ver" "$PYTHON_MIN"; then
        echo "ci_local.sh: Python >= $PYTHON_MIN required (found '$py_ver')" >&2; return 1
    fi
    if [ -n "$clang_ver" ] && [ "$clang_ver" != "$APPLE_CLANG_PINNED" ]; then echo "WARN: AppleClang $clang_ver differs from pinned $APPLE_CLANG_PINNED"; fi
    if [ "$age_ver" = "absent" ]; then echo "NOTE: age not on PATH; interop suite will report SKIP (not a pass)"; fi
    if ! clang++ -fsanitize=fuzzer,address,undefined -x c++ - -o /dev/null <<<'extern "C" int LLVMFuzzerTestOneInput(const unsigned char*, unsigned long){return 0;}' >/dev/null 2>&1; then
        echo "NOTE: libFuzzer runtime unavailable on this host; fuzz targets are compile-checked and run via the standalone ASan/UBSan driver"
    fi

    run_step "python syntax (tests, scripts, examples)" python3 -m py_compile \
        tests/test_adversarial.py tests/test_fuzz_corpus.py tests/test_archive_cli.py tests/test_cctv.py \
        tests/test_cli.py tests/test_cli_safety.py tests/test_hardening.py tests/test_interop.py \
        tests/test_keyring.py tests/test_migration.py tests/test_native_cli.py tests/test_parallel_cli.py \
        tests/test_plugin_protocol_fuzz.py tests/test_random_access.py tests/test_rebrand.py tests/test_sign_cli.py \
        scripts/sbom.py scripts/fuzz_campaign.py examples/python/bloom_seal.py examples/python/test_bloom_seal.py
    if command -v shellcheck >/dev/null 2>&1; then
        run_step "shellcheck (scripts)" shellcheck -S warning scripts/ci_local.sh scripts/release_archive.sh
    else
        echo "NOTE: shellcheck not installed; skipping shell lint"
    fi
    run_step "SBOM validation (scripts/sbom.py --check)" python3 scripts/sbom.py --check
    run_step "reproducible archive self-check (two builds)" ci_repro_archive
    if command -v clang++ >/dev/null 2>&1; then
        run_step "clang static analyzer (--analyze, all C++ sources)" ci_clang_analyze
    else
        echo "NOTE: clang++ not installed; static analyzer step skipped"
    fi
    run_step "make test (full gate + fuzz corpus + adversarial)" env \
        PATH="$PATH" BLOOM_SEAL_OPENSSL_BIN="$BLOOM_SEAL_OPENSSL_BIN" make -j8 test
    run_step "CMake release configure+build" bash -c 'cmake --preset release && cmake --build --preset release -j8'
    run_step "CTest release (all suites, full)" env ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
        ctest --preset release --output-on-failure -j4
    run_step "CMake sanitizers configure+build" bash -c 'cmake --preset sanitizers && cmake --build --preset sanitizers -j8'
    run_step "CTest sanitizers (ASan+UBSan, full)" bash -c \
        'cd out/sanitizers && ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ctest --output-on-failure -j4'
    run_step "fuzz standalone build + corpus regression" make -j8 fuzz-standalone
    run_step "libFuzzer targets compile check (fuzzer-no-link)" make -j8 fuzz-compile-check
    echo "macOS CI passed; logs in $logdir"
}

ci_clang_analyze() {
    local out="$repo_root/out/ci-logs/macos/clang-analyze"
    mkdir -p "$out"
    local warnings=0
    for f in $(git ls-files 'src/*.cpp' 'src/**/*.cpp' cli/main.cpp); do
        clang++ --analyze -std=c++23 -Iinclude -Isrc -I"$OPENSSL_ROOT_DIR/include" \
            -DBLOOM_SEAL_BUILDING_LIBRARY -DBLOOM_SEAL_STATIC -Wall -Wextra -Wpedantic \
            "$f" -o "$out/$(printf '%s' "$f" | tr / _).plist" 2>>"$out/analyzer.log" || return 1
    done
    warnings=$(grep -c 'warning:' "$out/analyzer.log" || true)
    echo "clang static analyzer: $warnings warning(s) (see $out/analyzer.log)"
    grep 'warning:' "$out/analyzer.log" || true
    return 0
}

ci_repro_archive() {
    local a="$repo_root/out/ci-artifacts/archive-run1" b="$repo_root/out/ci-artifacts/archive-run2"
    local c="$repo_root/out/ci-artifacts/archive-clone"
    rm -rf "$a" "$b" "$c"
    mkdir -p "$a" "$b"
    scripts/release_archive.sh --out "$a" >/dev/null
    scripts/release_archive.sh --out "$b" >/dev/null
    local sa sb
    sa=$(awk '{print $1}' "$a/bloom-seal-0.1.tar.gz.sha256")
    sb=$(awk '{print $1}' "$b/bloom-seal-0.1.tar.gz.sha256")
    if [ "$sa" != "$sb" ]; then echo "archive self-check: two builds differ ($sa vs $sb)" >&2; return 1; fi
    # Also build from an independent clean clone at the same commit.
    git clone --quiet --no-local "$repo_root" "$c"
    git -C "$c" checkout --quiet "$(git -C "$repo_root" rev-parse HEAD)"
    (cd "$c" && scripts/release_archive.sh --out "$c/out-artifacts" >/dev/null)
    local sc
    sc=$(awk '{print $1}' "$c/out-artifacts/bloom-seal-0.1.tar.gz.sha256")
    rm -rf "$c"
    if [ "$sa" != "$sc" ]; then echo "archive self-check: clean-clone build differs ($sa vs $sc)" >&2; return 1; fi
    echo "reproducible archive SHA-256: $sa (two builds + clean clone agree)"
}

# =============================================================================
# Linux Docker gate (pinned local image; no network inside the container)
# =============================================================================
ci_linux() {
    if ! command -v docker >/dev/null 2>&1; then echo "ci_local.sh: docker not found" >&2; return 1; fi
    if ! docker image inspect "$linux_image" >/dev/null 2>&1; then
        echo "ci_local.sh: Docker image '$linux_image' not found locally (not pulling; no downloads)" >&2
        return 1
    fi
    local ldir="$logdir/linux"
    mkdir -p "$ldir"
    echo "Linux CI: image=$linux_image commit=$(git rev-parse HEAD)"
    # Stage a build-context copy of the checkout without build/out/.git.
    local stage
    stage=$(mktemp -d "${TMPDIR:-/tmp}/bloom-seal-ci-linux.XXXXXX")
    trap 'rm -rf "$stage"' RETURN
    (cd "$repo_root" && tar --exclude=./build --exclude=./out --exclude=./.git --exclude=./__pycache__ -cf - .) | tar -C "$stage" -xf -
    mkdir -p "$stage/out/ci-logs/linux/linux"
    local rc=0
    docker run --rm --network none -v "$stage":/work -w /work "$linux_image" bash -c '
set -euo pipefail
logdir=/work/out/ci-logs/linux/linux
exec > >(tee "$logdir/ci-linux.log") 2>&1
echo "mode=linux image inside container: $(. /etc/os-release; echo "$PRETTY_NAME") kernel=$(uname -r)"
echo "commit=$(cat /work/.ci-commit 2>/dev/null || echo n/a)"
echo "gcc=$(gcc --version | head -n1) cmake=$(cmake --version | head -n1) openssl=$(/opt/openssl/bin/openssl version 2>/dev/null || echo absent) python=$(python3 --version)"
for t in clang clang++ clang-tidy scan-build llvm-cov llvm-profdata gcov cppcheck valgrind gpg minisign cosign syft age go rustc dotnet shellcheck; do printf "%s=%s\n" "$t" "$(command -v "$t" || echo absent)"; done
echo "### make test (OpenSSL 4.1.1 at /opt/openssl)"
OPENSSL_PREFIX=/opt/openssl make -j8 test
echo "### cmake release + full ctest"
OPENSSL_ROOT_DIR=/opt/openssl cmake -S . -B out/release -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build out/release -j8 >/dev/null
(cd out/release && ctest --output-on-failure -j4)
echo "### fuzz standalone ASan/UBSan corpus regression"
make -j8 fuzz-standalone
echo "### libFuzzer compile check"
make -j8 fuzz-compile-check
echo "### SBOM validation and Python syntax"
python3 scripts/sbom.py --check
python3 -m py_compile tests/test_adversarial.py tests/test_fuzz_corpus.py scripts/sbom.py scripts/fuzz_campaign.py
echo "### LINUX CI COMPLETE"
' || rc=$?
    cp "$stage/out/ci-logs/linux/linux/ci-linux.log" "$ldir/ci-linux.log" 2>/dev/null || true
    rm -rf "$stage"
    trap - RETURN
    if [ "$rc" -ne 0 ]; then
        echo "Linux CI FAILED rc=$rc; log: $ldir/ci-linux.log" >&2
        tail -n 40 "$ldir/ci-linux.log" >&2 2>/dev/null || true
        return "$rc"
    fi
    echo "Linux CI passed; log: $ldir/ci-linux.log"
}

# =============================================================================
# Windows MinGW-w64 cross-compile check (compile only, never executed)
# =============================================================================
ci_windows() {
    local cxx="${MINGW_CXX:-x86_64-w64-mingw32-g++}"
    local wdir="$logdir/windows"
    mkdir -p "$wdir"
    if ! command -v "$cxx" >/dev/null 2>&1; then echo "ci_local.sh: $cxx not found" >&2; return 1; fi
    if [ ! -f "$mingw_openssl/lib64/libcrypto.a" ]; then
        echo "ci_local.sh: static MinGW OpenSSL not found at $mingw_openssl/lib64/libcrypto.a" >&2
        return 1
    fi
    local gxx_ver openssl_hdr
    gxx_ver=$("$cxx" --version | head -n1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n1 || true)
    openssl_hdr=$(sed -n 's/^# *define OPENSSL_VERSION_STR "\([^"]*\)".*/\1/p' "$mingw_openssl/include/openssl/opensslv.h" 2>/dev/null | head -n1 || true)
    {
        echo "mode=windows (MinGW cross-compile only; nothing executed on Windows)"
        echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) commit=$(git rev-parse HEAD)"
        echo "compiler=$("$cxx" --version | head -n1) (pinned GCC $MINGW_GXX_PINNED)"
        echo "openssl_static=$mingw_openssl (header version $openssl_hdr, pinned $MINGW_OPENSSL_PINNED)"
    } >> "$versions_file"
    echo "Windows cross-compile: $("$cxx" --version | head -n1) openssl=$openssl_hdr dir=$mingw_openssl"
    if [ -n "$gxx_ver" ] && [ "$gxx_ver" != "$MINGW_GXX_PINNED" ]; then echo "WARN: MinGW GCC $gxx_ver differs from pinned $MINGW_GXX_PINNED"; fi
    if [ -n "$openssl_hdr" ] && [ "$openssl_hdr" != "$MINGW_OPENSSL_PINNED" ]; then echo "WARN: MinGW OpenSSL $openssl_hdr differs from pinned $MINGW_OPENSSL_PINNED"; fi

    local common=(-std=c++23 -O2 -Wall -Wextra -Wpedantic -Iinclude -Isrc -I"$mingw_openssl/include")
    local libs=(-L"$mingw_openssl/lib64" -lcrypto -ladvapi32 -lws2_32 -lcrypt32 -lbcrypt -luserenv)
    # shellcheck disable=SC2206
    local sources=(src/crypto/provider.cpp src/encoding.cpp src/recipient.cpp src/ssh.cpp src/tag.cpp src/plugin.cpp
        src/secure_input.cpp src/policy.cpp src/keyring.cpp src/keychain.cpp src/age.cpp src/secure_memory.cpp
        src/native/policy.cpp src/native/format.cpp src/native/recipient.cpp src/native/payload.cpp
        src/native/encoding.cpp src/native/api.cpp src/sig/encoding.cpp src/sig/sign.cpp
        src/archive/manifest.cpp src/archive/archive.cpp src/capi/common.cpp src/capi/age.cpp src/capi/native.cpp
        src/capi/reader.cpp src/capi/sign.cpp src/capi/archive.cpp)
    local w="$repo_root/out/ci-windows"
    mkdir -p "$w"
    run_win_step() {
        local name="$1"; shift
        local log="$w/$name.log" start=$SECONDS
        printf '==> %-46s ' "$name"
        if "$@" >"$log" 2>&1; then
            local warns
            warns=$(grep -c 'warning:' "$log" || true)
            printf 'PASS (%ss, %s warnings)\n' "$((SECONDS - start))" "$warns"
        else
            local rc=$?
            printf 'FAIL rc=%s\n' "$rc" >&2
            tail -n 30 "$log" >&2 || true
            return "$rc"
        fi
    }
    run_win_step "mingw CLI link (bloom-seal.exe)" \
        "$cxx" "${common[@]}" -DBLOOM_SEAL_STATIC -DBLOOM_SEAL_BUILDING_LIBRARY "${sources[@]}" cli/main.cpp "${libs[@]}" -o "$w/bloom-seal.exe"
    run_win_step "mingw sig_archive_test link" \
        "$cxx" "${common[@]}" -DBLOOM_SEAL_STATIC -DBLOOM_SEAL_BUILDING_LIBRARY -DSIG_FIXTURE_DIR='"tests/fixtures/sig"' \
        "${sources[@]}" tests/sig_archive_test.cpp "${libs[@]}" -o "$w/bloom-seal-sig-archive-test.exe"
    # Compile every fuzz target translation unit (and the standalone driver) for
    # Windows with the test-only RNG seam; linking requires ASan runtime support
    # that the MinGW cross toolchain does not provide, so this is compile-only.
    local ft
    for ft in header armor recipient encoding stream native_header native_unwrap native_stream sig archive archive_fs; do
        run_win_step "mingw fuzz_${ft}.cpp compile" \
            "$cxx" "${common[@]}" -DBLOOM_SEAL_TESTING -DBLOOM_SEAL_TEST_LIBRARY -c "tests/fuzz_${ft}.cpp" -o "$w/fuzz_${ft}.o"
    done
    run_win_step "mingw fuzz_standalone.cpp compile" \
        "$cxx" "${common[@]}" -c tests/fuzz_standalone.cpp -o "$w/fuzz_standalone.o"
    echo "Windows cross-compile passed (not executed on Windows); artifacts in $w"
}

case "$mode" in
    macos) ci_macos ;;
    linux) ci_linux ;;
    windows) ci_windows ;;
    all) ci_macos; ci_linux; ci_windows ;;
esac
