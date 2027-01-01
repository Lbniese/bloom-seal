# bloom-seal

**Version 0.1** — a C++23 encryption CLI and library implementing the bloom-seal v1 wire format (hybrid post-quantum recipients by default) and an opt-in native format v1 (`--format native`).

## Install

Requirements: C++23 compiler, OpenSSL **3.5+** headers and `libcrypto`, Python 3 for tests, POSIX for the tested CLI. Builds download nothing.

**Homebrew (macOS/Linux):** the [`Lbniese/homebrew-bloom`](https://github.com/Lbniese/homebrew-bloom) tap builds the pinned v0.1 release, which predates native format, signatures, archives and the C ABI (build from `main` for those). Verified on macOS arm64; Linux Homebrew is untested.

```sh
brew trust lbniese/bloom   # Homebrew 7+ requires trusting third-party taps once
brew install lbniese/bloom/bloom-seal
```

**CMake:** `cmake --preset release && cmake --build --preset release` builds the CLI (`out/release/bloom-seal`), libraries and samples; `ctest --preset release` runs the tests. If OpenSSL is not in a default prefix (Homebrew's `openssl@4` is keg-only), pass `-DOPENSSL_ROOT_DIR="$(brew --prefix openssl@4)"` when configuring.

**Make (Linux/macOS):**

```sh
make                         # builds ./build/bloom-seal
make lib shared              # build/libbloom-seal.a and .dylib/.so
make install PREFIX="$HOME/.local"
```

## Quick start

```sh
B=./build/bloom-seal        # CMake: out/release/bloom-seal; Homebrew: bloom-seal; help: $B help [COMMAND]
$B keygen -o identity.txt                       # hybrid X-Wing identity (mode 0600)
$B recipient -i identity.txt > recipients.txt
$B encrypt -R recipients.txt -o report.bloom report.pdf     # default --format bloom
$B decrypt -i identity.txt -o recovered.pdf report.bloom
$B verify -i identity.txt report.bloom          # authenticates; writes no plaintext
$B inspect report.bloom                         # unverified header metadata
$B range -i identity.txt --verify-all --json report.bloom
```

## Formats and recipients

`--format bloom` (the default, and may be omitted) selects the wire-compatible bloom-seal v1 format; `--format native` selects the opt-in native format. `inspect --json` and `range --json` report `bloom-seal-v1` or `bloom-seal-native-v1`.

| Recipient | Strings | Notes |
| --- | --- | --- |
| Hybrid X-Wing (default) | `bloomseal-pq1...` | ML-KEM-768 + X25519; what `keygen` creates |
| Legacy X25519 | `bloomseal-legacy1...` | `keygen --legacy`; encrypting needs `--allow-legacy` |
| SSH | `ssh-ed25519 ...`, `ssh-rsa ...` | RSA ≥ 2048 bits; unencrypted keys only; encrypt needs `--allow-legacy` |
| Tagged | `bloomseal-tagpq1...` (hybrid), `bloomseal-tag1...` (classic) | encrypts natively; decrypting needs a hardware/plugin identity |
| Plugin | `bloomseal-plugin-<name>1...`, `BLOOMSEAL-PLUGIN-<NAME>-1...` | runs `bloom-seal-plugin-<name>`; needs `--allow-plugins` |
| Passphrase | `-p`, `--passphrase-file F`, `--generate-passphrase` | scrypt; prompts twice when encrypting |

Identities use `BLOOMSEAL-SECRET-KEY-PQ-1...` (hybrid) and `BLOOMSEAL-SECRET-KEY-1...` (X25519). Recipient and identity strings from earlier releases keep working as silent input aliases and are canonicalized to the `bloomseal-*` forms on output.

| Profile | Behavior |
| --- | --- |
| `compatibility` (default) | All supported types; classical and plugin recipients need opt-in flags; passphrases allowed |
| `hybrid-only` | Hybrid PQ recipients only; refuses classical, passphrases, plugins and unknown stanzas |
| `legacy-decrypt-only` | Refuses all encryption; decrypts supported types (classical warns) |

- PQ and classical recipients cannot be mixed; classical is deprecated and warns. Unknown "grease" stanzas are ignored.
- Encrypted SSH keys, ECDSA and FIDO are unsupported. Tagged recipients decrypt only with a hardware/plugin identity (`compatibility` + `--allow-plugins`).
- Profiles only tighten limits. `--require-pq` also requires PQ stanzas on decrypt; `--scrypt-max-log-n` caps scrypt cost (default 18, `hybrid-only` cap 16).

## Keyring

```sh
$B keyring init --keyring team.bloom                                   # prompts twice
$B keyring import --keyring team.bloom --name work identity.txt
$B keyring backup --keyring team.bloom --generate-recovery-code -o backup.bloom  # code shown once, retyped
$B keyring export --keyring team.bloom --format encrypted -o export.bloom        # or plain | recipients
```

- Keyring, backup and export files are standard passphrase-encrypted files. `--provider keychain` needs `--consent-keychain`; also `list`, `export`, `remove`, `restore`, `rotate`, `rekey` (`help keyring`).
- Fingerprints are derived from the canonical recipient string (or canonical plugin identity), so imports of legacy strings share fingerprints with the same keys in canonical form.

## Inspect, verify, range and rekey

| Command | Purpose |
| --- | --- |
| `$B verify -i identity.txt report.bloom` | Fully authenticates; writes no plaintext (`inspect` is syntactic only). |
| `$B range -i identity.txt --offset 65536 --length 1024 report.bloom > slice.bin` | Partial read: verifies only the header, final chunk and touched chunks. |
| `$B range -i identity.txt --verify-all --json report.bloom` | Authenticates every chunk; use for whole-file verification. |
| `$B rekey -i old.txt -R new-recipients.txt -o new.bloom old.bloom` | Fresh keys; source stays untouched and is never revoked (`--dry-run` previews). |

## Native format (experimental)

```sh
$B keygen --format native -o native-id.txt                        # X-Wing suite by default
$B recipient -i native-id.txt > native-recipients.txt
$B encrypt --format native -R native-recipients.txt -o report.seal report.pdf
$B decrypt -i native-id.txt -o recovered.pdf report.seal          # auto-detected, as are verify/inspect/range
```

- Suites: `bloomseal-xw1...` (X-Wing: ML-KEM-768 + X25519, default) and `bloomseal-p2561...` (`--native-suite mlkem768-p256`); identities are `BLOOMSEAL-SK-...`; never interoperates with wire-format strings.
- No ASCII armor, passphrases, plugins, `--allow-legacy`, `--stream` or keyring keys. `--format bloom` on native input is a usage error; decryption is transactional.

## Signatures (experimental)

```sh
$B sign-keygen -o signing.key                 # Ed25519 default; "# public key:" line is the trusted key
$B sign -i signing.key -o report.pdf.bsig report.pdf          # detached sidecar over these bytes
$B verify-signature --signature report.pdf.bsig --trusted-signer signers.txt report.pdf
```

- Ed25519 is always available; ML-DSA-65/87 (`--algorithm ml-dsa-65`, `ml-dsa-87`) need OpenSSL provider support. Explicit trust only: `--trusted-signer` files list one public key per line; no revocation.
- Ciphertext authentication (`decrypt`/`verify`) is **not** sender identity; verifying a signature does not decrypt or validate the payload.

## Encrypted archives (experimental)

```sh
$B archive create -r "$RECIPIENT" -o docs.bloom docs/                 # bloom-seal v1 outer format (default)
$B archive list -i identity.txt docs.bloom
$B archive extract -i identity.txt -o restored --entry readme.txt docs.bloom
$B archive range -i identity.txt --entry readme.txt --offset 0 --length 5 docs.bloom
```

- One bloom-seal v1 file (default, `--format bloom`) or native v1 file (`--format native`, native recipients only, no passphrase or armor); filenames, modes, sizes and hashes are encrypted inside.
- `--entry` paths are relative to the archived directory and select a file or subtree; `extract` needs an existing destination, never overwrites and rolls back on failure.
- No compression or per-entry encryption; paths are validated and sizes bounded (no absolute paths, `..`, symlinks, hard links or devices). `list` does not hash entry contents (`extract` and full-entry `range` do).

## CLI behavior

| Exit | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Runtime or I/O failure (missing file, existing output, disk full, broken pipe, out-of-range `range`, unavailable ML-DSA) |
| 2 | Usage error (bad or conflicting option); nothing is read or written |
| 3 | Authentication or verification failure (wrong key/passphrase, tampering, truncation, bad signature, bad archive) |
| 4 | Policy refusal (classical without `--allow-legacy`, profile or `--require-pq` violation, plugins without `--allow-plugins`, missing keychain consent) |

- **No secrets in argv; help.** Use `-p`, `--passphrase-file` or `--generate-passphrase`; prompts use the terminal, never stdin. `bloom-seal help [COMMAND]` lists flags; `completions bash|zsh|fish` prints scripts.
- **Safe output.** Outputs publish only after success and `-o FILE` never overwrites. Exception: `decrypt --stream` (stdout, bloom format only) emits chunks as they verify; a later failure leaves that prefix (exit 3).
- **Opt-in parallelism.** `--threads N` (1–64) on `encrypt`, `decrypt`, `verify`, `rekey` and `archive create|list|extract` parallelizes 64 KiB chunks; ciphertext is byte-identical to `--threads 1`.

## Library and C ABI

```cpp
#include <bloom/seal/seal.hpp>
#include <sstream>
using namespace bloom::seal;
int main() {
    KeyPair keys = generate_identity();          // hybrid X-Wing identity + recipient
    std::stringstream in("hello"), ct, out;
    std::string r[] = {keys.recipient}, id[] = {keys.identity};
    encrypt(in, ct, r); ct.seekg(0);
    decrypt(ct, out, id);                        // throws on tamper or wrong key
    return out.str() == "hello" ? 0 : 1;
}
```

The C++23 API lives in [`include/bloom/seal/seal.hpp`](include/bloom/seal/seal.hpp) (static library `bloom_seal`; native types and `NativeError` are declared there too). Failures throw; publish plaintext only after `decrypt` returns.

The stable **C ABI 1.0** header, [`include/bloom/seal/bloom_seal.h`](include/bloom/seal/bloom_seal.h), exposes wire-format, native, random access, signatures and archive helpers as buffer-based functions (no streams, keyring or plugin protocol); ABI 1.0 is independent of product version 0.1. CMake exports `find_package(bloom-seal 0.1 CONFIG)` (`bloom_seal::bloom_seal`, `bloom_seal::bloom_seal_shared`) and pkg-config; Python, Rust and C# samples live in `examples/` and are not published packages. See the headers for details.

## Build and test

```sh
make test                           # build + full test gate (pre-commit hook via `make hooks`)
make bench                          # benchmarks (BENCH_PRESET=quick for a short run)
make fuzz-standalone                # ASan/UBSan fuzzers + corpus replay (no guided libFuzzer run)
make fuzz-corpus                    # seed corpus replay only (part of make test)
cmake --preset sanitizers && cmake --build --preset sanitizers -j8 && ctest --preset sanitizers
scripts/ci_local.sh                 # local CI gate (--macos, --linux, --windows); there is no hosted CI
```

- Live interoperability tests are optional: when reference CLI tools are on `PATH` (and optionally `BLOOM_SEAL_OPENSSL_BIN` is set), `make test` runs reciprocal compatibility checks against the bloom-seal v1 wire format; missing tools report SKIP, never pass.
- Test counts, benchmarks, fuzz campaigns and validation reports are release-engineering artifacts kept outside this repo; the seed corpus and scripts reproduce them.

## Platforms and limitations

- **Platforms and assurance:** macOS arm64 tested; Linux tested in Ubuntu 24.04 (GCC 13.3; real keychain untested); Windows cross-compiled only, never run. No human cryptographic or C++ security audit.
- **SSH and hardware:** no encrypted SSH keys, ECDSA, FIDO, HSM, PKCS#11 or smartcard support. Hardware/tagged identities need a plugin (`compatibility` + `--allow-plugins`); plugins are POSIX-only, untested on Windows.
- **Native v1:** no passphrases, ASCII armor, plugins, forward secrecy, anti-replay or revocation; the keyring accepts no native keys.
- **Signatures:** detached sidecars only; no embedded signatures, timestamps, revocation or trust-on-first-use; no passphrase-protected signing keys; a multi-key trust file accepts any key in it.
- **Archives:** no compression, per-entry encryption, symlinks, hard links or nested-archive extraction; `list`/`extract` stage the full plaintext in a temp file; whole-archive rollback is not detectable.
- **C ABI and runtime:** buffer-only (inputs and outputs are copied); readers are not thread-safe; secret wiping and temp-file zeroing are best-effort.

## Security

Report suspected vulnerabilities privately through [GitHub Security Advisories](https://github.com/Lbniese/bloom-seal/security/advisories/new); do not open a public issue or attach real secrets. Include the affected version or commit, platform, component and a minimal reproduction. Only current `main` (0.1) gets fixes; responses are best-effort, with no bug bounty, no formal SLA and no published PGP key.

## License

Apache-2.0. See [`LICENSE`](LICENSE), [`NOTICE`](NOTICE) and [`THIRD_PARTY_NOTICES`](THIRD_PARTY_NOTICES); public test fixtures keep their upstream attribution and licenses. All fixture credentials are public test-only material.
