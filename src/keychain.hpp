#pragma once
// OS credential-storage provider seam for the local keyring.
//
// This module only stores/retrieves an opaque high-entropy passphrase string
// for an age-encrypted keyring file (or backup); it never defines a keyring
// encryption format. Every operation requires Config::consented == true and
// throws PolicyError otherwise, before touching the operating system.
//
// Backends:
//   macOS    Keychain Services generic-password items (service
//            "bloom-seal-keyring", account = Config::account). Config::path
//            selects an explicit keychain file for isolation; empty selects the
//            user's default keychain. No network access is involved.
//   Windows  Credential Manager generic credentials (target
//            "bloom-seal/keyring/<account>"); compiled only, untested at runtime.
//   Linux    libsecret's `secret-tool` CLI (Secret Service) resolved from
//            absolute PATH entries only; attributes service=bloom-seal-keyring,
//            account=<account>. Unavailable without secret-tool/D-Bus; untested
//            in this revision.
// No backend performs network I/O or telemetry.
#include "secret.hpp"
#include <string>
#include <string_view>

namespace bloom::seal::keychain {

struct Config {
    std::string account = "default"; // 1..128 chars of [A-Za-z0-9._-]
    std::string path;                // macOS only: explicit keychain file path; empty = default keychain
    bool consented = false;          // explicit user consent; required for every operation
};

// True when a backend exists on this platform/build (Linux additionally needs
// secret-tool on absolute PATH).
bool available();
// Backend identifier for diagnostics: "macos-keychain",
// "windows-credential-manager", "secret-service", or "unavailable".
std::string backend();

// Adds a new item. Fails (never overwrites) when an item already exists.
void add(const Config& config, std::string_view secret);
// Returns the stored secret; fails when the item is missing or access is denied.
std::string get(const Config& config);
// Removes an item; fails when the item is missing.
void remove(const Config& config);

} // namespace bloom::seal::keychain
