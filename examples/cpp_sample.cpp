// bloom-seal C++ sample: RAII secret strings, wire-format encryption, detached
// signature with explicit trust, and archive listing. Builds against the
// installed CMake target bloom_seal::bloom_seal.
#include <bloom/seal/bloom_seal.h>
#include <bloom/seal/seal.hpp>
#include <array>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

namespace {

int fail(const char* what) {
    std::fprintf(stderr, "cpp_sample: FAILED: %s\n", what);
    return 1;
}

} // namespace

int main() {
    using namespace bloom::seal;

    // C++ RAII additions: move-only, self-wiping secret string for the passphrase.
    SecretString passphrase(std::string_view("correct horse battery staple"));
    std::istringstream plain("secret payload for the C++ sample");
    std::ostringstream encrypted;
    encrypt_passphrase(plain, encrypted, passphrase.view());

    std::istringstream encrypted_in(encrypted.str());
    std::ostringstream recovered;
    decrypt(encrypted_in, recovered, {}, passphrase.view());
    if (recovered.str() != "secret payload for the C++ sample") return fail("passphrase round trip");

    // The stable C ABI is available from C++ as well (opaque handles, statuses).
    if (bloom_seal_abi_version() != BLOOM_SEAL_ABI_VERSION) return fail("C ABI version");
    if (std::strcmp(bloom_seal_version(), "0.1") != 0) return fail("product version");

    // Detached signature: trust must be explicit.
    SigningKeyPair signing = generate_signing_key(SignatureAlgorithm::ed25519);
    std::istringstream to_sign("signed bytes");
    std::ostringstream signature;
    sign_detached(to_sign, signature, signing.identity);
    std::istringstream verify_payload("signed bytes");
    std::istringstream sig_in(signature.str());
    const std::array trusted{signing.public_key};
    const SignatureVerification verified = verify_detached(verify_payload, sig_in, trusted);
    if (!verified.verified) return fail("detached signature verification");

    std::printf("cpp_sample: ok (product %s, C ABI %s)\n", bloom_seal_version(), bloom_seal_abi_version_string());
    return 0;
}
