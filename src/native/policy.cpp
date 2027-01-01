// Native v1 policy resolution: immutable profile defaults clamped to the
// protocol hard bounds (spec §6.5, §11.2, §12).
#include "native.hpp"
#include <algorithm>

namespace bloom::seal {

NativePolicy make_native_policy(Profile profile) {
    NativePolicy p;
    switch (profile) {
    case Profile::compatibility:
        break;
    case Profile::hybrid_only:
        // Both registered suites are hybrid post-quantum; hybrid_only keeps
        // them allowed and tightens resource limits exactly like the age
        // profile (header 256 KiB, recipients 64, unwrap attempts 1024).
        p.max_header_bytes = native::hybrid_only_max_header_bytes;
        p.max_recipients = native::hybrid_only_max_recipients;
        p.max_unwrap_attempts = native::hybrid_only_max_unwrap_attempts;
        break;
    case Profile::legacy_decrypt_only:
        p.allow_encryption = false;
        break;
    }
    return p;
}

NativeError::NativeError(NativeErrorClass cls, const std::string& message)
    : Error("native " + std::string(native_error_class_name(cls)) + ": " + message), error_class(cls) {}

std::string_view native_error_class_name(NativeErrorClass cls) noexcept {
    switch (cls) {
    case NativeErrorClass::invalid_magic: return "invalid_magic";
    case NativeErrorClass::unsupported_suite: return "unsupported_suite";
    case NativeErrorClass::policy_rejected: return "policy_rejected";
    case NativeErrorClass::malformed_header: return "malformed_header";
    case NativeErrorClass::limit_exceeded: return "limit_exceeded";
    case NativeErrorClass::unsupported_critical_extension: return "unsupported_critical_extension";
    case NativeErrorClass::authentication_failed: return "authentication_failed";
    case NativeErrorClass::invalid_payload_layout: return "invalid_payload_layout";
    case NativeErrorClass::trailing_data: return "trailing_data";
    case NativeErrorClass::invalid_range: return "invalid_range";
    }
    return "unknown";
}

} // namespace bloom::seal

namespace bloom::seal::native {

void fail(NativeErrorClass cls, std::string_view message) {
    throw NativeError(cls, std::string(message));
}

Limits resolve(const NativePolicy& policy) {
    Limits r;
    r.max_header_bytes = std::min(policy.max_header_bytes, max_header_bytes_hard);
    r.max_recipients = std::min(policy.max_recipients, max_recipients_hard);
    r.max_ext_bytes = std::min(policy.max_ext_bytes, max_ext_bytes_hard);
    r.max_chunks = policy.max_chunks; // u64 maximum is below the 2^88-1 hard counter bound
    r.max_unwrap_attempts = policy.max_unwrap_attempts;
    r.reject_unknown_noncritical_extensions = policy.reject_unknown_noncritical_extensions;
    r.allow_encryption = policy.allow_encryption;
    r.allowed_suites.clear();
    for (NativeSuite s : policy.allowed_suites) {
        if (s == NativeSuite::xwing_chacha20poly1305 || s == NativeSuite::mlkem768_p256_chacha20poly1305) {
            if (std::find(r.allowed_suites.begin(), r.allowed_suites.end(), s) == r.allowed_suites.end())
                r.allowed_suites.push_back(s);
        }
    }
    // Unknown enum values (only reachable through a cast) are dropped: a
    // policy can never allow an unregistered suite.
    return r;
}

} // namespace bloom::seal::native
