#include "internal.hpp"
#include "recipient.hpp"
#include <algorithm>
#include <limits>

namespace bloom::seal {
namespace {
constexpr unsigned hard_max_scrypt_log_n = 20;
constexpr unsigned hybrid_only_scrypt_log_n = 16;         // 64 MiB at r=8
constexpr unsigned legacy_decrypt_scrypt_log_n = 18;      // 256 MiB at r=8
constexpr std::size_t hybrid_only_max_header = 256 * 1024; // KiB
constexpr std::size_t hybrid_only_max_recipients = 64;
constexpr std::size_t hybrid_only_max_recipient_attempts = 1024;

// scrypt with r=8 uses 128*r*2^logN bytes (plus a small constant); logN <= 20
// is enforced, so the shift is bounded and cannot overflow std::size_t.
std::size_t scrypt_memory_bound(unsigned log_n) noexcept {
    if (log_n > 30) return std::numeric_limits<std::size_t>::max();
    return std::size_t{1024} << log_n;
}
} // namespace

Policy make_policy(Profile profile) {
    Policy p;
    p.profile = profile;
    switch (profile) {
    case Profile::compatibility:
        p.scrypt_max_log_n = 18;
        break;
    case Profile::hybrid_only:
        p.require_pq = true;
        p.scrypt_max_log_n = hybrid_only_scrypt_log_n;
        p.max_header_bytes = hybrid_only_max_header;
        p.max_recipients = hybrid_only_max_recipients;
        p.unknown_stanzas = UnknownStanzaPolicy::reject;
        break;
    case Profile::legacy_decrypt_only:
        p.scrypt_max_log_n = legacy_decrypt_scrypt_log_n;
        break;
    }
    return p;
}

PolicyLimits resolve_policy(const Policy& p) {
    PolicyLimits r;
    r.allow_legacy_encryption = p.allow_legacy_encryption;
    r.require_pq = p.require_pq;
    r.reject_unknown_stanzas = p.unknown_stanzas == UnknownStanzaPolicy::reject || p.require_pq;
    r.allow_plugins = p.allow_plugins;
    r.scrypt_max_log_n = std::min(p.scrypt_max_log_n, hard_max_scrypt_log_n);
    r.max_header_bytes = p.max_header_bytes;
    r.max_recipients = p.max_recipients;
    r.max_recipient_attempts = p.max_recipient_attempts;
    // Unknown enum values (only reachable through a cast) are treated like the
    // most restrictive recipient profile, hybrid_only, rather than falling back
    // to weaker compatibility rules.
    const bool compatibility = p.profile == Profile::compatibility;
    const bool decrypt_only = p.profile == Profile::legacy_decrypt_only;
    const bool hybrid = !compatibility && !decrypt_only; // hybrid_only or an invalid value
    r.encryption_allowed = !decrypt_only;
    if (hybrid) {
        // Immutable profile rules: opt-in flags cannot restore classical
        // encryption, and resource limits are capped.
        r.allow_legacy_encryption = false;
        r.require_pq = true;
        r.reject_unknown_stanzas = true;
        r.scrypt_max_log_n = std::min(r.scrypt_max_log_n, hybrid_only_scrypt_log_n);
        r.max_header_bytes = std::min(r.max_header_bytes, hybrid_only_max_header);
        r.max_recipients = std::min(r.max_recipients, hybrid_only_max_recipients);
        r.max_recipient_attempts = std::min(r.max_recipient_attempts, hybrid_only_max_recipient_attempts);
    } else if (decrypt_only) {
        r.scrypt_max_log_n = std::min(r.scrypt_max_log_n, legacy_decrypt_scrypt_log_n);
    }
    r.scrypt_max_memory_bytes = scrypt_memory_bound(r.scrypt_max_log_n);
    return r;
}
} // namespace bloom::seal
