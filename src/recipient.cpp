#include "recipient.hpp"
#include "encoding.hpp"
#include "plugin.hpp"
#include "ssh.hpp"
#include "tag.hpp"
#include <algorithm>
#include <charconv>

namespace bloom::seal {
namespace {
std::string_view trim_view(std::string_view s) {
    auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!s.empty() && space(s.front())) s.remove_prefix(1);
    while (!s.empty() && space(s.back())) s.remove_suffix(1);
    return s;
}

std::string ascii_lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

// True when `text` decodes as a plugin identity (canonical
// BLOOMSEAL-PLUGIN-... or legacy AGE-PLUGIN-...). Plugin recipients share the
// canonical plugin prefix, so the decoded HRP decides.
bool is_plugin_identity(std::string_view text) {
    try {
        detail::Decoded d = detail::unbech32(trim_view(text));
        return plugin::is_identity_hrp(d.hrp);
    } catch (...) {
        return false;
    }
}

// True for HRPs of the opt-in native format (never wire-format keys).
bool is_native_hrp(std::string_view hrp) noexcept {
    return hrp == "bloomseal-xw" || hrp == "bloomseal-p256" ||
           hrp == "bloomseal-sk-xw" || hrp == "bloomseal-sk-p256";
}
}

KeyPair::~KeyPair() {
    if (!identity.empty()) OPENSSL_cleanse(identity.data(), identity.size());
}

KeyPair generate_identity(RecipientKind kind) {
    const recipient::WrapSuite* suite = recipient::wrap_suite_for_kind(kind);
    if (suite == nullptr) throw Error("unsupported identity kind");
    detail::Secret sk = crypto::random_secret(crypto::xwing_suite.seed_size);
    KeyPair out;
    if (suite->hybrid) {
        out.identity = detail::bech32(suite->identity_hrp, sk, true);
        out.recipient = detail::bech32(suite->recipient_hrp, crypto::pq_public(sk));
    } else {
        out.identity = detail::bech32(suite->identity_hrp, sk, true);
        out.recipient = detail::bech32(suite->recipient_hrp, crypto::x_public(sk));
    }
    return out;
}

std::string derive_recipient(std::string_view identity) {
    std::string_view text = trim_view(identity);
    if (text.starts_with("-----BEGIN")) {
        ssh::Identity parsed = ssh::parse_private_key(text);
        return ssh::format_public(parsed.pub);
    }
    if (is_plugin_identity(text)) {
        throw Error("cannot derive a recipient string from a plugin identity");
    }
    recipient::ParsedIdentity id = recipient::parse_identity(text);
    return detail::bech32(id.suite->recipient_hrp, id.public_key);
}
}

namespace bloom::seal::recipient {
namespace {
using detail::check;
using detail::Nonce;

void policy_check(bool ok, const char* message) {
    if (!ok) throw PolicyError(message);
}

// Plugin-generated recipient stanzas are opaque: their protection class cannot
// be verified from wire bytes. The hybrid-only/PQ-only policy therefore rejects
// them on encryption just as it rejects unknown/plugin stanzas on decryption.
// A declared "postquantum" label is never trusted (plugin::wrap strips it) and
// never waives the explicit classical/opaque opt-in. A plugin that emits only
// a standard scrypt stanza is treated like native passphrase wrapping: allowed
// under compatibility policy, always refused under hybrid-only.
void check_plugin_route(const std::vector<std::string>& labels, const std::vector<Stanza>& stanzas, const PolicyLimits& limits) {
    const bool only_scrypt = !stanzas.empty() &&
        std::all_of(stanzas.begin(), stanzas.end(), [](const Stanza& s) { return s.type == scrypt_suite.stanza_type; });
    if (limits.require_pq) {
        if (only_scrypt) policy_check(false, "passphrase profile cannot satisfy hybrid-only policy");
        policy_check(false, "plugin-provided recipient stanzas cannot satisfy hybrid-only policy: declared labels are not trusted");
    }
    // Declared labels (with "postquantum" already stripped by plugin::wrap)
    // cannot waive the explicit opt-in for opaque plugin stanzas.
    (void)labels;
    if (only_scrypt) {
        // Outgoing plugin-generated passphrase stanzas must match the same
        // scrypt cost policy as native passphrase emission and decryption.
        check(stanzas.size() == 1 && stanzas[0].args.size() == 2 && stanzas[0].body.size() == scrypt_suite.body_size,
              "invalid or mixed scrypt stanza");
        Bytes salt = detail::unb64(stanzas[0].args[0]);
        check(salt.size() == scrypt_suite.salt_size, "invalid scrypt salt");
        const unsigned log_n = parse_scrypt_work_factor(stanzas[0].args[1]);
        policy_check(log_n <= limits.scrypt_max_log_n, "scrypt work factor exceeds policy limit");
    } else {
        policy_check(limits.allow_legacy_encryption, "classical encryption requires explicit opt-in");
    }
    // Outgoing symmetry for UnknownStanzaPolicy::reject: unknown/plugin
    // stanza types cannot be emitted under a policy that refuses them on read.
    if (limits.reject_unknown_stanzas) {
        const bool has_unknown = std::any_of(stanzas.begin(), stanzas.end(),
                                             [](const Stanza& s) { return !is_known_stanza(s.type); });
        policy_check(!has_unknown, "unknown or plugin stanzas rejected by policy");
    }
}

Stanza wrap_native_hybrid(const WrapSuite* suite, View recipient_key, View file_key) {
    check(recipient_key.size() == crypto::xwing_suite.public_key_size, "invalid hybrid recipient");
    crypto::Encapsulation e = crypto::pq_encap(recipient_key);
    crypto::HpkeContext ctx = crypto::hpke_context(e.shared, suite->hpke_info);
    return Stanza{std::string(suite->stanza_type), {detail::b64(e.enc)}, crypto::seal(ctx.key, ctx.nonce, file_key)};
}

Stanza wrap_native_legacy(const WrapSuite* suite, View recipient_key, View file_key) {
    check(recipient_key.size() == crypto::x25519_suite.key_size, "invalid X25519 recipient");
    Secret secret = crypto::random_secret(crypto::x25519_suite.key_size);
    Bytes pub = crypto::x_public(secret);
    Secret shared = crypto::x_shared(secret, recipient_key);
    Secret k = crypto::hkdf(shared, detail::concat({pub, recipient_key}), suite->hkdf_info);
    return Stanza{std::string(suite->stanza_type), {detail::b64(pub)}, crypto::seal(k, Nonce{}, file_key)};
}
} // namespace

unsigned parse_scrypt_work_factor(std::string_view s) {
    check(!s.empty() && s[0] >= '1' && s[0] <= '9', "invalid scrypt cost");
    unsigned n = 0;
    auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), n);
    check(ec == std::errc{} && end == s.data() + s.size(), "invalid scrypt cost");
    return n;
}

ParsedIdentity parse_identity(std::string_view s) {
    detail::Decoded d = detail::unbech32(s);
    const WrapSuite* suite = wrap_suite_for_identity_hrp(d.hrp);
    if (suite == nullptr) throw Error("unsupported identity type");
    Secret key(std::move(d.data));
    check(key.size() == crypto::xwing_suite.seed_size, "invalid identity length");
    Bytes pub = suite->hybrid ? crypto::pq_public(key) : crypto::x_public(key);
    return ParsedIdentity{suite, std::move(key), std::move(pub)};
}

WrappedStanzas wrap_file_key(std::string_view r, View file_key, const Policy& p) {
    const PolicyLimits limits = resolve_policy(p);
    policy_check(limits.encryption_allowed, "legacy-decrypt-only profile permits decryption only");
    if (r.starts_with("-----BEGIN")) throw Error("SSH private keys cannot be used as recipients");
    if (r.starts_with("ssh-")) {
        policy_check(limits.allow_legacy_encryption && !limits.require_pq, "classical encryption requires explicit opt-in");
        ssh::PublicKey pub = ssh::parse_public_line(r);
        Stanza s = pub.is_rsa() ? ssh::wrap_rsa(pub, file_key) : ssh::wrap_ed25519(pub, file_key);
        return WrappedStanzas{{std::move(s)}, {}};
    }
    if (is_plugin_identity(r)) {
        policy_check(limits.allow_plugins, "plugins are disabled; enable them explicitly to use plugin identities");
        // Refuse strict PQ policies before spawning any plugin process or
        // transmitting the file key to it; declared labels are not trusted.
        policy_check(!limits.require_pq, "plugin identities cannot satisfy hybrid-only policy: declared labels are not trusted");
        plugin::Parsed parsed = plugin::parse_identity(r);
        plugin::Wrapped w = plugin::wrap(parsed.name, r, true, file_key);
        check_plugin_route(w.labels, w.stanzas, limits);
        return WrappedStanzas{std::move(w.stanzas), std::move(w.labels)};
    }
    const std::string lower = ascii_lower(r);
    const bool wire_like = lower.starts_with("bloomseal-") || lower.starts_with("age1") || lower.starts_with("age-secret-key-");
    if (wire_like) {
        detail::Decoded d = detail::unbech32(r);
        // Canonical HRPs plus silent legacy input aliases for every type.
        if (d.hrp == "bloomseal-tag" || d.hrp == "bloomseal-tagpq" || d.hrp == "age1tag" || d.hrp == "age1tagpq") {
            tag::Recipient tr = tag::parse_recipient(r);
            if (!tr.hybrid) policy_check(limits.allow_legacy_encryption && !limits.require_pq, "classical encryption requires explicit opt-in");
            Stanza s = tag::wrap(tr, file_key);
            WrappedStanzas out;
            out.stanzas.push_back(std::move(s));
            if (tr.hybrid) out.labels.push_back("postquantum");
            return out;
        }
        if (d.hrp == "bloomseal-pq" || d.hrp == "age1pq") {
            Stanza s = wrap_native_hybrid(&hybrid_xwing_wrap, d.data, file_key);
            return WrappedStanzas{{std::move(s)}, {"postquantum"}};
        }
        if (d.hrp == "bloomseal-legacy" || d.hrp == "age") {
            policy_check(limits.allow_legacy_encryption && !limits.require_pq, "classical encryption requires explicit opt-in");
            Stanza s = wrap_native_legacy(&legacy_x25519_wrap, d.data, file_key);
            return WrappedStanzas{{std::move(s)}, {}};
        }
        if (d.hrp == "bloomseal-secret-key-" || d.hrp == "bloomseal-secret-key-pq-" ||
            d.hrp == "age-secret-key-" || d.hrp == "age-secret-key-pq-") {
            throw Error("expected a recipient string, not an identity or private key");
        }
        if (is_native_hrp(d.hrp)) {
            throw Error("native-format recipients require --format native (bloomseal-xw1... or bloomseal-p2561...)");
        }
        policy_check(limits.allow_plugins, "plugins are disabled; enable them explicitly to use plugin recipients");
        // Refuse before launching a subprocess or sending wrap-file-key.
        policy_check(!limits.require_pq, "plugin-provided recipient stanzas cannot satisfy hybrid-only policy: declared labels are not trusted");
        plugin::Parsed parsed = plugin::parse_recipient(r);
        plugin::Wrapped w = plugin::wrap(parsed.name, r, false, file_key);
        check_plugin_route(w.labels, w.stanzas, limits);
        return WrappedStanzas{std::move(w.stanzas), std::move(w.labels)};
    }
    throw Error("unsupported recipient type");
}

Stanza wrap_passphrase(std::string_view password, View file_key, const Policy& p) {
    const PolicyLimits limits = resolve_policy(p);
    policy_check(limits.encryption_allowed, "legacy-decrypt-only profile permits decryption only");
    policy_check(!limits.require_pq, "passphrase profile cannot satisfy hybrid-only policy");
    check(!password.empty(), "empty passphrase refused");
    const unsigned log_n = scrypt_suite.default_log_n;
    policy_check(log_n <= limits.scrypt_max_log_n, "scrypt work factor exceeds policy limit");
    Bytes salt = crypto::random_bytes(scrypt_suite.salt_size);
    Secret k = crypto::scrypt(password, detail::concat({detail::bytes(scrypt_suite.label), salt}),
                              log_n, limits.scrypt_max_log_n);
    return Stanza{std::string(scrypt_suite.stanza_type), {detail::b64(salt), std::to_string(log_n)},
                  crypto::seal(k, Nonce{}, file_key)};
}

std::optional<Secret> unwrap_file_key(std::span<const Stanza> stanzas,
                                      std::span<const std::string> ids,
                                      std::string_view password, const Policy& p) {
    const PolicyLimits limits = resolve_policy(p);
    check(!stanzas.empty(), "empty recipient header");
    // Aggregate budget for expensive recipient-matching operations. Without it
    // a header with max_recipients stanzas combined with max_recipients
    // identities could force max_recipients^2 KEM/ECDH/AEAD/Fernet operations.
    std::size_t attempts = 0;
    auto count_attempt = [&]() {
        policy_check(attempts < limits.max_recipient_attempts, "recipient matching resource limit exceeded");
        ++attempts;
    };
    if (stanzas.front().type == scrypt_suite.stanza_type) {
        const Stanza& s = stanzas.front();
        check(stanzas.size() == 1 && s.args.size() == 2 && s.body.size() == scrypt_suite.body_size,
              "invalid or mixed scrypt stanza");
        Bytes salt = detail::unb64(s.args[0]);
        check(salt.size() == scrypt_suite.salt_size, "invalid scrypt salt");
        const unsigned log_n = parse_scrypt_work_factor(s.args[1]);
        // Enforce the scrypt cost limit for every scrypt header, whether it is
        // unwrapped natively with a password or handed to a plugin identity;
        // never spawn a plugin for an over-limit header.
        policy_check(log_n <= limits.scrypt_max_log_n, "scrypt work factor exceeds policy limit");
        if (!password.empty()) {
            // scrypt cost is bounded by policy before any expensive derivation.
            count_attempt();
            Secret k = crypto::scrypt(password, detail::concat({detail::bytes(scrypt_suite.label), salt}),
                                      log_n, limits.scrypt_max_log_n);
            auto fk = crypto::open(k, Nonce{}, s.body);
            if (fk) return fk;
        }
        // A plugin identity may handle scrypt stanzas (for example
        // age-plugin-batchpass); native, SSH and tagged identities ignore them.
    }
    check(ids.size() <= limits.max_recipients, "too many identities");
    for (const auto& raw : ids) {
        std::string_view text = trim_view(raw);
        if (text.starts_with("-----BEGIN")) {
            ssh::Identity id = ssh::parse_private_key(text);
            const bool rsa = id.pub.is_rsa();
            for (const auto& s : stanzas) {
                if (rsa ? s.type != "ssh-rsa" : s.type != "ssh-ed25519") continue;
                count_attempt();
                std::optional<Secret> fk = rsa ? ssh::unwrap_rsa(id, s) : ssh::unwrap_ed25519(id, s);
                if (fk) return fk;
            }
            continue;
        }
        if (is_plugin_identity(text)) {
            policy_check(limits.allow_plugins, "plugins are disabled; enable them explicitly to use plugin identities");
            policy_check(!limits.require_pq, "plugin identities cannot satisfy hybrid-only policy: declared labels are not trusted");
            plugin::Parsed parsed = plugin::parse_identity(text);
            count_attempt();
            auto fk = plugin::unwrap(parsed.name, text, stanzas);
            if (fk) return fk;
            continue;
        }
        ParsedIdentity id = parse_identity(text);
        for (const auto& s : stanzas) {
            const WrapSuite* suite = wrap_suite_for_stanza(s.type);
            if (suite == nullptr || suite->kind != id.suite->kind) continue;
            check(s.args.size() == 1, "malformed asymmetric stanza");
            Bytes share = detail::unb64(s.args[0]);
            check(share.size() == suite->share_size, "invalid encapsulation length");
            count_attempt();
            std::optional<Secret> fk;
            if (suite->hybrid) {
                Secret shared = crypto::pq_decap(id.secret, share);
                crypto::HpkeContext ctx = crypto::hpke_context(shared, suite->hpke_info);
                fk = crypto::open(ctx.key, ctx.nonce, s.body);
            } else {
                Secret shared = crypto::x_shared(id.secret, share);
                Secret k = crypto::hkdf(shared, detail::concat({share, id.public_key}), suite->hkdf_info);
                fk = crypto::open(k, Nonce{}, s.body);
            }
            if (fk) return fk;
        }
    }
    return std::nullopt;
}
} // namespace bloom::seal::recipient

namespace bloom::seal {
RecipientInfo describe_recipient(std::string_view recipient) {
    std::string_view text = trim_view(recipient);
    if (text.empty()) throw Error("unsupported recipient type");
    const std::string lower = ascii_lower(text);
    if (text.starts_with("-----BEGIN") || lower.starts_with("age-") ||
        lower.starts_with("bloomseal-secret-key-") || lower.starts_with("bloomseal-sk-") ||
        lower.starts_with("bloomseal-sig-"))
        throw Error("expected a recipient string, not an identity or private key");
    RecipientInfo info;
    if (text.starts_with("ssh-")) {
        ssh::PublicKey pub = ssh::parse_public_line(text);
        info.kind = pub.is_rsa() ? "ssh-rsa" : "ssh-ed25519";
        info.recipient = ssh::format_public(pub);
        info.post_quantum = false;
        info.deprecated = true;
        return info;
    }
    const bool wire_like = lower.starts_with("bloomseal-") || lower.starts_with("age1") || lower.starts_with("age-secret-key-");
    if (!wire_like) throw Error("unsupported recipient type");
    detail::Decoded d = detail::unbech32(text);
    if (d.hrp == "bloomseal-tag" || d.hrp == "bloomseal-tagpq" || d.hrp == "age1tag" || d.hrp == "age1tagpq") {
        tag::Recipient tr = tag::parse_recipient(text);
        info.kind = tr.hybrid ? "tag-hybrid" : "tag-classic";
        // Canonical output always uses the bloomseal-tag*/bloomseal-tagpq* HRPs.
        info.recipient = detail::bech32(tr.hybrid ? "bloomseal-tagpq" : "bloomseal-tag", tr.encoding);
        info.post_quantum = tr.hybrid;
        info.deprecated = !tr.hybrid;
        return info;
    }
    if (d.hrp == "bloomseal-pq" || d.hrp == "age1pq") {
        if (d.data.size() != crypto::xwing_suite.public_key_size) throw Error("invalid hybrid recipient");
        info.kind = "hybrid-xwing";
        info.recipient = detail::bech32("bloomseal-pq", d.data.view());
        info.post_quantum = true;
        return info;
    }
    if (d.hrp == "bloomseal-legacy" || d.hrp == "age") {
        if (d.data.size() != crypto::x25519_suite.key_size) throw Error("invalid X25519 recipient");
        info.kind = "legacy-x25519";
        info.recipient = detail::bech32("bloomseal-legacy", d.data.view());
        info.deprecated = true;
        return info;
    }
    if (d.hrp == "bloomseal-secret-key-" || d.hrp == "bloomseal-secret-key-pq-" ||
        d.hrp == "age-secret-key-" || d.hrp == "age-secret-key-pq-" ||
        plugin::is_identity_hrp(d.hrp))
        throw Error("expected a recipient string, not an identity or private key");
    if (is_native_hrp(d.hrp)) throw Error("unsupported recipient type");
    plugin::Parsed p = plugin::parse_recipient(text);
    info.kind = "plugin";
    info.recipient = plugin::encode_recipient(p.name, p.data);
    info.post_quantum = false;
    info.deprecated = false;
    return info;
}
} // namespace bloom::seal
