#include "keyring.hpp"
#include "encoding.hpp"
#include "plugin.hpp"
#include "recipient.hpp"
#include "ssh.hpp"
#include "wipe_stream.hpp"
#include <algorithm>
#include <cctype>
#include <optional>

namespace bloom::seal::keyring {
using detail::check;
namespace {
constexpr std::size_t max_line_bytes = 64 * 1024;

std::string_view trim_ascii(std::string_view s) {
    auto space = [](unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; };
    while (!s.empty() && space(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && space(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return s;
}

bool ends_with_newline(const std::string& s) { return !s.empty() && s.back() == '\n'; }

std::string hex16(const detail::Bytes& h) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(32);
    for (std::size_t i = 0; i < 16 && i < h.size(); ++i) {
        out.push_back(hex[h[i] >> 4]);
        out.push_back(hex[h[i] & 15]);
    }
    return out;
}

// Bounded plaintext sink for decrypting a keyring envelope: refuses to buffer
// more than max_bundle_bytes and cleanses every allocation (including grown
// buffers) on release.
class BoundedStringBuf : public std::streambuf {
    detail::WipingOutputBuf data_;
    std::size_t max_;
protected:
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        if (n < 0) throw Error("invalid keyring write");
        const auto un = static_cast<std::size_t>(n);
        check(un <= max_ - data_.view().size(), "keyring bundle exceeds size limit");
        if (data_.sputn(s, n) != n) throw std::bad_alloc();
        return n;
    }
    int_type overflow(int_type c) override {
        if (traits_type::eq_int_type(c, traits_type::eof())) return traits_type::not_eof(c);
        const char ch = traits_type::to_char_type(c);
        return xsputn(&ch, 1) == 1 ? c : traits_type::eof();
    }
public:
    explicit BoundedStringBuf(std::size_t max) : max_(max) {}
    std::string_view str() const noexcept { return data_.view(); }
};

struct CleanseString {
    std::string& s;
    ~CleanseString() { if (!s.empty()) OPENSSL_cleanse(s.data(), s.size()); }
};

std::string ascii_lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string ascii_upper(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return out;
}

// Plugin identities share the bloomseal-plugin- prefix with plugin recipients;
// the decoded HRP (trailing '-') decides which one a string is.
bool is_plugin_identity(std::string_view text) {
    try {
        detail::Decoded d = detail::unbech32(trim_ascii(text));
        return plugin::is_identity_hrp(d.hrp);
    } catch (...) {
        return false;
    }
}

// True for identity lines: canonical BLOOMSEAL-SECRET-KEY-* or legacy
// AGE-SECRET-KEY-* (case-insensitive; Bech32 allows all-lowercase too), or a
// decoded plugin identity (canonical BLOOMSEAL-PLUGIN-... or legacy
// AGE-PLUGIN-...). Plugin recipients share the plugin prefix and must not be
// classified as identities here.
bool identity_line(std::string_view line) {
    const std::string u = ascii_upper(line.substr(0, std::min<std::size_t>(line.size(), 24)));
    if (u.starts_with("BLOOMSEAL-SECRET-KEY-") || u.starts_with("AGE-SECRET-KEY-")) return true;
    return is_plugin_identity(line);
}

// True when the line begins with a recipient prefix: canonical bloomseal-*,
// legacy age1*, or SSH. (Identity lines are classified first.)
bool recipient_line(std::string_view line) {
    const std::string l = ascii_lower(line.substr(0, std::min<std::size_t>(line.size(), 24)));
    return l.starts_with("bloomseal-") || l.starts_with("age1") || l.starts_with("ssh-");
}

Protection protection_for(const RecipientInfo& info) noexcept {
    if (info.kind == "plugin") return Protection::plugin;
    return info.post_quantum ? Protection::hybrid_pq : Protection::classical;
}
} // namespace

std::string_view kind_name(EntryKind kind) noexcept {
    switch (kind) {
    case EntryKind::native_hybrid: return "native-hybrid";
    case EntryKind::native_legacy: return "native-legacy";
    case EntryKind::ssh: return "ssh";
    case EntryKind::plugin: return "plugin";
    case EntryKind::recipient: return "recipient";
    }
    return "unknown";
}

std::string_view protection_name(Protection protection) noexcept {
    switch (protection) {
    case Protection::hybrid_pq: return "hybrid-pq";
    case Protection::classical: return "classical";
    case Protection::plugin: return "plugin-unknown";
    }
    return "unknown";
}

bool valid_name(std::string_view name) noexcept {
    if (name.empty() || name.size() > 64) return false;
    const auto first = static_cast<unsigned char>(name.front());
    if (!(std::isalnum(first) != 0)) return false;
    for (char c : name) {
        const auto u = static_cast<unsigned char>(c);
        if (!(std::isalnum(u) != 0) && c != '.' && c != '_' && c != '-') return false;
    }
    return true;
}

std::string fingerprint(std::string_view canonical) {
    detail::Bytes input = detail::concat({detail::bytes("bloom-seal-fingerprint-v1"), detail::Bytes{0}, detail::bytes(canonical)});
    detail::Bytes digest = crypto::sha256(input);
    check(digest.size() >= 16, "SHA-256 failure");
    return hex16(digest);
}

Entry clone_entry(const Entry& other) {
    Entry e;
    e.name = other.name;
    e.explicit_name = other.explicit_name;
    e.has_private = other.has_private;
    e.kind = other.kind;
    e.recipient = other.recipient;
    e.fingerprint = other.fingerprint;
    e.material = other.material;
    e.protection = other.protection;
    return e;
}

Entry make_identity_entry(std::string_view identity, std::string name) {
    std::string_view text = trim_ascii(identity);
    check(!text.empty(), "empty identity");
    check(text.size() <= max_material_bytes, "identity too large for keyring");
    if (!name.empty()) check(valid_name(name), "invalid keyring entry name");
    Entry e;
    if (text.starts_with("-----BEGIN")) {
        // Unencrypted OpenSSH / PKCS#8 / PKCS#1 private keys only; encrypted
        // keys are rejected explicitly by ssh::parse_private_key().
        ssh::Identity parsed = ssh::parse_private_key(text);
        e.kind = EntryKind::ssh;
        e.recipient = ssh::format_public(parsed.pub);
        e.protection = Protection::classical;
        e.material.assign(text.begin(), text.end());
        if (!ends_with_newline(e.material)) e.material.push_back('\n');
        e.fingerprint = fingerprint(e.recipient);
    } else if (is_plugin_identity(text)) {
        plugin::Parsed parsed = plugin::parse_identity(text);
        std::string canonical = plugin::encode_identity(parsed.name, parsed.data);
        e.kind = EntryKind::plugin;
        e.protection = Protection::plugin;
        e.material = canonical;
        e.fingerprint = fingerprint(canonical);
    } else {
        // Accepts canonical identities and silent legacy aliases; the stored
        // material and recipient are always canonicalized to the new HRPs so
        // every exported bundle uses the new bloomseal-* forms.
        recipient::ParsedIdentity parsed = recipient::parse_identity(text);
        std::string recipient_text = detail::bech32(parsed.suite->recipient_hrp, parsed.public_key);
        std::string canonical_identity = detail::bech32(parsed.suite->identity_hrp, detail::View(parsed.secret), true);
        RecipientInfo info = describe_recipient(recipient_text);
        check(info.kind == "hybrid-xwing" || info.kind == "legacy-x25519",
              "unsupported identity type for keyring (expected native, SSH or plugin identity)");
        e.kind = info.kind == "hybrid-xwing" ? EntryKind::native_hybrid : EntryKind::native_legacy;
        e.recipient = info.recipient;
        e.protection = protection_for(info);
        e.material = std::move(canonical_identity);
        e.fingerprint = fingerprint(e.recipient);
    }
    e.has_private = true;
    e.name = std::move(name);
    e.explicit_name = !e.name.empty();
    return e;
}

Entry make_recipient_entry(std::string_view recipient, std::string name) {
    std::string_view text = trim_ascii(recipient);
    check(!text.empty(), "empty recipient");
    check(text.size() <= max_line_bytes, "recipient too long for keyring");
    if (!name.empty()) check(valid_name(name), "invalid keyring entry name");
    RecipientInfo info = describe_recipient(text);
    Entry e;
    e.has_private = false;
    e.kind = EntryKind::recipient;
    e.recipient = info.recipient;
    e.protection = protection_for(info);
    e.fingerprint = fingerprint(e.recipient);
    e.name = std::move(name);
    e.explicit_name = !e.name.empty();
    return e;
}

void validate_bundle(const Bundle& bundle) {
    check(bundle.entries.size() <= max_bundle_entries, "too many entries in keyring bundle");
    for (std::size_t i = 0; i < bundle.entries.size(); ++i) {
        const Entry& e = bundle.entries[i];
        check(e.fingerprint.size() == 32, "keyring entry has invalid fingerprint");
        if (!e.name.empty()) check(valid_name(e.name), "invalid keyring entry name");
        for (std::size_t j = 0; j < i; ++j) {
            const Entry& prev = bundle.entries[j];
            check(e.fingerprint != prev.fingerprint, "duplicate entry in keyring bundle");
            if (!e.name.empty() && e.name == prev.name) throw Error("duplicate entry name in keyring bundle");
        }
    }
}

void assign_missing_names(Bundle& bundle) {
    auto used = [&](std::string_view candidate) {
        return std::any_of(bundle.entries.begin(), bundle.entries.end(),
                           [&](const Entry& e) { return !e.name.empty() && e.name == candidate; });
    };
    for (auto& e : bundle.entries) {
        if (!e.name.empty()) continue;
        const std::string base(kind_name(e.kind));
        for (std::size_t n = 1;; ++n) {
            std::string candidate = base + "-" + std::to_string(n);
            if (!used(candidate)) {
                e.name = std::move(candidate);
                e.explicit_name = false;
                break;
            }
        }
    }
    validate_bundle(bundle);
}

Bundle parse_bundle(std::string_view text) {
    check(text.size() <= max_bundle_bytes, "keyring bundle exceeds size limit");
    Bundle bundle;
    std::optional<std::string> pending;
    std::size_t pos = 0;
    auto next_line = [&](std::string_view& out) -> bool {
        if (pos >= text.size()) return false;
        const auto nl = text.find('\n', pos);
        out = text.substr(pos, nl == std::string_view::npos ? text.size() - pos : nl - pos);
        pos = nl == std::string_view::npos ? text.size() : nl + 1;
        if (!out.empty() && out.back() == '\r') out.remove_suffix(1);
        return true;
    };
    std::string_view raw;
    while (next_line(raw)) {
        check(raw.size() <= max_line_bytes, "keyring bundle line too long");
        const std::string_view line = trim_ascii(raw);
        if (line.empty()) continue;
        if (line.starts_with("#")) {
            if (line.starts_with("# name:")) {
                check(!pending.has_value(), "duplicate # name: comment in keyring bundle");
                const std::string_view value = trim_ascii(line.substr(7));
                std::string name(value);
                check(valid_name(name), "invalid entry name in keyring bundle");
                pending = std::move(name);
            }
            continue;
        }
        std::optional<std::string> name = std::move(pending);
        pending.reset();
        Entry entry;
        if (line.starts_with("-----BEGIN ")) {
            std::string material(raw);
            material.push_back('\n');
            CleanseString wipe_material{material};
            check(material.size() <= max_material_bytes, "PEM block in keyring bundle too large");
            bool closed = false;
            while (next_line(raw)) {
                check(raw.size() <= max_line_bytes, "keyring bundle line too long");
                check(material.size() + raw.size() + 1 <= max_material_bytes, "PEM block in keyring bundle too large");
                material.append(raw);
                material.push_back('\n');
                if (trim_ascii(raw).starts_with("-----END ")) { closed = true; break; }
            }
            check(closed, "unterminated PEM block in keyring bundle");
            entry = make_identity_entry(material, name.value_or(""));
        } else if (identity_line(line)) {
            entry = make_identity_entry(line, name.value_or(""));
        } else if (recipient_line(line)) {
            entry = make_recipient_entry(line, name.value_or(""));
        } else {
            throw Error("unsupported entry in keyring bundle");
        }
        if (name.has_value()) entry.explicit_name = true;
        bundle.entries.push_back(std::move(entry));
        check(bundle.entries.size() <= max_bundle_entries, "too many entries in keyring bundle");
    }
    check(!pending.has_value(), "dangling # name: comment in keyring bundle");
    validate_bundle(bundle);
    return bundle;
}

std::string serialize_bundle(const Bundle& bundle) {
    check(bundle.entries.size() <= max_bundle_entries, "too many entries in keyring bundle");
    std::string out =
        "# bloom-seal keyring bundle v1\n"
        "# Plain identity bundle: always store it inside a passphrase-encrypted file.\n"
        "# Lines: '# name: NAME', bloom-seal identity lines, SSH private key PEM blocks, or recipients.\n";
    for (const auto& e : bundle.entries) {
        check(valid_name(e.name), "keyring entry name is missing or invalid");
        check(e.fingerprint.size() == 32, "keyring entry has invalid fingerprint");
        out += "# name: " + e.name + "\n";
        if (e.has_private) {
            check(!e.material.empty() && e.material.size() <= max_material_bytes, "keyring identity material invalid");
            check(e.material.find('\0') == std::string::npos, "keyring identity material contains NUL");
            out += e.material;
            if (!ends_with_newline(out)) out.push_back('\n');
        } else {
            check(!e.recipient.empty() && e.recipient.find('\n') == std::string::npos, "keyring recipient invalid");
            out += e.recipient + "\n";
        }
        check(out.size() <= max_bundle_bytes, "keyring bundle exceeds size limit");
    }
    return out;
}

std::string encrypt_bundle(const Bundle& bundle, std::string_view passphrase) {
    check(!passphrase.empty(), "empty passphrase refused");
    std::string text = serialize_bundle(bundle);
    CleanseString wipe{text};
    Policy policy = make_policy(Profile::compatibility);
    detail::ConstInputBuf in_buf(text);
    std::istream in(&in_buf);
    detail::WipingOutputBuf out_buf;
    std::ostream out(&out_buf);
    encrypt_passphrase(in, out, passphrase, policy);
    out.flush();
    check(out.good() && !out_buf.out_of_memory(), "keyring encryption failed");
    return std::string(out_buf.view());
}

Bundle decrypt_bundle(std::string_view ciphertext, std::string_view passphrase) {
    check(!passphrase.empty(), "empty passphrase refused");
    Policy policy = make_policy(Profile::compatibility);
    policy.max_header_bytes = 64 * 1024; // keyring envelopes carry one scrypt stanza
    policy.max_recipients = 4;
    detail::ConstInputBuf in_buf(ciphertext);
    std::istream in(&in_buf);
    BoundedStringBuf buf(max_bundle_bytes);
    std::ostream out(&buf);
    decrypt(in, out, std::span<const std::string>(), passphrase, policy);
    out.flush();
    check(out.good(), "keyring decryption failed");
    return parse_bundle(buf.str());
}

} // namespace bloom::seal::keyring
