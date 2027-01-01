// Native v1 parser/serializer component: immutable suite registry, canonical
// layout arithmetic, bounded binary header parsing in the §9.1 validation
// order (steps 1-12) and extension TLV handling. Never uses the age parser.
#include "native.hpp"
#include <algorithm>
#include <cstring>

namespace bloom::seal::native {

namespace {

constexpr SuiteDesc suites[] = {
    {NativeSuite::xwing_chacha20poly1305, 0x0001, "SEAL1_XWING_CHACHA20POLY1305", 0x647a, 1120, 1168, 1216, 1120,
     &crypto::hpke_xwing_suite},
    {NativeSuite::mlkem768_p256_chacha20poly1305, 0x0002, "SEAL1_MLKEM768P256_CHACHA20POLY1305", 0x0050, 1153, 1201, 1249,
     1153, &crypto::hpke_mlkem768_p256_suite},
};
static_assert(suites[0].recipient_len == suites[0].nenc + wrapped_key_size);
static_assert(suites[1].recipient_len == suites[1].nenc + wrapped_key_size);

std::uint16_t get_u16(const Byte* p) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) | p[1]);
}

std::uint32_t get_u32(const Byte* p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

struct Core {
    const SuiteDesc* suite = nullptr;
    std::uint16_t suite_id = 0;
    std::uint16_t recipient_count = 0;
    std::uint16_t ext_len = 0;
    std::uint32_t header_len = 0;
    std::size_t total_header = 0;
};

// Steps 3 and 4: header length limit (overflow-checked, u64) and the quick
// sanity bound. Returns the total header byte count (25 + header_len).
std::size_t check_header_length(std::uint32_t header_len, const Limits& lim) {
    const std::uint64_t total = static_cast<std::uint64_t>(fixed_prefix_size) + header_len;
    const std::uint64_t limit = std::min<std::uint64_t>(max_header_bytes_hard, lim.max_header_bytes);
    if (total > limit) fail(NativeErrorClass::limit_exceeded, "header length exceeds limit");
    if (header_len < header_len_sanity_min) fail(NativeErrorClass::malformed_header, "header length below minimum");
    return static_cast<std::size_t>(total);
}

// Steps 5-9, called with at least the 31-byte fixed prefix validated.
Core validate_tail(const Byte* p, std::uint32_t header_len, std::size_t total, const Limits& lim) {
    Core c;
    c.header_len = header_len;
    c.total_header = total;
    c.suite_id = get_u16(p + 25);
    c.suite = suite_by_id(c.suite_id);
    // NR-09: unregistered or unimplemented -> unsupported_suite before allowed_suites.
    if (c.suite == nullptr || !suite_implemented(c.suite_id))
        fail(NativeErrorClass::unsupported_suite, "suite id is not implemented");
    if (std::find(lim.allowed_suites.begin(), lim.allowed_suites.end(), c.suite->suite) == lim.allowed_suites.end())
        fail(NativeErrorClass::policy_rejected, "suite is not allowed by policy");
    c.recipient_count = get_u16(p + 27);
    if (c.recipient_count == 0) fail(NativeErrorClass::malformed_header, "zero recipients");
    if (c.recipient_count > std::min<std::size_t>(max_recipients_hard, lim.max_recipients))
        fail(NativeErrorClass::limit_exceeded, "recipient count exceeds limit");
    c.ext_len = get_u16(p + 29);
    if (c.ext_len > std::min<std::size_t>(max_ext_bytes_hard, lim.max_ext_bytes))
        fail(NativeErrorClass::limit_exceeded, "extension block exceeds limit");
    // Step 9: canonical equation evaluated in u64 after the caps above.
    const std::uint64_t expected = 38 + static_cast<std::uint64_t>(c.ext_len) +
                                   static_cast<std::uint64_t>(c.recipient_count) * c.suite->recipient_len;
    if (static_cast<std::uint64_t>(header_len) != expected)
        fail(NativeErrorClass::malformed_header, "non-canonical header length");
    return c;
}

// Steps 11 and 12 over the extension block.
void check_extension_policy(View ext_block, const Limits& lim) {
    const auto entries = parse_extension_entries(ext_block);
    for (const auto& e : entries) {
        if ((e.first & 0x8000) != 0) fail(NativeErrorClass::unsupported_critical_extension, "unknown critical extension");
    }
    if (lim.reject_unknown_noncritical_extensions && !entries.empty())
        fail(NativeErrorClass::policy_rejected, "extension block rejected by policy");
}

ParsedHeader finish_header(const Core& c, Bytes header, const Limits& lim) {
    ParsedHeader h;
    h.suite = c.suite;
    h.suite_id = c.suite_id;
    h.recipient_count = c.recipient_count;
    h.ext_len = c.ext_len;
    h.header_len = c.header_len;
    h.total_header = c.total_header;
    h.header = std::move(header);
    const std::size_t ext_off = 31;
    const std::size_t rec_off = ext_off + h.ext_len;
    const std::size_t rec_bytes = static_cast<std::size_t>(h.recipient_count) * h.suite->recipient_len;
    h.ext_block.assign(h.header.begin() + static_cast<std::ptrdiff_t>(ext_off),
                       h.header.begin() + static_cast<std::ptrdiff_t>(rec_off));
    h.records.assign(h.header.begin() + static_cast<std::ptrdiff_t>(rec_off),
                     h.header.begin() + static_cast<std::ptrdiff_t>(rec_off + rec_bytes));
    h.header_tag.assign(h.header.end() - static_cast<std::ptrdiff_t>(header_tag_size), h.header.end());
    // Step 11 (canonical TLVs) then step 12 (critical extensions).
    check_extension_policy(h.ext_block, lim);
    return h;
}

std::size_t read_into(std::istream& in, Byte* dst, std::size_t n) {
    in.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(n));
    const auto got = in.gcount();
    return got > 0 ? static_cast<std::size_t>(got) : 0;
}

} // namespace

const SuiteDesc* suite_by_id(std::uint16_t id) noexcept {
    for (const auto& s : suites) {
        if (s.id == id) return &s;
    }
    return nullptr;
}

const SuiteDesc* suite_by_enum(NativeSuite suite) noexcept {
    return suite_by_id(static_cast<std::uint16_t>(suite));
}

#ifdef BLOOM_SEAL_TESTING
namespace {
thread_local std::optional<std::vector<NativeSuite>> implemented_override;
}
void test_set_implemented_suites(std::vector<NativeSuite> s) { implemented_override = std::move(s); }
void test_clear_implemented_suites() { implemented_override.reset(); }
bool suite_implemented(std::uint16_t id) noexcept {
    if (suite_by_id(id) == nullptr) return false;
    if (!implemented_override.has_value()) return true;
    for (NativeSuite s : *implemented_override) {
        if (static_cast<std::uint16_t>(s) == id) return true;
    }
    return false;
}
#else
bool suite_implemented(std::uint16_t id) noexcept { return suite_by_id(id) != nullptr; }
#endif

// ---------------------------------------------------------------------------
// Layout arithmetic (§7.3.3).
// ---------------------------------------------------------------------------
Layout128 layout_u128(u128 ciphertext_len) {
    if (ciphertext_len < tag_size)
        fail(NativeErrorClass::invalid_payload_layout, "payload shorter than one AEAD tag");
    const u128 q = ciphertext_len - tag_size;
    const u128 k = q / full_chunk_ciphertext_size + 1;
    const std::uint64_t p_last = static_cast<std::uint64_t>(q % full_chunk_ciphertext_size);
    if (p_last > chunk_size)
        fail(NativeErrorClass::invalid_payload_layout, "non-canonical final chunk length");
    if (k > 1 && p_last == 0)
        fail(NativeErrorClass::invalid_payload_layout, "empty final chunk after non-empty chunks");
    return {k, p_last};
}

Layout layout_u64(std::uint64_t ciphertext_len) {
    const Layout128 l = layout_u128(static_cast<u128>(ciphertext_len));
    return {static_cast<std::uint64_t>(l.k), l.p_last};
}

std::uint64_t effective_max_chunks(const Limits& lim) {
    // lim.max_chunks is a u64, hence strictly below 2^88-1; the hard bound is
    // still applied conceptually as min(2^88-1, max_chunks).
    return lim.max_chunks;
}

void check_layout_cap(u128 k, u128 policy_max_chunks) {
    const u128 cap = std::min<u128>(max_chunks_hard, policy_max_chunks);
    if (k > cap) fail(NativeErrorClass::limit_exceeded, "chunk count exceeds min(2^88-1, policy.max_chunks)");
}

void check_layout_cap(u128 k, const Limits& lim) {
    check_layout_cap(k, static_cast<u128>(lim.max_chunks));
}

Layout128 payload_layout_u128(u128 ciphertext_len, u128 policy_max_chunks) {
    const Layout128 l = layout_u128(ciphertext_len);
    check_layout_cap(l.k, policy_max_chunks);
    return l;
}

Layout128 payload_layout_u128(u128 ciphertext_len, const Limits& lim) {
    return payload_layout_u128(ciphertext_len, static_cast<u128>(lim.max_chunks));
}

Layout payload_layout_u64(std::uint64_t ciphertext_len, const Limits& lim) {
    const Layout128 l = payload_layout_u128(static_cast<u128>(ciphertext_len), lim);
    return {static_cast<std::uint64_t>(l.k), l.p_last};
}

Nonce chunk_nonce(std::uint64_t index, bool final) {
    // 11-byte big-endian counter (index < 2^64 fits in the low 8 bytes; the
    // top 3 counter bytes are zero) followed by the final flag byte.
    Nonce n{};
    for (int j = 0; j < 8; ++j) n[10 - j] = static_cast<Byte>((index >> (8 * j)) & 0xff);
    n[11] = final ? 1 : 0;
    return n;
}

// ---------------------------------------------------------------------------
// Extension TLVs (§6.3).
// ---------------------------------------------------------------------------
std::vector<std::pair<std::uint16_t, std::pair<std::size_t, std::size_t>>> parse_extension_entries(View ext_block) {
    std::vector<std::pair<std::uint16_t, std::pair<std::size_t, std::size_t>>> entries;
    std::size_t pos = 0;
    std::uint16_t last_tag = 0;
    bool first = true;
    while (pos < ext_block.size()) {
        if (ext_block.size() - pos < 4) fail(NativeErrorClass::malformed_header, "truncated extension entry header");
        const std::uint16_t tag = get_u16(ext_block.data() + pos);
        const std::uint16_t len = get_u16(ext_block.data() + pos + 2);
        pos += 4;
        if (tag == 0 || (!first && tag <= last_tag))
            fail(NativeErrorClass::malformed_header, "extension tags not strictly ascending");
        if (ext_block.size() - pos < len) fail(NativeErrorClass::malformed_header, "truncated extension value");
        entries.push_back({tag, {pos, len}});
        pos += len;
        last_tag = tag;
        first = false;
    }
    return entries;
}

// ---------------------------------------------------------------------------
// Header parsing (steps 1-12).
// ---------------------------------------------------------------------------
ParsedHeader parse_header_bytes(View file, const Limits& lim) {
    if (file.size() < magic_size || !std::equal(magic.begin(), magic.end(), file.begin()))
        fail(NativeErrorClass::invalid_magic, "not a bloom-seal/format/v1 file");
    if (file.size() < fixed_prefix_size) fail(NativeErrorClass::malformed_header, "truncated header prefix");
    const std::uint32_t header_len = get_u32(file.data() + 21);
    const std::size_t total = check_header_length(header_len, lim);
    if (file.size() < 31) fail(NativeErrorClass::malformed_header, "truncated header fields");
    const Core c = validate_tail(file.data(), header_len, total, lim);
    if (file.size() < total) fail(NativeErrorClass::malformed_header, "truncated header");
    Bytes header(file.begin(), file.begin() + static_cast<std::ptrdiff_t>(total));
    return finish_header(c, std::move(header), lim);
}

ParsedHeader read_header(std::istream& in, const Limits& lim) {
    Byte prefix[31] = {};
    // Step 1: at least 21 bytes and exact magic.
    const std::size_t n21 = read_into(in, prefix, magic_size);
    if (n21 < magic_size || !std::equal(magic.begin(), magic.end(), prefix))
        fail(NativeErrorClass::invalid_magic, "not a bloom-seal/format/v1 file");
    // Step 2: at least 25 bytes.
    const std::size_t n4 = read_into(in, prefix + 21, 4);
    if (n4 < 4) fail(NativeErrorClass::malformed_header, "truncated header prefix");
    const std::uint32_t header_len = get_u32(prefix + 21);
    // Steps 3 and 4.
    const std::size_t total = check_header_length(header_len, lim);
    // Step 5: suite/count/ext_len readable.
    const std::size_t n6 = read_into(in, prefix + 25, 6);
    if (n6 < 6) fail(NativeErrorClass::malformed_header, "truncated header fields");
    // Steps 6-9.
    const Core c = validate_tail(prefix, header_len, total, lim);
    // Step 10: the whole declared header must be present.
    Bytes header(total);
    std::copy(prefix, prefix + 31, header.begin());
    const std::size_t remaining = total - 31;
    if (remaining != 0) {
        const std::size_t got = read_into(in, header.data() + 31, remaining);
        if (got < remaining) fail(NativeErrorClass::malformed_header, "truncated header");
    }
    // Steps 11-12.
    return finish_header(c, std::move(header), lim);
}

} // namespace bloom::seal::native
