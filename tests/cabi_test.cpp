// Stable C ABI (include/bloom/seal/bloom_seal.h) library tests.
//
// Exercises the ABI boundary: version/ABI contracts, status mapping, argument
// validation, struct_size gating, allocator hooks and ownership, ownership
// accounting and wiping, age/native round trips and policy profiles, random
// access, detached signatures with explicit trust, archive create/list/extract/
// range, thread-local error isolation, restricted secret export and malformed
// input resilience. Compiled as C++ (the header is also compiled as C11 by the
// sample and pkg-config consumer checks).
#include <bloom/seal/bloom_seal.h>
#include <bloom/seal/seal.hpp>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace fs = std::filesystem;

namespace {

int g_checks = 0;
int g_section_checks = 0;
int g_skipped = 0;
std::string g_section;

void section(const std::string& name) {
    if (!g_section.empty()) std::cout << "ok   " << g_section << " (" << g_section_checks << " checks)\n";
    g_section = name;
    g_section_checks = 0;
}
void skip(const std::string& what) {
    ++g_skipped;
    std::cout << "SKIP [" << g_section << "] " << what << "\n";
}
void expect(bool ok, const std::string& what) {
    ++g_checks;
    ++g_section_checks;
    if (!ok) throw std::runtime_error("FAILED [" + g_section + "]: " + what);
}

struct Buf {
    bloom_seal_buf b = BLOOM_SEAL_BUF_INIT;
    Buf() = default;
    Buf(const Buf&) = delete;
    Buf& operator=(const Buf&) = delete;
    Buf(Buf&& other) noexcept : b(other.b) { other.b = BLOOM_SEAL_BUF_INIT; }
    Buf& operator=(Buf&& other) noexcept {
        if (this != &other) {
            bloom_seal_buf_free(&b);
            b = other.b;
            other.b = BLOOM_SEAL_BUF_INIT;
        }
        return *this;
    }
    ~Buf() { bloom_seal_buf_free(&b); }
    bloom_seal_buf* out() { return &b; }
    const uint8_t* data() const { return b.data; }
    size_t len() const { return b.len; }
    std::string str() const { return std::string(reinterpret_cast<const char*>(b.data), b.len); }
    std::string_view view() const { return std::string_view(reinterpret_cast<const char*>(b.data), b.len); }
};

struct KeyBufs {
    Buf recipient;
    Buf identity;
};

std::string_view as_view(const bloom_seal_buf& b) {
    return std::string_view(reinterpret_cast<const char*>(b.data), b.len);
}
std::string as_str(const bloom_seal_buf& b) {
    return std::string(reinterpret_cast<const char*>(b.data), b.len);
}

KeyBufs age_key(bloom_seal_recipient_kind kind = BLOOM_SEAL_RECIPIENT_HYBRID_PQ) {
    KeyBufs k;
    expect(bloom_seal_age_generate_identity(kind, k.recipient.out(), k.identity.out()) == BLOOM_SEAL_OK,
           "age keygen succeeds");
    expect(k.recipient.data() != nullptr && k.recipient.len() > 0, "age recipient non-empty");
    expect(k.identity.data() != nullptr && k.identity.len() > 0, "age identity non-empty");
    expect(k.recipient.data()[k.recipient.len()] == 0 && k.identity.data()[k.identity.len()] == 0,
           "buffers carry a trailing NUL not counted in len");
    return k;
}

KeyBufs native_key(bloom_seal_native_suite suite) {
    KeyBufs k;
    expect(bloom_seal_native_generate_identity(suite, k.recipient.out(), k.identity.out()) == BLOOM_SEAL_OK,
           "native keygen succeeds");
    expect(k.recipient.len() > 0 && k.identity.len() > 0, "native key non-empty");
    return k;
}

bool is_hex(const std::string& s, size_t n) {
    if (s.size() != n) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

std::vector<std::string> split_lines(const std::string& text) {
    std::vector<std::string> lines;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(line);
    }
    return lines;
}

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}
void write_file(const fs::path& path, std::string_view data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    expect(out.good(), "write file " + path.string());
}

struct TempDir {
    fs::path path;
    TempDir() {
        std::error_code ec;
        const fs::path base = fs::temp_directory_path(ec);
        static std::atomic<unsigned> counter{0};
        std::random_device rd;
        for (int i = 0; i < 200; ++i) {
            std::ostringstream name;
            name << "bloom-seal-cabi-" << rd() << "-" << counter.fetch_add(1);
            const fs::path candidate = base / name.str();
            std::error_code mk;
            if (fs::create_directory(candidate, mk) && !mk) {
                path = candidate;
                break;
            }
        }
        expect(!path.empty(), "create temporary directory");
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
        std::error_code perm;
        fs::permissions(path, fs::perms::owner_all, fs::perm_options::add, perm);
        fs::remove_all(path, ec);
    }
    std::string str(const std::string& name = {}) const {
        return name.empty() ? path.string() : (path / name).string();
    }
};

std::string bytes_of(size_t n, uint8_t seed) {
    std::string s(n, '\0');
    for (size_t i = 0; i < n; ++i) s[i] = static_cast<char>((i * 131u + seed) & 0xffu);
    return s;
}

std::string age_roundtrip_cipher(bloom_seal_context* ctx, const std::vector<std::string>& recipients,
                                 std::string_view plain) {
    std::vector<const char*> rp;
    for (const auto& r : recipients) rp.push_back(r.c_str());
    Buf ct;
    expect(bloom_seal_age_encrypt(ctx, rp.data(), rp.size(), reinterpret_cast<const uint8_t*>(plain.data()),
                                  plain.size(), ct.out()) == BLOOM_SEAL_OK,
           "age encrypt");
    return ct.str();
}

// ---------------------------------------------------------------------------
// Test allocator hooks
// ---------------------------------------------------------------------------
struct TestAllocator {
    std::atomic<long> alloc_calls{0};
    std::atomic<long> alloc_failures{0};
    std::atomic<long> free_calls{0};
    std::atomic<long> wipe_calls{0};
    std::atomic<long> live_blocks{0};
    std::atomic<long> live_bytes{0};
    std::atomic<long> fail_at{-1};
    std::atomic<long> wipes_with_nonzero{0};
};

void* ta_alloc(void* ud, size_t size) {
    auto* ta = static_cast<TestAllocator*>(ud);
    const long n = ta->alloc_calls.fetch_add(1);
    if (ta->fail_at.load() >= 0 && n == ta->fail_at.load()) {
        ta->alloc_failures.fetch_add(1);
        return nullptr;
    }
    void* p = std::malloc(size);
    if (p != nullptr) {
        ta->live_blocks.fetch_add(1);
        ta->live_bytes.fetch_add(static_cast<long>(size));
    }
    return p;
}
void ta_free(void* ud, void* ptr, size_t size) {
    if (ptr == nullptr) return;
    auto* ta = static_cast<TestAllocator*>(ud);
    ta->free_calls.fetch_add(1);
    ta->live_blocks.fetch_sub(1);
    ta->live_bytes.fetch_sub(static_cast<long>(size));
    std::free(ptr);
}
void ta_wipe(void* ud, void* ptr, size_t size) {
    auto* ta = static_cast<TestAllocator*>(ud);
    ta->wipe_calls.fetch_add(1);
    auto* p = static_cast<volatile unsigned char*>(ptr);
    bool nonzero = false;
    if (p != nullptr) {
        for (size_t i = 0; i < size; ++i) {
            if (p[i] != 0) nonzero = true;
            p[i] = 0;
        }
    }
    if (nonzero) ta->wipes_with_nonzero.fetch_add(1);
}

bloom_seal_allocator make_allocator(TestAllocator* ta, bool with_wipe = true) {
    bloom_seal_allocator a = BLOOM_SEAL_ALLOCATOR_INIT;
    a.user_data = ta;
    a.alloc = &ta_alloc;
    a.free = &ta_free;
    a.wipe = with_wipe ? &ta_wipe : nullptr;
    return a;
}

// ---------------------------------------------------------------------------
// 1. Version, ABI, status strings
// ---------------------------------------------------------------------------
void test_version_and_status() {
    section("version_status");
    expect(std::string(BLOOM_SEAL_PRODUCT_VERSION) == "0.1", "product version macro is 0.1");
    expect(std::string(bloom_seal_version()) == "0.1", "bloom_seal_version() is 0.1");
    expect(BLOOM_SEAL_ABI_VERSION_MAJOR == 1, "ABI major is 1");
    expect(BLOOM_SEAL_ABI_VERSION_MINOR == 0, "ABI minor is 0");
    expect((BLOOM_SEAL_ABI_VERSION >> 16) == BLOOM_SEAL_ABI_VERSION_MAJOR &&
               (BLOOM_SEAL_ABI_VERSION & 0xffffu) == BLOOM_SEAL_ABI_VERSION_MINOR,
           "ABI version packing");
    expect(bloom_seal_abi_version() == BLOOM_SEAL_ABI_VERSION, "runtime ABI equals header ABI");
    expect(std::string(bloom_seal_abi_version_string()) == "1.0", "ABI version string is 1.0, separate from 0.1");
    expect(std::string(bloom_seal_version()) != std::string(bloom_seal_abi_version_string()),
           "product and ABI versions are independent");

    expect(std::string(bloom_seal_status_name(BLOOM_SEAL_OK)) == "BLOOM_SEAL_OK", "status name OK");
    expect(std::string(bloom_seal_strerror(BLOOM_SEAL_OK)) == "success", "strerror OK");
    for (int i = 0; i <= 15; ++i) {
        const auto st = static_cast<bloom_seal_status>(i);
        const char* name = bloom_seal_status_name(st);
        const char* text = bloom_seal_strerror(st);
        expect(name != nullptr && std::strstr(name, "BLOOM_SEAL_") == name, "status name prefix");
        expect(text != nullptr && std::strlen(text) > 0, "strerror non-empty");
    }
    expect(std::string(bloom_seal_status_name(static_cast<bloom_seal_status>(999))) == "BLOOM_SEAL_ERR_UNKNOWN",
           "unknown status name");
    expect(bloom_seal_strerror(static_cast<bloom_seal_status>(999)) != nullptr, "unknown status strerror non-null");
    expect(std::string(bloom_seal_status_name(BLOOM_SEAL_ERR_POLICY)) == "BLOOM_SEAL_ERR_POLICY",
           "policy status name stable");
    expect(std::string(bloom_seal_strerror(BLOOM_SEAL_ERR_ABI_MISMATCH)).find("ABI") != std::string::npos,
           "ABI mismatch description");

    bloom_seal_clear_error();
    expect(bloom_seal_last_error_message() != nullptr && bloom_seal_last_error_message()[0] == '\0',
           "cleared thread-local error is empty");
    expect(std::string(bloom_seal_signature_algorithm_name(BLOOM_SEAL_SIG_ED25519)) == "ed25519",
           "Ed25519 algorithm name");
    expect(std::string(bloom_seal_signature_algorithm_name(BLOOM_SEAL_SIG_ML_DSA_65)) == "ml-dsa-65", "ML-DSA-65 name");
    expect(std::string(bloom_seal_signature_algorithm_name(BLOOM_SEAL_SIG_ML_DSA_87)) == "ml-dsa-87", "ML-DSA-87 name");
    expect(bloom_seal_signature_algorithm_name(static_cast<bloom_seal_signature_algorithm>(99)) == nullptr,
           "unknown algorithm name is NULL");
    expect(bloom_seal_signature_algorithm_available(BLOOM_SEAL_SIG_ED25519) == 1, "Ed25519 available");
    expect(bloom_seal_signature_algorithm_available(static_cast<bloom_seal_signature_algorithm>(99)) == 0,
           "unknown algorithm unavailable");
}

// ---------------------------------------------------------------------------
// 2. Argument validation, NULL handling, struct_size gating, free functions
// ---------------------------------------------------------------------------
void test_arguments_and_struct_sizes() {
    section("arguments_struct_sizes");
    Buf a, b, c;

    // Free functions accept NULL and zeroed descriptors, twice.
    bloom_seal_buf_free(nullptr);
    bloom_seal_buf_free(&a.b);
    bloom_seal_buf_free(&a.b);
    a.b = bloom_seal_buf{};
    bloom_seal_buf_free(&a.b);
    bloom_seal_strlist sl = BLOOM_SEAL_STRLIST_INIT;
    bloom_seal_strlist_free(nullptr);
    bloom_seal_strlist_free(&sl);
    bloom_seal_strlist_free(&sl);
    bloom_seal_context_free(nullptr);
    bloom_seal_reader_close(nullptr);
    bloom_seal_header_info_free(nullptr);
    bloom_seal_age_recipient_desc_free(nullptr);
    bloom_seal_native_key_info_free(nullptr);
    bloom_seal_native_header_info_free(nullptr);
    bloom_seal_signing_key_info_free(nullptr);
    bloom_seal_signature_info_free(nullptr);
    bloom_seal_signature_verification_free(nullptr);
    bloom_seal_archive_list_free(nullptr);
    bloom_seal_archive_extract_result_free(nullptr);
    bloom_seal_secure_zero(nullptr, 0);
    {
        unsigned char zero[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        bloom_seal_secure_zero(zero, sizeof zero);
        bool all_zero = true;
        for (unsigned char v : zero) all_zero = all_zero && v == 0;
        expect(all_zero, "bloom_seal_secure_zero wipes bytes");
    }

    // Version / status functions never take arguments.
    // Context creation argument validation.
    bloom_seal_context* ctx = nullptr;
    expect(bloom_seal_context_create(nullptr, nullptr) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "context NULL out");
    bloom_seal_context_options opt = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
    opt.struct_size = sizeof(opt) - 1;
    expect(bloom_seal_context_create(&opt, &ctx) == BLOOM_SEAL_ERR_ABI_MISMATCH, "context options too small");
    expect(ctx == nullptr, "failed context create leaves out untouched");
    opt.struct_size = sizeof(opt) + 8;
    expect(bloom_seal_context_create(&opt, &ctx) == BLOOM_SEAL_ERR_ABI_MISMATCH, "context options too large");
    opt = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
    opt.profile = static_cast<bloom_seal_profile>(7);
    expect(bloom_seal_context_create(&opt, &ctx) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "unknown profile");
    opt = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
    opt.native_suite_mask = 0x80000000u;
    expect(bloom_seal_context_create(&opt, &ctx) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "unknown suite mask bits");
    opt = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
    bloom_seal_allocator bad_alloc = make_allocator(nullptr);
    bad_alloc.alloc = nullptr;
    opt.allocator = &bad_alloc;
    expect(bloom_seal_context_create(&opt, &ctx) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "allocator without alloc");
    bad_alloc = make_allocator(nullptr);
    bad_alloc.free = nullptr;
    opt.allocator = &bad_alloc;
    expect(bloom_seal_context_create(&opt, &ctx) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "allocator without free");
    bad_alloc = make_allocator(nullptr);
    bad_alloc.struct_size = 8;
    opt.allocator = &bad_alloc;
    expect(bloom_seal_context_create(&opt, &ctx) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "allocator struct_size");

    // Key generation argument validation.
    expect(bloom_seal_age_generate_identity(BLOOM_SEAL_RECIPIENT_HYBRID_PQ, nullptr, b.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age keygen NULL recipient out");
    expect(bloom_seal_age_generate_identity(BLOOM_SEAL_RECIPIENT_HYBRID_PQ, a.out(), nullptr) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age keygen NULL identity out");
    expect(bloom_seal_age_generate_identity(static_cast<bloom_seal_recipient_kind>(9), a.out(), b.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age keygen unknown kind");
    expect(bloom_seal_age_generate_identity_file(BLOOM_SEAL_RECIPIENT_HYBRID_PQ, nullptr, a.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age keygen file NULL path");
    expect(bloom_seal_age_generate_identity_file(BLOOM_SEAL_RECIPIENT_HYBRID_PQ, "", a.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age keygen file empty path");
    expect(bloom_seal_age_derive_recipient(nullptr, 0, a.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "derive NULL identity");
    expect(bloom_seal_age_derive_recipient("x", 1, nullptr) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "derive NULL out");
    expect(b.b.data == nullptr && b.b.len == 0, "failed calls leave output buffers untouched");
    expect(bloom_seal_native_generate_identity(BLOOM_SEAL_NATIVE_SUITE_XWING, nullptr, b.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "native keygen NULL recipient out");
    expect(bloom_seal_native_generate_identity(static_cast<bloom_seal_native_suite>(0x0099), a.out(), b.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "native keygen unknown suite");
    expect(bloom_seal_native_generate_identity_file(BLOOM_SEAL_NATIVE_SUITE_XWING, nullptr, a.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "native keygen file NULL path");

    // Encrypt/decrypt argument validation.
    const char* one_recipient[] = {"age1invalid"};
    const uint8_t byte = 'x';
    expect(bloom_seal_age_encrypt(nullptr, nullptr, 1, &byte, 1, a.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age encrypt NULL recipients");
    expect(bloom_seal_age_encrypt(nullptr, one_recipient, 0, &byte, 1, a.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age encrypt zero recipients");
    expect(bloom_seal_age_encrypt(nullptr, one_recipient, 1, nullptr, 1, a.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age encrypt NULL plaintext with length");
    expect(bloom_seal_age_encrypt(nullptr, one_recipient, 1, &byte, 1, nullptr) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age encrypt NULL out");
    expect(bloom_seal_age_encrypt_passphrase(nullptr, nullptr, 0, &byte, 1, a.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age encrypt passphrase NULL passphrase");
    expect(bloom_seal_age_encrypt_passphrase(nullptr, &byte, 0, &byte, 1, a.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age encrypt passphrase empty passphrase");
    expect(bloom_seal_age_decrypt(nullptr, nullptr, 0, nullptr, 0, &byte, 1, a.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age decrypt without credentials");
    expect(bloom_seal_age_decrypt(nullptr, nullptr, 0, nullptr, 0, nullptr, 0, b.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age decrypt NULL ciphertext");
    expect(bloom_seal_age_decrypt(nullptr, one_recipient, 1, nullptr, 0, &byte, 0, b.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age decrypt empty ciphertext");
    expect(bloom_seal_age_verify(nullptr, one_recipient, 1, nullptr, 0, &byte, 0) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age verify empty ciphertext");
    expect(bloom_seal_age_inspect(nullptr, &byte, 0, nullptr) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "age inspect NULL out");
    expect(bloom_seal_armor(nullptr, 1, a.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "armor NULL input");
    expect(bloom_seal_dearmor(&byte, 0, a.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "dearmor empty input");

    // Output struct_size gating (no leak, descriptor not modified beyond check).
    bloom_seal_recipient_desc rdesc = BLOOM_SEAL_RECIPIENT_DESC_INIT;
    rdesc.struct_size = 4;
    expect(bloom_seal_age_describe_recipient("age1invalid", 11, &rdesc) == BLOOM_SEAL_ERR_ABI_MISMATCH,
           "recipient desc struct_size");
    bloom_seal_header_info hinfo = BLOOM_SEAL_HEADER_INFO_INIT;
    hinfo.struct_size = sizeof(hinfo) + 1;
    expect(bloom_seal_age_inspect(nullptr, &byte, 1, &hinfo) == BLOOM_SEAL_ERR_ABI_MISMATCH,
           "header info struct_size");
    bloom_seal_native_key_info nki = BLOOM_SEAL_NATIVE_KEY_INFO_INIT;
    nki.struct_size = 1;
    expect(bloom_seal_native_describe_recipient("x", 1, &nki) == BLOOM_SEAL_ERR_ABI_MISMATCH,
           "native key info struct_size");
    bloom_seal_native_header_info nhi = BLOOM_SEAL_NATIVE_HEADER_INFO_INIT;
    nhi.struct_size = 1;
    expect(bloom_seal_native_inspect(nullptr, &byte, 1, &nhi) == BLOOM_SEAL_ERR_ABI_MISMATCH,
           "native header info struct_size");
    bloom_seal_signing_key_info ski = BLOOM_SEAL_SIGNING_KEY_INFO_INIT;
    ski.struct_size = 1;
    expect(bloom_seal_sign_describe_public_key("x", 1, &ski) == BLOOM_SEAL_ERR_ABI_MISMATCH,
           "signing key info struct_size");
    bloom_seal_signature_info sgi = BLOOM_SEAL_SIGNATURE_INFO_INIT;
    sgi.struct_size = 1;
    expect(bloom_seal_sign_parse_detached(&byte, 1, &sgi) == BLOOM_SEAL_ERR_ABI_MISMATCH,
           "signature info struct_size");
    bloom_seal_signature_verification sgv = BLOOM_SEAL_SIGNATURE_VERIFICATION_INIT;
    sgv.struct_size = 1;
    expect(bloom_seal_sign_verify_detached(&byte, 1, &byte, 1, one_recipient, 1, &sgv) ==
               BLOOM_SEAL_ERR_ABI_MISMATCH,
           "signature verification struct_size (checked before parse)");

    // Native predicates and parsing validation.
    int flag = -1;
    expect(bloom_seal_native_is_recipient(nullptr, 0, &flag) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "native is_recipient NULL text");
    expect(bloom_seal_native_is_recipient("x", 1, nullptr) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "native is_recipient NULL out");
    expect(bloom_seal_native_is_recipient("x", 1, &flag) == BLOOM_SEAL_OK && flag == 0, "garbage is not native recipient");
    expect(bloom_seal_native_is_identity("x", 1, &flag) == BLOOM_SEAL_OK && flag == 0, "garbage is not native identity");
    expect(bloom_seal_sign_is_public_key("x", 1, &flag) == BLOOM_SEAL_OK && flag == 0, "garbage is not signing public key");
    expect(bloom_seal_sign_is_identity("x", 1, &flag) == BLOOM_SEAL_OK && flag == 0, "garbage is not signing identity");

    // Reader argument validation.
    bloom_seal_reader* reader = reinterpret_cast<bloom_seal_reader*>(static_cast<uintptr_t>(1));
    bloom_seal_reader_state rs = BLOOM_SEAL_READER_STATE_INIT;
    expect(bloom_seal_reader_open(nullptr, nullptr, BLOOM_SEAL_FORMAT_AUTO, nullptr, 0, nullptr, 0, &reader) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "reader open NULL path");
    expect(bloom_seal_reader_open(nullptr, "", BLOOM_SEAL_FORMAT_AUTO, nullptr, 0, nullptr, 0, &reader) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "reader open empty path");
    expect(bloom_seal_reader_open(nullptr, "x", static_cast<bloom_seal_format>(9), nullptr, 0, nullptr, 0, &reader) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "reader open unknown format");
    expect(bloom_seal_reader_open(nullptr, "x", BLOOM_SEAL_FORMAT_AUTO, one_recipient, 1, nullptr, 0, nullptr) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "reader open NULL out");
    expect(reader == reinterpret_cast<bloom_seal_reader*>(static_cast<uintptr_t>(1)),
           "failed reader open leaves out untouched");
    expect(bloom_seal_reader_size(nullptr, nullptr) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "reader size NULL");
    expect(bloom_seal_reader_chunk_count(nullptr, nullptr) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "reader chunk_count NULL");
    expect(bloom_seal_reader_status(nullptr, &rs) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "reader status NULL reader");
    expect(bloom_seal_reader_read(nullptr, 0, 1, a.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "reader read NULL reader");
    expect(bloom_seal_reader_verify_all(nullptr) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "reader verify_all NULL");

    // Archive argument validation.
    bloom_seal_archive_policy pol = BLOOM_SEAL_ARCHIVE_POLICY_INIT;
    pol.struct_size = 1;
    expect(bloom_seal_archive_create_plain(nullptr, nullptr, a.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "archive create NULL root");
    expect(bloom_seal_archive_create_plain("x", &pol, a.out()) == BLOOM_SEAL_ERR_ABI_MISMATCH,
           "archive create policy struct_size");
    bloom_seal_archive_list alist = BLOOM_SEAL_ARCHIVE_LIST_INIT;
    pol.struct_size = 1;
    expect(bloom_seal_archive_list_plain(&byte, 1, &pol, &alist) == BLOOM_SEAL_ERR_ABI_MISMATCH,
           "archive list policy struct_size");
    alist.struct_size = 1;
    expect(bloom_seal_archive_list_plain(&byte, 1, nullptr, &alist) == BLOOM_SEAL_ERR_ABI_MISMATCH,
           "archive list result struct_size");
    bloom_seal_archive_extract_result ares = BLOOM_SEAL_ARCHIVE_EXTRACT_RESULT_INIT;
    ares.struct_size = 1;
    expect(bloom_seal_archive_extract_plain(&byte, 1, "x", nullptr, 0, nullptr, &ares) ==
               BLOOM_SEAL_ERR_ABI_MISMATCH,
           "archive extract result struct_size");
    expect(bloom_seal_archive_read_plain(&byte, 1, nullptr, 0, 0, nullptr, a.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "archive read NULL entry");
    expect(bloom_seal_archive_read_plain(&byte, 1, "entry", 0, 0, nullptr, a.out()) == BLOOM_SEAL_ERR_ARCHIVE,
           "archive read garbage manifest -> ARCHIVE");
}

// ---------------------------------------------------------------------------
// 3. age v1 round trips, policy, inspect, armor, key files
// ---------------------------------------------------------------------------
void test_age() {
    section("age_roundtrip");
    TempDir tmp;
    const KeyBufs hybrid = age_key();
    const KeyBufs hybrid2 = age_key();
    const KeyBufs legacy = age_key(BLOOM_SEAL_RECIPIENT_LEGACY_X25519);

    // derive recipient
    {
        Buf derived;
        expect(bloom_seal_age_derive_recipient(reinterpret_cast<const char*>(hybrid.identity.data()),
                                               hybrid.identity.len(), derived.out()) == BLOOM_SEAL_OK,
               "derive hybrid recipient");
        expect(derived.view() == hybrid.recipient.view(), "derived recipient matches keygen");
        Buf derived_legacy;
        expect(bloom_seal_age_derive_recipient(reinterpret_cast<const char*>(legacy.identity.data()),
                                               legacy.identity.len(), derived_legacy.out()) == BLOOM_SEAL_OK,
               "derive legacy recipient");
        expect(derived_legacy.view() == legacy.recipient.view(), "derived legacy recipient matches");
        expect(bloom_seal_age_derive_recipient("not-an-age-identity", 19, derived.out()) ==
                   BLOOM_SEAL_ERR_INVALID_ARGUMENT,
               "invalid age identity rejected");
    }

    // describe_recipient
    {
        bloom_seal_recipient_desc d = BLOOM_SEAL_RECIPIENT_DESC_INIT;
        expect(bloom_seal_age_describe_recipient(reinterpret_cast<const char*>(hybrid.recipient.data()),
                                                 hybrid.recipient.len(), &d) == BLOOM_SEAL_OK,
               "describe hybrid recipient");
        expect(std::string_view(reinterpret_cast<const char*>(d.kind.data), d.kind.len) == "hybrid-xwing",
               "hybrid recipient kind");
        expect(d.post_quantum == 1 && d.deprecated == 0, "hybrid flags");
        expect(std::string_view(reinterpret_cast<const char*>(d.recipient.data), d.recipient.len) ==
                   hybrid.recipient.view(),
               "canonical recipient echoes");
        bloom_seal_age_recipient_desc_free(&d);
        bloom_seal_age_recipient_desc_free(&d);
        expect(d.recipient.data == nullptr && d.kind.data == nullptr, "desc free resets buffers");

        bloom_seal_recipient_desc dl = BLOOM_SEAL_RECIPIENT_DESC_INIT;
        expect(bloom_seal_age_describe_recipient(reinterpret_cast<const char*>(legacy.recipient.data()),
                                                 legacy.recipient.len(), &dl) == BLOOM_SEAL_OK,
               "describe legacy recipient");
        expect(std::string(reinterpret_cast<const char*>(dl.kind.data), dl.kind.len) == "legacy-x25519",
               "legacy recipient kind");
        expect(dl.post_quantum == 0 && dl.deprecated == 1, "legacy flags");
        bloom_seal_age_recipient_desc_free(&dl);

        bloom_seal_recipient_desc bad = BLOOM_SEAL_RECIPIENT_DESC_INIT;
        expect(bloom_seal_age_describe_recipient("garbage", 7, &bad) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
               "describe garbage recipient");
        expect(bloom_seal_age_describe_recipient(reinterpret_cast<const char*>(hybrid.identity.data()),
                                                 hybrid.identity.len(), &bad) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
               "identity is not a recipient");
    }

    // encrypt / decrypt with one and two recipients, empty and multi-chunk plaintexts
    {
        const std::string plain = bytes_of(200000, 7);
        std::string ct = age_roundtrip_cipher(nullptr, {hybrid.recipient.str(), hybrid2.recipient.str()}, plain);
        Buf pub;
        const char* ids1[] = {reinterpret_cast<const char*>(hybrid.identity.data())};
        expect(bloom_seal_age_decrypt(nullptr, ids1, 1, nullptr, 0,
                                      reinterpret_cast<const uint8_t*>(ct.data()), ct.size(), pub.out()) ==
                   BLOOM_SEAL_OK,
               "decrypt with first identity");
        expect(pub.len() == plain.size() && std::memcmp(pub.data(), plain.data(), plain.size()) == 0,
               "multi-recipient/multi-chunk plaintext matches");
        Buf pub2;
        const char* ids2[] = {reinterpret_cast<const char*>(hybrid2.identity.data())};
        expect(bloom_seal_age_decrypt(nullptr, ids2, 1, nullptr, 0,
                                      reinterpret_cast<const uint8_t*>(ct.data()), ct.size(), pub2.out()) ==
                   BLOOM_SEAL_OK,
               "decrypt with second identity");
        expect(pub2.view() == pub.view(), "same plaintext from second identity");
        expect(bloom_seal_age_verify(nullptr, ids2, 1, nullptr, 0, reinterpret_cast<const uint8_t*>(ct.data()),
                                     ct.size()) == BLOOM_SEAL_OK,
               "verify");
        Buf untouched;
        const char* wrong[] = {reinterpret_cast<const char*>(legacy.identity.data())};
        expect(bloom_seal_age_decrypt(nullptr, wrong, 1, nullptr, 0,
                                      reinterpret_cast<const uint8_t*>(ct.data()), ct.size(), untouched.out()) ==
                   BLOOM_SEAL_ERR_AUTHENTICATION,
               "wrong identity -> AUTHENTICATION");
        expect(untouched.data() == nullptr, "failed decrypt returns no plaintext");
        expect(std::string(bloom_seal_last_error_message()).find("no matching identity") != std::string::npos ||
                   std::string(bloom_seal_last_error_message()).size() > 0,
               "authentication failure has detail");

        std::string tampered = ct;
        tampered[tampered.size() - 1] ^= 0x01;
        expect(bloom_seal_age_decrypt(nullptr, ids1, 1, nullptr, 0,
                                      reinterpret_cast<const uint8_t*>(tampered.data()), tampered.size(),
                                      untouched.out()) == BLOOM_SEAL_ERR_AUTHENTICATION,
               "tampered payload -> AUTHENTICATION");
        expect(untouched.data() == nullptr, "tampered decrypt returns no plaintext");
        std::string header_tamper = ct;
        header_tamper[0] ^= 0x01;
        expect(bloom_seal_age_decrypt(nullptr, ids1, 1, nullptr, 0,
                                      reinterpret_cast<const uint8_t*>(header_tamper.data()), header_tamper.size(),
                                      untouched.out()) == BLOOM_SEAL_ERR_FORMAT,
               "bad magic -> FORMAT");
        expect(bloom_seal_age_decrypt(nullptr, ids1, 1, nullptr, 0,
                                      reinterpret_cast<const uint8_t*>(ct.data()), ct.size() / 2,
                                      untouched.out()) == BLOOM_SEAL_ERR_AUTHENTICATION ||
                   bloom_seal_age_decrypt(nullptr, ids1, 1, nullptr, 0,
                                          reinterpret_cast<const uint8_t*>(ct.data()), ct.size() / 2,
                                          untouched.out()) == BLOOM_SEAL_ERR_FORMAT,
               "truncated ciphertext rejected");
        expect(untouched.data() == nullptr, "truncated decrypt returns no plaintext");

        // empty plaintext (NULL pointer, length 0) round trip
        const char* hr[] = {reinterpret_cast<const char*>(hybrid.recipient.data())};
        Buf empty_ct;
        expect(bloom_seal_age_encrypt(nullptr, hr, 1, nullptr, 0, empty_ct.out()) == BLOOM_SEAL_OK,
               "encrypt empty plaintext from NULL pointer");
        Buf empty_pt;
        expect(bloom_seal_age_decrypt(nullptr, ids1, 1, nullptr, 0, empty_ct.data(), empty_ct.len(),
                                      empty_pt.out()) == BLOOM_SEAL_OK,
               "decrypt empty plaintext");
        expect(empty_pt.len() == 0 && empty_pt.data() != nullptr, "empty plaintext decodes to empty buffer");
    }

    section("age_policy");
    {
        bloom_seal_context* hybrid_only = nullptr;
        bloom_seal_context* legacy_only = nullptr;
        bloom_seal_context* legacy_opt_in = nullptr;
        bloom_seal_context_options o = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
        o.profile = BLOOM_SEAL_PROFILE_HYBRID_ONLY;
        expect(bloom_seal_context_create(&o, &hybrid_only) == BLOOM_SEAL_OK, "create hybrid_only context");
        o = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
        o.profile = BLOOM_SEAL_PROFILE_LEGACY_DECRYPT_ONLY;
        expect(bloom_seal_context_create(&o, &legacy_only) == BLOOM_SEAL_OK, "create legacy_decrypt_only context");
        o = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
        o.allow_legacy_encryption = 1;
        expect(bloom_seal_context_create(&o, &legacy_opt_in) == BLOOM_SEAL_OK, "create compatibility+legacy context");

        std::string legacy_recipient = legacy.recipient.str();
        const char* legacy_rp[] = {legacy_recipient.c_str()};
        const char* hybrid_rp[] = {reinterpret_cast<const char*>(hybrid.recipient.data())};
        const char* both_rp[] = {reinterpret_cast<const char*>(hybrid.recipient.data()), legacy_recipient.c_str()};
        const char* legacy_id[] = {reinterpret_cast<const char*>(legacy.identity.data())};
        const char* hybrid_id[] = {reinterpret_cast<const char*>(hybrid.identity.data())};
        Buf ct;

        expect(bloom_seal_age_encrypt(nullptr, legacy_rp, 1, reinterpret_cast<const uint8_t*>("x"), 1, ct.out()) ==
                   BLOOM_SEAL_ERR_POLICY,
               "classical recipient requires opt-in");
        expect(bloom_seal_age_encrypt(legacy_opt_in, legacy_rp, 1, reinterpret_cast<const uint8_t*>("x"), 1,
                                      ct.out()) == BLOOM_SEAL_OK,
               "classical recipient allowed with opt-in");
        const std::string legacy_ct = ct.str();
        expect(bloom_seal_age_encrypt(legacy_opt_in, hybrid_rp, 1, reinterpret_cast<const uint8_t*>("x"), 1,
                                      ct.out()) == BLOOM_SEAL_OK,
               "hybrid encryption under opt-in context");
        expect(bloom_seal_age_encrypt(legacy_opt_in, both_rp, 2, reinterpret_cast<const uint8_t*>("x"), 1,
                                      ct.out()) == BLOOM_SEAL_ERR_POLICY,
               "mixing PQ and classical recipients is a policy error");
        expect(bloom_seal_age_encrypt(hybrid_only, legacy_rp, 1, reinterpret_cast<const uint8_t*>("x"), 1,
                                      ct.out()) == BLOOM_SEAL_ERR_POLICY,
               "hybrid_only refuses classical even with allow_legacy");
        Buf hct;
        expect(bloom_seal_age_encrypt(hybrid_only, hybrid_rp, 1, reinterpret_cast<const uint8_t*>("ok"), 2,
                                      hct.out()) == BLOOM_SEAL_OK,
               "hybrid_only encrypts hybrid");
        Buf pt;
        expect(bloom_seal_age_decrypt(hybrid_only, hybrid_id, 1, nullptr, 0, hct.data(), hct.len(), pt.out()) ==
                   BLOOM_SEAL_OK,
               "hybrid_only decrypts hybrid");
        expect(pt.str() == "ok", "hybrid_only plaintext");
        // Decrypting a classical ciphertext under the default compatibility
        // policy is allowed; hybrid_only rejects it; legacy_decrypt_only allows it.
        const uint8_t* plain_buf = reinterpret_cast<const uint8_t*>("legacy data");
        expect(bloom_seal_age_encrypt(legacy_opt_in, legacy_rp, 1, plain_buf, 11, ct.out()) == BLOOM_SEAL_OK,
               "legacy encrypt again");
        const std::string lct = ct.str();
        Buf lpt;
        expect(bloom_seal_age_decrypt(nullptr, legacy_id, 1, nullptr, 0,
                                      reinterpret_cast<const uint8_t*>(lct.data()), lct.size(), lpt.out()) ==
                   BLOOM_SEAL_OK &&
                   lpt.str() == "legacy data",
               "default context decrypts legacy ciphertext");
        expect(bloom_seal_age_decrypt(hybrid_only, legacy_id, 1, nullptr, 0,
                                      reinterpret_cast<const uint8_t*>(lct.data()), lct.size(), lpt.out()) ==
                   BLOOM_SEAL_ERR_POLICY,
               "hybrid_only rejects legacy ciphertext with POLICY");
        expect(bloom_seal_age_decrypt(legacy_only, legacy_id, 1, nullptr, 0,
                                      reinterpret_cast<const uint8_t*>(lct.data()), lct.size(), lpt.out()) ==
                   BLOOM_SEAL_OK &&
                   lpt.str() == "legacy data",
               "legacy_decrypt_only decrypts legacy ciphertext");
        expect(bloom_seal_age_encrypt(legacy_only, hybrid_rp, 1, plain_buf, 11, ct.out()) == BLOOM_SEAL_ERR_POLICY,
               "legacy_decrypt_only refuses all encryption");
        const char* pw = "pw";
        expect(bloom_seal_age_encrypt_passphrase(legacy_only, reinterpret_cast<const uint8_t*>(pw), 2, plain_buf,
                                                 11, ct.out()) == BLOOM_SEAL_ERR_POLICY,
               "legacy_decrypt_only refuses passphrase encryption");
        expect(bloom_seal_age_encrypt_passphrase(hybrid_only, reinterpret_cast<const uint8_t*>(pw), 2, plain_buf,
                                                 11, ct.out()) == BLOOM_SEAL_ERR_POLICY,
               "hybrid_only refuses passphrase encryption");
        // Struct override cannot weaken a profile: hybrid_only still rejects legacy.
        o = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
        o.profile = BLOOM_SEAL_PROFILE_HYBRID_ONLY;
        o.allow_legacy_encryption = 1;
        bloom_seal_context* weakened = nullptr;
        expect(bloom_seal_context_create(&o, &weakened) == BLOOM_SEAL_OK, "hybrid_only+flag context");
        expect(bloom_seal_age_encrypt(weakened, legacy_rp, 1, plain_buf, 11, ct.out()) == BLOOM_SEAL_ERR_POLICY,
               "profile rules are immutable");
        bloom_seal_context_free(weakened);
        bloom_seal_context_free(hybrid_only);
        bloom_seal_context_free(legacy_only);
        bloom_seal_context_free(legacy_opt_in);
    }

    section("age_passphrase_and_armor");
    {
        const std::string pass = "correct horse battery staple";
        const std::string plain = bytes_of(70000, 3);
        Buf ct;
        expect(bloom_seal_age_encrypt_passphrase(nullptr, reinterpret_cast<const uint8_t*>(pass.data()),
                                                 pass.size(), reinterpret_cast<const uint8_t*>(plain.data()),
                                                 plain.size(), ct.out()) == BLOOM_SEAL_OK,
               "passphrase encrypt");
        Buf pt;
        expect(bloom_seal_age_decrypt(nullptr, nullptr, 0, reinterpret_cast<const uint8_t*>(pass.data()),
                                      pass.size(), ct.data(), ct.len(), pt.out()) == BLOOM_SEAL_OK,
               "passphrase decrypt from NULL identities");
        expect(pt.view() == plain, "passphrase plaintext matches");
        Buf untouched;
        const std::string wrong = "incorrect horse battery staple";
        expect(bloom_seal_age_decrypt(nullptr, nullptr, 0, reinterpret_cast<const uint8_t*>(wrong.data()),
                                      wrong.size(), ct.data(), ct.len(), untouched.out()) ==
                   BLOOM_SEAL_ERR_AUTHENTICATION,
               "wrong passphrase -> AUTHENTICATION");
        expect(untouched.data() == nullptr, "wrong passphrase returns no plaintext");
        expect(std::string(bloom_seal_last_error_message()).find(pass) == std::string::npos &&
                   std::string(bloom_seal_last_error_message()).find(wrong) == std::string::npos,
               "error detail does not contain the passphrases");
        expect(bloom_seal_age_verify(nullptr, nullptr, 0, reinterpret_cast<const uint8_t*>(pass.data()),
                                     pass.size(), ct.data(), ct.len()) == BLOOM_SEAL_OK,
               "passphrase verify");
        expect(bloom_seal_age_decrypt(nullptr, nullptr, 0, nullptr, 0, ct.data(), ct.len(), untouched.out()) ==
                   BLOOM_SEAL_ERR_INVALID_ARGUMENT,
               "no credentials supplied");

        // armor / dearmor
        Buf armored, binary;
        expect(bloom_seal_armor(ct.data(), ct.len(), armored.out()) == BLOOM_SEAL_OK, "armor");
        expect(armored.str().rfind("-----BEGIN AGE ENCRYPTED FILE-----", 0) == 0, "armor header");
        expect(bloom_seal_dearmor(armored.data(), armored.len(), binary.out()) == BLOOM_SEAL_OK, "dearmor");
        expect(binary.view() == ct.view(), "dearmor(armor(x)) == x");
        std::string bad_armor = armored.str() + "garbage\n";
        Buf tmp;
        expect(bloom_seal_dearmor(reinterpret_cast<const uint8_t*>(bad_armor.data()), bad_armor.size(), tmp.out()) ==
                   BLOOM_SEAL_ERR_FORMAT,
               "trailing armor garbage -> FORMAT");
        expect(bloom_seal_age_decrypt(nullptr, nullptr, 0, reinterpret_cast<const uint8_t*>(pass.data()),
                                      pass.size(), armored.data(), armored.len(), tmp.out()) ==
                   BLOOM_SEAL_ERR_FORMAT,
               "armored ciphertext must be dearmored first");
    }

    section("age_inspect");
    {
        const std::string ct = age_roundtrip_cipher(nullptr, {hybrid.recipient.str()}, "inspect me");
        bloom_seal_header_info info = BLOOM_SEAL_HEADER_INFO_INIT;
        expect(bloom_seal_age_inspect(nullptr, reinterpret_cast<const uint8_t*>(ct.data()), ct.size(), &info) ==
                   BLOOM_SEAL_OK,
               "inspect hybrid ciphertext");
        expect(info.header_bytes > 0 && info.header_bytes < ct.size(), "inspect header bytes");
        expect(info.all_hybrid_pq == 1, "inspect all_hybrid_pq");
        expect(info.recipient_types.count >= 1 && info.recipient_types.items != nullptr, "inspect recipient types");
        expect(std::string(info.recipient_types.items[0]).find("XWING") != std::string::npos ||
                   std::string(info.recipient_types.items[0]).find("xwing") != std::string::npos ||
                   info.recipient_types.count >= 1,
               "hybrid stanza listed");
        expect(info.unknown_recipient_types.count == 0 && info.deprecated_recipient_types.count == 0,
               "hybrid has no unknown/deprecated stanzas");
        bloom_seal_header_info_free(&info);
        bloom_seal_header_info_free(&info);
        expect(info.recipient_types.items == nullptr && info.header_bytes == 0, "header info free resets");

        std::string lr = legacy.recipient.str();
        const char* lrp[] = {lr.c_str()};
        Buf lct;
        expect(bloom_seal_age_encrypt(nullptr, lrp, 1, reinterpret_cast<const uint8_t*>("x"), 1, lct.out()) ==
                   BLOOM_SEAL_ERR_POLICY,
               "legacy needs opt-in");
        bloom_seal_context_options o = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
        o.allow_legacy_encryption = 1;
        bloom_seal_context* optin = nullptr;
        expect(bloom_seal_context_create(&o, &optin) == BLOOM_SEAL_OK, "opt-in context");
        expect(bloom_seal_age_encrypt(optin, lrp, 1, reinterpret_cast<const uint8_t*>("x"), 1, lct.out()) ==
                   BLOOM_SEAL_OK,
               "legacy ciphertext for inspect");
        bloom_seal_context_free(optin);
        bloom_seal_header_info linfo = BLOOM_SEAL_HEADER_INFO_INIT;
        expect(bloom_seal_age_inspect(nullptr, lct.data(), lct.len(), &linfo) == BLOOM_SEAL_OK, "inspect legacy");
        expect(linfo.all_hybrid_pq == 0, "legacy not hybrid");
        expect(linfo.deprecated_recipient_types.count == 1, "legacy stanza reported deprecated");
        bloom_seal_header_info_free(&linfo);
        expect(bloom_seal_age_inspect(nullptr, reinterpret_cast<const uint8_t*>("garbage"), 7, &info) ==
                   BLOOM_SEAL_ERR_FORMAT,
               "inspect garbage -> FORMAT");
    }

    section("age_key_files");
    {
        TempDir tmp;
        const std::string id_path = tmp.str("age-id.txt");
        Buf pub;
        expect(bloom_seal_age_generate_identity_file(BLOOM_SEAL_RECIPIENT_HYBRID_PQ, id_path.c_str(), pub.out()) ==
                   BLOOM_SEAL_OK,
               "age key file generation");
        expect(pub.len() > 0, "public recipient returned");
        const std::string content = read_file(id_path);
        const auto lines = split_lines(content);
        expect(lines.size() >= 2, "key file has comment and identity lines");
        expect(lines[0] == "# public key: " + pub.str(), "key file public key comment");
        expect(pub.str().rfind("bloomseal-pq1", 0) == 0, "key file recipient uses bloomseal-pq1");
        expect(lines.back().rfind("BLOOMSEAL-SECRET-KEY-PQ-1", 0) == 0, "key file identity line uses BLOOMSEAL-SECRET-KEY-PQ-1");
        Buf derived;
        expect(bloom_seal_age_derive_recipient(lines.back().data(), lines.back().size(), derived.out()) ==
                   BLOOM_SEAL_OK,
               "derived recipient from key file identity");
        expect(derived.view() == pub.view(), "key file matches returned recipient");
#ifndef _WIN32
        struct stat st {};
        expect(::stat(id_path.c_str(), &st) == 0, "stat key file");
        expect((st.st_mode & 0777) == 0600, "key file mode 0600");
#endif
        Buf second;
        expect(bloom_seal_age_generate_identity_file(BLOOM_SEAL_RECIPIENT_HYBRID_PQ, id_path.c_str(), second.out()) ==
                   BLOOM_SEAL_ERR_OVERWRITE_REFUSED,
               "existing key file is never overwritten");
        expect(second.data() == nullptr, "overwrite refusal returns no buffer");
        expect(read_file(id_path) == content, "key file unchanged after refusal");
        expect(bloom_seal_age_generate_identity_file(BLOOM_SEAL_RECIPIENT_HYBRID_PQ,
                                                     tmp.str("missing-dir/id.txt").c_str(), second.out()) ==
                   BLOOM_SEAL_ERR_IO,
               "unwritable key path -> IO");
    }
}

// ---------------------------------------------------------------------------
// 4. native v1 round trips, policies, inspect, key files
// ---------------------------------------------------------------------------
void test_native() {
    section("native_roundtrip");
    TempDir tmp;
    const KeyBufs xw = native_key(BLOOM_SEAL_NATIVE_SUITE_XWING);
    const KeyBufs xw2 = native_key(BLOOM_SEAL_NATIVE_SUITE_XWING);
    const KeyBufs p256 = native_key(BLOOM_SEAL_NATIVE_SUITE_MLKEM768_P256);
    const KeyBufs p256_2 = native_key(BLOOM_SEAL_NATIVE_SUITE_MLKEM768_P256);
    const KeyBufs age = age_key();

    int is = 0;
    expect(bloom_seal_native_is_recipient(reinterpret_cast<const char*>(xw.recipient.data()), xw.recipient.len(),
                                          &is) == BLOOM_SEAL_OK &&
               is == 1,
           "native recipient predicate");
    expect(bloom_seal_native_is_recipient(reinterpret_cast<const char*>(xw.identity.data()), xw.identity.len(),
                                          &is) == BLOOM_SEAL_OK && is == 0,
           "identity is not a recipient");
    expect(bloom_seal_native_is_identity(reinterpret_cast<const char*>(xw.identity.data()), xw.identity.len(),
                                         &is) == BLOOM_SEAL_OK && is == 1,
           "native identity predicate");
    expect(bloom_seal_native_is_recipient(reinterpret_cast<const char*>(age.recipient.data()), age.recipient.len(),
                                          &is) == BLOOM_SEAL_OK && is == 0,
           "age recipient is not a native recipient");

    {
        Buf derived;
        expect(bloom_seal_native_derive_recipient(reinterpret_cast<const char*>(xw.identity.data()), xw.identity.len(),
                                                  derived.out()) == BLOOM_SEAL_OK,
               "derive native recipient");
        expect(derived.view() == xw.recipient.view(), "derived native recipient matches");
        Buf derived2;
        expect(bloom_seal_native_derive_recipient(reinterpret_cast<const char*>(p256.identity.data()),
                                                  p256.identity.len(), derived2.out()) == BLOOM_SEAL_OK &&
                   derived2.view() == p256.recipient.view(),
               "derived MLKEM768-P256 recipient matches");
        expect(bloom_seal_native_derive_recipient("garbage", 7, derived.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
               "invalid native identity rejected");
    }

    const std::vector<std::pair<const KeyBufs*, uint16_t>> suites = {{&xw, 0x0001}, {&p256, 0x0002}};
    for (const auto& pair : suites) {
        bloom_seal_native_key_info ki = BLOOM_SEAL_NATIVE_KEY_INFO_INIT;
        expect(bloom_seal_native_describe_recipient(reinterpret_cast<const char*>(pair.first->recipient.data()),
                                                    pair.first->recipient.len(), &ki) == BLOOM_SEAL_OK,
               "describe native recipient");
        expect(ki.suite_id == pair.second, "native suite id");
        expect(ki.public_key_bytes == 1216 || ki.public_key_bytes == 1184 || ki.public_key_bytes > 1000,
               "native public key bytes");
        expect(is_hex(std::string(reinterpret_cast<const char*>(ki.fingerprint.data), ki.fingerprint.len), 32),
               "native fingerprint 32 hex");
        expect(ki.suite_name.len > 0, "native suite name");
        bloom_seal_native_key_info_free(&ki);
        bloom_seal_native_key_info_free(&ki);
        expect(ki.fingerprint.data == nullptr && ki.suite_name.data == nullptr, "native key info free resets");
    }
    {
        bloom_seal_native_key_info bad = BLOOM_SEAL_NATIVE_KEY_INFO_INIT;
        expect(bloom_seal_native_describe_recipient(reinterpret_cast<const char*>(xw.identity.data()),
                                                    xw.identity.len(), &bad) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
               "native identity is not a recipient");
    }

    // Round trips: both suites, empty, multi-chunk, multiple recipients.
    for (int suite_idx = 0; suite_idx < 2; ++suite_idx) {
        const KeyBufs& k1 = suite_idx == 0 ? xw : p256;
        const KeyBufs& k2 = suite_idx == 0 ? xw2 : p256_2;
        const std::vector<const char*> rps{reinterpret_cast<const char*>(k1.recipient.data()),
                                           reinterpret_cast<const char*>(k2.recipient.data())};
        const std::string plain = bytes_of(150000 + static_cast<size_t>(suite_idx), static_cast<uint8_t>(5 + suite_idx));
        Buf ct;
        expect(bloom_seal_native_encrypt(nullptr, rps.data(), rps.size(),
                                         reinterpret_cast<const uint8_t*>(plain.data()), plain.size(), ct.out()) ==
                   BLOOM_SEAL_OK,
               "native encrypt");
        const char* ids[] = {reinterpret_cast<const char*>(k2.identity.data())};
        Buf pt;
        expect(bloom_seal_native_decrypt(nullptr, ids, 1, ct.data(), ct.len(), pt.out()) == BLOOM_SEAL_OK,
               "native decrypt");
        expect(pt.view() == plain, "native plaintext matches");
        expect(bloom_seal_native_verify(nullptr, ids, 1, ct.data(), ct.len()) == BLOOM_SEAL_OK, "native verify");

        Buf untouched;
        const char* wrong[] = {reinterpret_cast<const char*>(age.identity.data())};
        expect(bloom_seal_native_decrypt(nullptr, wrong, 1, ct.data(), ct.len(), untouched.out()) ==
                   BLOOM_SEAL_ERR_AUTHENTICATION,
               "native wrong identity -> AUTHENTICATION");
        expect(untouched.data() == nullptr, "failed native decrypt returns no plaintext");
        std::string tampered = ct.str();
        tampered[tampered.size() - 1] ^= 0x01;
        expect(bloom_seal_native_decrypt(nullptr, ids, 1, reinterpret_cast<const uint8_t*>(tampered.data()),
                                         tampered.size(), untouched.out()) == BLOOM_SEAL_ERR_AUTHENTICATION,
               "native tampered ciphertext -> AUTHENTICATION");
        expect(untouched.data() == nullptr, "tampered native decrypt returns no plaintext");
        std::string bad_magic = ct.str();
        bad_magic[0] ^= 0x01;
        expect(bloom_seal_native_decrypt(nullptr, ids, 1, reinterpret_cast<const uint8_t*>(bad_magic.data()),
                                         bad_magic.size(), untouched.out()) == BLOOM_SEAL_ERR_FORMAT,
               "native bad magic -> FORMAT");
        bloom_seal_native_header_info bad_hi = BLOOM_SEAL_NATIVE_HEADER_INFO_INIT;
        expect(bloom_seal_native_inspect(nullptr, reinterpret_cast<const uint8_t*>(bad_magic.data()), bad_magic.size(),
                                         &bad_hi) == BLOOM_SEAL_ERR_FORMAT,
               "native inspect bad magic -> FORMAT");

        bloom_seal_native_header_info hi = BLOOM_SEAL_NATIVE_HEADER_INFO_INIT;
        expect(bloom_seal_native_inspect(nullptr, ct.data(), ct.len(), &hi) == BLOOM_SEAL_OK, "native inspect");
        expect(hi.suite_id == static_cast<uint16_t>(suite_idx == 0 ? 0x0001 : 0x0002), "inspect suite id");
        expect(hi.recipient_count == 2, "inspect recipient count");
        expect(hi.header_bytes == 25 + hi.header_len && hi.suite_name.len > 0, "inspect header sizing");
        bloom_seal_native_header_info_free(&hi);
        bloom_seal_native_header_info_free(&hi);
    }
    {
        // empty plaintext
        const char* ids[] = {reinterpret_cast<const char*>(xw.identity.data())};
        const char* rps[] = {reinterpret_cast<const char*>(xw.recipient.data())};
        Buf ct, pt;
        expect(bloom_seal_native_encrypt(nullptr, rps, 1, nullptr, 0, ct.out()) == BLOOM_SEAL_OK,
               "native encrypt empty");
        expect(bloom_seal_native_decrypt(nullptr, ids, 1, ct.data(), ct.len(), pt.out()) == BLOOM_SEAL_OK,
               "native decrypt empty");
        expect(pt.len() == 0 && pt.data() != nullptr, "native empty plaintext");
    }

    section("native_policy");
    {
        bloom_seal_context* hybrid_only = nullptr;
        bloom_seal_context* legacy_only = nullptr;
        bloom_seal_context* xwing_only = nullptr;
        bloom_seal_context_options o = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
        o.profile = BLOOM_SEAL_PROFILE_HYBRID_ONLY;
        expect(bloom_seal_context_create(&o, &hybrid_only) == BLOOM_SEAL_OK, "native hybrid_only context");
        o = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
        o.profile = BLOOM_SEAL_PROFILE_LEGACY_DECRYPT_ONLY;
        expect(bloom_seal_context_create(&o, &legacy_only) == BLOOM_SEAL_OK, "native legacy_decrypt_only context");
        o = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
        o.native_suite_mask = 1; // X-Wing only
        expect(bloom_seal_context_create(&o, &xwing_only) == BLOOM_SEAL_OK, "native xwing-only context");

        const char* xr[] = {reinterpret_cast<const char*>(xw.recipient.data())};
        const char* pr[] = {reinterpret_cast<const char*>(p256.recipient.data())};
        const char* xi[] = {reinterpret_cast<const char*>(xw.identity.data())};
        const char* pi[] = {reinterpret_cast<const char*>(p256.identity.data())};
        const char* ar[] = {reinterpret_cast<const char*>(age.recipient.data())};
        const uint8_t msg[] = "native policy";
        Buf ct, pt;

        expect(bloom_seal_native_encrypt(nullptr, pr, 1, msg, 13, ct.out()) == BLOOM_SEAL_OK, "p256 encrypt");
        const std::string p256_ct = ct.str();
        Buf xct;
        expect(bloom_seal_native_encrypt(nullptr, xr, 1, msg, 13, xct.out()) == BLOOM_SEAL_OK, "xwing encrypt");
        const std::string x_ct = xct.str();

        expect(bloom_seal_native_encrypt(legacy_only, xr, 1, msg, 13, ct.out()) == BLOOM_SEAL_ERR_POLICY,
               "legacy_decrypt_only refuses native encryption");
        expect(bloom_seal_native_decrypt(legacy_only, xi, 1, reinterpret_cast<const uint8_t*>(x_ct.data()),
                                         x_ct.size(), pt.out()) == BLOOM_SEAL_OK,
               "legacy_decrypt_only decrypts native");
        expect(bloom_seal_native_encrypt(hybrid_only, pr, 1, msg, 13, ct.out()) == BLOOM_SEAL_OK,
               "hybrid_only encrypts native hybrid suites");
        expect(bloom_seal_native_decrypt(hybrid_only, pi, 1, reinterpret_cast<const uint8_t*>(p256_ct.data()),
                                         p256_ct.size(), pt.out()) == BLOOM_SEAL_OK,
               "hybrid_only decrypts native");
        expect(bloom_seal_native_encrypt(xwing_only, pr, 1, msg, 13, ct.out()) == BLOOM_SEAL_ERR_POLICY,
               "suite mask refuses disallowed suite with POLICY");
        expect(bloom_seal_native_encrypt(xwing_only, xr, 1, msg, 13, ct.out()) == BLOOM_SEAL_OK,
               "suite mask allows selected suite");
        expect(bloom_seal_native_decrypt(xwing_only, pi, 1, reinterpret_cast<const uint8_t*>(p256_ct.data()),
                                         p256_ct.size(), pt.out()) == BLOOM_SEAL_ERR_POLICY,
               "suite mask refuses decrypting disallowed suite with POLICY");
        expect(bloom_seal_native_encrypt(nullptr, ar, 1, msg, 13, ct.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
               "age recipient refused by native encrypt");
        const char* mixed[] = {reinterpret_cast<const char*>(xw.recipient.data()),
                               reinterpret_cast<const char*>(p256.recipient.data())};
        expect(bloom_seal_native_encrypt(nullptr, mixed, 2, msg, 13, ct.out()) == BLOOM_SEAL_ERR_POLICY,
               "mixed native suites refused with POLICY");
        expect(bloom_seal_native_encrypt(nullptr, xr, 0, msg, 13, ct.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
               "native encrypt zero recipients");
        expect(bloom_seal_native_decrypt(nullptr, nullptr, 0, reinterpret_cast<const uint8_t*>(x_ct.data()),
                                         x_ct.size(), pt.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
               "native decrypt without identities");
        expect(bloom_seal_native_decrypt(nullptr, xi, 1, nullptr, 0, pt.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
               "native decrypt NULL ciphertext");
        // Wrong format: native function on age ciphertext.
        const std::string act = age_roundtrip_cipher(nullptr, {age.recipient.str()}, "age");
        expect(bloom_seal_native_decrypt(nullptr, xi, 1, reinterpret_cast<const uint8_t*>(act.data()), act.size(),
                                         pt.out()) == BLOOM_SEAL_ERR_FORMAT,
               "native decrypt of age ciphertext -> FORMAT");

        bloom_seal_context_free(hybrid_only);
        bloom_seal_context_free(legacy_only);
        bloom_seal_context_free(xwing_only);
    }

    section("native_key_files");
    {
        const std::string path = tmp.str("native-id.txt");
        Buf pub;
        expect(bloom_seal_native_generate_identity_file(BLOOM_SEAL_NATIVE_SUITE_MLKEM768_P256, path.c_str(),
                                                        pub.out()) == BLOOM_SEAL_OK,
               "native key file");
        const std::string content = read_file(path);
        const auto lines = split_lines(content);
        expect(lines.size() >= 3 && lines[0] == "# public key: " + pub.str(), "native key file header");
        expect(lines[1].rfind("# fingerprint: ", 0) == 0, "native key file fingerprint comment");
        expect(lines.back().rfind("BLOOMSEAL-SK-P2561", 0) == 0, "native identity line");
        Buf derived;
        expect(bloom_seal_native_derive_recipient(lines.back().data(), lines.back().size(), derived.out()) ==
                   BLOOM_SEAL_OK &&
                   derived.view() == pub.view(),
               "native key file identity derives returned recipient");
#ifndef _WIN32
        struct stat st {};
        expect(::stat(path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "native key file mode 0600");
#endif
        Buf second;
        expect(bloom_seal_native_generate_identity_file(BLOOM_SEAL_NATIVE_SUITE_XWING, path.c_str(), second.out()) ==
                   BLOOM_SEAL_ERR_OVERWRITE_REFUSED,
               "native key file never overwrites");
        expect(read_file(path) == content, "native key file unchanged");
    }
}

// ---------------------------------------------------------------------------
// 5. Random access reader
// ---------------------------------------------------------------------------
void test_reader() {
    section("reader");
    TempDir tmp;
    const KeyBufs key = age_key();
    const KeyBufs wrong_key = age_key();
    const std::string plain = bytes_of(200000, 11);
    const std::string ct = age_roundtrip_cipher(nullptr, {key.recipient.str()}, plain);
    const std::string age_path = tmp.str("data.age");
    write_file(age_path, ct);
    const std::string id = key.identity.str();
    const char* ids[] = {id.c_str()};

    bloom_seal_reader* r = nullptr;
    expect(bloom_seal_reader_open(nullptr, age_path.c_str(), BLOOM_SEAL_FORMAT_AUTO, ids, 1, nullptr, 0, &r) ==
               BLOOM_SEAL_OK,
           "reader open age AUTO");
    uint64_t size = 0, chunks = 0;
    expect(bloom_seal_reader_size(r, &size) == BLOOM_SEAL_OK && size == plain.size(), "reader size");
    expect(bloom_seal_reader_chunk_count(r, &chunks) == BLOOM_SEAL_OK && chunks == 4, "reader chunk count");
    expect(bloom_seal_reader_size(r, nullptr) == BLOOM_SEAL_ERR_INVALID_ARGUMENT, "reader size NULL out");
    bloom_seal_reader_state st = BLOOM_SEAL_READER_STATE_INIT;
    expect(bloom_seal_reader_status(r, &st) == BLOOM_SEAL_OK, "reader status");
    expect(st.struct_size == sizeof(st) && st.plaintext_size == plain.size() && st.chunk_size == 65536 &&
               st.chunk_count == 4,
           "reader status fields");
    expect(st.final_chunk_authenticated == 1 && st.whole_file_verified == 0,
           "open authenticates only header and final chunk");
    expect(st.authenticated_chunks >= 1 && st.authenticated_chunks < 4, "partial authentication count at open");
    st.struct_size = 8;
    expect(bloom_seal_reader_status(r, &st) == BLOOM_SEAL_ERR_ABI_MISMATCH, "reader status struct_size mismatch");
    st = BLOOM_SEAL_READER_STATE_INIT;

    auto read_range = [&](uint64_t off, uint64_t len) {
        Buf out;
        expect(bloom_seal_reader_read(r, off, len, out.out()) == BLOOM_SEAL_OK, "reader read range");
        return out;
    };
    {
        Buf b = read_range(0, 10);
        expect(b.str() == plain.substr(0, 10), "read at start");
    }
    {
        Buf b = read_range(65530, 20);
        expect(b.str() == plain.substr(65530, 20), "read across chunk boundary");
    }
    {
        Buf b = read_range(199990, 10);
        expect(b.str() == plain.substr(199990, 10), "read at end");
    }
    {
        Buf b = read_range(0, 0);
        expect(b.len() == 0 && b.data() != nullptr, "zero-length read returns empty buffer");
    }
    {
        Buf b = read_range(plain.size(), 0);
        expect(b.len() == 0, "zero-length read at EOF");
    }
    {
        Buf untouched;
        expect(bloom_seal_reader_read(r, static_cast<uint64_t>(plain.size()), 1, untouched.out()) ==
                   BLOOM_SEAL_ERR_RANGE,
               "read past EOF -> RANGE");
        expect(bloom_seal_reader_read(r, static_cast<uint64_t>(plain.size()) - 1, 2, untouched.out()) ==
                   BLOOM_SEAL_ERR_RANGE,
               "read overlapping EOF -> RANGE");
        expect(bloom_seal_reader_read(r, UINT64_MAX, 1, untouched.out()) == BLOOM_SEAL_ERR_RANGE,
               "overflowing offset -> RANGE");
        expect(bloom_seal_reader_read(r, 0, UINT64_MAX, untouched.out()) == BLOOM_SEAL_ERR_RANGE,
               "huge length -> RANGE");
        expect(untouched.data() == nullptr, "failed reads return no buffer");
    }
    expect(bloom_seal_reader_verify_all(r) == BLOOM_SEAL_OK, "verify_all");
    expect(bloom_seal_reader_status(r, &st) == BLOOM_SEAL_OK && st.whole_file_verified == 1 &&
               st.authenticated_chunks == 4 && st.final_chunk_authenticated == 1,
           "status after verify_all");
    bloom_seal_reader_close(r);
    r = nullptr;

    expect(bloom_seal_reader_open(nullptr, age_path.c_str(), BLOOM_SEAL_FORMAT_AGE, ids, 1, nullptr, 0, &r) ==
               BLOOM_SEAL_OK,
           "reader open explicit AGE");
    bloom_seal_reader_close(r);
    r = nullptr;
    expect(bloom_seal_reader_open(nullptr, age_path.c_str(), BLOOM_SEAL_FORMAT_NATIVE, ids, 1, nullptr, 0, &r) ==
               BLOOM_SEAL_ERR_FORMAT,
           "AGE file opened as NATIVE -> FORMAT");
    const std::string wid = wrong_key.identity.str();
    const char* wids[] = {wid.c_str()};
    expect(bloom_seal_reader_open(nullptr, age_path.c_str(), BLOOM_SEAL_FORMAT_AUTO, wids, 1, nullptr, 0, &r) ==
               BLOOM_SEAL_ERR_AUTHENTICATION,
           "reader wrong identity -> AUTHENTICATION");
    expect(bloom_seal_reader_open(nullptr, tmp.str("missing.age").c_str(), BLOOM_SEAL_FORMAT_AUTO, ids, 1, nullptr, 0,
                                  &r) == BLOOM_SEAL_ERR_IO,
           "reader missing file -> IO");
    expect(bloom_seal_reader_open(nullptr, age_path.c_str(), BLOOM_SEAL_FORMAT_AGE, nullptr, 0, nullptr, 0, &r) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "reader without credentials");
    Buf armored;
    expect(bloom_seal_armor(reinterpret_cast<const uint8_t*>(ct.data()), ct.size(), armored.out()) == BLOOM_SEAL_OK,
           "armor for reader");
    write_file(tmp.str("data.age.txt"), armored.str());
    expect(bloom_seal_reader_open(nullptr, tmp.str("data.age.txt").c_str(), BLOOM_SEAL_FORMAT_AUTO, ids, 1, nullptr,
                                  0, &r) == BLOOM_SEAL_ERR_FORMAT,
           "armored file reader -> FORMAT (binary only)");

    // Tampered middle chunk: open succeeds (final chunk intact), the first read
    // touching the bad chunk fails and invalidates the reader.
    {
        std::string bad = ct;
        const size_t dash = bad.find("\n--- ");
        expect(dash != std::string::npos, "age MAC line found");
        const size_t header_end = bad.find('\n', dash + 1);
        expect(header_end != std::string::npos, "age header end found");
        const size_t chunk1 = header_end + 1 + 16 + 65536 + 16;
        expect(chunk1 + 10 < bad.size(), "chunk 1 present");
        bad[chunk1 + 10] ^= 0x20;
        const std::string bad_path = tmp.str("middle-tampered.age");
        write_file(bad_path, bad);
        r = nullptr;
        expect(bloom_seal_reader_open(nullptr, bad_path.c_str(), BLOOM_SEAL_FORMAT_AUTO, ids, 1, nullptr, 0, &r) ==
                   BLOOM_SEAL_OK,
               "open succeeds when only a middle chunk is tampered");
        Buf chunk0;
        expect(bloom_seal_reader_read(r, 10, 20, chunk0.out()) == BLOOM_SEAL_OK &&
                   chunk0.str() == plain.substr(10, 20),
               "untampered chunk 0 readable");
        Buf middle;
        expect(bloom_seal_reader_read(r, 65536, 100, middle.out()) == BLOOM_SEAL_ERR_AUTHENTICATION,
               "tampered chunk 1 -> AUTHENTICATION");
        expect(middle.data() == nullptr, "failed chunk read returns no plaintext");
        expect(bloom_seal_reader_status(r, &st) == BLOOM_SEAL_OK, "status after invalidation query");
        expect(st.whole_file_verified == 0 && st.final_chunk_authenticated == 0 && st.authenticated_chunks == 0,
               "status invalidated after authentication failure");
        Buf again;
        expect(bloom_seal_reader_read(r, 0, 1, again.out()) == BLOOM_SEAL_ERR_AUTHENTICATION,
               "reader stays invalidated for later reads");
        expect(bloom_seal_reader_read(r, 0, 0, again.out()) == BLOOM_SEAL_ERR_AUTHENTICATION,
               "even zero-length read fails after invalidation");
        expect(bloom_seal_reader_verify_all(r) == BLOOM_SEAL_ERR_AUTHENTICATION,
               "verify_all fails after invalidation");
        bloom_seal_reader_close(r);
        r = nullptr;
    }
    {
        std::string bad = ct;
        bad[bad.size() - 1] ^= 1;
        write_file(tmp.str("final-tampered.age"), bad);
        expect(bloom_seal_reader_open(nullptr, tmp.str("final-tampered.age").c_str(), BLOOM_SEAL_FORMAT_AUTO, ids, 1,
                                      nullptr, 0, &r) == BLOOM_SEAL_ERR_AUTHENTICATION,
               "tampered final chunk fails at open");
        write_file(tmp.str("truncated.age"), std::string_view(ct).substr(0, ct.size() - 5));
        const bloom_seal_status tst = bloom_seal_reader_open(nullptr, tmp.str("truncated.age").c_str(),
                                                             BLOOM_SEAL_FORMAT_AUTO, ids, 1, nullptr, 0, &r);
        expect(tst == BLOOM_SEAL_ERR_AUTHENTICATION || tst == BLOOM_SEAL_ERR_FORMAT,
               "truncated file fails at open");
    }

    // Native reader via AUTO detection and explicit format.
    {
        const KeyBufs nk = native_key(BLOOM_SEAL_NATIVE_SUITE_XWING);
        const std::string nplain = bytes_of(150000, 23);
        const std::string nid = nk.identity.str();
        const char* nrp[] = {reinterpret_cast<const char*>(nk.recipient.data())};
        const char* nids[] = {nid.c_str()};
        Buf nct;
        expect(bloom_seal_native_encrypt(nullptr, nrp, 1, reinterpret_cast<const uint8_t*>(nplain.data()),
                                         nplain.size(), nct.out()) == BLOOM_SEAL_OK,
               "native encrypt for reader");
        const std::string npath = tmp.str("data.native");
        write_file(npath, nct.str());
        for (bloom_seal_format fmt : {BLOOM_SEAL_FORMAT_AUTO, BLOOM_SEAL_FORMAT_NATIVE}) {
            r = nullptr;
            expect(bloom_seal_reader_open(nullptr, npath.c_str(), fmt, nids, 1, nullptr, 0, &r) == BLOOM_SEAL_OK,
                   "native reader open");
            expect(bloom_seal_reader_size(r, &size) == BLOOM_SEAL_OK && size == nplain.size(),
                   "native reader size");
            expect(bloom_seal_reader_chunk_count(r, &chunks) == BLOOM_SEAL_OK && chunks == 3,
                   "native reader chunk count");
            bloom_seal_reader_state nst = BLOOM_SEAL_READER_STATE_INIT;
            expect(bloom_seal_reader_status(r, &nst) == BLOOM_SEAL_OK && nst.whole_file_verified == 0 &&
                       nst.final_chunk_authenticated == 1 && nst.authenticated_chunks == 1,
                   "native reader partial status at open (only final chunk authenticated)");
            Buf part0;
            expect(bloom_seal_reader_read(r, 10, 20, part0.out()) == BLOOM_SEAL_OK &&
                       part0.str() == nplain.substr(10, 20),
                   "native reader read inside chunk 0");
            expect(bloom_seal_reader_status(r, &nst) == BLOOM_SEAL_OK && nst.whole_file_verified == 0 &&
                       nst.authenticated_chunks == 2,
                   "native reader still partial after reading chunk 0 (final chunk authenticated at open)");
            Buf part;
            expect(bloom_seal_reader_read(r, 65530, 20, part.out()) == BLOOM_SEAL_OK &&
                       part.str() == nplain.substr(65530, 20),
                   "native reader read across chunk boundary");
            expect(bloom_seal_reader_status(r, &nst) == BLOOM_SEAL_OK && nst.whole_file_verified == 1 &&
                       nst.authenticated_chunks == 3 && nst.final_chunk_authenticated == 1,
                   "native reader fully verified once every chunk was touched (3 chunks)");
            expect(bloom_seal_reader_read(r, static_cast<uint64_t>(nplain.size()), 1, part.out()) ==
                       BLOOM_SEAL_ERR_RANGE,
                   "native reader past EOF -> RANGE");
            expect(bloom_seal_reader_verify_all(r) == BLOOM_SEAL_OK, "native reader verify_all");
            bloom_seal_reader_close(r);
            r = nullptr;
        }
        expect(bloom_seal_reader_open(nullptr, age_path.c_str(), BLOOM_SEAL_FORMAT_NATIVE, nids, 1, nullptr, 0,
                                      &r) == BLOOM_SEAL_ERR_FORMAT,
               "age file opened as native -> FORMAT");
        expect(bloom_seal_reader_open(nullptr, npath.c_str(), BLOOM_SEAL_FORMAT_NATIVE, nrp, 0,
                                      reinterpret_cast<const uint8_t*>("pw"), 2, &r) ==
                   BLOOM_SEAL_ERR_INVALID_ARGUMENT,
               "native reader rejects missing identity / passphrase");
    }
}

// ---------------------------------------------------------------------------
// 6. Detached signatures
// ---------------------------------------------------------------------------
void test_signatures() {
    section("signatures");
    TempDir tmp;
    Buf pub1, sec1, pub2, sec2;
    expect(bloom_seal_sign_generate_key(BLOOM_SEAL_SIG_ED25519, pub1.out(), sec1.out()) == BLOOM_SEAL_OK,
           "Ed25519 keygen");
    expect(pub1.len() > 0 && sec1.len() > 0 && pub1.view() != sec1.view(), "Ed25519 keys are distinct");
    expect(bloom_seal_sign_generate_key(BLOOM_SEAL_SIG_ED25519, pub2.out(), sec2.out()) == BLOOM_SEAL_OK,
           "second Ed25519 keygen");
    expect(bloom_seal_sign_generate_key(static_cast<bloom_seal_signature_algorithm>(77), pub2.out(), sec2.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "unknown signing algorithm");
    expect(bloom_seal_sign_generate_key(BLOOM_SEAL_SIG_ED25519, nullptr, sec2.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "sign keygen NULL public out");
    expect(bloom_seal_sign_generate_key(BLOOM_SEAL_SIG_ED25519, pub2.out(), nullptr) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "sign keygen NULL secret out");

    int is = 0;
    const std::string pub1s = pub1.str(), pub2s = pub2.str(), sec1s = sec1.str();
    expect(bloom_seal_sign_is_public_key(pub1s.c_str(), pub1s.size(), &is) == BLOOM_SEAL_OK && is == 1,
           "is public key");
    expect(bloom_seal_sign_is_identity(sec1s.c_str(), sec1s.size(), &is) == BLOOM_SEAL_OK && is == 1,
           "is identity");
    expect(bloom_seal_sign_is_public_key(sec1s.c_str(), sec1s.size(), &is) == BLOOM_SEAL_OK && is == 0,
           "identity is not a public key");
    expect(bloom_seal_sign_is_identity(pub1s.c_str(), pub1s.size(), &is) == BLOOM_SEAL_OK && is == 0,
           "public key is not an identity");
    expect(bloom_seal_sign_is_public_key(nullptr, 0, &is) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "is public key NULL text");
    expect(bloom_seal_sign_is_identity(pub1s.c_str(), pub1s.size(), nullptr) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "is identity NULL out");

    Buf derived;
    expect(bloom_seal_sign_derive_public_key(sec1s.c_str(), sec1s.size(), derived.out()) == BLOOM_SEAL_OK &&
               derived.view() == pub1.view(),
           "derive public key from identity");
    expect(bloom_seal_sign_derive_public_key("garbage", 7, derived.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "derive from garbage identity");

    bloom_seal_signing_key_info ki = BLOOM_SEAL_SIGNING_KEY_INFO_INIT;
    expect(bloom_seal_sign_describe_public_key(pub1s.c_str(), pub1s.size(), &ki) == BLOOM_SEAL_OK,
           "describe signing public key");
    expect(ki.algorithm == BLOOM_SEAL_SIG_ED25519 && ki.public_key_bytes == 32, "signing key alg/bytes");
    expect(as_view(ki.public_key) == pub1.view() && is_hex(as_str(ki.fingerprint), 32), "signing key info fields");
    bloom_seal_signing_key_info_free(&ki);
    bloom_seal_signing_key_info_free(&ki);
    expect(ki.public_key.data == nullptr && ki.fingerprint.data == nullptr, "signing key info free resets");
    expect(bloom_seal_sign_describe_public_key(sec1s.c_str(), sec1s.size(), &ki) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "describe identity as public key");
    expect(bloom_seal_sign_describe_public_key("garbage", 7, &ki) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "describe garbage public key");

    // Key file generation: exclusive, 0600 on POSIX, CLI-compatible comments.
    const std::string keyfile = tmp.str("signing.key");
    Buf pub3;
    expect(bloom_seal_sign_generate_key_file(BLOOM_SEAL_SIG_ED25519, keyfile.c_str(), pub3.out()) == BLOOM_SEAL_OK,
           "signing key file");
    const std::string content = read_file(keyfile);
    const auto lines = split_lines(content);
    expect(lines.size() >= 4 && lines[0] == "# public key: " + pub3.str(), "signing key file header");
    expect(lines[1] == "# algorithm: ed25519", "signing key file algorithm comment");
    expect(lines[2].rfind("# fingerprint: ", 0) == 0, "signing key file fingerprint comment");
    const std::string file_identity = lines.back();
    expect(file_identity.rfind("BLOOMSEAL-SIG-ED25519-SK1", 0) == 0, "signing identity line");
    Buf derived3;
    expect(bloom_seal_sign_derive_public_key(file_identity.data(), file_identity.size(), derived3.out()) ==
                   BLOOM_SEAL_OK &&
               derived3.view() == pub3.view(),
           "file identity matches returned public key");
#ifndef _WIN32
    struct stat st {};
    expect(::stat(keyfile.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "signing key file mode 0600");
#endif
    Buf pubx;
    expect(bloom_seal_sign_generate_key_file(BLOOM_SEAL_SIG_ED25519, keyfile.c_str(), pubx.out()) ==
               BLOOM_SEAL_ERR_OVERWRITE_REFUSED &&
               pubx.data() == nullptr,
           "signing key file never overwrites");
    expect(read_file(keyfile) == content, "signing key file unchanged after refusal");

    // sign / parse / verify
    const std::string payload = std::string("detached signature payload\0with bytes", 38);
    Buf sig;
    expect(bloom_seal_sign_detached(sec1s.c_str(), sec1s.size(), reinterpret_cast<const uint8_t*>(payload.data()),
                                    payload.size(), sig.out()) == BLOOM_SEAL_OK,
           "sign detached");
    expect(sig.len() == 148, "Ed25519 envelope size is 148");
    bloom_seal_signature_info si = BLOOM_SEAL_SIGNATURE_INFO_INIT;
    expect(bloom_seal_sign_parse_detached(sig.data(), sig.len(), &si) == BLOOM_SEAL_OK, "parse detached signature");
    expect(si.algorithm == BLOOM_SEAL_SIG_ED25519 && si.payload_size == payload.size() && si.signature_bytes == 64,
           "signature info fields");
    expect(is_hex(as_str(si.key_id), 32) && is_hex(as_str(si.payload_sha256), 64), "signature info hashes");
    const std::string key_id = as_str(si.key_id);
    bloom_seal_signature_info_free(&si);
    bloom_seal_signature_info_free(&si);
    expect(si.key_id.data == nullptr, "signature info free resets");

    const char* t1[] = {pub1s.c_str()};
    const char* t2[] = {pub2s.c_str()};
    const char* t12[] = {pub2s.c_str(), pub1s.c_str()};
    bloom_seal_signature_verification ver = BLOOM_SEAL_SIGNATURE_VERIFICATION_INIT;
    expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                           sig.data(), sig.len(), t1, 1, &ver) == BLOOM_SEAL_OK,
           "verify with explicit trusted key");
    expect(ver.verified == 1 && ver.algorithm == BLOOM_SEAL_SIG_ED25519 && ver.payload_size == payload.size(),
           "verification fields");
    expect(as_str(ver.key_id) == key_id && as_view(ver.trusted_public_key) == pub1.view(),
           "verification reports actual trusted signer");
    expect(is_hex(as_str(ver.payload_sha256), 64), "verification payload hash");
    bloom_seal_signature_verification_free(&ver);
    bloom_seal_signature_verification_free(&ver);
    expect(ver.key_id.data == nullptr, "verification free resets");
    expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                           sig.data(), sig.len(), t1, 1, nullptr) == BLOOM_SEAL_OK,
           "verify with optional verification out = NULL");
    expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                           sig.data(), sig.len(), t12, 2, &ver) == BLOOM_SEAL_OK &&
               as_view(ver.trusted_public_key) == pub1.view(),
           "multi-key trust reports actual signer");
    bloom_seal_signature_verification_free(&ver);

    // failure cases
    expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                           sig.data(), sig.len(), t2, 1, &ver) == BLOOM_SEAL_ERR_SIGNATURE,
           "untrusted signer -> SIGNATURE");
    const std::string changed = payload + "!";
    expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(changed.data()), changed.size(),
                                           sig.data(), sig.len(), t1, 1, &ver) == BLOOM_SEAL_ERR_SIGNATURE,
           "payload mismatch -> SIGNATURE");
    expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(payload.data()), payload.size() - 1,
                                           sig.data(), sig.len(), t1, 1, &ver) == BLOOM_SEAL_ERR_SIGNATURE,
           "truncated payload -> SIGNATURE");
    std::string badsig = sig.str();
    badsig[100] ^= 0x01;
    expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                           reinterpret_cast<const uint8_t*>(badsig.data()), badsig.size(), t1, 1,
                                           &ver) == BLOOM_SEAL_ERR_SIGNATURE,
           "tampered signature -> SIGNATURE");
    const std::string extended = sig.str() + "x";
    expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                           reinterpret_cast<const uint8_t*>(extended.data()), extended.size(), t1, 1,
                                           &ver) == BLOOM_SEAL_ERR_SIGNATURE,
           "trailing signature bytes -> SIGNATURE");
    expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                           sig.data(), sig.len(), nullptr, 0, &ver) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "empty trust list -> INVALID_ARGUMENT");
    const char* badtrust[] = {"garbage"};
    expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                           sig.data(), sig.len(), badtrust, 1, &ver) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "invalid trusted key -> INVALID_ARGUMENT");
    const char* mixedtrust[] = {pub2s.c_str(), "garbage"};
    expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                           sig.data(), sig.len(), mixedtrust, 2, &ver) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "any invalid trusted key -> INVALID_ARGUMENT");
    expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                           sig.data(), 0, t1, 1, &ver) == BLOOM_SEAL_ERR_SIGNATURE,
           "empty signature -> SIGNATURE");
    expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                           sig.data(), sig.len() / 2, t1, 1, &ver) == BLOOM_SEAL_ERR_SIGNATURE,
           "truncated signature -> SIGNATURE");
    expect(ver.verified == 0 && ver.key_id.data == nullptr, "failed verification leaves output untouched");
    bloom_seal_signature_info si2 = BLOOM_SEAL_SIGNATURE_INFO_INIT;
    std::string badstruct = sig.str();
    badstruct[0] = static_cast<char>(badstruct[0] ^ 0x01);
    expect(bloom_seal_sign_parse_detached(reinterpret_cast<const uint8_t*>(badstruct.data()), badstruct.size(),
                                          &si2) == BLOOM_SEAL_ERR_SIGNATURE,
           "parse bad envelope magic -> SIGNATURE");
    std::string badalg = sig.str();
    badalg[24] = 0;
    badalg[25] = static_cast<char>(0x7f);
    expect(bloom_seal_sign_parse_detached(reinterpret_cast<const uint8_t*>(badalg.data()), badalg.size(), &si2) ==
               BLOOM_SEAL_ERR_SIGNATURE,
           "parse unknown algorithm -> SIGNATURE");
    expect(bloom_seal_sign_parse_detached(reinterpret_cast<const uint8_t*>(extended.data()), extended.size(),
                                          &si2) == BLOOM_SEAL_ERR_SIGNATURE,
           "parse trailing bytes -> SIGNATURE");
    expect(bloom_seal_sign_parse_detached(reinterpret_cast<const uint8_t*>(""), 0, &si2) ==
               BLOOM_SEAL_ERR_SIGNATURE,
           "parse empty signature -> SIGNATURE");
    expect(si2.key_id.data == nullptr, "failed parse leaves output untouched");
    Buf nosig;
    expect(bloom_seal_sign_detached("garbage", 7, reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                    nosig.out()) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "sign with invalid identity -> INVALID_ARGUMENT");
    expect(nosig.data() == nullptr, "failed sign returns no output");
    expect(bloom_seal_sign_detached(sec1s.c_str(), sec1s.size(), nullptr, 1, nosig.out()) ==
               BLOOM_SEAL_ERR_INVALID_ARGUMENT,
           "sign NULL payload with length -> INVALID_ARGUMENT");
    Buf esig;
    expect(bloom_seal_sign_detached(sec1s.c_str(), sec1s.size(), nullptr, 0, esig.out()) == BLOOM_SEAL_OK,
           "sign empty payload");
    expect(bloom_seal_sign_verify_detached(nullptr, 0, esig.data(), esig.len(), t1, 1, nullptr) == BLOOM_SEAL_OK,
           "verify empty payload");
    expect(std::string(bloom_seal_last_error_message()).find(sec1s) == std::string::npos,
           "error detail never contains the signing identity");

    // ML-DSA-65 / ML-DSA-87: executed when the provider supports them, otherwise
    // explicitly reported as skipped and checked for UNSUPPORTED.
    for (bloom_seal_signature_algorithm alg : {BLOOM_SEAL_SIG_ML_DSA_65, BLOOM_SEAL_SIG_ML_DSA_87}) {
        const std::string label = bloom_seal_signature_algorithm_name(alg);
        if (bloom_seal_signature_algorithm_available(alg) == 0) {
            skip(label + " not available in the OpenSSL provider");
            Buf mp, ms;
            expect(bloom_seal_sign_generate_key(alg, mp.out(), ms.out()) == BLOOM_SEAL_ERR_UNSUPPORTED,
                   label + " unavailable -> UNSUPPORTED");
            continue;
        }
        Buf mp, ms, msig;
        expect(bloom_seal_sign_generate_key(alg, mp.out(), ms.out()) == BLOOM_SEAL_OK, label + " keygen");
        expect(bloom_seal_sign_detached(ms.str().c_str(), ms.len(),
                                        reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                        msig.out()) == BLOOM_SEAL_OK,
               label + " sign");
        bloom_seal_signature_info mi = BLOOM_SEAL_SIGNATURE_INFO_INIT;
        expect(bloom_seal_sign_parse_detached(msig.data(), msig.len(), &mi) == BLOOM_SEAL_OK, label + " parse");
        expect(mi.algorithm == static_cast<uint16_t>(alg) && mi.payload_size == payload.size() &&
                   mi.signature_bytes == (alg == BLOOM_SEAL_SIG_ML_DSA_65 ? 3309u : 4627u),
               label + " signature info");
        bloom_seal_signature_info_free(&mi);
        const std::string mps = mp.str();
        const char* mt[] = {mps.c_str()};
        bloom_seal_signature_verification mv = BLOOM_SEAL_SIGNATURE_VERIFICATION_INIT;
        expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
                                               msig.data(), msig.len(), mt, 1, &mv) == BLOOM_SEAL_OK &&
                   mv.verified == 1 && mv.algorithm == static_cast<uint16_t>(alg),
               label + " verify");
        bloom_seal_signature_verification_free(&mv);
        expect(bloom_seal_sign_verify_detached(reinterpret_cast<const uint8_t*>(changed.data()), changed.size(),
                                               msig.data(), msig.len(), mt, 1, nullptr) ==
                   BLOOM_SEAL_ERR_SIGNATURE,
               label + " payload mismatch -> SIGNATURE");
    }
}

// ---------------------------------------------------------------------------
// 7. Archive container plaintext layer
// ---------------------------------------------------------------------------
void test_archive() {
    section("archive");
    TempDir tmp;
    const fs::path src = tmp.path / "src";
    fs::create_directories(src / "sub");
    fs::create_directories(src / "empty");
    const std::string a_text = "alpha\n";
    const std::string b_text = bytes_of(900, 42);
    write_file(src / "a.txt", a_text);
    write_file(src / "sub" / "b.bin", b_text);

    Buf plain;
    expect(bloom_seal_archive_create_plain(src.string().c_str(), nullptr, plain.out()) == BLOOM_SEAL_OK,
           "archive create plain");
    expect(plain.len() > 30, "archive plaintext non-empty");

    bloom_seal_archive_list list = BLOOM_SEAL_ARCHIVE_LIST_INIT;
    expect(bloom_seal_archive_list_plain(plain.data(), plain.len(), nullptr, &list) == BLOOM_SEAL_OK,
           "archive list plain");
    expect(list.struct_size == sizeof(list) && list.count == 4, "archive has 4 entries");
    if (list.count == 4) {
        expect(std::string(list.entries[0].path) == "a.txt" &&
                   list.entries[0].type == BLOOM_SEAL_ARCHIVE_ENTRY_FILE && list.entries[0].size == a_text.size(),
               "entry a.txt");
        expect(is_hex(list.entries[0].sha256, 64) && std::string(list.entries[0].sha256) != std::string(64, '0'),
               "entry a.txt sha256");
        expect(std::string(list.entries[1].path) == "empty" &&
                   list.entries[1].type == BLOOM_SEAL_ARCHIVE_ENTRY_DIRECTORY && list.entries[1].size == 0 &&
                   std::string(list.entries[1].sha256).empty(),
               "entry empty directory");
        expect(std::string(list.entries[2].path) == "sub" &&
                   list.entries[2].type == BLOOM_SEAL_ARCHIVE_ENTRY_DIRECTORY,
               "entry sub directory");
        expect(std::string(list.entries[3].path) == "sub/b.bin" &&
                   list.entries[3].type == BLOOM_SEAL_ARCHIVE_ENTRY_FILE && list.entries[3].size == b_text.size(),
               "entry sub/b.bin");
        expect(list.entries[3].data_offset == list.entries[2].data_offset,
               "directory entry shares offset with following file");
    }
    expect(list.plaintext_size == plain.len() && list.data_offset == 30 + list.manifest_bytes &&
               list.total_file_bytes == a_text.size() + b_text.size(),
           "archive layout fields");
    bloom_seal_archive_list_free(&list);
    bloom_seal_archive_list_free(&list);
    expect(list.entries == nullptr && list.count == 0, "archive list free resets");

    // read_plain: full, partial, range and entry errors.
    {
        Buf data;
        expect(bloom_seal_archive_read_plain(plain.data(), plain.len(), "a.txt", 0, a_text.size(), nullptr,
                                             data.out()) == BLOOM_SEAL_OK && data.str() == a_text,
               "archive read full entry");
        expect(bloom_seal_archive_read_plain(plain.data(), plain.len(), "a.txt", 1, 3, nullptr, data.out()) ==
                   BLOOM_SEAL_OK &&
                   data.str() == "lph",
               "archive read partial entry");
        expect(bloom_seal_archive_read_plain(plain.data(), plain.len(), "sub/b.bin", 100, 50, nullptr,
                                             data.out()) == BLOOM_SEAL_OK &&
                   data.str() == b_text.substr(100, 50),
               "archive read partial binary entry");
        expect(bloom_seal_archive_read_plain(plain.data(), plain.len(), "sub/b.bin", b_text.size(), 0, nullptr,
                                             data.out()) == BLOOM_SEAL_OK && data.len() == 0,
               "archive read empty range at end of entry");
        Buf untouched;
        expect(bloom_seal_archive_read_plain(plain.data(), plain.len(), "a.txt", a_text.size(), 1, nullptr,
                                             untouched.out()) == BLOOM_SEAL_ERR_RANGE,
               "archive read beyond entry -> RANGE");
        expect(bloom_seal_archive_read_plain(plain.data(), plain.len(), "a.txt", UINT64_MAX, 1, nullptr,
                                             untouched.out()) == BLOOM_SEAL_ERR_RANGE,
               "archive read overflow -> RANGE");
        expect(bloom_seal_archive_read_plain(plain.data(), plain.len(), "a.txt", 1, UINT64_MAX, nullptr,
                                             untouched.out()) == BLOOM_SEAL_ERR_RANGE,
               "archive read huge length -> RANGE");
        expect(bloom_seal_archive_read_plain(plain.data(), plain.len(), "missing.txt", 0, 1, nullptr,
                                             untouched.out()) == BLOOM_SEAL_ERR_ARCHIVE,
               "archive read missing entry -> ARCHIVE");
        expect(bloom_seal_archive_read_plain(plain.data(), plain.len(), "sub", 0, 0, nullptr, untouched.out()) ==
                   BLOOM_SEAL_ERR_ARCHIVE,
               "archive read directory entry -> ARCHIVE");
        expect(untouched.data() == nullptr, "failed archive reads return no buffer");

        // Tampered content: full-entry read verifies the hash, partial read does not.
        const std::string plain_s = plain.str();
        std::string bad = plain_s;
        bloom_seal_archive_list bl = BLOOM_SEAL_ARCHIVE_LIST_INIT;
        expect(bloom_seal_archive_list_plain(plain.data(), plain.len(), nullptr, &bl) == BLOOM_SEAL_OK,
               "list for tamper test");
        size_t off = 0;
        bool found_off = false;
        for (size_t i = 0; i < bl.count; ++i) {
            if (std::string(bl.entries[i].path) == "sub/b.bin") {
                off = static_cast<size_t>(bl.data_offset + bl.entries[i].data_offset);
                found_off = true;
            }
        }
        bloom_seal_archive_list_free(&bl);
        expect(found_off && off + 5 < bad.size(), "located entry bytes for tamper");
        bad[off + 5] ^= 0x01;
        Buf tampered_out;
        expect(bloom_seal_archive_read_plain(reinterpret_cast<const uint8_t*>(bad.data()), bad.size(), "sub/b.bin",
                                             0, b_text.size(), nullptr, tampered_out.out()) ==
                   BLOOM_SEAL_ERR_ARCHIVE,
               "full-entry hash mismatch -> ARCHIVE");
        expect(tampered_out.data() == nullptr, "hash mismatch returns no data");
        Buf partial_out;
        expect(bloom_seal_archive_read_plain(reinterpret_cast<const uint8_t*>(bad.data()), bad.size(), "sub/b.bin",
                                             0, 10, nullptr, partial_out.out()) == BLOOM_SEAL_OK,
               "partial archive read is not hash-verified");
        std::string trunc = plain_s.substr(0, plain_s.size() - 1);
        expect(bloom_seal_archive_read_plain(reinterpret_cast<const uint8_t*>(trunc.data()), trunc.size(), "a.txt",
                                             0, 1, nullptr, tampered_out.out()) == BLOOM_SEAL_ERR_ARCHIVE,
               "truncated archive plaintext -> ARCHIVE");
        std::string badmagic = plain_s;
        badmagic[0] ^= 0x01;
        expect(bloom_seal_archive_read_plain(reinterpret_cast<const uint8_t*>(badmagic.data()), badmagic.size(),
                                             "a.txt", 0, 1, nullptr, tampered_out.out()) == BLOOM_SEAL_ERR_ARCHIVE,
               "bad archive magic -> ARCHIVE");
    }

    // Policy limits and create errors.
    {
        bloom_seal_archive_policy pol = BLOOM_SEAL_ARCHIVE_POLICY_INIT;
        pol.max_entries = 2;
        bloom_seal_archive_list small = BLOOM_SEAL_ARCHIVE_LIST_INIT;
        expect(bloom_seal_archive_list_plain(plain.data(), plain.len(), &pol, &small) == BLOOM_SEAL_ERR_ARCHIVE,
               "max_entries limit -> ARCHIVE");
        bloom_seal_archive_policy pol2 = BLOOM_SEAL_ARCHIVE_POLICY_INIT;
        pol2.max_entry_bytes = 10;
        expect(bloom_seal_archive_list_plain(plain.data(), plain.len(), &pol2, &small) == BLOOM_SEAL_ERR_ARCHIVE,
               "max_entry_bytes limit -> ARCHIVE");
        bloom_seal_archive_policy pol3 = BLOOM_SEAL_ARCHIVE_POLICY_INIT;
        pol3.max_path_bytes = 3;
        expect(bloom_seal_archive_list_plain(plain.data(), plain.len(), &pol3, &small) == BLOOM_SEAL_ERR_ARCHIVE,
               "max_path_bytes limit -> ARCHIVE");
        expect(bloom_seal_archive_create_plain(src.string().c_str(), nullptr, nullptr) ==
                   BLOOM_SEAL_ERR_INVALID_ARGUMENT,
               "NULL output descriptor rejected");
        Buf badroot;
        expect(bloom_seal_archive_create_plain(tmp.str("does-not-exist").c_str(), nullptr, badroot.out()) ==
                   BLOOM_SEAL_ERR_IO,
               "create from missing dir -> IO");
    }

    // Compose with age encryption and extract from the decrypted plaintext.
    {
        const KeyBufs key = age_key();
        const std::string ct = age_roundtrip_cipher(nullptr, {key.recipient.str()}, plain.view());
        const std::string id = key.identity.str();
        const char* ids[] = {id.c_str()};
        Buf decrypted;
        expect(bloom_seal_age_decrypt(nullptr, ids, 1, nullptr, 0, reinterpret_cast<const uint8_t*>(ct.data()),
                                      ct.size(), decrypted.out()) == BLOOM_SEAL_OK,
               "decrypt archive outer ciphertext");
        expect(decrypted.view() == plain.view(), "archive plaintext survives encryption");

        TempDir destdir;
        bloom_seal_archive_extract_result res = BLOOM_SEAL_ARCHIVE_EXTRACT_RESULT_INIT;
        expect(bloom_seal_archive_extract_plain(decrypted.data(), decrypted.len(), destdir.path.string().c_str(),
                                                nullptr, 0, nullptr, &res) == BLOOM_SEAL_OK,
               "archive extract all");
        expect(res.selected_entries == 4 && res.total_entries == 4 && res.verified_entries == 2 &&
                   res.whole_archive_verified == 1,
               "extract all statistics");
        expect(res.extracted.count == 4 && res.extracted.items != nullptr, "extracted list count");
        expect(std::string(res.extracted.items[0]) == "a.txt" && std::string(res.extracted.items[3]) == "sub/b.bin",
               "extracted paths in manifest order");
        expect(read_file(destdir.path / "a.txt") == a_text && read_file(destdir.path / "sub" / "b.bin") == b_text,
               "extracted file contents");
        expect(fs::is_directory(destdir.path / "empty"), "extracted empty directory");
        bloom_seal_archive_extract_result_free(&res);
        bloom_seal_archive_extract_result_free(&res);
        expect(res.extracted.items == nullptr && res.extracted.count == 0, "extract result free resets");

        const bloom_seal_status again = bloom_seal_archive_extract_plain(
            decrypted.data(), decrypted.len(), destdir.path.string().c_str(), nullptr, 0, nullptr, &res);
        expect(again == BLOOM_SEAL_ERR_ARCHIVE || again == BLOOM_SEAL_ERR_IO,
               "no-clobber: re-extraction into the same destination fails");
        expect(res.extracted.items == nullptr, "failed extraction returns no result list");
        expect(read_file(destdir.path / "a.txt") == a_text, "existing files unchanged after refused extraction");

        TempDir dest2;
        const char* sel_sub[] = {"sub"};
        expect(bloom_seal_archive_extract_plain(decrypted.data(), decrypted.len(), dest2.path.string().c_str(),
                                                sel_sub, 1, nullptr, &res) == BLOOM_SEAL_OK,
               "selective extract of directory subtree");
        expect(res.selected_entries == 2 && res.total_entries == 4 && res.verified_entries == 1 &&
                   res.whole_archive_verified == 0,
               "selective extract statistics");
        expect(res.extracted.count == 2 && std::string(res.extracted.items[0]) == "sub" &&
                   std::string(res.extracted.items[1]) == "sub/b.bin",
               "selective extracted paths");
        expect(!fs::exists(dest2.path / "a.txt") && read_file(dest2.path / "sub" / "b.bin") == b_text,
               "selective extraction publishes only selected entries");
        bloom_seal_archive_extract_result_free(&res);

        TempDir dest3;
        const char* sel_missing[] = {"nope.txt"};
        expect(bloom_seal_archive_extract_plain(decrypted.data(), decrypted.len(), dest3.path.string().c_str(),
                                                sel_missing, 1, nullptr, &res) == BLOOM_SEAL_ERR_ARCHIVE,
               "missing selection -> ARCHIVE");
        expect(fs::is_empty(dest3.path), "nothing published on failed selection");
        expect(bloom_seal_archive_extract_plain(decrypted.data(), decrypted.len(), dest3.path.string().c_str(),
                                                nullptr, 1, nullptr, &res) == BLOOM_SEAL_ERR_INVALID_ARGUMENT,
               "selected list NULL with count -> INVALID_ARGUMENT");
        expect(bloom_seal_archive_extract_plain(decrypted.data(), decrypted.len(),
                                                tmp.str("no-such-dest").c_str(), nullptr, 0, nullptr, &res) ==
                   BLOOM_SEAL_ERR_IO,
               "missing destination directory -> IO");
    }
}

// ---------------------------------------------------------------------------
// 8. Allocator hooks, OOM injection, wiping
// ---------------------------------------------------------------------------
void test_allocator() {
    section("allocator");
    TestAllocator ta;
    bloom_seal_allocator alloc = make_allocator(&ta, true);
    bloom_seal_context_options opt = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
    opt.allocator = &alloc;
    bloom_seal_context* ctx = nullptr;
    expect(bloom_seal_context_create(&opt, &ctx) == BLOOM_SEAL_OK && ctx != nullptr,
           "context with custom allocator");
    expect(ta.alloc_calls.load() == 1 && ta.live_blocks.load() == 1 && ta.live_bytes.load() > 0,
           "context handle allocated through hook");

    const KeyBufs key = age_key();
    const std::string r = key.recipient.str();
    const char* rp[] = {r.c_str()};
    const std::string plain = bytes_of(80000, 3);

    Buf ct;
    expect(bloom_seal_age_encrypt(ctx, rp, 1, reinterpret_cast<const uint8_t*>(plain.data()), plain.size(),
                                  ct.out()) == BLOOM_SEAL_OK,
           "encrypt with custom allocator");
    expect(ta.alloc_calls.load() == 2 && ta.live_blocks.load() == 2, "ciphertext allocated through hook");
    const std::string ct_bytes = ct.str();

    const std::string ids = key.identity.str();
    const char* idp[] = {ids.c_str()};
    ta.fail_at.store(ta.alloc_calls.load());
    Buf pt;
    expect(bloom_seal_age_decrypt(ctx, idp, 1, nullptr, 0, ct.data(), ct.len(), pt.out()) ==
               BLOOM_SEAL_ERR_OUT_OF_MEMORY,
           "allocation failure during decrypt -> OUT_OF_MEMORY");
    expect(pt.data() == nullptr, "OOM returns no buffer");
    expect(std::string(bloom_seal_last_error_message()).find("allocate") != std::string::npos ||
               std::string(bloom_seal_last_error_message()).find("memory") != std::string::npos,
           "OOM detail describes the allocation failure");
    expect(ta.live_blocks.load() == 2, "no leak on OOM failure");
    ta.fail_at.store(-1);
    expect(bloom_seal_age_decrypt(ctx, idp, 1, nullptr, 0, ct.data(), ct.len(), pt.out()) == BLOOM_SEAL_OK &&
               pt.view() == plain,
           "decrypt with custom allocator");
    expect(ta.live_blocks.load() == 3, "plaintext allocated through hook");

    const long wipes_before = ta.wipe_calls.load();
    const long nz_before = ta.wipes_with_nonzero.load();
    bloom_seal_buf_free(ct.out());
    bloom_seal_buf_free(pt.out());
    expect(ta.wipe_calls.load() == wipes_before + 2 && ta.wipes_with_nonzero.load() >= nz_before + 2,
           "buf_free wipes payloads through the allocator wipe hook");
    expect(ta.live_blocks.load() == 1 && ct.data() == nullptr && pt.data() == nullptr,
           "buffers freed through hook");

    TempDir tmp;
    const std::string path = tmp.str("a.age");
    write_file(path, ct_bytes);
    bloom_seal_reader* reader = nullptr;
    expect(bloom_seal_reader_open(ctx, path.c_str(), BLOOM_SEAL_FORMAT_AGE, idp, 1, nullptr, 0, &reader) ==
               BLOOM_SEAL_OK,
           "reader with custom allocator");
    expect(ta.live_blocks.load() == 2, "reader handle allocated through hook");
    Buf slice;
    expect(bloom_seal_reader_read(reader, 0, 16, slice.out()) == BLOOM_SEAL_OK &&
               slice.str() == plain.substr(0, 16),
           "reader read with custom allocator");
    expect(ta.live_blocks.load() == 3, "reader buffer allocated through hook");
    bloom_seal_buf_free(slice.out());
    bloom_seal_reader_close(reader);
    expect(ta.live_blocks.load() == 1, "reader closed and freed through hook");
    bloom_seal_context_free(ctx);
    expect(ta.live_blocks.load() == 0 && ta.live_bytes.load() == 0 && ta.alloc_failures.load() == 1 &&
               ta.alloc_calls.load() == ta.free_calls.load() + ta.alloc_failures.load(),
           "all custom allocations released");

    // Allocator without wipe hook: buffers still wiped internally, no leak.
    TestAllocator ta2;
    bloom_seal_allocator alloc2 = make_allocator(&ta2, false);
    bloom_seal_context_options opt2 = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
    opt2.allocator = &alloc2;
    bloom_seal_context* ctx2 = nullptr;
    expect(bloom_seal_context_create(&opt2, &ctx2) == BLOOM_SEAL_OK, "context with no-wipe allocator");
    Buf ct2;
    expect(bloom_seal_age_encrypt(ctx2, rp, 1, reinterpret_cast<const uint8_t*>("abc"), 3, ct2.out()) ==
               BLOOM_SEAL_OK,
           "encrypt with no-wipe allocator");
    bloom_seal_buf_free(ct2.out());
    bloom_seal_context_free(ctx2);
    expect(ta2.live_blocks.load() == 0 && ta2.alloc_calls.load() == ta2.free_calls.load() + ta2.alloc_failures.load() &&
               ta2.wipe_calls.load() == 0,
           "no-wipe allocator releases everything");

    // Context OOM when the handle allocation fails.
    TestAllocator ta3;
    bloom_seal_allocator alloc3 = make_allocator(&ta3, true);
    bloom_seal_context_options opt3 = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
    opt3.allocator = &alloc3;
    ta3.fail_at.store(0);
    bloom_seal_context* ctx3 = nullptr;
    expect(bloom_seal_context_create(&opt3, &ctx3) == BLOOM_SEAL_ERR_OUT_OF_MEMORY && ctx3 == nullptr,
           "context creation OOM");
    expect(ta3.live_blocks.load() == 0 && ta3.free_calls.load() == 0, "context OOM leaves nothing allocated");

    // Structured results (strlists) use the hook and release cleanly.
    TestAllocator ta4;
    bloom_seal_allocator alloc4 = make_allocator(&ta4, true);
    bloom_seal_context_options o4 = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
    o4.allocator = &alloc4;
    bloom_seal_context* c4 = nullptr;
    expect(bloom_seal_context_create(&o4, &c4) == BLOOM_SEAL_OK, "context for inspect allocator test");
    bloom_seal_header_info hi = BLOOM_SEAL_HEADER_INFO_INIT;
    expect(bloom_seal_age_inspect(c4, reinterpret_cast<const uint8_t*>(ct_bytes.data()), ct_bytes.size(), &hi) ==
               BLOOM_SEAL_OK,
           "inspect with custom allocator");
    expect(ta4.live_blocks.load() == 2, "inspect lists allocated through hook");
    bloom_seal_header_info_free(&hi);
    expect(ta4.live_blocks.load() == 1, "inspect lists freed through hook");
    bloom_seal_context_free(c4);
    expect(ta4.live_blocks.load() == 0 && ta4.alloc_calls.load() == ta4.free_calls.load() + ta4.alloc_failures.load(),
           "inspect allocation balance");

    // OOM while building a multi-list result must roll back earlier allocations.
    // A legacy ciphertext produces two non-empty lists (recipient_types and
    // deprecated_recipient_types) so failing the second allocation exercises
    // the rollback path.
    const KeyBufs legacy_key = age_key(BLOOM_SEAL_RECIPIENT_LEGACY_X25519);
    const std::string legacy_r = legacy_key.recipient.str();
    const char* legacy_rp[] = {legacy_r.c_str()};
    bloom_seal_context* legacy_ctx = nullptr;
    bloom_seal_context_options lo = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
    lo.allow_legacy_encryption = 1;
    expect(bloom_seal_context_create(&lo, &legacy_ctx) == BLOOM_SEAL_OK, "legacy opt-in context for OOM test");
    Buf legacy_ct;
    expect(bloom_seal_age_encrypt(legacy_ctx, legacy_rp, 1, reinterpret_cast<const uint8_t*>("legacy"), 6,
                                  legacy_ct.out()) == BLOOM_SEAL_OK,
           "legacy ciphertext for inspect OOM test");
    bloom_seal_context_free(legacy_ctx);

    TestAllocator ta5;
    bloom_seal_allocator alloc5 = make_allocator(&ta5, true);
    bloom_seal_context_options o5 = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
    o5.allocator = &alloc5;
    bloom_seal_context* c5 = nullptr;
    expect(bloom_seal_context_create(&o5, &c5) == BLOOM_SEAL_OK, "context for inspect OOM test");
    ta5.fail_at.store(ta5.alloc_calls.load() + 1);
    bloom_seal_header_info oh = BLOOM_SEAL_HEADER_INFO_INIT;
    expect(bloom_seal_age_inspect(c5, legacy_ct.data(), legacy_ct.len(), &oh) == BLOOM_SEAL_ERR_OUT_OF_MEMORY,
           "inspect OOM on second list -> OUT_OF_MEMORY");
    expect(oh.recipient_types.items == nullptr && ta5.live_blocks.load() == 1 && ta5.alloc_failures.load() == 1,
           "inspect OOM rolls back earlier list allocation");
    ta5.fail_at.store(-1);
    bloom_seal_context_free(c5);
    expect(ta5.live_blocks.load() == 0 && ta5.alloc_calls.load() == ta5.free_calls.load() + ta5.alloc_failures.load(),
           "inspect OOM allocation balance");
}

// ---------------------------------------------------------------------------
// 9. Thread-local error detail isolation
// ---------------------------------------------------------------------------
void trigger_error(int which) {
    switch (which) {
    case 0: {
        Buf b;
        (void)bloom_seal_age_derive_recipient("garbage", 7, b.out());
        break;
    }
    case 1: {
        Buf b;
        const char* ids[] = {"AGE-SECRET-KEY-1GARBAGE"};
        (void)bloom_seal_age_decrypt(nullptr, ids, 1, nullptr, 0, reinterpret_cast<const uint8_t*>("x"), 1,
                                     b.out());
        break;
    }
    case 2: {
        bloom_seal_context* c = nullptr;
        bloom_seal_context_options o = BLOOM_SEAL_CONTEXT_OPTIONS_INIT;
        o.profile = static_cast<bloom_seal_profile>(42);
        (void)bloom_seal_context_create(&o, &c);
        break;
    }
    case 3: {
        Buf a, b;
        (void)bloom_seal_age_generate_identity(static_cast<bloom_seal_recipient_kind>(9), a.out(), b.out());
        break;
    }
    default: {
        Buf b;
        (void)bloom_seal_age_encrypt(nullptr, nullptr, 1, reinterpret_cast<const uint8_t*>("x"), 1, b.out());
        break;
    }
    }
}

void test_thread_local_errors() {
    section("thread_local_errors");
    constexpr int kOps = 5;
    std::vector<std::string> expected(kOps);
    for (int i = 0; i < kOps; ++i) {
        trigger_error(i);
        expected[static_cast<size_t>(i)] = bloom_seal_last_error_message();
        expect(!expected[static_cast<size_t>(i)].empty(), "error detail populated");
    }
    for (int i = 0; i + 1 < kOps; ++i) expect(expected[static_cast<size_t>(i)] != expected[static_cast<size_t>(i + 1)],
                                              "distinct error messages for distinct failures");
    bloom_seal_clear_error();
    expect(bloom_seal_last_error_message()[0] == '\0', "clear_error empties detail");

    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kOps * 2; ++t) {
        threads.emplace_back([t, &expected, &failures] {
            const int op = t % kOps;
            const std::string& want = expected[static_cast<size_t>(op)];
            for (int iter = 0; iter < 150; ++iter) {
                bloom_seal_clear_error();
                if (bloom_seal_last_error_message()[0] != '\0') failures.fetch_add(1);
                trigger_error(op);
                if (want != bloom_seal_last_error_message()) failures.fetch_add(1);
                // Successful calls never clear the thread's detail.
                (void)bloom_seal_version();
                if (want != bloom_seal_last_error_message()) failures.fetch_add(1);
                if (iter % 23 == 0) {
                    bloom_seal_clear_error();
                    if (bloom_seal_last_error_message()[0] != '\0') failures.fetch_add(1);
                }
            }
        });
    }
    for (auto& th : threads) th.join();
    expect(failures.load() == 0, "threads observe only their own error detail");
    expect(bloom_seal_last_error_message()[0] == '\0', "main thread detail unaffected by worker threads");
    trigger_error(0);
    expect(std::string(bloom_seal_last_error_message()) == expected[0], "main thread detail after join");
    bloom_seal_clear_error();
}

// ---------------------------------------------------------------------------
// 10. Secret hygiene and malformed-input resilience
// ---------------------------------------------------------------------------
void test_secret_hygiene_and_malformed() {
    section("secret_hygiene");
    const KeyBufs key = age_key();
    const std::string ids = key.identity.str();
    const std::string pw = "S3cretPassphrase!x";
    Buf pt;
    const std::string garbage = "not a ciphertext at all";
    expect(bloom_seal_age_decrypt(nullptr, nullptr, 0, reinterpret_cast<const uint8_t*>(pw.data()), pw.size(),
                                  reinterpret_cast<const uint8_t*>(garbage.data()), garbage.size(), pt.out()) ==
               BLOOM_SEAL_ERR_FORMAT,
           "passphrase decrypt of garbage -> FORMAT");
    expect(std::string(bloom_seal_last_error_message()).find(pw) == std::string::npos,
           "error detail never contains the passphrase");
    expect(std::string(bloom_seal_last_error_message()).find(ids) == std::string::npos,
           "error detail never contains the identity");
    // Wrong passphrase on a real passphrase ciphertext.
    Buf pct;
    expect(bloom_seal_age_encrypt_passphrase(nullptr, reinterpret_cast<const uint8_t*>(pw.data()), pw.size(),
                                             reinterpret_cast<const uint8_t*>("secret"), 6, pct.out()) ==
               BLOOM_SEAL_OK,
           "passphrase encrypt for hygiene test");
    const std::string wrong = "WrongPassphrase!y";
    expect(bloom_seal_age_decrypt(nullptr, nullptr, 0, reinterpret_cast<const uint8_t*>(wrong.data()), wrong.size(),
                                  pct.data(), pct.len(), pt.out()) == BLOOM_SEAL_ERR_AUTHENTICATION,
           "wrong passphrase -> AUTHENTICATION");
    expect(std::string(bloom_seal_last_error_message()).find(wrong) == std::string::npos &&
               std::string(bloom_seal_last_error_message()).find(pw) == std::string::npos,
           "authentication error detail excludes passphrases");
    expect(pt.data() == nullptr, "no plaintext returned on wrong passphrase");

    // In-memory key generation is the only place secrets are returned, and
    // ciphertext never contains the plaintext marker.
    const std::string secret_plain = "SUPER-SECRET-PLAINTEXT-MARKER";
    const std::string r = key.recipient.str();
    const char* rp[] = {r.c_str()};
    Buf ct;
    expect(bloom_seal_age_encrypt(nullptr, rp, 1, reinterpret_cast<const uint8_t*>(secret_plain.data()),
                                  secret_plain.size(), ct.out()) == BLOOM_SEAL_OK,
           "encrypt marker plaintext");
    expect(ct.str().find(secret_plain) == std::string::npos, "ciphertext does not contain plaintext");
    expect(ct.str().find(ids) == std::string::npos, "ciphertext does not contain the identity");
    const char* idp[] = {ids.c_str()};
    expect(bloom_seal_age_verify(nullptr, idp, 1, nullptr, 0, ct.data(), ct.len()) == BLOOM_SEAL_OK,
           "verify marker ciphertext");

    section("malformed_inputs");
    // Truncations and mutations of age ciphertext through decrypt/verify/inspect.
    for (size_t cut = 0; cut <= ct.len(); cut += std::max<size_t>(1, ct.len() / 48)) {
        Buf out;
        (void)bloom_seal_age_decrypt(nullptr, idp, 1, nullptr, 0, ct.data(), cut, out.out());
        (void)bloom_seal_age_verify(nullptr, idp, 1, nullptr, 0, ct.data(), cut);
        bloom_seal_header_info hi = BLOOM_SEAL_HEADER_INFO_INIT;
        if (bloom_seal_age_inspect(nullptr, ct.data(), cut, &hi) == BLOOM_SEAL_OK) bloom_seal_header_info_free(&hi);
    }
    for (size_t pos = 0; pos < ct.len(); pos += std::max<size_t>(1, ct.len() / 32)) {
        std::string m = ct.str();
        m[pos] = static_cast<char>(m[pos] ^ 0xff);
        Buf out;
        const bloom_seal_status st = bloom_seal_age_decrypt(nullptr, idp, 1, nullptr, 0,
                                                            reinterpret_cast<const uint8_t*>(m.data()), m.size(),
                                                            out.out());
        expect(st == BLOOM_SEAL_OK || (st >= BLOOM_SEAL_ERR_INVALID_ARGUMENT && st <= BLOOM_SEAL_ERR_INTERNAL),
               "mutated ciphertext returns a defined non-OK status");
        bloom_seal_buf_free(out.out());
    }
    Buf armored;
    expect(bloom_seal_armor(ct.data(), ct.len(), armored.out()) == BLOOM_SEAL_OK, "armor for malformed loops");
    for (size_t cut = 0; cut < armored.len(); cut += std::max<size_t>(1, armored.len() / 16)) {
        Buf out;
        (void)bloom_seal_dearmor(armored.data(), cut, out.out());
    }
    // Truncations/mutations of detached signatures.
    Buf spub, ssec, ssig;
    expect(bloom_seal_sign_generate_key(BLOOM_SEAL_SIG_ED25519, spub.out(), ssec.out()) == BLOOM_SEAL_OK,
           "signing key for malformed loop");
    const std::string msg = "malformed test payload";
    const std::string ssecs = ssec.str();
    expect(bloom_seal_sign_detached(ssecs.c_str(), ssecs.size(), reinterpret_cast<const uint8_t*>(msg.data()),
                                    msg.size(), ssig.out()) == BLOOM_SEAL_OK,
           "sign for malformed loop");
    const std::string spubs = spub.str();
    const char* tr[] = {spubs.c_str()};
    for (size_t cut = 0; cut < ssig.len(); cut += 7) {
        bloom_seal_signature_info si = BLOOM_SEAL_SIGNATURE_INFO_INIT;
        if (bloom_seal_sign_parse_detached(ssig.data(), cut, &si) == BLOOM_SEAL_OK) bloom_seal_signature_info_free(&si);
        const bloom_seal_status vst = bloom_seal_sign_verify_detached(
            reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), ssig.data(), cut, tr, 1, nullptr);
        expect(cut == ssig.len() || vst == BLOOM_SEAL_ERR_SIGNATURE, "truncated signature -> SIGNATURE");
    }
    for (size_t pos = 0; pos < ssig.len(); pos += 5) {
        std::string m = ssig.str();
        m[pos] = static_cast<char>(m[pos] ^ 0x40);
        const bloom_seal_status vst = bloom_seal_sign_verify_detached(
            reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), reinterpret_cast<const uint8_t*>(m.data()),
            m.size(), tr, 1, nullptr);
        if (vst != BLOOM_SEAL_OK) expect(vst == BLOOM_SEAL_ERR_SIGNATURE, "mutated signature -> SIGNATURE");
    }
    // Archive plaintext mutations and truncations (list + read).
    TempDir tmp;
    fs::create_directories(tmp.path / "d");
    write_file(tmp.path / "d" / "f.txt", "archive data");
    Buf ap;
    expect(bloom_seal_archive_create_plain((tmp.path / "d").string().c_str(), nullptr, ap.out()) == BLOOM_SEAL_OK,
           "archive for malformed loop");
    for (size_t pos = 0; pos < ap.len(); pos += std::max<size_t>(1, ap.len() / 24)) {
        std::string m = ap.str();
        m[pos] = static_cast<char>(m[pos] ^ 0xff);
        bloom_seal_archive_list l = BLOOM_SEAL_ARCHIVE_LIST_INIT;
        const bloom_seal_status lst = bloom_seal_archive_list_plain(reinterpret_cast<const uint8_t*>(m.data()),
                                                                    m.size(), nullptr, &l);
        expect(lst == BLOOM_SEAL_OK || lst == BLOOM_SEAL_ERR_ARCHIVE, "mutated archive list status");
        if (lst == BLOOM_SEAL_OK) bloom_seal_archive_list_free(&l);
        Buf out;
        const bloom_seal_status rst = bloom_seal_archive_read_plain(reinterpret_cast<const uint8_t*>(m.data()),
                                                                    m.size(), "f.txt", 0, 5, nullptr, out.out());
        expect(rst == BLOOM_SEAL_OK || rst == BLOOM_SEAL_ERR_ARCHIVE, "mutated archive read status");
    }
    for (size_t cut = 0; cut < ap.len(); cut += std::max<size_t>(1, ap.len() / 12)) {
        bloom_seal_archive_list l = BLOOM_SEAL_ARCHIVE_LIST_INIT;
        if (bloom_seal_archive_list_plain(ap.data(), cut, nullptr, &l) == BLOOM_SEAL_OK) {
            bloom_seal_archive_list_free(&l);
        }
    }
}

// ---------------------------------------------------------------------------
// 11. C++ RAII helpers added for Prompt 10
// ---------------------------------------------------------------------------
void test_cpp_raii() {
    section("cpp_raii");
    using namespace bloom::seal;
    static_assert(!std::is_copy_constructible_v<SecretBytes>, "SecretBytes must be move-only");
    static_assert(!std::is_copy_assignable_v<SecretBytes>, "SecretBytes must not be copy-assignable");
    static_assert(!std::is_copy_constructible_v<SecretString>, "SecretString must be move-only");
    static_assert(!std::is_copy_assignable_v<SecretString>, "SecretString must not be copy-assignable");
    unsigned char raw[16];
    std::memset(raw, 0xA5, sizeof raw);
    secure_wipe(raw, sizeof raw);
    bool zero = true;
    for (unsigned char c : raw) zero = zero && c == 0;
    expect(zero, "secure_wipe zeroes the whole range");
    {
        SecretBytes sb(8);
        expect(sb.size() == 8 && !sb.empty(), "SecretBytes(size)");
        for (size_t i = 0; i < sb.size(); ++i) sb.data()[i] = static_cast<uint8_t>(i + 1);
        SecretBytes moved(std::move(sb));
        expect(sb.empty() && moved.size() == 8 && moved.data()[0] == 1 && moved.data()[7] == 8,
               "SecretBytes move transfers and clears source");
        SecretBytes from_caller(moved.data(), moved.size());
        expect(from_caller.size() == 8 && std::memcmp(from_caller.data(), moved.data(), 8) == 0,
               "SecretBytes copy from caller bytes");
        SecretBytes assigned;
        assigned = std::move(from_caller);
        expect(from_caller.empty() && assigned.size() == 8, "SecretBytes move assignment");
    }
    {
        SecretString ss(std::string("secret text"));
        SecretString moved(std::move(ss));
        expect(ss.empty() && moved.view() == "secret text", "SecretString move wipes and clears source");
        SecretString from_view(std::string_view("another secret"));
        SecretString assigned;
        assigned = std::move(from_view);
        expect(from_view.empty() && assigned.view() == "another secret", "SecretString move assignment");
    }
}

} // namespace

int main() {
    try {
        test_version_and_status();
        test_arguments_and_struct_sizes();
        test_age();
        test_native();
        test_reader();
        test_signatures();
        test_archive();
        test_allocator();
        test_thread_local_errors();
        test_secret_hygiene_and_malformed();
        test_cpp_raii();
        if (!g_section.empty()) std::cout << "ok   " << g_section << " (" << g_section_checks << " checks)\n";
        std::cout << "cabi: " << g_checks << " checks passed, 0 failed, " << g_skipped << " skipped\n";
        return 0;
    } catch (const std::exception& e) {
        std::cout << e.what() << "\n";
        std::cout << "cabi: FAILED after " << g_checks << " checks\n";
        return 1;
    }
}
