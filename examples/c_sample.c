/*
 * bloom-seal stable C ABI sample (C11). No C++ is used in this file.
 *
 * Demonstrates the opaque context handle, explicit buffer ownership, status
 * checking, restricted secret export and authenticated decryption entirely in
 * memory. Build against an installed package with CMake (see examples/) or:
 *
 *   cc -std=c11 -I"$PREFIX/include" examples/c_sample.c \
 *      $(pkg-config --cflags --libs --static bloom-seal) -o c_sample
 *
 * Exit status 0 means every self-check passed.
 */
#include <bloom/seal/bloom_seal.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond, what)                                                     \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "c_sample: FAILED: %s\n", (what));                \
            return 1;                                                         \
        }                                                                     \
    } while (0)

#define CHECK_STATUS(expr, what)                                              \
    do {                                                                      \
        bloom_seal_status st_ = (expr);                                       \
        if (st_ != BLOOM_SEAL_OK) {                                           \
            fprintf(stderr, "c_sample: FAILED: %s: %s (%s)\n", (what),        \
                    bloom_seal_strerror(st_), bloom_seal_last_error_message()); \
            return 1;                                                         \
        }                                                                     \
    } while (0)

int main(void) {
    printf("bloom-seal product %s, C ABI %s\n", bloom_seal_version(), bloom_seal_abi_version_string());
    CHECK(bloom_seal_abi_version() == BLOOM_SEAL_ABI_VERSION, "ABI version match");
    CHECK(strcmp(bloom_seal_version(), "0.1") == 0, "product version 0.1");

    bloom_seal_context *ctx = NULL;
    bloom_seal_buf recipient = BLOOM_SEAL_BUF_INIT;
    bloom_seal_buf identity = BLOOM_SEAL_BUF_INIT;
    bloom_seal_buf ciphertext = BLOOM_SEAL_BUF_INIT;
    bloom_seal_buf plaintext = BLOOM_SEAL_BUF_INIT;
    int rc = 1;

    CHECK_STATUS(bloom_seal_context_create(NULL, &ctx), "context create");

    /* Key generation: the recipient is public, the identity is explicitly
     * named out_secret_identity and wiped by bloom_seal_buf_free(). */
    CHECK_STATUS(bloom_seal_age_generate_identity(BLOOM_SEAL_RECIPIENT_HYBRID_PQ, &recipient, &identity),
                 "identity generation");
    CHECK(recipient.data != NULL && recipient.len > 0, "recipient is public text");
    CHECK(identity.data != NULL && identity.len > 0, "identity generated");
    CHECK(recipient.len != identity.len || memcmp(recipient.data, identity.data, recipient.len) != 0,
          "recipient differs from secret identity");

    const char *recipients[1] = {(const char *)recipient.data};
    const char *identities[1] = {(const char *)identity.data};
    const char message[] = "hello from the bloom-seal C ABI sample";
    const size_t message_len = sizeof(message) - 1;

    CHECK_STATUS(bloom_seal_age_encrypt(ctx, recipients, 1, (const uint8_t *)message, message_len, &ciphertext),
                 "encrypt");
    CHECK(ciphertext.len > message_len, "ciphertext produced");

    /* A wrong passphrase/credential fails without returning plaintext. */
    const char *wrong_ids[1] = {"BLOOMSEAL-SECRET-KEY-1NOTAREALIDENTITY"};
    CHECK(bloom_seal_age_decrypt(ctx, wrong_ids, 1, NULL, 0, ciphertext.data, ciphertext.len, &plaintext) !=
              BLOOM_SEAL_OK,
          "wrong identity rejected");
    CHECK(plaintext.data == NULL, "failed decrypt returns no plaintext");
    CHECK(bloom_seal_last_error_message()[0] != '\0', "thread-local error detail set");

    CHECK_STATUS(bloom_seal_age_decrypt(ctx, identities, 1, NULL, 0, ciphertext.data, ciphertext.len, &plaintext),
                 "decrypt");
    CHECK(plaintext.len == message_len && memcmp(plaintext.data, message, message_len) == 0,
          "plaintext matches");
    CHECK_STATUS(bloom_seal_age_verify(ctx, identities, 1, NULL, 0, ciphertext.data, ciphertext.len), "verify");

    /* Tampering is detected by authentication. */
    CHECK(ciphertext.len > 0, "ciphertext non-empty");
    ciphertext.data[ciphertext.len - 1] ^= 0x01u;
    bloom_seal_buf_free(&plaintext);
    CHECK(bloom_seal_age_verify(ctx, identities, 1, NULL, 0, ciphertext.data, ciphertext.len) ==
              BLOOM_SEAL_ERR_AUTHENTICATION,
          "tampered ciphertext reports BLOOM_SEAL_ERR_AUTHENTICATION");

    rc = 0;
    bloom_seal_buf_free(&ciphertext);
    bloom_seal_buf_free(&plaintext);
    /* buf_free wipes secret buffers before releasing them. */
    bloom_seal_buf_free(&identity);
    bloom_seal_buf_free(&recipient);
    bloom_seal_context_free(ctx);
    printf("c_sample: ok\n");
    return rc;
}
