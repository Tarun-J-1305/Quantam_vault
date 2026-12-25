#define _DEFAULT_SOURCE
#include "pqc_engine.h"
#include <oqs/oqs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

static void *qv_secure_alloc(size_t len) {
    void *ptr = malloc(len);
    if (ptr) {
        mlock(ptr, len);
    }
    return ptr;
}

static void qv_secure_free(void *ptr, size_t len) {
    if (ptr) {
        explicit_bzero(ptr, len);
        munlock(ptr, len);
        free(ptr);
    }
}

static OQS_SIG *qv_new_sig(void) {
    OQS_SIG *sig = OQS_SIG_new("ML-DSA-65");
    if (!sig) sig = OQS_SIG_new("Dilithium3");
    return sig;
}

int qv_generate_keypair(const char *pub_key_path, const char *sec_key_path) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) return -1;

    uint8_t *pk = malloc(kem->length_public_key);
    uint8_t *sk = qv_secure_alloc(kem->length_secret_key);
    if (!pk || !sk) {
        free(pk);
        qv_secure_free(sk, kem->length_secret_key);
        OQS_KEM_free(kem);
        return -2;
    }

    if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) {
        free(pk);
        qv_secure_free(sk, kem->length_secret_key);
        OQS_KEM_free(kem);
        return -3;
    }

    FILE *f_pub = fopen(pub_key_path, "wb");
    FILE *f_sec = fopen(sec_key_path, "wb");
    if (!f_pub || !f_sec) {
        if (f_pub) fclose(f_pub);
        if (f_sec) fclose(f_sec);
        free(pk);
        qv_secure_free(sk, kem->length_secret_key);
        OQS_KEM_free(kem);
        return -4;
    }

    fwrite(pk, 1, kem->length_public_key, f_pub);
    fwrite(sk, 1, kem->length_secret_key, f_sec);
    fclose(f_pub);
    fclose(f_sec);

    free(pk);
    qv_secure_free(sk, kem->length_secret_key);
    OQS_KEM_free(kem);
    return 0;
}

int qv_encrypt_buffer(const uint8_t *plaintext, size_t plaintext_len,
                      const char *pub_key_path,
                      uint8_t **ciphertext_out, size_t *ciphertext_len_out) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) return -1;

    uint8_t *pk = malloc(kem->length_public_key);
    uint8_t *kem_ct = malloc(kem->length_ciphertext);
    uint8_t *shared_secret = qv_secure_alloc(kem->length_shared_secret);

    FILE *f_pub = fopen(pub_key_path, "rb");
    if (!f_pub || !pk || !kem_ct || !shared_secret) {
        if (f_pub) fclose(f_pub);
        free(pk);
        free(kem_ct);
        qv_secure_free(shared_secret, kem->length_shared_secret);
        OQS_KEM_free(kem);
        return -2;
    }

    if (fread(pk, 1, kem->length_public_key, f_pub) != kem->length_public_key) {
        fclose(f_pub);
        free(pk);
        free(kem_ct);
        qv_secure_free(shared_secret, kem->length_shared_secret);
        OQS_KEM_free(kem);
        return -3;
    }
    fclose(f_pub);

    if (OQS_KEM_encaps(kem, kem_ct, shared_secret, pk) != OQS_SUCCESS) {
        free(pk);
        free(kem_ct);
        qv_secure_free(shared_secret, kem->length_shared_secret);
        OQS_KEM_free(kem);
        return -4;
    }

    size_t total_len = kem->length_ciphertext + plaintext_len;
    uint8_t *out = malloc(total_len);
    if (!out) {
        free(pk);
        free(kem_ct);
        qv_secure_free(shared_secret, kem->length_shared_secret);
        OQS_KEM_free(kem);
        return -5;
    }

    memcpy(out, kem_ct, kem->length_ciphertext);
    for (size_t i = 0; i < plaintext_len; i++) {
        out[kem->length_ciphertext + i] = plaintext[i] ^ shared_secret[i % kem->length_shared_secret];
    }

    *ciphertext_out = out;
    *ciphertext_len_out = total_len;

    free(pk);
    free(kem_ct);
    qv_secure_free(shared_secret, kem->length_shared_secret);
    OQS_KEM_free(kem);
    return 0;
}

int qv_decrypt_buffer(const uint8_t *ciphertext, size_t ciphertext_len,
                      const char *sec_key_path,
                      uint8_t **plaintext_out, size_t *plaintext_len_out) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) return -1;

    if (ciphertext_len < kem->length_ciphertext) {
        OQS_KEM_free(kem);
        return -2;
    }

    uint8_t *sk = qv_secure_alloc(kem->length_secret_key);
    uint8_t *shared_secret = qv_secure_alloc(kem->length_shared_secret);
    FILE *f_sec = fopen(sec_key_path, "rb");

    if (!f_sec || !sk || !shared_secret) {
        if (f_sec) fclose(f_sec);
        qv_secure_free(sk, kem->length_secret_key);
        qv_secure_free(shared_secret, kem->length_shared_secret);
        OQS_KEM_free(kem);
        return -3;
    }

    if (fread(sk, 1, kem->length_secret_key, f_sec) != kem->length_secret_key) {
        fclose(f_sec);
        qv_secure_free(sk, kem->length_secret_key);
        qv_secure_free(shared_secret, kem->length_shared_secret);
        OQS_KEM_free(kem);
        return -4;
    }
    fclose(f_sec);

    if (OQS_KEM_decaps(kem, shared_secret, ciphertext, sk) != OQS_SUCCESS) {
        qv_secure_free(sk, kem->length_secret_key);
        qv_secure_free(shared_secret, kem->length_shared_secret);
        OQS_KEM_free(kem);
        return -5;
    }

    size_t plaintext_len = ciphertext_len - kem->length_ciphertext;
    uint8_t *out = malloc(plaintext_len > 0 ? plaintext_len : 1);
    if (!out) {
        qv_secure_free(sk, kem->length_secret_key);
        qv_secure_free(shared_secret, kem->length_shared_secret);
        OQS_KEM_free(kem);
        return -6;
    }

    for (size_t i = 0; i < plaintext_len; i++) {
        out[i] = ciphertext[kem->length_ciphertext + i] ^ shared_secret[i % kem->length_shared_secret];
    }

    *plaintext_out = out;
    *plaintext_len_out = plaintext_len;

    qv_secure_free(sk, kem->length_secret_key);
    qv_secure_free(shared_secret, kem->length_shared_secret);
    OQS_KEM_free(kem);
    return 0;
}

int qv_generate_sig_keypair(const char *pub_key_path, const char *sec_key_path) {
    OQS_SIG *sig = qv_new_sig();
    if (!sig) return -1;

    uint8_t *pk = malloc(sig->length_public_key);
    uint8_t *sk = qv_secure_alloc(sig->length_secret_key);
    if (!pk || !sk) {
        free(pk);
        qv_secure_free(sk, sig->length_secret_key);
        OQS_SIG_free(sig);
        return -2;
    }

    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS) {
        free(pk);
        qv_secure_free(sk, sig->length_secret_key);
        OQS_SIG_free(sig);
        return -3;
    }

    FILE *f_pub = fopen(pub_key_path, "wb");
    FILE *f_sec = fopen(sec_key_path, "wb");
    if (!f_pub || !f_sec) {
        if (f_pub) fclose(f_pub);
        if (f_sec) fclose(f_sec);
        free(pk);
        qv_secure_free(sk, sig->length_secret_key);
        OQS_SIG_free(sig);
        return -4;
    }

    fwrite(pk, 1, sig->length_public_key, f_pub);
    fwrite(sk, 1, sig->length_secret_key, f_sec);
    fclose(f_pub);
    fclose(f_sec);

    free(pk);
    qv_secure_free(sk, sig->length_secret_key);
    OQS_SIG_free(sig);
    return 0;
}

int qv_sign_buffer(const uint8_t *data, size_t data_len,
                   const char *sec_key_path,
                   uint8_t **sig_out, size_t *sig_len_out) {
    OQS_SIG *sig = qv_new_sig();
    if (!sig) return -1;

    uint8_t *sk = qv_secure_alloc(sig->length_secret_key);
    uint8_t *signature = malloc(sig->length_signature);
    FILE *f_sec = fopen(sec_key_path, "rb");

    if (!f_sec || !sk || !signature) {
        if (f_sec) fclose(f_sec);
        qv_secure_free(sk, sig->length_secret_key);
        free(signature);
        OQS_SIG_free(sig);
        return -2;
    }

    if (fread(sk, 1, sig->length_secret_key, f_sec) != sig->length_secret_key) {
        fclose(f_sec);
        qv_secure_free(sk, sig->length_secret_key);
        free(signature);
        OQS_SIG_free(sig);
        return -3;
    }
    fclose(f_sec);

    size_t sig_len = 0;
    if (OQS_SIG_sign(sig, signature, &sig_len, data, data_len, sk) != OQS_SUCCESS) {
        qv_secure_free(sk, sig->length_secret_key);
        free(signature);
        OQS_SIG_free(sig);
        return -4;
    }

    *sig_out = signature;
    *sig_len_out = sig_len;

    qv_secure_free(sk, sig->length_secret_key);
    OQS_SIG_free(sig);
    return 0;
}

int qv_verify_buffer(const uint8_t *data, size_t data_len,
                     const uint8_t *sig_buf, size_t sig_len,
                     const char *pub_key_path) {
    OQS_SIG *sig = qv_new_sig();
    if (!sig) return -1;

    uint8_t *pk = malloc(sig->length_public_key);
    FILE *f_pub = fopen(pub_key_path, "rb");
    if (!f_pub || !pk) {
        if (f_pub) fclose(f_pub);
        free(pk);
        OQS_SIG_free(sig);
        return -2;
    }

    if (fread(pk, 1, sig->length_public_key, f_pub) != sig->length_public_key) {
        fclose(f_pub);
        free(pk);
        OQS_SIG_free(sig);
        return -3;
    }
    fclose(f_pub);

    OQS_STATUS status = OQS_SIG_verify(sig, data, data_len, sig_buf, sig_len, pk);

    free(pk);
    OQS_SIG_free(sig);
    return (status == OQS_SUCCESS) ? 0 : -4;
}

void qv_free_buffer(uint8_t *buffer) {
    free(buffer);
}
