/* Copyright (c) 2025 LiteSpeed Technologies Inc.  See LICENSE. */
#include <assert.h>

#include <openssl/evp.h>
#include <openssl/core_names.h>

#include "lsquic_types.h"
#include "lsquic_crypto.h"
#include "lsquic_parse.h"
#include "lsquic_util.h"
#include "lsquic_str.h"

#include "lsquic_logger.h"

#include "lsquic_openssl_box.h"


/* This holds the data needed to create an EVP_CIPHER_CTX on the fly */
/* moved to lsquic_crypto.h
struct cipher_ctx_st {
    EVP_CIPHER *type;
    unsigned char *key;
};
*/


/* AEAD nonce is always zero */
/* return 0 for OK */
int lsquic_aes_aead_enc(void *key,
              const uint8_t *ad, size_t ad_len,
              const uint8_t *nonce, size_t nonce_len, 
              const uint8_t *plain, size_t plain_len,
              uint8_t *cypher, size_t *cypher_len)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    cipher_ctx const *ctx_data = (cipher_ctx *)key;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_ptr(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD, (uint8_t *)ad, ad_len),
        OSSL_PARAM_END
    };

    LSQ_DEBUG("***lsquic_aes_aead_enc data %s", lsquic_get_bin_str(plain, plain_len, 40));
    // this is not thread safe meanwhile borings implementation is
    if (ctx == NULL) {
        LSQ_DEBUG("***lsquic_aes_aead_enc could not initialize ctx.");
        return -1;
    }
    // The nonce length should depend on the cipher used
    if (EVP_EncryptInit_ex2(ctx, ctx_data->type, ctx_data->key, nonce, params) < 0
        || EVP_EncryptUpdate(ctx, cypher, (int *)cypher_len, plain, plain_len) < 0
        || EVP_EncryptFinal_ex(ctx, cypher, (int *)cypher_len) < 0) {
        EVP_CIPHER_CTX_free(ctx);
        LSQ_DEBUG("***lsquic_aes_aead_enc failed.");
        return -1;
    }
    LSQ_DEBUG("***lsquic_aes_aead_enc succeed, cypher content %s",
              lsquic_get_bin_str(cypher, *cypher_len, 40));
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}


/* return 0 for OK */
int lsquic_aes_aead_dec(void *key,
              const uint8_t *ad, size_t ad_len,
              const uint8_t *nonce, size_t nonce_len, 
              const uint8_t *cypher, size_t cypher_len,
              uint8_t *plain, size_t *plain_len)
{
    size_t max_out_len = *plain_len;
    assert(max_out_len >= cypher_len);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    cipher_ctx const *ctx_data = (cipher_ctx *)key;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_ptr(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD, (uint8_t *)ad, ad_len),
        OSSL_PARAM_END
    };

    LSQ_DEBUG("***lsquic_aes_aead_dec data %s", lsquic_get_bin_str(cypher, cypher_len, 40));

    if (ctx == NULL) {
        LSQ_DEBUG("***lsquic_aes_aead_dec could not initialize ctx.");
        return -1;
    }
    // The nonce length should depend on the cipher used
    if (EVP_EncryptInit_ex2(ctx, ctx_data->type, ctx_data->key, nonce, params) < 0
        || EVP_DecryptUpdate(ctx, plain, (int *)plain_len, cypher, cypher_len) < 0
        || EVP_DecryptFinal_ex(ctx, plain, (int *)plain_len) < 0) {
        EVP_CIPHER_CTX_free(ctx);
        LSQ_DEBUG("***lsquic_aes_aead_dec failed.");
        return -1;
    }
    
//    LSQ_DEBUG("***lsquic_aes_aead_dec nonce: %s", lsquic_get_bin_str(nonce, nonce_len));
//    LSQ_DEBUG("***lsquic_aes_aead_dec AD: %s", lsquic_get_bin_str(ad, ad_len));
//    LSQ_DEBUG("***lsquic_aes_aead_dec return %d", (ret ? 0 : -1));
    LSQ_DEBUG("***lsquic_aes_aead_dec succeed, plain content %s",
          lsquic_get_bin_str(plain, *plain_len, 20));
    return 0;
}


