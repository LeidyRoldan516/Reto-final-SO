#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#include "rle.h"

int crypto_derive_key(const uint8_t *passphrase, size_t passphrase_len,
                      uint32_t out_key[4]);
int crypto_fill_iv(uint8_t iv[8]);

ByteBuffer crypto_encrypt_xtea_cbc(const uint8_t *input, size_t input_len,
                                   const uint32_t key[4], const uint8_t iv[8]);
ByteBuffer crypto_decrypt_xtea_cbc(const uint8_t *input, size_t input_len,
                                   const uint32_t key[4], const uint8_t iv[8]);

#endif