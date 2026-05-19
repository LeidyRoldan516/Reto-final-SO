#define _POSIX_C_SOURCE 200809L

#include "crypto.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#define XTEA_DELTA 0x9E3779B9u
#define XTEA_ROUNDS 32u
#define XTEA_BLOCK_SIZE 8u

static uint32_t rotl32(uint32_t value, unsigned int bits) {
    return (value << bits) | (value >> (32u - bits));
}

static uint32_t read_u32_le(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static void write_u32_le(uint8_t *dst, uint32_t value) {
    dst[0] = (uint8_t)(value & 0xFFu);
    dst[1] = (uint8_t)((value >> 8) & 0xFFu);
    dst[2] = (uint8_t)((value >> 16) & 0xFFu);
    dst[3] = (uint8_t)((value >> 24) & 0xFFu);
}

static void xtea_encrypt_block(uint32_t v[2], const uint32_t key[4]) {
    uint32_t v0 = v[0];
    uint32_t v1 = v[1];
    uint32_t sum = 0u;

    for (uint32_t round = 0; round < XTEA_ROUNDS; round++) {
        v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + key[sum & 3u]);
        sum += XTEA_DELTA;
        v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + key[(sum >> 11) & 3u]);
    }

    v[0] = v0;
    v[1] = v1;
}

static void xtea_decrypt_block(uint32_t v[2], const uint32_t key[4]) {
    uint32_t v0 = v[0];
    uint32_t v1 = v[1];
    uint32_t sum = XTEA_DELTA * XTEA_ROUNDS;

    for (uint32_t round = 0; round < XTEA_ROUNDS; round++) {
        v1 -= (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + key[(sum >> 11) & 3u]);
        sum -= XTEA_DELTA;
        v0 -= (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + key[sum & 3u]);
    }

    v[0] = v0;
    v[1] = v1;
}

static void secure_bzero(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }

    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- != 0) {
        *p++ = 0;
    }
}

int crypto_derive_key(const uint8_t *passphrase, size_t passphrase_len,
                      uint32_t out_key[4]) {
    if (!passphrase || !out_key || passphrase_len == 0) {
        return -1;
    }

    uint32_t a = 0x243F6A88u;
    uint32_t b = 0x85A308D3u;
    uint32_t c = 0x13198A2Eu;
    uint32_t d = 0x03707344u;

    for (size_t i = 0; i < passphrase_len; i++) {
        uint32_t byte = passphrase[i];
        a ^= byte + rotl32(b, 5);
        b += byte ^ rotl32(c, 7);
        c ^= byte + rotl32(d, 11);
        d += byte ^ rotl32(a, 13);
    }

    out_key[0] = a;
    out_key[1] = b;
    out_key[2] = c;
    out_key[3] = d;

    if (out_key[0] == 0 && out_key[1] == 0 && out_key[2] == 0 && out_key[3] == 0) {
        out_key[0] = 0xA341316Cu;
        out_key[1] = 0xC8013EA4u;
        out_key[2] = 0xAD90777Du;
        out_key[3] = 0x7E95761Eu;
    }

    secure_bzero(&a, sizeof(a));
    secure_bzero(&b, sizeof(b));
    secure_bzero(&c, sizeof(c));
    secure_bzero(&d, sizeof(d));
    return 0;
}

int crypto_fill_iv(uint8_t iv[8]) {
    if (!iv) {
        return -1;
    }

    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t got = read(fd, iv, 8);
        close(fd);
        if (got == 8) {
            return 0;
        }
    }

    uint32_t seed = (uint32_t)getpid() ^ 0xA5A5A5A5u;
    for (size_t i = 0; i < 8; i++) {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        iv[i] = (uint8_t)(seed & 0xFFu);
    }

    return 0;
}

ByteBuffer crypto_encrypt_xtea_cbc(const uint8_t *input, size_t input_len,
                                   const uint32_t key[4], const uint8_t iv[8]) {
    ByteBuffer out = {NULL, 0};
    if (!input || !key || !iv) {
        return out;
    }

    size_t pad_len = XTEA_BLOCK_SIZE - (input_len % XTEA_BLOCK_SIZE);
    if (pad_len == 0) {
        pad_len = XTEA_BLOCK_SIZE;
    }

    size_t total = input_len + pad_len;
    uint8_t *data = (uint8_t *)malloc(total);
    if (!data) {
        return out;
    }

    uint8_t prev[8];
    memcpy(prev, iv, sizeof(prev));

    size_t pos = 0;
    while (pos < total) {
        uint8_t block[8];
        size_t plain_chunk = 0;

        if (pos < input_len) {
            plain_chunk = input_len - pos;
            if (plain_chunk > XTEA_BLOCK_SIZE) {
                plain_chunk = XTEA_BLOCK_SIZE;
            }
            memcpy(block, input + pos, plain_chunk);
        }

        uint8_t pad_value = (uint8_t)pad_len;
        for (size_t i = plain_chunk; i < XTEA_BLOCK_SIZE; i++) {
            block[i] = pad_value;
        }

        for (size_t i = 0; i < XTEA_BLOCK_SIZE; i++) {
            block[i] ^= prev[i];
        }

        uint32_t v[2];
        v[0] = read_u32_le(block);
        v[1] = read_u32_le(block + 4);
        xtea_encrypt_block(v, key);

        write_u32_le(data + pos, v[0]);
        write_u32_le(data + pos + 4, v[1]);
        memcpy(prev, data + pos, sizeof(prev));
        pos += XTEA_BLOCK_SIZE;
    }

    out.data = data;
    out.size = total;
    secure_bzero(prev, sizeof(prev));
    return out;
}

ByteBuffer crypto_decrypt_xtea_cbc(const uint8_t *input, size_t input_len,
                                   const uint32_t key[4], const uint8_t iv[8]) {
    ByteBuffer out = {NULL, 0};
    if (!input || !key || !iv || input_len == 0 || (input_len % XTEA_BLOCK_SIZE) != 0) {
        return out;
    }

    uint8_t *data = (uint8_t *)malloc(input_len);
    if (!data) {
        return out;
    }

    uint8_t prev[8];
    memcpy(prev, iv, sizeof(prev));

    size_t pos = 0;
    while (pos < input_len) {
        uint32_t v[2];
        v[0] = read_u32_le(input + pos);
        v[1] = read_u32_le(input + pos + 4);
        xtea_decrypt_block(v, key);

        uint8_t block[8];
        write_u32_le(block, v[0]);
        write_u32_le(block + 4, v[1]);

        for (size_t i = 0; i < XTEA_BLOCK_SIZE; i++) {
            data[pos + i] = block[i] ^ prev[i];
        }

        memcpy(prev, input + pos, sizeof(prev));
        pos += XTEA_BLOCK_SIZE;
    }

    uint8_t pad_len = data[input_len - 1];
    if (pad_len == 0 || pad_len > XTEA_BLOCK_SIZE) {
        secure_bzero(data, input_len);
        free(data);
        return out;
    }

    for (size_t i = 0; i < pad_len; i++) {
        if (data[input_len - 1 - i] != pad_len) {
            secure_bzero(data, input_len);
            free(data);
            return out;
        }
    }

    size_t plain_len = input_len - pad_len;
    uint8_t *plain = (uint8_t *)malloc(plain_len > 0 ? plain_len : 1);
    if (!plain) {
        secure_bzero(data, input_len);
        free(data);
        return out;
    }

    if (plain_len > 0) {
        memcpy(plain, data, plain_len);
    } else {
        plain[0] = '\0';
    }

    secure_bzero(data, input_len);
    free(data);

    out.data = plain;
    out.size = plain_len;
    secure_bzero(prev, sizeof(prev));
    return out;
}