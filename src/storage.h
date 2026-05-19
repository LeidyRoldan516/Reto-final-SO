#ifndef STORAGE_H
#define STORAGE_H

#include <stddef.h>
#include <stdint.h>

#pragma pack(push, 1)
typedef struct {
    char magic[4];
    uint32_t version;
    uint32_t algorithm;
    uint32_t page_size;
    uint64_t original_size;
    uint64_t compressed_size;
    uint64_t encrypted_size;
    uint32_t checksum;
    uint8_t iv[8];
    uint8_t reserved[12];
} FileHeader;
#pragma pack(pop)

int save_compressed_write(const char *path, const uint8_t *text, size_t text_len,
                          const uint8_t *key, size_t key_len);
int save_compressed_mmap(const char *path, const uint8_t *text, size_t text_len,
                         const uint8_t *key, size_t key_len);
int load_compressed(const char *path, uint8_t **out_text, size_t *out_len,
                    const uint8_t *key, size_t key_len);

int benchmark_write_modes(const uint8_t *text, size_t len,
                          const char *plain_path,
                          const char *compressed_path,
                          const char *encrypted_path,
                          const uint8_t *key, size_t key_len);

#endif
