#ifndef RLE_H
#define RLE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *data;
    size_t size;
} ByteBuffer;

ByteBuffer rle_compress(const uint8_t *input, size_t in_size);
ByteBuffer rle_decompress(const uint8_t *input, size_t in_size);
void rle_free(ByteBuffer *buf);

#endif
