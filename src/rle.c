#include "rle.h"

#include <stdlib.h>
#include <string.h>

ByteBuffer rle_compress(const uint8_t *input, size_t in_size) {
    ByteBuffer out = {NULL, 0};
    if (!input && in_size != 0) {
        return out;
    }

    uint8_t *data = (uint8_t *)malloc(in_size * 2 + 2);
    if (!data) {
        return out;
    }

    size_t i = 0;
    size_t j = 0;
    while (i < in_size) {
        uint8_t byte = input[i];
        size_t run = 1;

        while ((i + run) < in_size && input[i + run] == byte && run < 255) {
            run++;
        }

        data[j++] = (uint8_t)run;
        data[j++] = byte;
        i += run;
    }

    out.data = data;
    out.size = j;
    return out;
}

ByteBuffer rle_decompress(const uint8_t *input, size_t in_size) {
    ByteBuffer out = {NULL, 0};
    if (!input && in_size != 0) {
        return out;
    }

    if (in_size == 0) {
        uint8_t *data = (uint8_t *)malloc(1);
        if (!data) {
            return out;
        }
        data[0] = '\0';
        out.data = data;
        out.size = 0;
        return out;
    }

    if ((in_size % 2) != 0) {
        return out;
    }

    size_t max_out = (in_size / 2) * 255;
    uint8_t *data = (uint8_t *)malloc(max_out + 1);
    if (!data) {
        return out;
    }

    size_t j = 0;
    for (size_t i = 0; i + 1 < in_size; i += 2) {
        uint8_t run = input[i];
        uint8_t byte = input[i + 1];
        memset(data + j, byte, run);
        j += run;
    }

    data[j] = '\0';
    out.data = data;
    out.size = j;
    return out;
}

void rle_free(ByteBuffer *buf) {
    if (!buf) {
        return;
    }
    free(buf->data);
    buf->data = NULL;
    buf->size = 0;
}
