#ifndef EDITOR_H
#define EDITOR_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} EditorBuffer;

void editor_init(EditorBuffer *buf);
void editor_free(EditorBuffer *buf);
int editor_set(EditorBuffer *buf, const uint8_t *data, size_t len);
int editor_read_from_stdin(EditorBuffer *buf);
void editor_print(const EditorBuffer *buf);

#endif
