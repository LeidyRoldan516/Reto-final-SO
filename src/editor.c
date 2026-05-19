#include "editor.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int editor_reserve(EditorBuffer *buf, size_t need) {
    if (need <= buf->cap) {
        return 0;
    }

    size_t new_cap = (buf->cap == 0) ? 1024 : buf->cap;
    while (new_cap < need) {
        new_cap *= 2;
    }

    uint8_t *new_data = (uint8_t *)realloc(buf->data, new_cap);
    if (!new_data) {
        return -1;
    }

    buf->data = new_data;
    buf->cap = new_cap;
    return 0;
}

void editor_init(EditorBuffer *buf) {
    buf->data = NULL;
    buf->len = 0;
    buf->cap = 0;
}

void editor_free(EditorBuffer *buf) {
    free(buf->data);
    buf->data = NULL;
    buf->len = 0;
    buf->cap = 0;
}

int editor_set(EditorBuffer *buf, const uint8_t *data, size_t len) {
    if (editor_reserve(buf, len + 1) != 0) {
        return -1;
    }

    if (len > 0 && data) {
        memcpy(buf->data, data, len);
    }
    buf->len = len;
    buf->data[buf->len] = '\0';
    return 0;
}

int editor_read_from_stdin(EditorBuffer *buf) {
    char line[2048];
    size_t total = 0;

    printf("Escribe el texto. Termina con :wq en una linea sola.\n");

    while (1) {
        if (!fgets(line, sizeof(line), stdin)) {
            break;
        }

        if (strcmp(line, ":wq\n") == 0) {
            break;
        }

        size_t line_len = strlen(line);
        if (editor_reserve(buf, total + line_len + 1) != 0) {
            return -1;
        }

        memcpy(buf->data + total, line, line_len);
        total += line_len;
    }

    if (editor_reserve(buf, total + 1) != 0) {
        return -1;
    }

    buf->len = total;
    buf->data[buf->len] = '\0';
    return 0;
}

void editor_print(const EditorBuffer *buf) {
    printf("\n----- CONTENIDO ACTUAL (%zu bytes) -----\n", buf->len);
    if (buf->len == 0) {
        printf("(vacio)\n");
    } else {
        fwrite(buf->data, 1, buf->len, stdout);
        if (buf->data[buf->len - 1] != '\n') {
            printf("\n");
        }
    }
    printf("----------------------------------------\n\n");
}
