#include "editor.h"
#include "storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

static void secure_bzero(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }

    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- != 0) {
        *p++ = 0;
    }
}

static void print_menu(void) {
    printf("\n=== Reto Final - El Triangulo de Hierro (Espacio, Tiempo y Seguridad) ===\n");
    printf("1) Nuevo/editar texto en memoria\n");
    printf("2) Ver texto actual\n");
    printf("3) Guardar comprimido + cifrado (write en bloques)\n");
    printf("4) Guardar comprimido + cifrado (mmap)\n");
    printf("5) Abrir archivo comprimido + cifrado\n");
    printf("6) Benchmark rapido\n");
    printf("0) Salir\n");
    printf("Selecciona opcion: ");
}

static int read_line(char *buf, size_t n) {
    if (!fgets(buf, n, stdin)) {
        return -1;
    }
    size_t len = strlen(buf);
    if (len > 0 && buf[len - 1] == '\n') {
        buf[len - 1] = '\0';
    }
    return 0;
}

static int read_secret_line(uint8_t **out_buf, size_t *out_len) {
    if (!out_buf || !out_len) {
        return -1;
    }

    char temp[256];
    if (!fgets(temp, sizeof(temp), stdin)) {
        return -1;
    }

    size_t len = strlen(temp);
    if (len > 0 && temp[len - 1] == '\n') {
        temp[len - 1] = '\0';
        len--;
    }

    if (len == 0) {
        return -1;
    }

    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) {
        return -1;
    }

    memcpy(buf, temp, len);
    secure_bzero(temp, sizeof(temp));

    (void)mlock(buf, len);

    *out_buf = buf;
    *out_len = len;
    return 0;
}

static void free_secret(uint8_t *buf, size_t len) {
    if (!buf) {
        return;
    }

    munlock(buf, len);
    secure_bzero(buf, len);
    free(buf);
}

int main(void) {
    EditorBuffer editor;
    editor_init(&editor);

    char opt[32];
    char path[512];

    while (1) {
        print_menu();
        if (read_line(opt, sizeof(opt)) != 0) {
            break;
        }

        if (strcmp(opt, "1") == 0) {
            if (editor_read_from_stdin(&editor) != 0) {
                printf("Error: no fue posible guardar el texto en memoria.\n");
            }
        } else if (strcmp(opt, "2") == 0) {
            editor_print(&editor);
        } else if (strcmp(opt, "3") == 0) {
            printf("Ruta de salida (ej: salida.r3c): ");
            if (read_line(path, sizeof(path)) != 0) {
                continue;
            }
            printf("Clave de cifrado: ");
            uint8_t *key = NULL;
            size_t key_len = 0;
            if (read_secret_line(&key, &key_len) != 0) {
                printf("Clave invalida.\n");
                continue;
            }
            if (save_compressed_write(path, editor.data, editor.len, key, key_len) != 0) {
                printf("Error al guardar con write en bloques.\n");
            } else {
                printf("Guardado correcto en: %s\n", path);
            }
            free_secret(key, key_len);
        } else if (strcmp(opt, "4") == 0) {
            printf("Ruta de salida (ej: salida_mmap.r3c): ");
            if (read_line(path, sizeof(path)) != 0) {
                continue;
            }
            printf("Clave de cifrado: ");
            uint8_t *key = NULL;
            size_t key_len = 0;
            if (read_secret_line(&key, &key_len) != 0) {
                printf("Clave invalida.\n");
                continue;
            }
            if (save_compressed_mmap(path, editor.data, editor.len, key, key_len) != 0) {
                printf("Error al guardar con mmap.\n");
            } else {
                printf("Guardado correcto en: %s\n", path);
            }
            free_secret(key, key_len);
        } else if (strcmp(opt, "5") == 0) {
            printf("Ruta del archivo .r3c a abrir: ");
            if (read_line(path, sizeof(path)) != 0) {
                continue;
            }
            printf("Clave de cifrado: ");
            uint8_t *key = NULL;
            size_t key_len = 0;
            if (read_secret_line(&key, &key_len) != 0) {
                printf("Clave invalida.\n");
                continue;
            }

            uint8_t *loaded = NULL;
            size_t loaded_len = 0;
            if (load_compressed(path, &loaded, &loaded_len, key, key_len) != 0) {
                printf("Error al abrir/descifrar/descomprimir archivo.\n");
                free_secret(key, key_len);
                continue;
            }

            free_secret(key, key_len);

            if (editor_set(&editor, loaded, loaded_len) != 0) {
                printf("Error de memoria al cargar texto en el editor.\n");
                free(loaded);
                continue;
            }

            free(loaded);
            printf("Archivo cargado correctamente.\n");
        } else if (strcmp(opt, "6") == 0) {
            if (editor.len == 0) {
                printf("Primero escribe o carga texto para benchmark.\n");
                continue;
            }
            printf("Clave de cifrado: ");
            uint8_t *key = NULL;
            size_t key_len = 0;
            if (read_secret_line(&key, &key_len) != 0) {
                printf("Clave invalida.\n");
                continue;
            }
            if (benchmark_write_modes(editor.data, editor.len,
                                      "benchmark_plano.txt",
                                      "benchmark_comprimido.r3c",
                                      "benchmark_cifrado.r3c",
                                      key, key_len) != 0) {
                printf("No se pudo ejecutar benchmark.\n");
            }
            free_secret(key, key_len);
        } else if (strcmp(opt, "0") == 0) {
            break;
        } else {
            printf("Opcion invalida.\n");
        }
    }

    editor_free(&editor);
    return 0;
}
