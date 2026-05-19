#define _POSIX_C_SOURCE 200809L

#include "storage.h"
#include "crypto.h"
#include "rle.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#include <sys/resource.h>

#define MAGIC0 'R'
#define MAGIC1 '3'
#define MAGIC2 'C'
#define MAGIC3 '1'
#define ALG_RLE 1u
#define ALG_RLE_XTEA_CBC 2u

static void secure_bzero(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }

    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- != 0) {
        *p++ = 0;
    }
}

static uint32_t checksum_simple(const uint8_t *data, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i < len; i++) {
        sum = (sum * 33u) ^ data[i];
    }
    return sum;
}

static size_t get_page_size_fallback(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) {
        return 4096;
    }
    return (size_t)ps;
}

static int write_all(int fd, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static int read_all(int fd, uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t r = read(fd, data + off, len - off);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            return -1;
        }
        off += (size_t)r;
    }
    return 0;
}

static FileHeader make_header(size_t original_size, size_t compressed_size,
                              size_t encrypted_size, uint32_t checksum,
                              size_t page_size, uint32_t algorithm) {
    FileHeader h;
    memset(&h, 0, sizeof(h));
    h.magic[0] = MAGIC0;
    h.magic[1] = MAGIC1;
    h.magic[2] = MAGIC2;
    h.magic[3] = MAGIC3;
    h.version = 1;
    h.algorithm = algorithm;
    h.page_size = (uint32_t)page_size;
    h.original_size = (uint64_t)original_size;
    h.compressed_size = (uint64_t)compressed_size;
    h.encrypted_size = (uint64_t)encrypted_size;
    h.checksum = checksum;
    return h;
}

static double now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (double)tv.tv_sec * 1000.0 + (double)tv.tv_usec / 1000.0;
}

static int build_payload(const uint8_t *text, size_t text_len,
                         const uint8_t *key, size_t key_len,
                         int encrypt,
                         FileHeader *header_out,
                         ByteBuffer *payload_out,
                         double *compress_user_ms,
                         double *encrypt_user_ms) {
    if (!text || !header_out || !payload_out) {
        return -1;
    }

    struct rusage ru0, ru1;
    if (getrusage(RUSAGE_SELF, &ru0) != 0) {
        return -1;
    }
    ByteBuffer comp = rle_compress(text, text_len);
    if (!comp.data) {
        return -1;
    }
    if (getrusage(RUSAGE_SELF, &ru1) != 0) {
        rle_free(&comp);
        return -1;
    }
    double comp_user = (double)(ru1.ru_utime.tv_sec - ru0.ru_utime.tv_sec) * 1000.0 +
                       (double)(ru1.ru_utime.tv_usec - ru0.ru_utime.tv_usec) / 1000.0;

    if (!encrypt) {
        size_t page = get_page_size_fallback();
        *header_out = make_header(text_len, comp.size, comp.size,
                                  checksum_simple(text, text_len),
                                  page, ALG_RLE);
        *payload_out = comp;
        if (compress_user_ms) {
            *compress_user_ms = comp_user;
        }
        if (encrypt_user_ms) {
            *encrypt_user_ms = 0.0;
        }
        return 0;
    }

    if (!key || key_len == 0) {
        rle_free(&comp);
        return -1;
    }

    uint32_t derived_key[4];
    if (crypto_derive_key(key, key_len, derived_key) != 0) {
        rle_free(&comp);
        return -1;
    }

    uint8_t iv[8];
    if (crypto_fill_iv(iv) != 0) {
        secure_bzero(derived_key, sizeof(derived_key));
        rle_free(&comp);
        return -1;
    }

    if (getrusage(RUSAGE_SELF, &ru0) != 0) {
        secure_bzero(derived_key, sizeof(derived_key));
        rle_free(&comp);
        return -1;
    }
    ByteBuffer enc = crypto_encrypt_xtea_cbc(comp.data, comp.size, derived_key, iv);
    if (getrusage(RUSAGE_SELF, &ru1) != 0) {
        secure_bzero(derived_key, sizeof(derived_key));
        rle_free(&comp);
        if (enc.data) rle_free(&enc);
        return -1;
    }
    double enc_user = (double)(ru1.ru_utime.tv_sec - ru0.ru_utime.tv_sec) * 1000.0 +
                      (double)(ru1.ru_utime.tv_usec - ru0.ru_utime.tv_usec) / 1000.0;
    size_t comp_size = comp.size;

    secure_bzero(derived_key, sizeof(derived_key));
    rle_free(&comp);

    if (!enc.data) {
        return -1;
    }

    size_t page = get_page_size_fallback();
    *header_out = make_header(text_len, comp_size, enc.size,
                              checksum_simple(text, text_len),
                              page, ALG_RLE_XTEA_CBC);
    memcpy(header_out->iv, iv, sizeof(iv));
    *payload_out = enc;

    if (compress_user_ms) {
        *compress_user_ms = comp_user;
    }
    if (encrypt_user_ms) {
        *encrypt_user_ms = enc_user;
    }
    secure_bzero(iv, sizeof(iv));
    return 0;
}

static int write_payload_to_file(const char *path, const FileHeader *h,
                                 const ByteBuffer *payload) {
    if (!path || !h || !payload || !payload->data) {
        return -1;
    }

    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0) {
        return -1;
    }

    size_t page = h->page_size > 0 ? (size_t)h->page_size : get_page_size_fallback();
    int ok = 0;
    if (write_all(fd, (const uint8_t *)h, sizeof(*h)) != 0) {
        ok = -1;
        goto done;
    }

    size_t off = 0;
    while (off < payload->size) {
        size_t chunk = page;
        if (chunk > (payload->size - off)) {
            chunk = payload->size - off;
        }
        if (write_all(fd, payload->data + off, chunk) != 0) {
            ok = -1;
            goto done;
        }
        off += chunk;
    }

done:
    close(fd);
    return ok;
}

int save_compressed_write(const char *path, const uint8_t *text, size_t text_len,
                          const uint8_t *key, size_t key_len) {
    FileHeader header;
    ByteBuffer payload = {NULL, 0};

    if (build_payload(text, text_len, key, key_len, 1, &header, &payload, NULL, NULL) != 0) {
        return -1;
    }

    int ok = write_payload_to_file(path, &header, &payload);
    rle_free(&payload);
    return ok;
}

int save_compressed_mmap(const char *path, const uint8_t *text, size_t text_len,
                         const uint8_t *key, size_t key_len) {
    if (!path || !text) {
        return -1;
    }

    FileHeader header;
    ByteBuffer payload = {NULL, 0};
    if (build_payload(text, text_len, key, key_len, 1, &header, &payload, NULL, NULL) != 0) {
        return -1;
    }

    size_t total = sizeof(header) + payload.size;
    int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) {
        rle_free(&payload);
        return -1;
    }

    if (ftruncate(fd, (off_t)total) != 0) {
        close(fd);
        rle_free(&payload);
        return -1;
    }

    uint8_t *map = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        close(fd);
        rle_free(&payload);
        return -1;
    }

    memcpy(map, &header, sizeof(header));
    memcpy(map + sizeof(header), payload.data, payload.size);

    if (msync(map, total, MS_SYNC) != 0) {
        munmap(map, total);
        close(fd);
        rle_free(&payload);
        return -1;
    }

    munmap(map, total);
    close(fd);
    rle_free(&payload);
    return 0;
}

int load_compressed(const char *path, uint8_t **out_text, size_t *out_len,
                    const uint8_t *key, size_t key_len) {
    if (!path || !out_text || !out_len) {
        return -1;
    }

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }

    FileHeader h;
    if (read_all(fd, (uint8_t *)&h, sizeof(h)) != 0) {
        close(fd);
        return -1;
    }

    if (h.magic[0] != MAGIC0 || h.magic[1] != MAGIC1 ||
        h.magic[2] != MAGIC2 || h.magic[3] != MAGIC3) {
        close(fd);
        return -1;
    }

    size_t stored_size;
    if (h.algorithm == ALG_RLE_XTEA_CBC) {
        stored_size = (size_t)h.encrypted_size;
    } else if (h.algorithm == ALG_RLE) {
        stored_size = (size_t)h.compressed_size;
    } else {
        close(fd);
        return -1;
    }

    uint8_t *stored = (uint8_t *)malloc(stored_size > 0 ? stored_size : 1);
    if (!stored) {
        close(fd);
        return -1;
    }

    if (stored_size == 0) {
        stored[0] = '\0';
    }

    if (read_all(fd, stored, stored_size) != 0) {
        secure_bzero(stored, stored_size);
        free(stored);
        close(fd);
        return -1;
    }
    close(fd);

    ByteBuffer compressed = {NULL, 0};
    if (h.algorithm == ALG_RLE_XTEA_CBC) {
        if (!key || key_len == 0) {
            secure_bzero(stored, stored_size);
            free(stored);
            return -1;
        }

        uint32_t derived_key[4];
        if (crypto_derive_key(key, key_len, derived_key) != 0) {
            secure_bzero(stored, stored_size);
            free(stored);
            return -1;
        }

        compressed = crypto_decrypt_xtea_cbc(stored, stored_size, derived_key, h.iv);
        secure_bzero(derived_key, sizeof(derived_key));
        secure_bzero(stored, stored_size);
        free(stored);
    } else {
        compressed.data = stored;
        compressed.size = stored_size;
        stored = NULL;
    }

    if (!compressed.data) {
        return -1;
    }

    ByteBuffer raw = rle_decompress(compressed.data, compressed.size);
    rle_free(&compressed);

    if (!raw.data) {
        return -1;
    }

    if (raw.size != (size_t)h.original_size) {
        rle_free(&raw);
        return -1;
    }

    if (checksum_simple(raw.data, raw.size) != h.checksum) {
        rle_free(&raw);
        return -1;
    }

    *out_text = raw.data;
    *out_len = raw.size;
    return 0;
}

int benchmark_write_modes(const uint8_t *text, size_t len,
                          const char *plain_path,
                          const char *compressed_path,
                          const char *encrypted_path,
                          const uint8_t *key, size_t key_len) {
    if (!text || len == 0 || !plain_path || !compressed_path || !encrypted_path) {
        return -1;
    }

    double t0 = now_ms();
    struct rusage ru_plain0, ru_plain1;
    if (getrusage(RUSAGE_SELF, &ru_plain0) != 0) {
        return -1;
    }
    int fd = open(plain_path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0) {
        return -1;
    }

    for (size_t i = 0; i < len; i++) {
        if (write_all(fd, &text[i], 1) != 0) {
            close(fd);
            return -1;
        }
    }
    close(fd);
    if (getrusage(RUSAGE_SELF, &ru_plain1) != 0) {
        return -1;
    }
    double t1 = now_ms();
    double plain_user = (double)(ru_plain1.ru_utime.tv_sec - ru_plain0.ru_utime.tv_sec) * 1000.0 +
                        (double)(ru_plain1.ru_utime.tv_usec - ru_plain0.ru_utime.tv_usec) / 1000.0;

    double comp_ms = 0.0;
    FileHeader comp_header;
    ByteBuffer comp_payload = {NULL, 0};
    if (build_payload(text, len, NULL, 0, 0, &comp_header, &comp_payload, &comp_ms, NULL) != 0) {
        return -1;
    }

    double t2 = now_ms();
    int fd2 = open(compressed_path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd2 < 0) {
        rle_free(&comp_payload);
        return -1;
    }
    if (write_all(fd2, (const uint8_t *)&comp_header, sizeof(comp_header)) != 0 ||
        write_all(fd2, comp_payload.data, comp_payload.size) != 0) {
        close(fd2);
        rle_free(&comp_payload);
        return -1;
    }
    close(fd2);
    double t3 = now_ms();
    rle_free(&comp_payload);

    double enc_comp_ms = 0.0;
    double enc_ms = 0.0;
    FileHeader enc_header;
    ByteBuffer enc_payload = {NULL, 0};
    if (build_payload(text, len, key, key_len, 1, &enc_header, &enc_payload,
                      &enc_comp_ms, &enc_ms) != 0) {
        return -1;
    }

    double t4 = now_ms();
    int fd3 = open(encrypted_path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd3 < 0) {
        rle_free(&enc_payload);
        return -1;
    }
    if (write_all(fd3, (const uint8_t *)&enc_header, sizeof(enc_header)) != 0 ||
        write_all(fd3, enc_payload.data, enc_payload.size) != 0) {
        close(fd3);
        rle_free(&enc_payload);
        return -1;
    }
    close(fd3);
    double t5 = now_ms();
    rle_free(&enc_payload);

    struct stat st_plain;
    struct stat st_comp;
    struct stat st_enc;
    if (stat(plain_path, &st_plain) != 0 ||
        stat(compressed_path, &st_comp) != 0 ||
        stat(encrypted_path, &st_enc) != 0) {
        return -1;
    }

        /* Compute wall-clock and CPU/I/O breakdowns */
        double wall_plain = t1 - t0;
        double wall_comp = t3 - t2;
        double wall_enc = t5 - t4;
        double cpu_comp = comp_ms; /* user ms returned by build_payload */
        double cpu_enc = enc_ms; /* user ms for encryption */
        double cpu_comp_only = cpu_comp;
        double cpu_enc_total = cpu_comp + cpu_enc;
        double io_plain = wall_plain - plain_user;
        double io_comp = wall_comp - cpu_comp_only;
        double io_enc = wall_enc - cpu_enc_total;
        if (io_plain < 0.0) io_plain = 0.0;
        if (io_comp < 0.0) io_comp = 0.0;
        if (io_enc < 0.0) io_enc = 0.0;

        /* Print a Markdown-like table */
        printf("\n[Benchmark actualizado]\n");
        printf("| Métrica | A. Clásico (Plano) | B. Solo Compresión | C. Compresión + Encriptación |\n");
        printf("|---|---:|---:|---:|\n");
        printf("| Tamaño transmitido (I/O) | %lld bytes | %lld bytes | %lld bytes |\n",
            (long long)st_plain.st_size, (long long)st_comp.st_size, (long long)st_enc.st_size);
        printf("| Tiempo CPU (User Mode) | %.2f ms | %.2f ms | %.2f ms |\n",
            plain_user, cpu_comp_only, cpu_enc_total);
        printf("| Tiempo de espera I/O | %.2f ms | %.2f ms | %.2f ms |\n",
            io_plain, io_comp, io_enc);
        printf("| Tiempo Total (Wall-clock) | %.2f ms | %.2f ms | %.2f ms |\n",
            wall_plain, wall_comp, wall_enc);

        if (st_plain.st_size > 0) {
         double reduction_comp = 100.0 * (1.0 - ((double)st_comp.st_size / (double)st_plain.st_size));
         double reduction_enc = 100.0 * (1.0 - ((double)st_enc.st_size / (double)st_plain.st_size));
         printf("\nReducción solo compresión: %.2f%%\n", reduction_comp);
         printf("Reducción con cifrado: %.2f%%\n", reduction_enc);
        }

        /* Also write results to benchmark_results.md */
        FILE *md = fopen("benchmark_results.md", "w");
        if (md) {
         fprintf(md, "# Benchmark actualizado\n\n");
         fprintf(md, "| Métrica | A. Clásico (Plano) | B. Solo Compresión | C. Compresión + Encriptación |\n");
         fprintf(md, "|---|---:|---:|---:|\n");
         fprintf(md, "| Tamaño transmitido (I/O) | %lld bytes | %lld bytes | %lld bytes |\n",
              (long long)st_plain.st_size, (long long)st_comp.st_size, (long long)st_enc.st_size);
         fprintf(md, "| Tiempo CPU (User Mode) | %.2f ms | %.2f ms | %.2f ms |\n",
              plain_user, cpu_comp_only, cpu_enc_total);
         fprintf(md, "| Tiempo de espera I/O | %.2f ms | %.2f ms | %.2f ms |\n",
              io_plain, io_comp, io_enc);
         fprintf(md, "| Tiempo Total (Wall-clock) | %.2f ms | %.2f ms | %.2f ms |\n",
              wall_plain, wall_comp, wall_enc);
         if (st_plain.st_size > 0) {
             double reduction_comp = 100.0 * (1.0 - ((double)st_comp.st_size / (double)st_plain.st_size));
             double reduction_enc = 100.0 * (1.0 - ((double)st_enc.st_size / (double)st_plain.st_size));
             fprintf(md, "\nReducción solo compresión: %.2f%%\n", reduction_comp);
             fprintf(md, "Reducción con cifrado: %.2f%%\n", reduction_enc);
         }
         fclose(md);
        }

    return 0;
}
