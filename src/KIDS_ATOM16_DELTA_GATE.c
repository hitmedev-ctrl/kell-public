/* KIDS_ATOM16_DELTA_GATE.c - C11 py=0 64KB Atom16 M2M Delta Gate
 * Prevents duplicate multi-GB backup storms & replay PUT storms in O(1) time.
 *
 * Ring: fixed 4096 x 16-byte Atom16 slots (65,536 bytes) mapped to a file.
 *   uid         = fnv32(key_name)
 *   payload_a   = fnv32(file_bytes)
 *   payload_b   = file_size_low32
 *   sudoku_mask = Base-32 room_id (bits 0..4) | flags (bits 5..15)
 *   crc16       = CRC16-CCITT over first 14 bytes
 *
 * Usage:
 *   atom16_delta_gate.exe check <ring.bin> <key> <file> [room_b32]
 *     exit 0 = CHANGED (or new/corrupt slot -> ring updated -> proceed with write/backup/PUT)
 *     exit 3 = SAME    (exact uid+fnv32+size+crc match -> SKIP duplicate backup/PUT)
 *     exit 1 = ERROR   (usage or I/O error)
 *   atom16_delta_gate.exe stats <ring.bin>
 *     prints occupied slots, CRC valid count, Base-32 utilization (Q27.5).
 *
 * Build: gcc -std=c11 -O2 -Wall -Wextra -o atom16_delta_gate.exe KIDS_ATOM16_DELTA_GATE.c
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RING_SLOTS 4096u
#define RING_BYTES (RING_SLOTS * 16u)

static const char B32[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

typedef struct __attribute__((packed)) {
    uint32_t uid;
    uint32_t payload_a;
    uint32_t payload_b;
    uint16_t mask;
    uint16_t crc16;
} Atom16;

_Static_assert(sizeof(Atom16) == 16, "Atom16 must be 16 bytes");

static uint32_t fnv32_buf(const uint8_t *p, size_t n, uint32_t h) {
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

static uint32_t fnv32_str(const char *s) {
    return fnv32_buf((const uint8_t *)s, strlen(s), 2166136261u);
}

static uint16_t crc16_ccitt(const uint8_t *p, size_t n) {
    uint16_t crc = 0xFFFFu;
    for (size_t i = 0; i < n; i++) {
        crc ^= (uint16_t)p[i] << 8;
        for (int b = 0; b < 8; b++)
            crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x1021u) : (uint16_t)(crc << 1);
    }
    return crc;
}

static int hash_file(const char *path, uint32_t *out_fnv, uint32_t *out_sz) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    uint8_t buf[65536];
    uint32_t h = 2166136261u;
    uint64_t total = 0;
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        h = fnv32_buf(buf, n, h);
        total += (uint64_t)n;
    }
    int err = ferror(f);
    fclose(f);
    if (err) return -1;
    *out_fnv = h;
    *out_sz = (uint32_t)(total & 0xFFFFFFFFu);
    return 0;
}

static int load_ring(const char *path, Atom16 *ring) {
    memset(ring, 0, RING_BYTES);
    FILE *f = fopen(path, "rb");
    if (!f) return 0; /* new ring */
    size_t n = fread(ring, 1, RING_BYTES, f);
    fclose(f);
    return (n == RING_BYTES) ? 1 : 0;
}

static int save_ring(const char *path, const Atom16 *ring) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t n = fwrite(ring, 1, RING_BYTES, f);
    fclose(f);
    return (n == RING_BYTES) ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: atom16_delta_gate check <ring.bin> <key> <file> [room_b32] | stats <ring.bin>\n");
        return 1;
    }
    Atom16 *ring = (Atom16 *)malloc(RING_BYTES);
    if (!ring) return 1;

    if (strcmp(argv[1], "stats") == 0) {
        load_ring(argv[2], ring);
        uint32_t used = 0, valid = 0, corrupt = 0;
        for (uint32_t i = 0; i < RING_SLOTS; i++) {
            if (ring[i].uid == 0 && ring[i].crc16 == 0) continue;
            used++;
            uint16_t c = crc16_ccitt((const uint8_t *)&ring[i], 14);
            if (c == ring[i].crc16) valid++; else corrupt++;
        }
        uint32_t pct_q5 = (used * 100u * 32u + RING_SLOTS / 2u) / RING_SLOTS;
        printf("ATOM16_DELTA_RING slots=%u used=%u valid=%u corrupt=%u util=%u.%c_b32%%\n",
               RING_SLOTS, used, valid, corrupt, pct_q5 >> 5, B32[pct_q5 & 31u]);
        free(ring);
        return corrupt ? 2 : 0;
    }

    if (strcmp(argv[1], "check") == 0 && argc >= 5) {
        const char *ring_path = argv[2];
        const char *key = argv[3];
        const char *file_path = argv[4];
        uint32_t room = (argc >= 6) ? ((uint32_t)strtoul(argv[5], NULL, 10) & 31u) : 0u;

        uint32_t f_fnv = 0, f_sz = 0;
        if (hash_file(file_path, &f_fnv, &f_sz) != 0) {
            fprintf(stderr, "DELTA_GATE ERR cannot read file=%s\n", file_path);
            free(ring);
            return 1;
        }
        load_ring(ring_path, ring);
        uint32_t uid = fnv32_str(key);
        uint32_t slot = uid & (RING_SLOTS - 1u);
        Atom16 cur = ring[slot];
        int cur_valid = (cur.uid != 0 || cur.crc16 != 0) &&
                        (crc16_ccitt((const uint8_t *)&cur, 14) == cur.crc16);

        if (cur_valid && cur.uid == uid && cur.payload_a == f_fnv && cur.payload_b == f_sz) {
            printf("DELTA_GATE verdict=SAME slot=%u uid=0x%08X fnv=0x%08X bytes=%u room=%c_b32 exit=3\n",
                   slot, uid, f_fnv, f_sz, B32[room]);
            free(ring);
            return 3;
        }

        Atom16 nxt;
        nxt.uid = uid;
        nxt.payload_a = f_fnv;
        nxt.payload_b = f_sz;
        nxt.mask = (uint16_t)(room | (1u << 5));
        nxt.crc16 = crc16_ccitt((const uint8_t *)&nxt, 14);
        ring[slot] = nxt;
        if (save_ring(ring_path, ring) != 0) {
            fprintf(stderr, "DELTA_GATE ERR cannot save ring=%s\n", ring_path);
            free(ring);
            return 1;
        }
        printf("DELTA_GATE verdict=CHANGED slot=%u uid=0x%08X fnv=0x%08X bytes=%u room=%c_b32 crc=0x%04X exit=0\n",
               slot, uid, f_fnv, f_sz, B32[room], nxt.crc16);
        free(ring);
        return 0;
    }

    fprintf(stderr, "DELTA_GATE ERR bad args\n");
    free(ring);
    return 1;
}
