/* KIDS_KBALL_V3_READ.c - C11 py=0 O(1) Kball v1/v2/v3 materializer + SHA-256 verifier.
 * Supports:
 *   - v1 raw       (6-col index)
 *   - v2 zstd      (8-col index, libzstd.dll)
 *   - v3 zstd_d32k (9-col index with 32KB trained dict, ZSTD_decompress_usingDDict)
 * Fail-closed: verifies SHA-256 via Windows BCrypt before emitting a single byte.
 *
 * Usage:
 *   kball_v3_read.exe <index.tsv> <ball_dir> <slip_name> [--verify-only]
 *     exit 0 = OK (prints materialized bytes to stdout, or VERIFIED line if --verify-only)
 *     exit 2 = MISS (not in index)
 *     exit 3 = SHA_MISMATCH or DECOMPRESS_FAIL (fail-closed!)
 *     exit 1 = IO/usage error
 *
 * Build:
 *   gcc -std=c11 -O2 -Wall -Wextra -Izstd_bin -o kball_v3_read.exe KIDS_KBALL_V3_READ.c zstd_bin\libzstd.dll.a -lbcrypt
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <bcrypt.h>
#include "zstd.h"

static int sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    uint8_t digest[32];
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) return -1;
    if (BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return -1;
    }
    if (BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0) != 0 ||
        BCryptFinishHash(hHash, digest, 32, 0) != 0) {
        BCryptDestroyHash(hHash);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return -1;
    }
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2] = hex[digest[i] >> 4];
        out_hex[i * 2 + 1] = hex[digest[i] & 15];
    }
    out_hex[64] = 0;
    return 0;
}

static uint8_t *read_whole(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    _fseeki64(f, 0, SEEK_END);
    __int64 sz = _ftelli64(f);
    if (sz < 0) { fclose(f); return NULL; }
    _fseeki64(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (n != (size_t)sz) { free(buf); return NULL; }
    *out_len = n;
    return buf;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: kball_v3_read <index.tsv> <ball_dir> <slip_name> [--verify-only]\n");
        return 1;
    }
    const char *idx_path = argv[1];
    const char *ball_dir = argv[2];
    const char *want = argv[3];
    int verify_only = (argc >= 5 && strcmp(argv[4], "--verify-only") == 0);

    FILE *f = fopen(idx_path, "rb");
    if (!f) { fprintf(stderr, "ERR cannot open index %s\n", idx_path); return 1; }

    char line[4096];
    int found = 0;
    char ball[256] = {0}, sha_exp[128] = {0}, codec[64] = "raw", dict_name[256] = {0};
    long long off = 0, slen = 0, rlen = 0;

    while (fgets(line, sizeof(line), f)) {
        size_t L = strlen(line);
        while (L && (line[L - 1] == '\r' || line[L - 1] == '\n')) line[--L] = 0;
        if (!L || strncmp(line, "name\t", 5) == 0) continue;
        char *cols[12] = {0};
        int nc = 0;
        char *p = line;
        cols[nc++] = p;
        while (nc < 12 && (p = strchr(p, '\t'))) { *p++ = 0; cols[nc++] = p; }
        if (nc < 6) continue;
        if (_stricmp(cols[0], want) == 0) {
            snprintf(ball, sizeof(ball), "%s", cols[1]);
            off = _strtoi64(cols[2], NULL, 10);
            slen = _strtoi64(cols[3], NULL, 10);
            snprintf(sha_exp, sizeof(sha_exp), "%s", cols[4]);
            if (nc >= 8 && cols[6][0]) {
                snprintf(codec, sizeof(codec), "%s", cols[6]);
                rlen = _strtoi64(cols[7], NULL, 10);
            } else {
                snprintf(codec, sizeof(codec), "raw");
                rlen = slen;
            }
            if (nc >= 9 && cols[8][0]) snprintf(dict_name, sizeof(dict_name), "%s", cols[8]);
            found = 1;
            break;
        }
    }
    fclose(f);
    if (!found) {
        if (verify_only) fprintf(stderr, "MISS %s\n", want);
        return 2;
    }

    char ball_path[1024];
    snprintf(ball_path, sizeof(ball_path), "%s\\%s", ball_dir, ball);
    FILE *bf = fopen(ball_path, "rb");
    if (!bf) { fprintf(stderr, "ERR cannot open ball %s\n", ball_path); return 1; }
    if (_fseeki64(bf, off, SEEK_SET) != 0) { fclose(bf); return 1; }
    uint8_t *stored = (uint8_t *)malloc((size_t)slen + 1);
    if (!stored) { fclose(bf); return 1; }
    size_t got = fread(stored, 1, (size_t)slen, bf);
    fclose(bf);
    if ((long long)got != slen) { free(stored); return 1; }

    uint8_t *mat = NULL;
    size_t mat_len = 0;
    if (strcmp(codec, "raw") == 0) {
        mat = stored;
        mat_len = (size_t)slen;
        stored = NULL;
    } else if (strcmp(codec, "zstd") == 0) {
        mat = (uint8_t *)malloc((size_t)rlen + 1);
        size_t res = ZSTD_decompress(mat, (size_t)rlen, stored, (size_t)slen);
        free(stored);
        if (ZSTD_isError(res) || (long long)res != rlen) {
            fprintf(stderr, "ERR ZSTD_DECOMPRESS_FAIL %s\n", want);
            free(mat);
            return 3;
        }
        mat_len = res;
    } else if (strcmp(codec, "zstd_d32k") == 0) {
        if (!dict_name[0]) { free(stored); fprintf(stderr, "ERR MISSING_DICT %s\n", want); return 3; }
        char dpath[1024];
        snprintf(dpath, sizeof(dpath), "%s\\%s", ball_dir, dict_name);
        size_t dlen = 0;
        uint8_t *dbuf = read_whole(dpath, &dlen);
        if (!dbuf) { free(stored); fprintf(stderr, "ERR CANNOT_READ_DICT %s\n", dpath); return 1; }
        ZSTD_DCtx *dctx = ZSTD_createDCtx();
        ZSTD_DDict *ddict = ZSTD_createDDict(dbuf, dlen);
        mat = (uint8_t *)malloc((size_t)rlen + 1);
        size_t res = ZSTD_decompress_usingDDict(dctx, mat, (size_t)rlen, stored, (size_t)slen, ddict);
        ZSTD_freeDDict(ddict);
        ZSTD_freeDCtx(dctx);
        free(dbuf);
        free(stored);
        if (ZSTD_isError(res) || (long long)res != rlen) {
            fprintf(stderr, "ERR ZSTD_DICT_DECOMPRESS_FAIL %s\n", want);
            free(mat);
            return 3;
        }
        mat_len = res;
    } else {
        free(stored);
        fprintf(stderr, "ERR UNKNOWN_CODEC %s\n", codec);
        return 3;
    }

    char sha_got[65];
    if (sha256_hex(mat, mat_len, sha_got) != 0) { free(mat); return 1; }
    if (_stricmp(sha_got, sha_exp) != 0) {
        fprintf(stderr, "ERR SHA_MISMATCH %s exp=%s got=%s\n", want, sha_exp, sha_got);
        free(mat);
        return 3;
    }

    if (verify_only) {
        printf("KBALL_V3_OK name=%s codec=%s stored=%lld raw=%zu sha16=%.16s ball=%s@%lld\n",
               want, codec, slen, mat_len, sha_got, ball, off);
    } else {
        fwrite(mat, 1, mat_len, stdout);
    }
    free(mat);
    return 0;
}
