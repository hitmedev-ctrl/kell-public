/* KIDS_KRAKEN_V3_CODEC.c - Native C11 py=0 Universal Closed-M2M Kell Codec (kraken_v3.exe)
 *
 * Unifies Kraken 64B Atom16 framing + Base-32 room/dict slots (0..31) + automatic
 * best-of-3 structural transform + libzstd v1.5.7 (+ optional shared trained dict)
 * + Windows BCrypt SHA-256 verification.
 *
 * Modes (auto-selected for smallest verified wire size):
 *   Mode 1: direct zstd (with optional shared dict)
 *   Mode 2: line prefix-delta + zstd (crushes logs, sorted indices, timestamps)
 *   Mode 3: columnar transpose (auto-detect \t or |) + col0 prefix-delta + zstd (crushes TSV/catalogs)
 *
 * Wire format:
 *   [64 bytes = 4 x Atom16 CRC16-CCITT header][payload_bytes]
 *   Fail-closed: verifies all 4 Atom16 CRCs + SHA-256 (128-bit anchor) on unpack.
 *
 * Usage:
 *   kraken_v3.exe pack <in> <out.krk3> [dict.bin] [dict_b32]
 *   kraken_v3.exe unpack <in.krk3> <out> [dict.bin]
 *   kraken_v3.exe bench <in> [dict.bin] [dict_b32]   (in-memory encode+decode+SHA256+tamper check)
 *
 * Build:
 *   gcc -std=c11 -O2 -Wall -Wextra -Izstd_bin\include -o kraken_v3.exe KIDS_KRAKEN_V3_CODEC.c zstd_bin\libzstd.dll.a -lbcrypt
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <bcrypt.h>
#include "zstd.h"

#define KRK3_MAGIC 0x4B524B33u /* 'KRK3' */
static const char B32[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

typedef struct __attribute__((packed)) {
    uint32_t uid;
    uint32_t a;
    uint32_t b;
    uint16_t mask;
    uint16_t crc16;
} Atom16;

_Static_assert(sizeof(Atom16) == 16, "Atom16 must be 16 bytes");

static double now_ms(void) {
    static LARGE_INTEGER freq = {0};
    if (!freq.QuadPart) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return (double)t.QuadPart * 1000.0 / (double)freq.QuadPart;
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

static void seal_atom(Atom16 *at) {
    at->crc16 = crc16_ccitt((const uint8_t *)at, 14);
}

static int check_atom(const Atom16 *at) {
    return at->crc16 == crc16_ccitt((const uint8_t *)at, 14);
}

static int sha256_raw(const uint8_t *data, size_t len, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) return -1;
    if (BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return -1;
    }
    size_t off = 0;
    while (off < len) {
        ULONG chunk = (len - off > 0x40000000u) ? 0x40000000u : (ULONG)(len - off);
        if (BCryptHashData(hHash, (PUCHAR)(data + off), chunk, 0) != 0) {
            BCryptDestroyHash(hHash);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return -1;
        }
        off += chunk;
    }
    int rc = (BCryptFinishHash(hHash, out, 32, 0) == 0) ? 0 : -1;
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return rc;
}

static uint8_t *read_file_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    _fseeki64(f, 0, SEEK_END);
    __int64 sz = _ftelli64(f);
    if (sz < 0) { fclose(f); return NULL; }
    _fseeki64(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t n = sz ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);
    if (n != (size_t)sz) { free(buf); return NULL; }
    *out_len = n;
    return buf;
}

/* Dynamic byte buffer */
typedef struct {
    uint8_t *p;
    size_t len;
    size_t cap;
} Buf;

static int buf_reserve(Buf *b, size_t add) {
    if (b->len + add <= b->cap) return 0;
    size_t nc = b->cap ? b->cap * 2 : 4096;
    while (nc < b->len + add) nc *= 2;
    uint8_t *np = (uint8_t *)realloc(b->p, nc);
    if (!np) return -1;
    b->p = np;
    b->cap = nc;
    return 0;
}

static int buf_put(Buf *b, const void *src, size_t n) {
    if (buf_reserve(b, n) != 0) return -1;
    if (n) memcpy(b->p + b->len, src, n);
    b->len += n;
    return 0;
}

static int buf_put_u8(Buf *b, uint8_t v) {
    if (buf_reserve(b, 1) != 0) return -1;
    b->p[b->len++] = v;
    return 0;
}

static int buf_put_varint(Buf *b, size_t v) {
    while (v >= 128) {
        if (buf_put_u8(b, (uint8_t)((v & 0x7Fu) | 0x80u)) != 0) return -1;
        v >>= 7;
    }
    return buf_put_u8(b, (uint8_t)v);
}

static int read_varint(const uint8_t *p, size_t n, size_t *idx, size_t *out) {
    size_t v = 0;
    int shift = 0;
    while (*idx < n) {
        uint8_t byte = p[(*idx)++];
        v |= (size_t)(byte & 0x7Fu) << shift;
        if (!(byte & 0x80u)) { *out = v; return 0; }
        shift += 7;
        if (shift > 56) return -1;
    }
    return -1;
}

/* --- Mode 2: Line prefix-delta transform --- */
static int transform_m2_encode(const uint8_t *raw, size_t n, Buf *out, uint32_t *out_lines) {
    const uint8_t *prev = NULL;
    size_t prev_len = 0;
    size_t i = 0;
    uint32_t lines = 0;
    while (i < n) {
        size_t start = i;
        while (i < n && raw[i] != '\n') i++;
        if (i < n && raw[i] == '\n') i++;
        const uint8_t *ln = raw + start;
        size_t ln_len = i - start;

        size_t max_p = prev_len < ln_len ? prev_len : ln_len;
        if (max_p > 255) max_p = 255;
        size_t pfx = 0;
        while (pfx < max_p && prev[pfx] == ln[pfx]) pfx++;

        if (buf_put_u8(out, (uint8_t)pfx) != 0) return -1;
        if (buf_put_varint(out, ln_len - pfx) != 0) return -1;
        if (buf_put(out, ln + pfx, ln_len - pfx) != 0) return -1;

        prev = ln;
        prev_len = ln_len;
        lines++;
    }
    *out_lines = lines;
    return 0;
}

static int transform_m2_decode(const uint8_t *in, size_t n, Buf *out) {
    size_t idx = 0;
    size_t prev_off = 0, prev_len = 0;
    while (idx < n) {
        uint8_t pfx = in[idx++];
        size_t slen = 0;
        if (read_varint(in, n, &idx, &slen) != 0) return -1;
        if (idx + slen > n || pfx > prev_len) return -1;
        size_t cur_off = out->len;
        if (buf_reserve(out, (size_t)pfx + slen) != 0) return -1;
        if (pfx) memcpy(out->p + out->len, out->p + prev_off, pfx);
        out->len += pfx;
        if (slen) memcpy(out->p + out->len, in + idx, slen);
        out->len += slen;
        idx += slen;
        prev_off = cur_off;
        prev_len = (size_t)pfx + slen;
    }
    return 0;
}

/* --- Mode 3: Columnar transpose (delimited by \t, |, or space) + col-0 prefix-delta --- */
static uint8_t detect_sep(const uint8_t *raw, size_t n) {
    size_t sample = n < 8192 ? n : 8192;
    size_t tabs = 0, pipes = 0, spaces = 0, nl = 0;
    for (size_t i = 0; i < sample; i++) {
        if (raw[i] == '\t') tabs++;
        else if (raw[i] == '|') pipes++;
        else if (raw[i] == ' ') spaces++;
        else if (raw[i] == '\n') nl++;
    }
    if (nl < 4) return 0;
    if (tabs >= nl) return '\t';
    if (pipes >= nl) return '|';
    if (spaces >= nl * 2) return ' ';
    return 0;
}

#define MAX_COLS 32

static int transform_m3_encode(const uint8_t *raw, size_t n, uint8_t sep, Buf *out, uint32_t *out_rows) {
    if (!sep) return -1;
    Buf cols[MAX_COLS];
    memset(cols, 0, sizeof(cols));
    Buf row_meta = {0}; /* per row: (ncols_minus1 << 2) | eol_flag */
    const uint8_t *c0_prev = NULL;
    size_t c0_prev_len = 0;
    uint8_t max_c = 0;
    uint32_t nrows = 0;

    size_t i = 0;
    while (i < n) {
        size_t start = i;
        while (i < n && raw[i] != '\n') i++;
        uint8_t eol = 2; /* none */
        size_t body_end = i;
        if (i < n && raw[i] == '\n') {
            if (body_end > start && raw[body_end - 1] == '\r') { eol = 1; body_end--; }
            else eol = 0;
            i++;
        }
        /* split body into up to MAX_COLS parts (last col holds any remainder) */
        const uint8_t *ptrs[MAX_COLS];
        size_t lens[MAX_COLS];
        uint8_t nc = 0;
        size_t pos = start;
        while (nc + 1 < MAX_COLS) {
            const uint8_t *hit = (const uint8_t *)memchr(raw + pos, sep, body_end - pos);
            if (!hit) break;
            ptrs[nc] = raw + pos;
            lens[nc] = (size_t)(hit - (raw + pos));
            nc++;
            pos = (size_t)(hit - raw) + 1;
        }
        ptrs[nc] = raw + pos;
        lens[nc] = body_end - pos;
        nc++;
        if (nc > max_c) max_c = nc;

        if (buf_put_u8(&row_meta, (uint8_t)(((nc - 1u) << 2) | eol)) != 0) goto fail;

        /* col 0: prefix-delta */
        size_t max_p = c0_prev_len < lens[0] ? c0_prev_len : lens[0];
        if (max_p > 255) max_p = 255;
        size_t pfx = 0;
        while (pfx < max_p && c0_prev[pfx] == ptrs[0][pfx]) pfx++;
        if (buf_put_u8(&cols[0], (uint8_t)pfx) != 0 ||
            buf_put_varint(&cols[0], lens[0] - pfx) != 0 ||
            buf_put(&cols[0], ptrs[0] + pfx, lens[0] - pfx) != 0) goto fail;
        c0_prev = ptrs[0];
        c0_prev_len = lens[0];

        /* remaining cols: length-prefixed */
        for (uint8_t c = 1; c < nc; c++) {
            if (buf_put_varint(&cols[c], lens[c]) != 0 ||
                buf_put(&cols[c], ptrs[c], lens[c]) != 0) goto fail;
        }
        nrows++;
    }

    if (buf_put_u8(out, sep) != 0 || buf_put_u8(out, max_c) != 0) goto fail;
    if (buf_put(out, &nrows, 4) != 0) goto fail;
    if (buf_put(out, row_meta.p, row_meta.len) != 0) goto fail;
    for (uint8_t c = 0; c < max_c; c++) {
        uint32_t clen = (uint32_t)cols[c].len;
        if (buf_put(out, &clen, 4) != 0 || buf_put(out, cols[c].p, cols[c].len) != 0) goto fail;
    }
    *out_rows = nrows;
    free(row_meta.p);
    for (int c = 0; c < MAX_COLS; c++) free(cols[c].p);
    return 0;

fail:
    free(row_meta.p);
    for (int c = 0; c < MAX_COLS; c++) free(cols[c].p);
    return -1;
}

static int transform_m3_decode(const uint8_t *in, size_t n, Buf *out) {
    if (n < 6) return -1;
    uint8_t sep = in[0];
    uint8_t max_c = in[1];
    uint32_t nrows = 0;
    memcpy(&nrows, in + 2, 4);
    if (max_c == 0 || max_c > MAX_COLS || 6 + (size_t)nrows > n) return -1;
    const uint8_t *row_meta = in + 6;
    size_t idx = 6 + (size_t)nrows;

    const uint8_t *col_p[MAX_COLS] = {0};
    size_t col_n[MAX_COLS] = {0};
    size_t col_i[MAX_COLS] = {0};
    for (uint8_t c = 0; c < max_c; c++) {
        if (idx + 4 > n) return -1;
        uint32_t clen = 0;
        memcpy(&clen, in + idx, 4);
        idx += 4;
        if (idx + clen > n) return -1;
        col_p[c] = in + idx;
        col_n[c] = clen;
        idx += clen;
    }

    Buf c0_prev = {0};
    for (uint32_t r = 0; r < nrows; r++) {
        uint8_t meta = row_meta[r];
        uint8_t nc = (uint8_t)((meta >> 2) + 1u);
        uint8_t eol = meta & 3u;
        if (nc > max_c) { free(c0_prev.p); return -1; }

        /* col 0 */
        if (col_i[0] >= col_n[0]) { free(c0_prev.p); return -1; }
        uint8_t pfx = col_p[0][col_i[0]++];
        size_t slen = 0;
        if (read_varint(col_p[0], col_n[0], &col_i[0], &slen) != 0) { free(c0_prev.p); return -1; }
        if (col_i[0] + slen > col_n[0] || pfx > c0_prev.len) { free(c0_prev.p); return -1; }
        c0_prev.len = pfx;
        if (buf_put(&c0_prev, col_p[0] + col_i[0], slen) != 0) { free(c0_prev.p); return -1; }
        col_i[0] += slen;
        if (buf_put(out, c0_prev.p, c0_prev.len) != 0) { free(c0_prev.p); return -1; }

        for (uint8_t c = 1; c < nc; c++) {
            size_t flen = 0;
            if (read_varint(col_p[c], col_n[c], &col_i[c], &flen) != 0) { free(c0_prev.p); return -1; }
            if (col_i[c] + flen > col_n[c]) { free(c0_prev.p); return -1; }
            if (buf_put_u8(out, sep) != 0 || buf_put(out, col_p[c] + col_i[c], flen) != 0) { free(c0_prev.p); return -1; }
            col_i[c] += flen;
        }
        if (eol == 0) { if (buf_put_u8(out, '\n') != 0) { free(c0_prev.p); return -1; } }
        else if (eol == 1) { if (buf_put(out, "\r\n", 2) != 0) { free(c0_prev.p); return -1; } }
    }
    free(c0_prev.p);
    return 0;
}

static uint8_t *zstd_pack(const uint8_t *src, size_t n, const uint8_t *dict, size_t dlen, int level, size_t *out_len) {
    size_t cap = ZSTD_compressBound(n);
    uint8_t *dst = (uint8_t *)malloc(cap ? cap : 1);
    if (!dst) return NULL;
    size_t res;
    if (dict && dlen > 0) {
        ZSTD_CCtx *cctx = ZSTD_createCCtx();
        ZSTD_CDict *cd = ZSTD_createCDict(dict, dlen, level);
        res = ZSTD_compress_usingCDict(cctx, dst, cap, src, n, cd);
        ZSTD_freeCDict(cd);
        ZSTD_freeCCtx(cctx);
    } else {
        res = ZSTD_compress(dst, cap, src, n, level);
    }
    if (ZSTD_isError(res)) { free(dst); return NULL; }
    *out_len = res;
    return dst;
}

static uint8_t *zstd_unpack(const uint8_t *src, size_t n, size_t raw_cap, const uint8_t *dict, size_t dlen, size_t *out_len) {
    uint8_t *dst = (uint8_t *)malloc(raw_cap ? raw_cap : 1);
    if (!dst) return NULL;
    size_t res;
    if (dict && dlen > 0) {
        ZSTD_DCtx *dctx = ZSTD_createDCtx();
        ZSTD_DDict *dd = ZSTD_createDDict(dict, dlen);
        res = ZSTD_decompress_usingDDict(dctx, dst, raw_cap, src, n, dd);
        ZSTD_freeDDict(dd);
        ZSTD_freeDCtx(dctx);
    } else {
        res = ZSTD_decompress(dst, raw_cap, src, n);
    }
    if (ZSTD_isError(res)) { free(dst); return NULL; }
    *out_len = res;
    return dst;
}

static int krk3_encode(const uint8_t *raw, size_t raw_len, const uint8_t *dict, size_t dlen, uint32_t dict_b32,
                       uint8_t **out_pkt, size_t *out_len, uint32_t *out_mode) {
    uint8_t sha[32];
    if (sha256_raw(raw, raw_len, sha) != 0) return -1;

    /* Try Mode 1 (zstd), Mode 2 (line prefix-delta + zstd), Mode 3 (columnar + zstd) -> pick smallest! */
    int level = 6;
    size_t best_zlen = 0, best_tlen = 0;
    uint8_t *best_z = NULL;
    uint32_t best_mode = 1, best_recs = 0;
    uint8_t best_sep = 0;

    /* Mode 1 */
    size_t z1_len = 0;
    uint8_t *z1 = zstd_pack(raw, raw_len, dict, dlen, level, &z1_len);
    if (!z1) return -1;
    best_z = z1; best_zlen = z1_len; best_tlen = raw_len; best_mode = 1; best_recs = 0;

    /* Mode 2 (only if multi-line text) */
    if (raw_len >= 128 && memchr(raw, '\n', raw_len) != NULL) {
        Buf m2 = {0};
        uint32_t m2_lines = 0;
        if (transform_m2_encode(raw, raw_len, &m2, &m2_lines) == 0 && m2_lines >= 4) {
            size_t z2_len = 0;
            uint8_t *z2 = zstd_pack(m2.p, m2.len, dict, dlen, level, &z2_len);
            if (z2 && z2_len < best_zlen) {
                free(best_z);
                best_z = z2; best_zlen = z2_len; best_tlen = m2.len; best_mode = 2; best_recs = m2_lines;
            } else free(z2);
        }
        free(m2.p);
    }

    /* Mode 3 (columnar transpose if structured delimiter detected) */
    uint8_t sep = detect_sep(raw, raw_len);
    if (sep && raw_len >= 128) {
        Buf m3 = {0};
        uint32_t m3_rows = 0;
        if (transform_m3_encode(raw, raw_len, sep, &m3, &m3_rows) == 0 && m3_rows >= 4) {
            size_t z3_len = 0;
            uint8_t *z3 = zstd_pack(m3.p, m3.len, dict, dlen, level, &z3_len);
            if (z3 && z3_len < best_zlen) {
                free(best_z);
                best_z = z3; best_zlen = z3_len; best_tlen = m3.len; best_mode = 3; best_recs = m3_rows; best_sep = sep;
            } else free(z3);
        }
        free(m3.p);
    }

    uint32_t s0, s1, s2, s3;
    memcpy(&s0, sha + 0, 4); memcpy(&s1, sha + 4, 4);
    memcpy(&s2, sha + 8, 4); memcpy(&s3, sha + 12, 4);

    Atom16 hdr[4];
    memset(hdr, 0, sizeof(hdr));
    uint16_t flags = (uint16_t)((best_mode & 31u) | ((dict_b32 & 31u) << 5) | ((dlen > 0 ? 1u : 0u) << 10));
    hdr[0].uid = KRK3_MAGIC; hdr[0].a = best_mode; hdr[0].b = dict_b32 & 31u; hdr[0].mask = flags;
    hdr[1].uid = best_recs;  hdr[1].a = (uint32_t)raw_len; hdr[1].b = (uint32_t)best_zlen; hdr[1].mask = (uint16_t)best_sep;
    hdr[2].uid = s0;         hdr[2].a = s1; hdr[2].b = s2; hdr[2].mask = (uint16_t)(s3 & 0xFFFFu);
    hdr[3].uid = (uint32_t)best_tlen; hdr[3].a = 3u; hdr[3].b = (s3 >> 16) & 0xFFFFu; hdr[3].mask = flags;
    for (int i = 0; i < 4; i++) seal_atom(&hdr[i]);

    uint8_t *pkt = (uint8_t *)malloc(64 + best_zlen);
    if (!pkt) { free(best_z); return -1; }
    memcpy(pkt, hdr, 64);
    memcpy(pkt + 64, best_z, best_zlen);
    free(best_z);

    *out_pkt = pkt;
    *out_len = 64 + best_zlen;
    *out_mode = best_mode;
    return 0;
}

static int krk3_decode(const uint8_t *pkt, size_t pkt_len, const uint8_t *dict, size_t dlen,
                       uint8_t **out_raw, size_t *out_len) {
    if (pkt_len < 64) return -2;
    Atom16 hdr[4];
    memcpy(hdr, pkt, 64);
    for (int i = 0; i < 4; i++) if (!check_atom(&hdr[i])) return -3; /* CRC fail */
    if (hdr[0].uid != KRK3_MAGIC) return -4;

    uint32_t mode = hdr[0].a;
    uint32_t raw_len = hdr[1].a;
    uint32_t zlen = hdr[1].b;
    uint32_t tlen = hdr[3].uid;
    if (64u + (size_t)zlen != pkt_len) return -5;

    size_t got_tlen = 0;
    uint8_t *tbuf = zstd_unpack(pkt + 64, zlen, tlen, dict, dlen, &got_tlen);
    if (!tbuf || got_tlen != tlen) { free(tbuf); return -6; }

    uint8_t *raw = NULL;
    size_t got_raw = 0;
    if (mode == 1) {
        raw = tbuf;
        got_raw = got_tlen;
    } else if (mode == 2) {
        Buf out = {0};
        if (transform_m2_decode(tbuf, got_tlen, &out) != 0) { free(tbuf); free(out.p); return -7; }
        free(tbuf);
        raw = out.p; got_raw = out.len;
    } else if (mode == 3) {
        Buf out = {0};
        if (transform_m3_decode(tbuf, got_tlen, &out) != 0) { free(tbuf); free(out.p); return -8; }
        free(tbuf);
        raw = out.p; got_raw = out.len;
    } else {
        free(tbuf);
        return -9;
    }

    if (got_raw != raw_len) { free(raw); return -10; }
    uint8_t sha[32];
    if (sha256_raw(raw, got_raw, sha) != 0) { free(raw); return -11; }
    uint32_t s0, s1, s2, s3;
    memcpy(&s0, sha + 0, 4); memcpy(&s1, sha + 4, 4);
    memcpy(&s2, sha + 8, 4); memcpy(&s3, sha + 12, 4);
    uint32_t exp_s3 = (uint32_t)hdr[2].mask | (hdr[3].b << 16);
    if (s0 != hdr[2].uid || s1 != hdr[2].a || s2 != hdr[2].b || s3 != exp_s3) {
        free(raw);
        return -12; /* SHA fail */
    }
    *out_raw = raw;
    *out_len = got_raw;
    return 0;
}

static void fmt_b32_q5(uint64_t num, uint64_t den, char out[32]) {
    if (!den) { snprintf(out, 32, "0.0_b32"); return; }
    uint64_t q5 = (num * 32ull + den / 2ull) / den;
    snprintf(out, 32, "%llu.%c_b32", (unsigned long long)(q5 >> 5), B32[q5 & 31u]);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: kraken_v3 pack <in> <out.krk3> [dict.bin] [dict_b32] | unpack <in.krk3> <out> [dict.bin] | bench <in> [dict.bin] [dict_b32]\n");
        return 1;
    }

    if (strcmp(argv[1], "bench") == 0) {
        size_t raw_len = 0, dlen = 0;
        uint8_t *raw = read_file_all(argv[2], &raw_len);
        if (!raw) { fprintf(stderr, "ERR read %s\n", argv[2]); return 1; }
        uint8_t *dict = (argc >= 4 && argv[3][0] != '-') ? read_file_all(argv[3], &dlen) : NULL;
        uint32_t dict_b32 = (argc >= 5) ? (uint32_t)strtoul(argv[4], NULL, 10) : 0;

        double t0 = now_ms();
        uint8_t *pkt = NULL; size_t pkt_len = 0; uint32_t mode = 0;
        if (krk3_encode(raw, raw_len, dict, dlen, dict_b32, &pkt, &pkt_len, &mode) != 0) {
            fprintf(stderr, "ERR encode\n"); free(raw); free(dict); return 2;
        }
        double enc_ms = now_ms() - t0;

        double t1 = now_ms();
        uint8_t *dec = NULL; size_t dec_len = 0;
        int drc = krk3_decode(pkt, pkt_len, dict, dlen, &dec, &dec_len);
        double dec_ms = now_ms() - t1;
        if (drc != 0 || dec_len != raw_len || memcmp(dec, raw, raw_len) != 0) {
            fprintf(stderr, "ERR decode verify drc=%d\n", drc); free(raw); free(dict); free(pkt); free(dec); return 3;
        }

        /* 1-bit CRC tamper test */
        pkt[5] ^= 1u;
        uint8_t *bad = NULL; size_t bad_len = 0;
        int trc = krk3_decode(pkt, pkt_len, dict, dlen, &bad, &bad_len);
        free(bad);

        char rb32[32];
        fmt_b32_q5((uint64_t)raw_len, (uint64_t)pkt_len, rb32);
        double ratio = (double)raw_len / (double)pkt_len;
        double enc_mbs = enc_ms > 0 ? ((double)raw_len / 1048576.0) / (enc_ms / 1000.0) : 0.0;
        double dec_mbs = dec_ms > 0 ? ((double)raw_len / 1048576.0) / (dec_ms / 1000.0) : 0.0;
        printf("KRAKEN_V3_BENCH file=%s mode=%u dict=%zu raw=%zu pkt=%zu R=%.2fx (%s) enc=%.2fms (%.1fMB/s) dec=%.2fms (%.1fMB/s) sha_eq=1 tamper_rej=%d\n",
               argv[2], mode, dlen, raw_len, pkt_len, ratio, rb32, enc_ms, enc_mbs, dec_ms, dec_mbs, trc == -3 ? 1 : 0);
        free(raw); free(dict); free(pkt); free(dec);
        return (trc == -3) ? 0 : 4;
    }

    if (strcmp(argv[1], "pack") == 0 && argc >= 4) {
        size_t raw_len = 0, dlen = 0;
        uint8_t *raw = read_file_all(argv[2], &raw_len);
        if (!raw) return 1;
        uint8_t *dict = (argc >= 5 && argv[4][0] != '-') ? read_file_all(argv[4], &dlen) : NULL;
        uint32_t dict_b32 = (argc >= 6) ? (uint32_t)strtoul(argv[5], NULL, 10) : 0;
        uint8_t *pkt = NULL; size_t pkt_len = 0; uint32_t mode = 0;
        if (krk3_encode(raw, raw_len, dict, dlen, dict_b32, &pkt, &pkt_len, &mode) != 0) {
            free(raw); free(dict); return 2;
        }
        FILE *f = fopen(argv[3], "wb");
        if (!f || fwrite(pkt, 1, pkt_len, f) != pkt_len) {
            if (f) fclose(f); free(raw); free(dict); free(pkt); return 1;
        }
        fclose(f);
        printf("KRAKEN_V3_PACK mode=%u raw=%zu pkt=%zu R=%.2fx out=%s\n", mode, raw_len, pkt_len, (double)raw_len / (double)pkt_len, argv[3]);
        free(raw); free(dict); free(pkt);
        return 0;
    }

    if (strcmp(argv[1], "unpack") == 0 && argc >= 4) {
        size_t pkt_len = 0, dlen = 0;
        uint8_t *pkt = read_file_all(argv[2], &pkt_len);
        if (!pkt) return 1;
        uint8_t *dict = (argc >= 5 && argv[4][0] != '-') ? read_file_all(argv[4], &dlen) : NULL;
        uint8_t *raw = NULL; size_t raw_len = 0;
        int rc = krk3_decode(pkt, pkt_len, dict, dlen, &raw, &raw_len);
        if (rc != 0) { fprintf(stderr, "KRAKEN_V3_UNPACK FAIL rc=%d\n", rc); free(pkt); free(dict); return 3; }
        FILE *f = fopen(argv[3], "wb");
        if (!f || fwrite(raw, 1, raw_len, f) != raw_len) {
            if (f) fclose(f); free(pkt); free(dict); free(raw); return 1;
        }
        fclose(f);
        printf("KRAKEN_V3_UNPACK OK raw=%zu out=%s\n", raw_len, argv[3]);
        free(pkt); free(dict); free(raw);
        return 0;
    }

    return 1;
}
