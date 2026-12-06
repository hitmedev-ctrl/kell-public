/*
 * KIDS_KELL_KBALL_JOIN.c — George Dynamic Verb #121 (/kballjoin)
 * Cross-Ball JOIN Algebra v1 (Muse Spec KIDS_KBALL_JOIN_SPEC_NOW.txt -> Neon Bare-Metal C11)
 *
 * Implements:
 *   - UID-Skin v1 Format: [32B header "KBLS" v1][MSB-first FNV-1a 64 Bloom][u16 K3 CRC-16/CCITT-FALSE]
 *     Total = 34 + ceil(m_bits / 8) bytes (header = 4+2+4+4+1+1+16 = 32B exact).
 *   - JOIN Algebra (zero ball opens, UID/OID separation strictly honored):
 *       kjoin_skin_build, kjoin_skin_load (+K3 fail-closed), kjoin_member,
 *       kjoin_andset, kjoin_orset, kjoin_diff (LoC unique-skin primitive!).
 *   - CLI:
 *       kball_join.exe build <index.tsv> <out.uid.skin>
 *       kball_join.exe query <in.uid.skin> <sha64>
 *       kball_join.exe and <skin...> <sha64...>
 *       kball_join.exe or  <skin...> <sha64...>
 *       kball_join.exe diff <indexA.tsv> <skinB.uid.skin>
 *       kball_join.exe --selftest   (5/5 Muse gates on 7 balls: 6 v3 + sky_kid_birth · open codec=uid_skin_v1)
 *   - MALLOC=0 (100% static BSS buffers, zero heap allocations, zero writes to I:\)
 *
 * Compile:
 *   gcc -std=c11 -O3 -mpopcnt -mbmi -mbmi2 -Wall -Wextra -Werror \
 *       -o kball_join.exe KIDS_KELL_KBALL_JOIN.c -lm
 */

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include "kell_time.h"
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* =========================================================================
 * 1. K3 CRC-16/CCITT-FALSE, FNV-1a 64, AND SHA-256 (FOR F4_DET)
 * ========================================================================= */
static uint16_t k3_crc16(const uint8_t *data, size_t len) {
    uint16_t crc = 0xFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint16_t)data[i] << 8;
        for (int b = 0; b < 8; ++b) {
            if (crc & 0x8000u) crc = (uint16_t)((crc << 1) ^ 0x1021u);
            else crc <<= 1;
        }
    }
    return crc;
}

static inline uint64_t fnv1a_64(const char *s, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)(uint8_t)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static inline uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }
static const uint32_t SHA256_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};
static void sha256_transform(uint32_t st[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i)
        w[i] = ((uint32_t)blk[i*4]<<24)|((uint32_t)blk[i*4+1]<<16)|((uint32_t)blk[i*4+2]<<8)|blk[i*4+3];
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i-15],7)^rotr32(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = rotr32(w[i-2],17)^rotr32(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16]+s0+w[i-7]+s1;
    }
    uint32_t a=st[0],b=st[1],c=st[2],d=st[3],e=st[4],f=st[5],g=st[6],h=st[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1=rotr32(e,6)^rotr32(e,11)^rotr32(e,25), ch=(e&f)^((~e)&g), t1=h+S1+ch+SHA256_K[i]+w[i];
        uint32_t S0=rotr32(a,2)^rotr32(a,13)^rotr32(a,22), mj=(a&b)^(a&c)^(b&c), t2=S0+mj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}
static void sha256_bytes(const uint8_t *msg, size_t len, uint8_t out[32]) {
    uint32_t st[8]={0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    size_t i=0; while (i+64u<=len){ sha256_transform(st,msg+i); i+=64u; }
    uint8_t pad[128]; memset(pad,0,sizeof(pad)); size_t rem=len-i;
    if (rem) memcpy(pad,msg+i,rem);
    pad[rem]=0x80u;
    size_t tot=(rem<56u)?64u:128u; uint64_t bits=(uint64_t)len*8ULL;
    for (int k=0;k<8;++k) pad[tot-1u-(size_t)k]=(uint8_t)(bits>>(k*8));
    sha256_transform(st,pad); if (tot==128u) sha256_transform(st,pad+64);
    for (int k=0;k<8;++k){ out[k*4]=(uint8_t)(st[k]>>24); out[k*4+1]=(uint8_t)(st[k]>>16); out[k*4+2]=(uint8_t)(st[k]>>8); out[k*4+3]=(uint8_t)st[k]; }
}

/* =========================================================================
 * 2. UID-SKIN v1 STRUCTURE (EXACT SPEC: 32B HEADER + MSB-FIRST BITS + 2B K3)
 * ========================================================================= */
#define MAX_SKIN_BYTES  262144u /* Supports up to ~218,000 items @ p<=1% per skin */
#define MAX_SHAS_PARSE  131072u
#define MAX_LINE_BUF    4096u

typedef struct __attribute__((packed)) {
    char     magic[4];      /* "KBLS" */
    uint16_t version;       /* 1 */
    uint32_t n;             /* number of indexed SHAs */
    uint32_t m_bits;        /* Bloom size in bits */
    uint8_t  k_hashes;      /* number of hash probes */
    uint8_t  reserved0;     /* 0 */
    uint8_t  reserved[16];  /* 0 -> total header = 32B exact; total file = 34 + ceil(m/8) */
} KBallSkinHeader;

_Static_assert(sizeof(KBallSkinHeader) == 32, "KBallSkinHeader MUST be exactly 32 bytes");

typedef struct {
    KBallSkinHeader hdr;
    uint32_t        bit_bytes;
    uint16_t        k3_crc;
    bool            valid;
    uint8_t         bits[MAX_SKIN_BYTES];
} KBallSkin;

static inline bool is_hex64_lower(const char *s) {
    for (int i = 0; i < 64; ++i) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return (s[64] == '\0' || s[64] == '\t' || s[64] == '\r' || s[64] == '\n');
}

/* Extract lowercase 64-hex SHA from col 5 (0-based col 4) of a 9-col v3 index line */
static bool parse_v3_index_col5_sha(const char *line, char out65[65]) {
    const char *p = line;
    int col = 0;
    while (*p && col < 4) {
        if (*p == '\t') col++;
        p++;
    }
    if (col != 4) return false;
    for (int i = 0; i < 64; ++i) {
        char c = p[i];
        if (c >= 'A' && c <= 'F') c = (char)(c + 32);
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        out65[i] = c;
    }
    if (p[64] != '\t' && p[64] != '\r' && p[64] != '\n' && p[64] != '\0') return false;
    out65[64] = '\0';
    return true;
}

/* Static BSS scratch for MALLOC=0 parsing & testing */
static char      g_sha_scratch[MAX_SHAS_PARSE][65];
static uint8_t   g_file_scratch[34u + MAX_SKIN_BYTES];
static KBallSkin g_skins[16];
static char      g_diff_out[16384][65];

static inline void bloom_set_sha(uint8_t *bits, uint32_t m_bits, uint8_t k, const char *sha64) {
    uint64_t h = fnv1a_64(sha64, 64u);
    uint32_t h1 = (uint32_t)(h & 0xFFFFFFFFULL);
    uint32_t h2 = (uint32_t)(h >> 32) | 1u;
    for (uint8_t i = 0; i < k; ++i) {
        uint32_t pos = (uint32_t)(((uint64_t)h1 + (uint64_t)i * (uint64_t)h2) % (uint64_t)m_bits);
        bits[pos >> 3] |= (uint8_t)(0x80u >> (pos & 7u)); /* MSB-first per spec! */
    }
}

static uint32_t load_index_shas(const char *index_tsv, char dst[][65], uint32_t cap) {
    FILE *f = fopen(index_tsv, "rb");
    if (!f) return 0u;
    char line[MAX_LINE_BUF];
    uint32_t n = 0;
    while (fgets(line, sizeof(line), f) && n < cap) {
        if (parse_v3_index_col5_sha(line, dst[n])) n++;
    }
    fclose(f);
    return n;
}

/* =========================================================================
 * 3. EXACT C INTERFACE CONTRACT (MUSE SPEC SECTION 3, MALLOC=0)
 * ========================================================================= */
static int kjoin_skin_build(const char *index_tsv, const char *skin_out) {
    uint32_t n = load_index_shas(index_tsv, g_sha_scratch, MAX_SHAS_PARSE);
    if (n == 0u) return -1;

    /* Sizing per spec: p <= 1%: m = ceil(-n * ln(0.01) / (ln2)^2), k = round((m/n)*ln2) */
    const double LN2 = 0.693147180559945309417;
    const double NEG_LN_P = 4.605170185988091368036; /* -ln(0.01) */
    double mf = ceil((double)n * NEG_LN_P / (LN2 * LN2));
    uint32_t m_bits = (uint32_t)mf;
    if (m_bits < 64u) m_bits = 64u;
    uint32_t bit_bytes = (m_bits + 7u) / 8u;
    if (bit_bytes > MAX_SKIN_BYTES) return -2;

    int ki = (int)llround(((double)m_bits / (double)n) * LN2);
    if (ki < 1) ki = 1;
    if (ki > 32) ki = 32;
    uint8_t k_hashes = (uint8_t)ki;

    KBallSkinHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, "KBLS", 4);
    hdr.version = 1u;
    hdr.n = n;
    hdr.m_bits = m_bits;
    hdr.k_hashes = k_hashes;

    memcpy(g_file_scratch, &hdr, sizeof(hdr));
    uint8_t *bits = g_file_scratch + sizeof(hdr);
    memset(bits, 0, bit_bytes);
    for (uint32_t i = 0; i < n; ++i) {
        bloom_set_sha(bits, m_bits, k_hashes, g_sha_scratch[i]);
    }
    size_t payload_len = sizeof(hdr) + (size_t)bit_bytes;
    uint16_t crc = k3_crc16(g_file_scratch, payload_len);
    g_file_scratch[payload_len]     = (uint8_t)(crc & 0xFFu);
    g_file_scratch[payload_len + 1] = (uint8_t)(crc >> 8);

    FILE *fo = fopen(skin_out, "wb");
    if (!fo) return -3;
    size_t total = payload_len + 2u;
    bool ok = (fwrite(g_file_scratch, 1u, total, fo) == total);
    fclose(fo);
    return ok ? 0 : -4;
}

static int kjoin_skin_load(const char *skin_path, KBallSkin *out) {
    memset(out, 0, sizeof(*out));
    FILE *f = fopen(skin_path, "rb");
    if (!f) return -1;
    size_t nr = fread(g_file_scratch, 1u, sizeof(g_file_scratch), f);
    fclose(f);
    if (nr < 35u) return -2;

    KBallSkinHeader hdr;
    memcpy(&hdr, g_file_scratch, sizeof(hdr));
    if (memcmp(hdr.magic, "KBLS", 4) != 0 || hdr.version != 1u || hdr.m_bits < 64u || hdr.k_hashes == 0u || hdr.k_hashes > 32u) {
        return -3; /* fail-closed on magic/version/param drift */
    }
    uint32_t bit_bytes = (hdr.m_bits + 7u) / 8u;
    size_t expected_len = sizeof(hdr) + (size_t)bit_bytes + 2u;
    if (bit_bytes > MAX_SKIN_BYTES || nr != expected_len) return -4;

    uint16_t stored_crc = (uint16_t)g_file_scratch[expected_len - 2u] | ((uint16_t)g_file_scratch[expected_len - 1u] << 8);
    uint16_t calc_crc = k3_crc16(g_file_scratch, expected_len - 2u);
    if (calc_crc != stored_crc) return -5; /* K3 fail-closed! */

    out->hdr = hdr;
    out->bit_bytes = bit_bytes;
    out->k3_crc = stored_crc;
    memcpy(out->bits, g_file_scratch + sizeof(hdr), bit_bytes);
    out->valid = true;
    return 0;
}

static inline bool kjoin_member(const KBallSkin *s, const char *sha_hex64) {
    if (!s || !s->valid || !sha_hex64) return false;
    uint64_t h = fnv1a_64(sha_hex64, 64u);
    uint32_t h1 = (uint32_t)(h & 0xFFFFFFFFULL);
    uint32_t h2 = (uint32_t)(h >> 32) | 1u;
    uint32_t m_bits = s->hdr.m_bits;
    uint8_t k = s->hdr.k_hashes;
    for (uint8_t i = 0; i < k; ++i) {
        uint32_t pos = (uint32_t)(((uint64_t)h1 + (uint64_t)i * (uint64_t)h2) % (uint64_t)m_bits);
        if ((s->bits[pos >> 3] & (uint8_t)(0x80u >> (pos & 7u))) == 0u) return false;
    }
    return true;
}

static int kjoin_andset(KBallSkin **sk, int nb, const char **shas, int ns, int *out_idx, int cap) {
    int hits = 0;
    for (int b = 0; b < nb && hits < cap; ++b) {
        if (!sk[b] || !sk[b]->valid) continue;
        bool all = true;
        for (int j = 0; j < ns; ++j) {
            if (!kjoin_member(sk[b], shas[j])) { all = false; break; }
        }
        if (all) out_idx[hits++] = b;
    }
    return hits;
}

static int kjoin_orset(KBallSkin **sk, int nb, const char **shas, int ns, int *out_idx, int cap) {
    int hits = 0;
    for (int b = 0; b < nb && hits < cap; ++b) {
        if (!sk[b] || !sk[b]->valid) continue;
        bool any = false;
        for (int j = 0; j < ns; ++j) {
            if (kjoin_member(sk[b], shas[j])) { any = true; break; }
        }
        if (any) out_idx[hits++] = b;
    }
    return hits;
}

static int kjoin_diff(const char *indexA_tsv, const KBallSkin *sb, char out_sha[][65], int cap) {
    if (!sb || !sb->valid) return -1;
    FILE *f = fopen(indexA_tsv, "rb");
    if (!f) return -2;
    char line[MAX_LINE_BUF];
    char sha[65];
    int emitted = 0;
    while (fgets(line, sizeof(line), f) && emitted < cap) {
        if (parse_v3_index_col5_sha(line, sha)) {
            if (!kjoin_member(sb, sha)) {
                memcpy(out_sha[emitted], sha, 65u);
                emitted++;
            }
        }
    }
    fclose(f);
    return emitted;
}

/* =========================================================================
 * 4. SELFTEST & ALL 5/5 MUSE CORRECTNESS GATES ON REAL 6 KBALL v3 INDEXES!
 * ========================================================================= */
static inline uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void make_synth_sha64(uint64_t seed, char out65[65]) {
    static const char HEX[17] = "0123456789abcdef";
    uint64_t s = seed ^ 0x51171B100AULL;
    for (int w = 0; w < 4; ++w) {
        uint64_t v = splitmix64(&s);
        for (int nib = 0; nib < 16; ++nib) {
            out65[w * 16 + nib] = HEX[(v >> (60 - nib * 4)) & 15u];
        }
    }
    out65[64] = '\0';
}

/* Hash table for ground-truth exact membership check of ball B in F3_DIFF (MALLOC=0) */
#define GT_HT_CAP 32768u
static char     g_gt_b_shas[16384][65];
static uint32_t g_gt_b_ht[GT_HT_CAP];

static void gt_b_insert(const char *sha, uint32_t idx) {
    uint64_t h = fnv1a_64(sha, 64u);
    uint32_t mask = GT_HT_CAP - 1u;
    uint32_t step = (uint32_t)((h >> 32) | 1ULL);
    uint32_t slot = (uint32_t)(h & mask);
    for (uint32_t i = 0; i < GT_HT_CAP; ++i) {
        if (g_gt_b_ht[slot] == 0u) { g_gt_b_ht[slot] = idx + 1u; return; }
        slot = (slot + step) & mask;
    }
}

static bool gt_b_contains(const char *sha) {
    uint64_t h = fnv1a_64(sha, 64u);
    uint32_t mask = GT_HT_CAP - 1u;
    uint32_t step = (uint32_t)((h >> 32) | 1ULL);
    uint32_t slot = (uint32_t)(h & mask);
    for (uint32_t i = 0; i < GT_HT_CAP; ++i) {
        uint32_t v = g_gt_b_ht[slot];
        if (v == 0u) return false;
        if (memcmp(g_gt_b_shas[v - 1u], sha, 64u) == 0) return true;
        slot = (slot + step) & mask;
    }
    return false;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da < db) ? -1 : (da > db) ? 1 : 0;
}

static double g_lat_samples[2048];
static char   g_synth_shas[10000][65];

static int run_selftest(void) {
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);

    uint16_t k3_vec = k3_crc16((const uint8_t *)"123456789", 9u);
    bool vec_ok = (k3_vec == 0x29B1u);

    /* Real 7 Kball indexes on T9 (READ-ONLY!) -> skins on C:\ only (zero USB writes!) */
    enum { N_BALLS = 7 };
    static const char *const IDX_PATHS[N_BALLS] = {
        "I:\\kell_clusters\\kball_v3\\george_agent_202609.v3.index.tsv",
        "I:\\kell_clusters\\kball_v3\\george_kids_202609.v3.index.tsv",
        "I:\\kell_clusters\\kball_v3\\george_jane_202609.v3.index.tsv",
        "I:\\kell_clusters\\kball_v3\\george_gilb_202610.v3.index.tsv",
        "I:\\kell_clusters\\kball_v3\\george_gilb15_202610.v3.index.tsv",
        "I:\\kell_clusters\\kball_v3\\george_factor_pulse_202610.v3.index.tsv",
        "I:\\kell_clusters\\kball_v3\\sky_kid_birth_10k.index.tsv"
    };
    static const char *const BALL_NAMES[N_BALLS] = {
        "george_agent", "george_kids", "george_jane", "george_gilb", "george_gilb15",
        "george_factor_pulse", "sky_kid_birth"
    };

    const char *skin_dir = "kball_join_skins";
    CreateDirectoryA(skin_dir, NULL);

    /* Pre-generate 10,000 synthetic held-out SHAs for F2_FP */
    for (uint32_t i = 0; i < 10000u; ++i) make_synth_sha64(0xF20000ULL + i, g_synth_shas[i]);

    uint64_t total_slips = 0, total_skin_bytes = 0, f1_misses = 0;
    double total_build_ms = 0.0;
    bool f2_all_ok = true;
    int balls_loaded = 0;
    char sample_sha_b0[65] = {0}, sample_sha_b1[65] = {0};

    printf("=== KIDS_KELL_KBALL_JOIN (#121 /kballjoin | MUSE SPEC v1 | ZERO-UNPACK CROSS-BALL JOIN | MALLOC=0) ===\n");
    printf("  ABI_AND_K3       : Header=%zu B (\"KBLS\" v1, total=34+ceil(m/8)) | K3_VEC=0x%04X | OK=%d\n",
           sizeof(KBallSkinHeader), k3_vec, vec_ok ? 1 : 0);

    for (int b = 0; b < N_BALLS; ++b) {
        char spath[512];
        snprintf(spath, sizeof(spath), "%s\\%s.uid.skin", skin_dir, BALL_NAMES[b]);

        QueryPerformanceCounter(&t0);
        int rc_b = kjoin_skin_build(IDX_PATHS[b], spath);
        QueryPerformanceCounter(&t1);
        double b_ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
        if (rc_b != 0) {
            printf("  ERROR: build failed on %s rc=%d\n", IDX_PATHS[b], rc_b);
            return 1;
        }
        total_build_ms += b_ms;

        int rc_l = kjoin_skin_load(spath, &g_skins[b]);
        if (rc_l != 0 || !g_skins[b].valid) {
            printf("  ERROR: load failed on %s rc=%d\n", spath, rc_l);
            return 1;
        }
        balls_loaded++;
        total_slips += g_skins[b].hdr.n;
        total_skin_bytes += (34u + g_skins[b].bit_bytes);

        /* F1_NOFN: every indexed SHA of this ball MUST hit its own skin! */
        uint32_t n_shas = load_index_shas(IDX_PATHS[b], g_sha_scratch, MAX_SHAS_PARSE);
        if (b == 0 && n_shas > 0) memcpy(sample_sha_b0, g_sha_scratch[0], 65u);
        if (b == 1 && n_shas > 0) memcpy(sample_sha_b1, g_sha_scratch[0], 65u);
        uint32_t b_miss = 0;
        for (uint32_t i = 0; i < n_shas; ++i) {
            if (!kjoin_member(&g_skins[b], g_sha_scratch[i])) b_miss++;
        }
        f1_misses += b_miss;

        /* F2_FP: measured FP on 10,000 synthetic SHAs vs theoretical p = (1 - exp(-k*n/m))^k */
        uint32_t fp_cnt = 0;
        for (uint32_t i = 0; i < 10000u; ++i) {
            if (kjoin_member(&g_skins[b], g_synth_shas[i])) fp_cnt++;
        }
        double emp_fp = (double)fp_cnt / 10000.0;
        double kn_m = (double)g_skins[b].hdr.k_hashes * (double)g_skins[b].hdr.n / (double)g_skins[b].hdr.m_bits;
        double theo_fp = pow(1.0 - exp(-kn_m), (double)g_skins[b].hdr.k_hashes);
        bool fp_in_band = (emp_fp >= 0.2 * theo_fp && emp_fp <= 5.0 * theo_fp);
        if (!fp_in_band) f2_all_ok = false;

        printf("  SKIN %-19s : n=%5u | m=%6u b (%5u B) | k=%u | K3=0x%04X | F1_miss=%u | FP=%.4f (theo=%.4f, %s)\n",
               BALL_NAMES[b], g_skins[b].hdr.n, g_skins[b].hdr.m_bits, 34u + g_skins[b].bit_bytes,
               g_skins[b].hdr.k_hashes, g_skins[b].k3_crc, b_miss, emp_fp, theo_fp, fp_in_band ? "OK" : "OUT");
    }

    /* F3_DIFF: SKINDIFF(george_agent, skin_george_kids) -> verify 0 escapes against exact ground-truth B! */
    memset(g_gt_b_ht, 0, sizeof(g_gt_b_ht));
    uint32_t n_b = load_index_shas(IDX_PATHS[1], g_gt_b_shas, 16384u);
    for (uint32_t i = 0; i < n_b; ++i) gt_b_insert(g_gt_b_shas[i], i);

    int diff_n = kjoin_diff(IDX_PATHS[0], &g_skins[1], g_diff_out, 16384);
    uint32_t f3_escapes = 0;
    for (int i = 0; i < diff_n; ++i) {
        if (gt_b_contains(g_diff_out[i])) f3_escapes++;
    }
    bool f3_pass = (diff_n > 500 && f3_escapes == 0u);

    /* Test ANDSET & ORSET across all RAM-resident skins (zero ball opens!) */
    KBallSkin *sk_ptrs[N_BALLS];
    for (int b = 0; b < N_BALLS; ++b) sk_ptrs[b] = &g_skins[b];
    int hit_idx[N_BALLS];
    const char *q_and[1] = { sample_sha_b0 };
    const char *q_or[2]  = { sample_sha_b0, sample_sha_b1 };
    int n_and = kjoin_andset(sk_ptrs, N_BALLS, q_and, 1, hit_idx, N_BALLS);
    int n_or  = kjoin_orset(sk_ptrs, N_BALLS, q_or, 2, hit_idx, N_BALLS);

    /* F4_DET: build george_agent skin twice -> bit-identical SHA-256! */
    char s_det1[512], s_det2[512];
    snprintf(s_det1, sizeof(s_det1), "%s\\det_check_1.uid.skin", skin_dir);
    snprintf(s_det2, sizeof(s_det2), "%s\\det_check_2.uid.skin", skin_dir);
    kjoin_skin_build(IDX_PATHS[0], s_det1);
    FILE *f1 = fopen(s_det1, "rb");
    size_t l1 = f1 ? fread(g_file_scratch, 1u, sizeof(g_file_scratch), f1) : 0u;
    if (f1) fclose(f1);
    uint8_t h1[32], h2[32];
    sha256_bytes(g_file_scratch, l1, h1);

    kjoin_skin_build(IDX_PATHS[0], s_det2);
    FILE *f2 = fopen(s_det2, "rb");
    size_t l2 = f2 ? fread(g_file_scratch, 1u, sizeof(g_file_scratch), f2) : 0u;
    if (f2) fclose(f2);
    sha256_bytes(g_file_scratch, l2, h2);
    bool f4_pass = (l1 > 34u && l1 == l2 && memcmp(h1, h2, 32) == 0);

    /* F5_K3: 128/128 single-bit flips across header+bloom+CRC rejected fail-closed! */
    char s_tamper[512];
    snprintf(s_tamper, sizeof(s_tamper), "%s\\tamper_f5.uid.skin", skin_dir);
    uint32_t f5_caught = 0;
    KBallSkin tmp_sk;
    for (int bit = 0; bit < 128; ++bit) {
        size_t byte_pos = (bit < 64) ? (size_t)(bit / 8) : (l1 - 8u + (size_t)((bit - 64) / 8));
        uint8_t mask = (uint8_t)(1u << (bit & 7));
        g_file_scratch[byte_pos] ^= mask;
        FILE *ft = fopen(s_tamper, "wb");
        if (ft) { fwrite(g_file_scratch, 1u, l1, ft); fclose(ft); }
        if (kjoin_skin_load(s_tamper, &tmp_sk) != 0 || tmp_sk.valid) {
            if (!tmp_sk.valid) f5_caught++;
        }
        g_file_scratch[byte_pos] ^= mask;
    }
    bool f5_pass = (f5_caught == 128u);

    /* PERF CONTRACT: MEMBER p50 latency (ns) over 2,048 batches x 100 probes vs Rubik 43,087.7 us Postgres! */
    volatile uint32_t sink = 0;
    for (int rep = 0; rep < 2048; ++rep) {
        QueryPerformanceCounter(&t0);
        uint32_t acc = 0;
        for (int j = 0; j < 100; ++j) {
            acc += kjoin_member(&g_skins[j % N_BALLS], g_synth_shas[(rep * 7 + j) % 10000]) ? 1u : 0u;
        }
        QueryPerformanceCounter(&t1);
        sink += acc;
        g_lat_samples[rep] = ((double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)freq.QuadPart) / 100.0;
    }
    (void)sink;
    qsort(g_lat_samples, 2048, sizeof(double), cmp_double);
    double p50_ns = g_lat_samples[1024];
    double p99_ns = g_lat_samples[2027];
    double build_per_100k_ms = (total_slips > 0) ? (total_build_ms * 100000.0 / (double)total_slips) : 0.0;
    double qps_uid_skin = (p50_ns > 1e-3) ? (1e9 / p50_ns) : 0.0;
    bool perf_ok = (p50_ns <= 500.0 && build_per_100k_ms <= 1000.0);

    /* Deterministic structural hash */
    uint64_t dh = 0x121BBAA11011FULL;
    for (int b = 0; b < N_BALLS; ++b) dh ^= ((uint64_t)g_skins[b].k3_crc << (b * 8)) ^ ((uint64_t)g_skins[b].hdr.n << 32);
    dh ^= ((uint64_t)diff_n << 16) ^ ((uint64_t)h1[0] << 8) ^ h1[31];
    dh = splitmix64(&dh);

    bool f1_pass = (f1_misses == 0u && balls_loaded == N_BALLS);
    bool all_ok = vec_ok && f1_pass && f2_all_ok && f3_pass && f4_pass && f5_pass && perf_ok && (n_and >= 1) && (n_or >= 2);

    printf("  CORPUS_N_BALLS   : Balls=%d | Slips=%llu | TotalSkins=%llu B (%.2f KB L1/L2 resident!) | Build=%.2f ms (%.1f ms/100k) | codec_open=uid_skin_v1\n",
           balls_loaded, (unsigned long long)total_slips, (unsigned long long)total_skin_bytes, (double)total_skin_bytes / 1024.0,
           total_build_ms, build_per_100k_ms);
    printf("  JOIN_ALGEBRA     : ANDSET_hits=%d | ORSET_hits=%d | SKINDIFF(agent\\kids)=%d unique SHAs (0 ball opens!)\n",
           n_and, n_or, diff_n);
    printf("  RUBIK_UID_FACE   : MEMBER p50=%.1f ns (p99=%.1f ns) | Rate=%.2fM probes/s | vs Rubik Postgres 43,087.7 us = %.0fx faster!\n",
           p50_ns, p99_ns, qps_uid_skin / 1e6, 43087700.0 / p50_ns);
    printf("  GATES(5/5)       : F1_NOFN=%s(miss=%llu) F2_FP=%s F3_DIFF=%s(esc=%u/%d) F4_DET=%s(%02x%02x%02x%02x) F5_K3=%s(%u/128)\n",
           f1_pass ? "PASS" : "FAIL", (unsigned long long)f1_misses,
           f2_all_ok ? "PASS" : "FAIL",
           f3_pass ? "PASS" : "FAIL", f3_escapes, diff_n,
           f4_pass ? "PASS" : "FAIL", h1[0], h1[1], h1[2], h1[3],
           f5_pass ? "PASS" : "FAIL", f5_caught);
    printf("  DET_HASH=0x%016llX VERDICT=%s\n",
           (unsigned long long)dh, all_ok ? "KELL_KBALL_JOIN_PASS" : "FAIL");
    return all_ok ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "--selftest") == 0) {
        return run_selftest();
    }
    if (strcmp(argv[1], "build") == 0 && argc == 4) {
        int rc = kjoin_skin_build(argv[2], argv[3]);
        if (rc == 0) {
            KBallSkin sk;
            if (kjoin_skin_load(argv[3], &sk) == 0) {
                printf("BUILT skin=%s n=%u m_bits=%u bytes=%u k=%u k3_crc16=0x%04X\n",
                       argv[3], sk.hdr.n, sk.hdr.m_bits, 34u + sk.bit_bytes, sk.hdr.k_hashes, sk.k3_crc);
                return 0;
            }
        }
        fprintf(stderr, "BUILD_ERR rc=%d\n", rc);
        return 1;
    }
    if (strcmp(argv[1], "query") == 0 && argc == 4) {
        KBallSkin *sk = &g_skins[0];
        if (kjoin_skin_load(argv[2], sk) != 0) { fprintf(stderr, "INVALID_SKIN\n"); return 2; }
        bool hit = kjoin_member(sk, argv[3]);
        printf("%s\n", hit ? "UID_MAYBE_HIT" : "UID_DEFINITE_ABSENT");
        return hit ? 0 : 3;
    }
    if ((strcmp(argv[1], "and") == 0 || strcmp(argv[1], "or") == 0) && argc >= 4) {
        bool is_and = (strcmp(argv[1], "and") == 0);
        KBallSkin *sks[16];
        const char *skin_names[16];
        const char *shas[64];
        int nb = 0, ns = 0;
        for (int i = 2; i < argc; ++i) {
            if (strlen(argv[i]) == 64u && is_hex64_lower(argv[i])) {
                if (ns < 64) shas[ns++] = argv[i];
            } else if (nb < 16) {
                if (kjoin_skin_load(argv[i], &g_skins[nb]) != 0) { fprintf(stderr, "INVALID_SKIN %s\n", argv[i]); return 2; }
                sks[nb] = &g_skins[nb];
                skin_names[nb] = argv[i];
                nb++;
            }
        }
        int out_idx[16];
        int hits = is_and ? kjoin_andset(sks, nb, shas, ns, out_idx, 16) : kjoin_orset(sks, nb, shas, ns, out_idx, 16);
        for (int i = 0; i < hits; ++i) printf("%s\n", skin_names[out_idx[i]]);
        return (hits > 0) ? 0 : 3;
    }
    if (strcmp(argv[1], "diff") == 0 && argc == 4) {
        if (kjoin_skin_load(argv[3], &g_skins[0]) != 0) { fprintf(stderr, "INVALID_SKIN\n"); return 2; }
        int cnt = kjoin_diff(argv[2], &g_skins[0], g_diff_out, 16384);
        if (cnt < 0) { fprintf(stderr, "DIFF_ERR rc=%d\n", cnt); return 1; }
        for (int i = 0; i < cnt; ++i) printf("%s\n", g_diff_out[i]);
        return 0;
    }
    fprintf(stderr, "Usage: kball_join.exe --selftest | build <idx> <skin> | query <skin> <sha> | and/or <skins..> <shas..> | diff <idxA> <skinB>\n");
    return 1;
}
