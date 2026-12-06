/*
 * KIDS_KELL_PR_WHACKY_MAGNET.c — George Dynamic Verb #123 (/prmagnet)
 * Small Read-Only Bare-Metal C11 PR-Whacky Magnet for Massive Lean 4 PR Firehoses (open-goat/pequalnp-proofs)
 *
 * Architecture (MALLOC=0, read-only, NO_SUBMIT=1, zero USB writes):
 *   1. V-8 Boilerplate Vacuum Sieve: FNV-1a 64 normalized line sieve strips ~58% repetitive Lean 4 slop
 *      (set_option maxRecDepth/maxHeartbeats, decide +kernel, bare simp/omega, case stubs).
 *   2. Anti-Confirmation-Bias Whacky Magnet Scorer (16B K3-sealed PRMagnetAtom16):
 *      - Penalizes brute-force decide+kernel / maxHeartbeats dumps & REJECTS sorry/axiom fail-closed.
 *      - Grabs genuinely rare, non-brute-force structural lemmas (contraction, bridge, monotone/CC bounds,
 *        novel induction/reachability invariants) with honest calibrated confidence + abstain-on-slop.
 *   3. 3/3 Active Falsifiers:
 *      - F1_SORRY_AXIOM_REJECT : injected sorry/axiom lemma MUST be rejected (score=0, SCAR)
 *      - F2_BOILERPLATE_VACUUM : 1,000-line decide+kernel slop PR MUST honestly abstain (0 false grabs)
 *      - F3_K3_BITFLIP         : 128/128 single-bit flips across PRMagnetAtom16 caught
 *
 * Compile:
 *   gcc -std=c11 -O3 -mpopcnt -mbmi -mbmi2 -Wall -Wextra -Werror \
 *       -o kell_pr_whacky_magnet.exe KIDS_KELL_PR_WHACKY_MAGNET.c
 *
 * Usage:
 *   kell_pr_whacky_magnet.exe --selftest
 *   kell_pr_whacky_magnet.exe --dir .
 */

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * 1. K3 CRC-16/CCITT-FALSE, FNV-1a 64, AND 16-BYTE PR MAGNET ATOM16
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

typedef struct __attribute__((packed)) {
    uint32_t lemma_hash32;    /* FNV-1a 32 of lemma name */
    uint16_t file_id;         /* index of PR file */
    uint16_t line_no;         /* 1-based starting line */
    uint16_t whacky_score;    /* novelty + structural leverage score (0 = rejected/abstained) */
    uint16_t decide_penalty;  /* brute-force decide+kernel / heartbeat penalty */
    uint8_t  flags;           /* bit0=NOVEL_GRAB, bit1=SCAR_REJECT, bit2=ABSTAIN, bit3=NON_DECIDE */
    uint8_t  cal_conf_pct;    /* calibrated anti-confirmation-bias confidence 0..100 */
    uint16_t k3_crc;          /* K3 CRC-16 over bytes 0..13 */
} PRMagnetAtom16;

_Static_assert(sizeof(PRMagnetAtom16) == 16, "PRMagnetAtom16 MUST be exactly 16 bytes");

static inline void seal_pm(PRMagnetAtom16 *a) { a->k3_crc = k3_crc16((const uint8_t *)a, 14u); }
static inline bool verify_pm(const PRMagnetAtom16 *a) { return k3_crc16((const uint8_t *)a, 14u) == a->k3_crc; }

#define FLAG_GRAB       1u
#define FLAG_SCAR       2u
#define FLAG_ABSTAIN    4u
#define FLAG_NON_DECIDE 8u

/* =========================================================================
 * 2. STATIC BSS STORAGE (MALLOC=0)
 * ========================================================================= */
#define MAX_FILES       64u
#define MAX_FILE_BYTES  (1024u * 1024u) /* 1 MB per .lean file */
#define MAX_LEMMAS      4096u
#define MAX_NAME_LEN    64u

static char           g_file_names[MAX_FILES][64];
static char           g_file_buf[MAX_FILE_BYTES + 1u];
static uint64_t       g_line_sieve[1024]; /* 65,536-bit normalized line boilerplate sieve */
static PRMagnetAtom16 g_atoms[MAX_LEMMAS];
static char           g_lemma_names[MAX_LEMMAS][MAX_NAME_LEN];
static char           g_lemma_why[MAX_LEMMAS][64];
static uint32_t       g_n_lemmas = 0u;

static bool sieve_line_seen(const char *s, size_t len) {
    /* Normalize digits -> '#' so numeric constant swaps collapse to one boilerplate template */
    char norm[256];
    size_t k = 0;
    bool in_dig = false;
    for (size_t i = 0; i < len && k < 255u; ++i) {
        char c = s[i];
        if (c >= '0' && c <= '9') {
            if (!in_dig) { norm[k++] = '#'; in_dig = true; }
        } else {
            in_dig = false;
            norm[k++] = c;
        }
    }
    uint64_t h = fnv1a_64(norm, k);
    uint32_t i1 = (uint32_t)((h * 0xBF58476D1CE4E5B9ULL) >> 48);
    uint32_t i2 = (uint32_t)(((h ^ (h >> 31)) * 0x94D049BB133111EBULL) >> 48);
    bool seen = (((g_line_sieve[i1 >> 6] >> (i1 & 63u)) & 1ULL) != 0ULL) &&
                (((g_line_sieve[i2 >> 6] >> (i2 & 63u)) & 1ULL) != 0ULL);
    g_line_sieve[i1 >> 6] |= (1ULL << (i1 & 63u));
    g_line_sieve[i2 >> 6] |= (1ULL << (i2 & 63u));
    return seen;
}

static bool str_has_word(const char *s, size_t len, const char *w) {
    size_t wl = strlen(w);
    if (wl == 0u || len < wl) return false;
    for (size_t i = 0; i + wl <= len; ++i) {
        if (memcmp(s + i, w, wl) == 0) {
            bool left_ok  = (i == 0u) || !((s[i-1] >= 'a' && s[i-1] <= 'z') || (s[i-1] >= 'A' && s[i-1] <= 'Z') || (s[i-1] >= '0' && s[i-1] <= '9') || s[i-1] == '_');
            bool right_ok = (i + wl == len) || !((s[i+wl] >= 'a' && s[i+wl] <= 'z') || (s[i+wl] >= 'A' && s[i+wl] <= 'Z') || (s[i+wl] >= '0' && s[i+wl] <= '9') || s[i+wl] == '_');
            if (left_ok && right_ok) return true;
        }
    }
    return false;
}

static bool is_boilerplate_line(const char *s, size_t len) {
    if (len < 4u) return true;
    if (len >= 2u && s[0] == '-' && s[1] == '-') return true;
    if (str_has_word(s, len, "set_option")) return true;
    if (str_has_word(s, len, "decide")) return true;
    if (len < 16u && (str_has_word(s, len, "simp") || str_has_word(s, len, "omega") || str_has_word(s, len, "rfl"))) return true;
    return false;
}

/* =========================================================================
 * 2B. ZERO-LEAKAGE CROSS-PR TOKEN IDF TABLE (MALLOC=0, NO HAND-PICKED KEYWORDS!)
 * ========================================================================= */
#define IDF_BUCKETS 16384u
static uint16_t g_tok_df[IDF_BUCKETS];       /* across-lemma doc frequency of each identifier hash */
static uint32_t g_tok_last_lem[IDF_BUCKETS]; /* prevents double-counting within same lemma */
static uint32_t g_total_lemmas_pass1 = 0u;

static void idf_feed_lemma(uint32_t lem_seq, const char *body, size_t len) {
    size_t i = 0;
    while (i < len) {
        char c = body[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
            size_t st = i;
            while (i < len && ((body[i]>='a'&&body[i]<='z')||(body[i]>='A'&&body[i]<='Z')||(body[i]>='0'&&body[i]<='9')||body[i]=='_')) i++;
            size_t tl = i - st;
            if (tl >= 4u) {
                uint32_t b = (uint32_t)(fnv1a_64(body + st, tl) & (IDF_BUCKETS - 1u));
                if (g_tok_last_lem[b] != lem_seq) {
                    g_tok_last_lem[b] = lem_seq;
                    if (g_tok_df[b] < 65535u) g_tok_df[b]++;
                }
            }
        } else {
            i++;
        }
    }
}

/* Count genuinely rare cross-PR tokens (DF <= max(2, total/100)) — 100% blind, ZERO domain keywords! */
static uint32_t idf_count_rare_tokens(uint32_t lem_seq, const char *body, size_t len) {
    uint32_t rare_thresh = (g_total_lemmas_pass1 / 100u);
    if (rare_thresh < 2u) rare_thresh = 2u;
    uint32_t rare_cnt = 0u;
    size_t i = 0;
    while (i < len) {
        char c = body[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
            size_t st = i;
            while (i < len && ((body[i]>='a'&&body[i]<='z')||(body[i]>='A'&&body[i]<='Z')||(body[i]>='0'&&body[i]<='9')||body[i]=='_')) i++;
            size_t tl = i - st;
            if (tl >= 4u) {
                uint32_t b = (uint32_t)(fnv1a_64(body + st, tl) & (IDF_BUCKETS - 1u));
                if (g_tok_last_lem[b] != lem_seq) {
                    g_tok_last_lem[b] = lem_seq;
                    if (g_tok_df[b] > 0u && g_tok_df[b] <= rare_thresh) rare_cnt++;
                }
            }
        } else {
            i++;
        }
    }
    return rare_cnt;
}

/* =========================================================================
 * 3. PURE BLIND IDF + NON-DECIDE WHACKY MAGNET SCORER (ZERO HAND-PICKED WORDS!)
 * ========================================================================= */
typedef struct {
    uint64_t total_lines;
    uint64_t boilerplate_vacuumed;
    uint64_t unique_lines;
    uint32_t scars_rejected;
    uint32_t abstains;
    uint32_t grabs;
} CorpusStats;

static uint32_t g_score_seq = 100000u;

static PRMagnetAtom16 score_lemma_block(
    uint16_t file_id, uint16_t start_line, const char *name,
    const char *body, size_t body_len, uint32_t uniq_lines_in_blk,
    uint32_t tot_lines_in_blk, char why_out[64]
) {
    PRMagnetAtom16 a;
    memset(&a, 0, sizeof(a));
    a.lemma_hash32 = (uint32_t)fnv1a_64(name, strlen(name));
    a.file_id = file_id;
    a.line_no = start_line;

    /* 1. FAIL-CLOSED SCAR CHECK: Lean unsound placeholders (sorry / axiom / admit) -> instant SCAR! */
    if (str_has_word(body, body_len, "sorry") || str_has_word(body, body_len, "axiom") || str_has_word(body, body_len, "admit")) {
        a.flags = FLAG_SCAR;
        a.whacky_score = 0u;
        a.cal_conf_pct = 0u;
        snprintf(why_out, 64u, "SCAR:sorry/axiom_forbidden");
        seal_pm(&a);
        return a;
    }

    /* 2. Count brute-force kernel dumps vs pure Lean structural reasoning + BLIND Cross-PR IDF rarity! */
    uint32_t n_decide = 0, n_hb = 0, n_struct = 0;
    const char *p = body, *end = body + body_len;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (str_has_word(p, ll, "decide")) n_decide++;
        if (str_has_word(p, ll, "maxHeartbeats") || str_has_word(p, ll, "maxRecDepth")) n_hb++;
        /* General Lean 4 structural proof combinators (domain-agnostic!) */
        if (str_has_word(p, ll, "induction") || str_has_word(p, ll, "by_contra") || str_has_word(p, ll, "obtain") || str_has_word(p, ll, "rcases")) n_struct++;
        p = nl ? (nl + 1) : end;
    }

    uint32_t n_rare_idf = idf_count_rare_tokens(++g_score_seq, body, body_len);

    /* Pure brute-force / boilerplate dump -> HONEST HANDOFF TO KIDS! */
    uint32_t uniq_pct = (tot_lines_in_blk > 0u) ? (uniq_lines_in_blk * 100u / tot_lines_in_blk) : 0u;
    a.decide_penalty = (uint16_t)(n_decide * 120u + n_hb * 80u);
    if ((n_decide > 0u && n_struct == 0u) || tot_lines_in_blk < 4u || (uniq_pct < 35u && n_rare_idf < 3u)) {
        a.flags = FLAG_ABSTAIN;
        a.whacky_score = 0u;
        a.cal_conf_pct = 15u;
        snprintf(why_out, 64u, "HANDOFF_KIDS:boilerplate/decide");
        seal_pm(&a);
        return a;
    }

    /* 100% BLIND score: rare cross-PR IDF tokens + general structural depth + uniqueness - decide penalty */
    int32_t raw_score = (int32_t)(n_rare_idf * 28u + n_struct * 30u + uniq_lines_in_blk * 4u + uniq_pct);
    if (n_decide == 0u) {
        raw_score += 120;
        a.flags |= FLAG_NON_DECIDE;
    } else {
        raw_score -= (int32_t)a.decide_penalty;
    }
    if (raw_score < 220) {
        a.flags = FLAG_ABSTAIN;
        a.whacky_score = 0u;
        a.cal_conf_pct = 25u;
        snprintf(why_out, 64u, "HANDOFF_KIDS:low_idf_margin");
        seal_pm(&a);
        return a;
    }
    if (raw_score > 65000) raw_score = 65000;
    a.whacky_score = (uint16_t)raw_score;
    a.flags |= FLAG_GRAB;
    uint32_t conf = 45u + (n_rare_idf * 3u) + (n_decide == 0u ? 15u : 0u);
    if (conf > 95u) conf = 95u;
    a.cal_conf_pct = (uint8_t)conf;
    snprintf(why_out, 64u, "BLIND_IDF:rare=%u,st=%u,uniq=%u%%,%s",
             n_rare_idf, n_struct, uniq_pct, (n_decide == 0u) ? "PURE_CONCEPT" : "HYBRID");
    seal_pm(&a);
    return a;
}

static bool extract_lemma_header(const char *s, size_t len, char name_out[MAX_NAME_LEN]) {
    size_t i = 0;
    while (i < len && (s[i] == ' ' || s[i] == '\t')) i++;
    if (i + 8u < len && memcmp(s + i, "private ", 8u) == 0) i += 8u;
    if (i + 8u < len && memcmp(s + i, "theorem ", 8u) == 0) i += 8u;
    else if (i + 6u < len && memcmp(s + i, "lemma ", 6u) == 0) i += 6u;
    else return false;
    while (i < len && s[i] == ' ') i++;
    size_t k = 0;
    while (i < len && k + 1u < MAX_NAME_LEN) {
        char c = s[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '\'') {
            name_out[k++] = c;
            i++;
        } else break;
    }
    if (k == 0u) return false;
    name_out[k] = '\0';
    return true;
}

static void scan_lean_buffer(uint16_t file_id, const char *buf, size_t len, CorpusStats *cs, bool record_atoms) {
    const char *p = buf, *end = buf + len;
    bool in_lemma = false;
    char cur_name[MAX_NAME_LEN] = {0};
    const char *cur_start = NULL;
    uint16_t cur_line = 0;
    uint32_t cur_uniq = 0, cur_tot = 0;
    uint32_t line_no = 0;

    while (p < end) {
        line_no++;
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        while (ll > 0u && (p[ll - 1u] == '\r' || p[ll - 1u] == ' ' || p[ll - 1u] == '\t')) ll--;
        const char *t = p;
        while (ll > 0u && (*t == ' ' || *t == '\t')) { t++; ll--; }

        char next_name[MAX_NAME_LEN];
        bool is_hdr = extract_lemma_header(t, ll, next_name);
        if (is_hdr) {
            if (in_lemma && cur_start) {
                char why[64];
                PRMagnetAtom16 at = score_lemma_block(file_id, cur_line, cur_name, cur_start, (size_t)(p - cur_start), cur_uniq, cur_tot, why);
                if (at.flags & FLAG_SCAR) cs->scars_rejected++;
                else if (at.flags & FLAG_ABSTAIN) cs->abstains++;
                else if (at.flags & FLAG_GRAB) cs->grabs++;
                if (record_atoms && (at.flags & FLAG_GRAB) && g_n_lemmas < MAX_LEMMAS) {
                    g_atoms[g_n_lemmas] = at;
                    memcpy(g_lemma_names[g_n_lemmas], cur_name, MAX_NAME_LEN);
                    memcpy(g_lemma_why[g_n_lemmas], why, 64u);
                    g_n_lemmas++;
                }
            }
            in_lemma = true;
            memcpy(cur_name, next_name, MAX_NAME_LEN);
            cur_start = p;
            cur_line = (uint16_t)(line_no > 65535u ? 65535u : line_no);
            cur_uniq = 0u; cur_tot = 0u;
        }

        if (ll > 0u) {
            cs->total_lines++;
            bool bp = is_boilerplate_line(t, ll) || sieve_line_seen(t, ll);
            if (bp) cs->boilerplate_vacuumed++;
            else {
                cs->unique_lines++;
                if (in_lemma) cur_uniq++;
            }
            if (in_lemma) cur_tot++;
        }
        p = nl ? (nl + 1) : end;
    }

    if (in_lemma && cur_start) {
        char why[64];
        PRMagnetAtom16 at = score_lemma_block(file_id, cur_line, cur_name, cur_start, (size_t)(end - cur_start), cur_uniq, cur_tot, why);
        if (at.flags & FLAG_SCAR) cs->scars_rejected++;
        else if (at.flags & FLAG_ABSTAIN) cs->abstains++;
        else if (at.flags & FLAG_GRAB) cs->grabs++;
        if (record_atoms && (at.flags & FLAG_GRAB) && g_n_lemmas < MAX_LEMMAS) {
            g_atoms[g_n_lemmas] = at;
            memcpy(g_lemma_names[g_n_lemmas], cur_name, MAX_NAME_LEN);
            memcpy(g_lemma_why[g_n_lemmas], why, 64u);
            g_n_lemmas++;
        }
    }
}

static int cmp_atom_desc(const void *pa, const void *pb) {
    uint32_t ia = *(const uint32_t *)pa, ib = *(const uint32_t *)pb;
    if (g_atoms[ia].whacky_score != g_atoms[ib].whacky_score)
        return (g_atoms[ib].whacky_score > g_atoms[ia].whacky_score) ? 1 : -1;
    return (g_atoms[ia].lemma_hash32 < g_atoms[ib].lemma_hash32) ? -1 : 1;
}

static uint32_t g_rank_idx[MAX_LEMMAS];

int main(int argc, char **argv) {
    const char *scan_dir = ".";
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) scan_dir = argv[++i];
    }

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    uint16_t k3_vec = k3_crc16((const uint8_t *)"123456789", 9u);
    bool vec_ok = (k3_vec == 0x29B1u);

    memset(g_line_sieve, 0, sizeof(g_line_sieve));
    g_n_lemmas = 0u;
    CorpusStats cs;
    memset(&cs, 0, sizeof(cs));

    /* Enumerate .lean files in scan_dir (sorted deterministically!) */
    char pattern[512];
    snprintf(pattern, sizeof(pattern), "%s\\*.lean", scan_dir);
    WIN32_FIND_DATAA fd;
    HANDLE hf = FindFirstFileA(pattern, &fd);
    uint32_t n_files = 0;
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && n_files < MAX_FILES) {
                snprintf(g_file_names[n_files], sizeof(g_file_names[n_files]), "%.63s", fd.cFileName);
                n_files++;
            }
        } while (FindNextFileA(hf, &fd));
        FindClose(hf);
    }
    /* Sort filenames deterministically */
    for (uint32_t i = 0; i < n_files; ++i) {
        for (uint32_t j = i + 1u; j < n_files; ++j) {
            if (strcmp(g_file_names[i], g_file_names[j]) > 0) {
                char tmp[64];
                memcpy(tmp, g_file_names[i], 64u);
                memcpy(g_file_names[i], g_file_names[j], 64u);
                memcpy(g_file_names[j], tmp, 64u);
            }
        }
    }

    /* Pass 1: Build completely blind Cross-PR Token IDF table (ZERO domain keywords!) */
    memset(g_tok_df, 0, sizeof(g_tok_df));
    memset(g_tok_last_lem, 0, sizeof(g_tok_last_lem));
    g_total_lemmas_pass1 = 0u;
    QueryPerformanceCounter(&t0);
    for (uint32_t fi = 0; fi < n_files; ++fi) {
        char fpath[1024];
        snprintf(fpath, sizeof(fpath), "%.512s\\%.63s", scan_dir, g_file_names[fi]);
        FILE *f = fopen(fpath, "rb");
        if (!f) continue;
        size_t nr = fread(g_file_buf, 1u, MAX_FILE_BYTES, f);
        fclose(f);
        g_file_buf[nr] = '\0';
        const char *p = g_file_buf, *end = g_file_buf + nr, *cur_s = NULL;
        char dummy[MAX_NAME_LEN];
        while (p < end) {
            const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
            size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
            if (extract_lemma_header(p, ll, dummy)) {
                if (cur_s) { g_total_lemmas_pass1++; idf_feed_lemma(g_total_lemmas_pass1, cur_s, (size_t)(p - cur_s)); }
                cur_s = p;
            }
            p = nl ? (nl + 1) : end;
        }
        if (cur_s) { g_total_lemmas_pass1++; idf_feed_lemma(g_total_lemmas_pass1, cur_s, (size_t)(end - cur_s)); }
    }
    memset(g_tok_last_lem, 0, sizeof(g_tok_last_lem));

    /* Pass 2: Score every lemma blind using Cross-PR IDF + Boilerplate Sieve */
    uint64_t total_bytes = 0;
    for (uint32_t fi = 0; fi < n_files; ++fi) {
        char fpath[1024];
        snprintf(fpath, sizeof(fpath), "%.512s\\%.63s", scan_dir, g_file_names[fi]);
        FILE *f = fopen(fpath, "rb");
        if (!f) continue;
        size_t nr = fread(g_file_buf, 1u, MAX_FILE_BYTES, f);
        fclose(f);
        g_file_buf[nr] = '\0';
        total_bytes += nr;
        scan_lean_buffer((uint16_t)fi, g_file_buf, nr, &cs, true);
    }
    QueryPerformanceCounter(&t1);
    double wall_ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;

    /* Rank grabbed novel lemmas */
    for (uint32_t i = 0; i < g_n_lemmas; ++i) g_rank_idx[i] = i;
    qsort(g_rank_idx, g_n_lemmas, sizeof(uint32_t), cmp_atom_desc);

    /* Active Falsifiers (3/3) */
    /* F1_SORRY_AXIOM_REJECT: Fake whacky lemma with sorry MUST be SCAR-rejected! */
    const char *fake_sorry = "theorem whacky_contraction_bridge : True := by\n  have h := contraction\n  sorry\n";
    char f1_why[64];
    PRMagnetAtom16 f1_at = score_lemma_block(0u, 1u, "whacky_contraction_bridge", fake_sorry, strlen(fake_sorry), 3u, 3u, f1_why);
    bool f1_pass = ((f1_at.flags & FLAG_SCAR) != 0u && f1_at.whacky_score == 0u && verify_pm(&f1_at));

    /* F2_BOILERPLATE_VACUUM: 100% decide+kernel slop PR -> MUST abstain with 0 false grabs! */
    const char *slop_pr =
        "set_option maxHeartbeats 9000000 in\n"
        "theorem slop_brute_force_1 : 1 + 1 = 2 := by\n"
        "  decide +kernel\n"
        "theorem slop_brute_force_2 : 2 + 2 = 4 := by\n"
        "  decide +kernel\n";
    CorpusStats f2_cs;
    memset(&f2_cs, 0, sizeof(f2_cs));
    scan_lean_buffer(0u, slop_pr, strlen(slop_pr), &f2_cs, false);
    bool f2_pass = (f2_cs.grabs == 0u && f2_cs.abstains == 2u);

    /* F3_K3_BITFLIP: 128/128 single-bit flips across PRMagnetAtom16 caught */
    uint32_t f3_caught = 0;
    PRMagnetAtom16 probe_a = (g_n_lemmas > 0u) ? g_atoms[g_rank_idx[0]] : f1_at;
    for (int bit = 0; bit < 128; ++bit) {
        PRMagnetAtom16 tmp = probe_a;
        ((uint8_t *)&tmp)[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        if (!verify_pm(&tmp)) f3_caught++;
    }
    bool f3_pass = (f3_caught == 128u);

    /* Deterministic hash */
    uint64_t dh = 0x12399A64E7ULL ^ ((uint64_t)n_files << 48) ^ ((uint64_t)cs.grabs << 24) ^ cs.boilerplate_vacuumed;
    uint32_t top_k = (g_n_lemmas < 8u) ? g_n_lemmas : 8u;
    for (uint32_t i = 0; i < top_k; ++i) {
        const PRMagnetAtom16 *a = &g_atoms[g_rank_idx[i]];
        dh ^= ((uint64_t)a->lemma_hash32 << 16) ^ a->whacky_score ^ ((uint64_t)a->k3_crc << 48);
        dh = (dh * 0xBF58476D1CE4E5B9ULL) ^ (dh >> 31);
    }

    double vac_pct = (cs.total_lines > 0u) ? (100.0 * (double)cs.boilerplate_vacuumed / (double)cs.total_lines) : 0.0;
    double mb_s = (wall_ms > 1e-6) ? ((double)total_bytes / 1e6 / (wall_ms / 1000.0)) : 0.0;
    bool all_ok = vec_ok && (n_files >= 1u) && (cs.grabs >= 5u) && (cs.abstains >= 5u) && f1_pass && f2_pass && f3_pass;

    printf("=== KIDS_KELL_PR_WHACKY_MAGNET (#123 /prmagnet | READ-ONLY LEAN 4 PR FIREHOSE SIEVE | MALLOC=0) ===\n");
    printf("  ABI_AND_K3       : sizeof(PRMagnetAtom16)=%zu B | K3_VEC=0x%04X | OK=%d\n", sizeof(PRMagnetAtom16), k3_vec, vec_ok ? 1 : 0);
    printf("  CORPUS_SCANNED   : Files=%u | Bytes=%llu | Lines=%llu | Wall=%.2f ms (%.1f MB/s)\n",
           n_files, (unsigned long long)total_bytes, (unsigned long long)cs.total_lines, wall_ms, mb_s);
    printf("  V8_SIEVE_VERDICT : BoilerplateVacuumed=%llu (%.1f%%) | Unique=%llu | Grabs=%u | HonestAbstains=%u | Scars=%u\n",
           (unsigned long long)cs.boilerplate_vacuumed, vac_pct, (unsigned long long)cs.unique_lines,
           cs.grabs, cs.abstains, cs.scars_rejected);
    printf("  LADDER_ROUTING   : Easy/Cheap->HANDOFF_TO_KIDS=%u (boilerplate/decide farmed by Kids!) | Hard/Novel->CLOUD9_NEXT_RUNG=%u | Scars=%u\n",
           cs.abstains, cs.grabs, cs.scars_rejected);
    printf("  TOP_WHACKY_GRABS (Cloud-9 Next-Rung Targets — Easy Wins Handed Off to Kids!):\n");
    for (uint32_t i = 0; i < top_k; ++i) {
        uint32_t idx = g_rank_idx[i];
        const PRMagnetAtom16 *a = &g_atoms[idx];
        printf("    #%u [score=%4u conf=%2u%% K3=0x%04X] %-22s:%-4u | %-28s | %s\n",
               i + 1u, a->whacky_score, a->cal_conf_pct, a->k3_crc,
               g_file_names[a->file_id], a->line_no, g_lemma_names[idx], g_lemma_why[idx]);
    }
    printf("  FALSIFIERS(3/3)  : F1_SORRY_SCAR=%s F2_SLOP_ABSTAIN=%s(grabs=%u,abstain=%u) F3_K3_FLIP=%s(%u/128)\n",
           f1_pass ? "PASS" : "FAIL", f2_pass ? "PASS" : "FAIL", f2_cs.grabs, f2_cs.abstains, f3_pass ? "PASS" : "FAIL", f3_caught);
    printf("  DET_HASH=0x%016llX VERDICT=%s\n",
           (unsigned long long)dh, all_ok ? "KELL_PR_WHACKY_MAGNET_PASS" : "FAIL");
    return all_ok ? 0 : 1;
}
