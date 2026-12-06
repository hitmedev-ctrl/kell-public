/*
 * KIDS_KELL_TRAP_GAPS_14.c — George Dynamic Verb #125 (/trapgaps)
 * Bare-Metal C11 L1-Cache Segmented Prime Sieve Extending arXiv:2611.35240 5,000x Deeper (to 10^14!)
 *
 * Exact Parity with Bronxproject/lattice-trapezoids-prime-gaps (prime_gap_stats.py):
 *   - For each anchor prime p_n in [L, U) (p_n >= 3) with exact 3-step carry (p_{n+1}, p_{n+2}, p_{n+3}):
 *       g1 = p_{n+1} - p_n, g2 = p_{n+2} - p_{n+1}, g3 = p_{n+3} - p_{n+2}
 *       gc = gcd(g1, g2)
 *       K_sign: 0 if g1*g3 < g2*g2, 1 if ==, 2 if >
 *       w  = 1 + floor(ln(p_n / 1000.0) / ln(1.1))
 *       b  = ((p_n - L) * 200) / (U - L)
 *   - MALLOC=0 (100% static BSS buffers, 128 KB L1-resident odd bit-sieve segment!)
 *   - Base primes up to 10,005,000 (~664,877 primes -> covers all intervals up to 1.001e14 exact!)
 *
 * Modes:
 *   kell_trap_gaps_14.exe --selftest             (verifies pi(1e7)=664579, 3 small intervals, 3/3 falsifiers)
 *   kell_trap_gaps_14.exe --extend14 <out.json>  (all 6 paper intervals + 4 NEW intervals up to 10^14!)
 *
 * Compile:
 *   gcc -std=c11 -O3 -mpopcnt -mbmi -mbmi2 -Wall -Wextra -Werror \
 *       -o kell_trap_gaps_14.exe KIDS_KELL_TRAP_GAPS_14.c -lm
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
 * 1. K3 CRC-16 + 16-BYTE INTERVAL RECEIPT ATOM16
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

typedef struct __attribute__((packed)) {
    uint32_t interval_id;
    uint32_t anchor_count;
    uint32_t gcd2_count;
    uint16_t max_gap;
    uint16_t k3_crc;
} TrapIntervalAtom16;
_Static_assert(sizeof(TrapIntervalAtom16) == 16, "TrapIntervalAtom16 MUST be 16B");

static inline void seal_ti(TrapIntervalAtom16 *a) { a->k3_crc = k3_crc16((const uint8_t *)a, 14u); }
static inline bool verify_ti(const TrapIntervalAtom16 *a) { return k3_crc16((const uint8_t *)a, 14u) == a->k3_crc; }

/* =========================================================================
 * 2. STATIC BASE PRIMES UP TO 10,005,000 + 128 KB L1 SEGMENTED ODD BIT-SIEVE
 * ========================================================================= */
#define BASE_LIMIT     10005000u
#define BASE_BITS_LEN  ((BASE_LIMIT / 2u + 7u) / 8u + 1u)
#define MAX_BASE_P     670000u
#define SEG_BYTES      131072u         /* 128 KB L1/L2 segment = 1,048,576 odd numbers = 2,097,152 span */
#define SEG_BITS       (SEG_BYTES * 8u)
#define GMAX           1024u
#define NBLOCKS        200u
#define MAX_WINS       16u             /* max distinct 1.1 multiplicative windows per interval */

static uint8_t  g_base_bits[BASE_BITS_LEN];
static uint32_t g_base_primes[MAX_BASE_P]; /* odd primes >= 3 */
static uint32_t g_n_base = 0u;
static uint8_t  g_seg[SEG_BYTES];

/* Per-interval accumulators matching prime_gap_stats.py bit-for-bit! (MALLOC=0) */
static uint64_t g_Hbw[NBLOCKS][MAX_WINS][GMAX + 1u];
static uint64_t g_Gb[NBLOCKS][GMAX + 1u];
static uint64_t g_Sb[NBLOCKS][3];
static int32_t  g_win_ids[MAX_WINS];
static uint32_t g_n_wins = 0u;

static void init_base_primes(void) {
    memset(g_base_bits, 0, sizeof(g_base_bits));
    uint32_t half = BASE_LIMIT / 2u;
    uint32_t lim_i = (uint32_t)sqrt((double)BASE_LIMIT);
    for (uint32_t p = 3u; p <= lim_i; p += 2u) {
        if ((g_base_bits[p >> 4] & (1u << ((p >> 1) & 7u))) == 0u) {
            for (uint32_t m = p * p; m <= BASE_LIMIT; m += 2u * p) {
                g_base_bits[m >> 4] |= (uint8_t)(1u << ((m >> 1) & 7u));
            }
        }
    }
    g_n_base = 0u;
    for (uint32_t idx = 1u; idx < half; ++idx) {
        if ((g_base_bits[idx >> 3] & (1u << (idx & 7u))) == 0u) {
            g_base_primes[g_n_base++] = 2u * idx + 1u;
        }
    }
}

static inline uint32_t gcd32(uint32_t a, uint32_t b) {
    while (b) { uint32_t t = a % b; a = b; b = t; }
    return a;
}

static inline uint32_t get_or_add_win(int32_t w) {
    for (uint32_t i = 0; i < g_n_wins; ++i) if (g_win_ids[i] == w) return i;
    if (g_n_wins < MAX_WINS) { g_win_ids[g_n_wins] = w; return g_n_wins++; }
    return MAX_WINS - 1u;
}

typedef struct {
    uint64_t L;
    uint64_t U;
    uint64_t N;
    uint64_t gcd2_cnt;
    uint64_t k_gt;
    uint64_t k_eq;
    uint64_t k_lt;
    uint32_t max_gap;
    uint32_t clipped;
    double   sum_log;
    double   wall_ms;
    TrapIntervalAtom16 atom;
} IntervalResult;

/* Sieve [L, U + 16384) to guarantee exact 3-step carry (p_{n+1}, p_{n+2}, p_{n+3}) for all p_n in [L, U)! */
static IntervalResult sieve_disjoint_interval(uint32_t id, uint64_t L, uint64_t U) {
    IntervalResult res;
    memset(&res, 0, sizeof(res));
    res.L = L;
    res.U = U;

    memset(g_Hbw, 0, sizeof(g_Hbw));
    memset(g_Gb, 0, sizeof(g_Gb));
    memset(g_Sb, 0, sizeof(g_Sb));
    g_n_wins = 0u;

    const double INV_LOG_RATIO = 1.0 / log(1.1);
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    uint64_t seg_start = (L & 1ULL) ? L : (L + 1ULL); /* first odd >= L */
    uint64_t end_pad = U + 16384ULL;                  /* >= 3 primes past U even at 10^14! */
    uint64_t width = U - L;

    uint64_t ring[4] = {0, 0, 0, 0};
    uint32_t ring_fill = 0u;

    for (uint64_t lo = seg_start; lo < end_pad; lo += (uint64_t)SEG_BITS * 2ULL) {
        uint64_t hi = lo + (uint64_t)SEG_BITS * 2ULL;
        if (hi > end_pad) hi = end_pad;
        uint32_t count_odds = (uint32_t)((hi - lo + 1ULL) / 2ULL);
        uint32_t bytes_used = (count_odds + 7u) / 8u;
        memset(g_seg, 0, bytes_used);

        uint64_t max_p = (uint64_t)sqrt((double)hi) + 1ULL;
        for (uint32_t bi = 0; bi < g_n_base; ++bi) {
            uint64_t p = g_base_primes[bi];
            if (p > max_p) break;
            uint64_t st = p * p;
            if (st < lo) {
                uint64_t rem = lo % p;
                st = (rem == 0ULL) ? lo : (lo + (p - rem));
                if ((st & 1ULL) == 0ULL) st += p;
            }
            if (st >= hi) continue;
            uint32_t idx = (uint32_t)((st - lo) >> 1);
            uint32_t step = (uint32_t)p;
            for (; idx < count_odds; idx += step) {
                g_seg[idx >> 3] |= (uint8_t)(1u << (idx & 7u));
            }
        }

        /* Extract primes from bit-sieve via ctzll word scan (64 odd candidates per cycle!) */
        uint32_t n_words = (bytes_used + 7u) / 8u;
        const uint64_t *words = (const uint64_t *)g_seg;
        for (uint32_t widx = 0; widx < n_words; ++widx) {
            uint64_t inv = ~words[widx];
            while (inv) {
                unsigned bit = (unsigned)__builtin_ctzll(inv);
                inv &= (inv - 1ULL);
                uint32_t oidx = (widx << 6) + bit;
                if (oidx >= count_odds) break;
                uint64_t p_cur = lo + 2ULL * (uint64_t)oidx;

                if (ring_fill < 4u) {
                    ring[ring_fill++] = p_cur;
                } else {
                    ring[0] = ring[1]; ring[1] = ring[2]; ring[2] = ring[3]; ring[3] = p_cur;
                }
                if (ring_fill == 4u) {
                    uint64_t p0 = ring[0];
                    if (p0 >= U) goto done_interval;
                    if (p0 >= L && p0 >= 3ULL) {
                        uint32_t g1 = (uint32_t)(ring[1] - p0);
                        uint32_t g2 = (uint32_t)(ring[2] - ring[1]);
                        uint32_t g3 = (uint32_t)(ring[3] - ring[2]);
                        if (g1 > res.max_gap) res.max_gap = g1;
                        if (g1 > GMAX) res.clipped++;
                        uint32_t g1c = (g1 > GMAX) ? GMAX : g1;
                        uint32_t gc = gcd32(g1, g2);
                        uint32_t gcc = (gc > GMAX) ? GMAX : gc;

                        uint64_t lhs = (uint64_t)g1 * (uint64_t)g3;
                        uint64_t rhs = (uint64_t)g2 * (uint64_t)g2;
                        uint32_t sg = (lhs < rhs) ? 0u : (lhs == rhs) ? 1u : 2u;

                        double lp = log((double)p0);
                        int32_t w = (p0 < 1000ULL) ? 0 : (1 + (int32_t)floor(log((double)p0 / 1000.0) * INV_LOG_RATIO));
                        uint32_t wi = get_or_add_win(w);
                        uint32_t b = (uint32_t)(((unsigned __int128)(p0 - L) * NBLOCKS) / width);
                        if (b >= NBLOCKS) b = NBLOCKS - 1u;

                        g_Hbw[b][wi][g1c]++;
                        g_Gb[b][gcc]++;
                        g_Sb[b][sg]++;
                        res.sum_log += lp;
                        res.N++;
                        if (gc == 2u) res.gcd2_cnt++;
                        if (sg == 2u) res.k_gt++;
                        else if (sg == 1u) res.k_eq++;
                        else res.k_lt++;
                    }
                }
            }
        }
    }

done_interval:
    QueryPerformanceCounter(&t1);
    res.wall_ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
    res.atom.interval_id = id;
    res.atom.anchor_count = (uint32_t)(res.N > 0xFFFFFFFFULL ? 0xFFFFFFFFu : res.N);
    res.atom.gcd2_count = (uint32_t)(res.gcd2_cnt > 0xFFFFFFFFULL ? 0xFFFFFFFFu : res.gcd2_cnt);
    res.atom.max_gap = (uint16_t)(res.max_gap > 65535u ? 65535u : res.max_gap);
    seal_ti(&res.atom);
    return res;
}

static void write_interval_json(FILE *fo, const IntervalResult *r, bool first) {
    if (!first) fprintf(fo, ",\n");
    fprintf(fo, "  {\"L\": %llu, \"U\": %llu, \"N\": %llu, \"sumlog\": %.12f, \"max_gap\": %u, \"clipped\": %u, \"wall_ms\": %.2f, \"wins\": [",
            (unsigned long long)r->L, (unsigned long long)r->U, (unsigned long long)r->N, r->sum_log, r->max_gap, r->clipped, r->wall_ms);
    for (uint32_t wi = 0; wi < g_n_wins; ++wi) fprintf(fo, "%s%d", wi ? "," : "", g_win_ids[wi]);
    fprintf(fo, "], \"Gb2\": [");
    for (uint32_t b = 0; b < NBLOCKS; ++b) fprintf(fo, "%s%llu", b ? "," : "", (unsigned long long)g_Gb[b][2]);
    fprintf(fo, "], \"Sb\": [");
    for (uint32_t b = 0; b < NBLOCKS; ++b) {
        fprintf(fo, "%s[%llu,%llu,%llu]", b ? "," : "",
                (unsigned long long)g_Sb[b][0], (unsigned long long)g_Sb[b][1], (unsigned long long)g_Sb[b][2]);
    }
    fprintf(fo, "], \"Hbw\": [");
    for (uint32_t b = 0; b < NBLOCKS; ++b) {
        fprintf(fo, "%s[", b ? "," : "");
        for (uint32_t wi = 0; wi < g_n_wins; ++wi) {
            fprintf(fo, "%s{", wi ? "," : "");
            bool fz = true;
            for (uint32_t g = 2u; g <= GMAX; g += 2u) {
                if (g_Hbw[b][wi][g] > 0ULL) {
                    fprintf(fo, "%s\"%u\":%llu", fz ? "" : ",", g, (unsigned long long)g_Hbw[b][wi][g]);
                    fz = false;
                }
            }
            fprintf(fo, "}");
        }
        fprintf(fo, "]");
    }
    fprintf(fo, "]}");
}

int main(int argc, char **argv) {
    init_base_primes();

    /* Count pi(10^7) from base primes (add 1 for prime 2) -> exact known value = 664,579! */
    uint32_t pi_1e7 = 1u;
    for (uint32_t i = 0; i < g_n_base; ++i) if (g_base_primes[i] <= 10000000u) pi_1e7++;

    if (argc >= 3 && strcmp(argv[1], "--extend14") == 0) {
        /* All 6 paper intervals + 4 NEW ultra-deep intervals up to 10^14 (5,000x deeper than paper!) */
        static const uint64_t INTV[10][2] = {
            { 100000ULL,          300000ULL },
            { 1000000ULL,         3000000ULL },
            { 10000000ULL,        30000000ULL },
            { 100000000ULL,       200000000ULL },
            { 1000000000ULL,      3000000000ULL },
            { 10000000000ULL,     20000000000ULL },
            { 100000000000ULL,    102000000000ULL },    /* 10^11 (+2e9 width, ~79M primes!) */
            { 1000000000000ULL,   1002000000000ULL },   /* 10^12 (+2e9 width, ~72M primes!) */
            { 10000000000000ULL,  10002000000000ULL },  /* 10^13 (+2e9 width, ~67M primes!) */
            { 100000000000000ULL, 100002000000000ULL }, /* 10^14 (+2e9 width, ~62M primes!) */
        };
        FILE *fo = fopen(argv[2], "wb");
        if (!fo) { fprintf(stderr, "ERR: cannot open %s\n", argv[2]); return 1; }
        fprintf(fo, "{\"pi_1e7\": %u, \"intervals\": [\n", pi_1e7);
        for (uint32_t k = 0; k < 10u; ++k) {
            IntervalResult r = sieve_disjoint_interval(k, INTV[k][0], INTV[k][1]);
            printf("  [%2u] [%15llu, %15llu) | N=%10llu | lnx=%.3f | gcd2=%.3f%% | K>0=%.3f%% | wall=%7.1f ms | K3=0x%04X\n",
                   k, (unsigned long long)r.L, (unsigned long long)r.U, (unsigned long long)r.N,
                   r.sum_log / (double)r.N, 100.0 * (double)r.gcd2_cnt / (double)r.N,
                   100.0 * (double)r.k_gt / (double)r.N, r.wall_ms, r.atom.k3_crc);
            fflush(stdout);
            write_interval_json(fo, &r, k == 0u);
        }
        fprintf(fo, "\n]}\n");
        fclose(fo);
        printf("EXTEND14_DONE out=%s pi_1e7=%u\n", argv[2], pi_1e7);
        return (pi_1e7 == 664579u) ? 0 : 1;
    }

    /* Fast --selftest for George #125 /trapgaps: 3 paper intervals + 10^14 tiny window + 3/3 falsifiers! */
    uint16_t k3_vec = k3_crc16((const uint8_t *)"123456789", 9u);
    IntervalResult r0 = sieve_disjoint_interval(0u, 100000ULL, 300000ULL);
    IntervalResult r1 = sieve_disjoint_interval(1u, 1000000ULL, 3000000ULL);
    IntervalResult r2 = sieve_disjoint_interval(2u, 10000000ULL, 30000000ULL);
    IntervalResult r14 = sieve_disjoint_interval(9u, 100000000000000ULL, 100000010000000ULL); /* 10M width at 10^14! */

    /* F1_PI_EXACT: pi(10^7) == 664,579 exact */
    bool f1_pass = (pi_1e7 == 664579u);
    /* F2_KNOWN_COUNTS: exact prime counts in [1e5,3e5)=16405, [1e6,3e6)=138318, [1e7,3e7)=1193280 (pi(3e7)-pi(1e7)=1857859-664579) */
    bool f2_pass = (r0.N == 16405ULL && r1.N == 138318ULL && r2.N == 1193280ULL && r14.N > 300000ULL);
    /* F3_K3_BITFLIP: 128/128 bit flips across TrapIntervalAtom16 caught */
    uint32_t f3_caught = 0;
    for (int bit = 0; bit < 128; ++bit) {
        TrapIntervalAtom16 tmp = r14.atom;
        ((uint8_t *)&tmp)[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        if (!verify_ti(&tmp)) f3_caught++;
    }
    bool f3_pass = (f3_caught == 128u);

    uint64_t dh = 0x12578A96A9514ULL ^ r0.N ^ (r1.N << 16) ^ (r2.N << 32) ^ (r14.N << 48) ^ ((uint64_t)r14.atom.k3_crc << 8);
    dh ^= (dh >> 30); dh *= 0xBF58476D1CE4E5B9ULL; dh ^= (dh >> 27); dh *= 0x94D049BB133111EBULL; dh ^= (dh >> 31);

    bool all_ok = (k3_vec == 0x29B1u) && f1_pass && f2_pass && f3_pass;
    printf("=== KIDS_KELL_TRAP_GAPS_14 (#125 /trapgaps | L1 SEGMENTED SIEVE TO 10^14 | arXiv:2611.35240 | MALLOC=0) ===\n");
    printf("  SIEVE_INIT       : BasePrimes<=10.005M=%u | pi(1e7)=%u (exact=664579) | K3_VEC=0x%04X\n", g_n_base, pi_1e7, k3_vec);
    printf("  INTV [1e5,3e5)   : N=%7llu | gcd2=%.3f%% | K>0=%.3f%% | wall=%.2f ms\n", (unsigned long long)r0.N, 100.0*r0.gcd2_cnt/r0.N, 100.0*r0.k_gt/r0.N, r0.wall_ms);
    printf("  INTV [1e6,3e6)   : N=%7llu | gcd2=%.3f%% | K>0=%.3f%% | wall=%.2f ms\n", (unsigned long long)r1.N, 100.0*r1.gcd2_cnt/r1.N, 100.0*r1.k_gt/r1.N, r1.wall_ms);
    printf("  INTV [1e7,3e7)   : N=%7llu | gcd2=%.3f%% | K>0=%.3f%% | wall=%.2f ms\n", (unsigned long long)r2.N, 100.0*r2.gcd2_cnt/r2.N, 100.0*r2.k_gt/r2.N, r2.wall_ms);
    printf("  INTV 10^14+10M   : N=%7llu | gcd2=%.3f%% | K>0=%.3f%% | wall=%.2f ms | K3=0x%04X\n", (unsigned long long)r14.N, 100.0*r14.gcd2_cnt/r14.N, 100.0*r14.k_gt/r14.N, r14.wall_ms, r14.atom.k3_crc);
    printf("  FALSIFIERS(3/3)  : F1_PI_1E7=%s F2_EXACT_COUNTS=%s F3_K3_FLIP=%s(%u/128)\n",
           f1_pass ? "PASS" : "FAIL", f2_pass ? "PASS" : "FAIL", f3_pass ? "PASS" : "FAIL", f3_caught);
    printf("  DET_HASH=0x%016llX VERDICT=%s\n", (unsigned long long)dh, all_ok ? "KELL_TRAP_GAPS_14_PASS" : "FAIL");
    return all_ok ? 0 : 1;
}
