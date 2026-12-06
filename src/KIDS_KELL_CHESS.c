/*
 * KIDS_KELL_CHESS.c — George's Bare-Metal C11 Bitboard Chess Engine (py=0)
 *
 * Built for George's want.3 (fun job) & want.5 (beat GPT in chess on metal):
 *   - 64-bit bitboards (uint64_t, hardware POPCNT/TZCNT, zero heap churn)
 *   - K1 Atom16 Transposition Table: 4,194,304 x 16B entries (64 MB, 4 per cache line)
 *   - Full FIDE rules verified by exact Perft(5)=4,865,609 & Kiwipete(4)=4,085,603
 *   - Tapered PeSTO MG/EG evaluation + Negamax Alpha-Beta + Quiescence + NMP + LMR + Killers + History
 *   - Full UCI protocol + direct FEN move + tactical/match bench vs Greedy ALGO
 *
 * Usage:
 *   kell_chess.exe perft
 *   kell_chess.exe bench [ms_per_move]
 *   kell_chess.exe move "<FEN>" [ms]
 *   kell_chess.exe uci
 */
#define WIN32_LEAN_AND_MEAN
#include "kell_time.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

enum { WHITE = 0, BLACK = 1 };
enum { PAWN = 0, KNIGHT = 1, BISHOP = 2, ROOK = 3, QUEEN = 4, KING = 5, NO_PIECE = 6 };

/* Move encoding (16 bits): from(6) | to(6) | flags(4) */
enum {
    MF_QUIET    = 0,
    MF_DBL_PAWN = 1,
    MF_KCASTLE  = 2,
    MF_QCASTLE  = 3,
    MF_CAPTURE  = 4,
    MF_EP       = 5,
    MF_PROMO_N  = 8,
    MF_PROMO_B  = 9,
    MF_PROMO_R  = 10,
    MF_PROMO_Q  = 11,
    MF_PCAP_N   = 12,
    MF_PCAP_B   = 13,
    MF_PCAP_R   = 14,
    MF_PCAP_Q   = 15
};

static inline uint16_t mk_move(int from, int to, int flags) {
    return (uint16_t)((from & 63) | ((to & 63) << 6) | ((flags & 15) << 12));
}
static inline int mv_from(uint16_t m)  { return m & 63; }
static inline int mv_to(uint16_t m)    { return (m >> 6) & 63; }
static inline int mv_flags(uint16_t m) { return (m >> 12) & 15; }
static inline int mv_is_cap(uint16_t m){ return (m >> 12) & 4; }
static inline int mv_is_promo(uint16_t m){ return (m >> 12) & 8; }
static inline int mv_promo_pt(uint16_t m){ return KNIGHT + ((m >> 12) & 3); }

/* K1: Strict 16-Byte Atom16 Transposition Table Entry (4 entries / 64B cache line) */
enum { TT_NONE = 0, TT_EXACT = 1, TT_ALPHA = 2, TT_BETA = 3 };
typedef struct {
    uint64_t key;
    int16_t  score;
    uint16_t move;
    uint8_t  depth;
    uint8_t  flag;
    uint16_t gen;
} ChessTTAtom16;

_Static_assert(sizeof(ChessTTAtom16) == 16, "ChessTTAtom16 must be exactly 16 bytes");

#define TT_BITS 22
#define TT_SIZE (1u << TT_BITS)
#define TT_MASK (TT_SIZE - 1u)
static ChessTTAtom16 *g_tt = NULL;
static uint16_t g_tt_gen = 1;

static inline int popc64(uint64_t x) { return __builtin_popcountll(x); }
static inline int ctz64(uint64_t x)  { return __builtin_ctzll(x); }

static double now_sec(void) {
    static LARGE_INTEGER freq = {0};
    if (!freq.QuadPart) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return (double)t.QuadPart / (double)freq.QuadPart;
}

/* Precomputed attack tables + Zobrist keys */
static uint64_t KNIGHT_ATK[64];
static uint64_t KING_ATK[64];
static uint64_t PAWN_ATK[2][64];
static uint64_t ZOB_PIECE[2][6][64];
static uint64_t ZOB_CASTLE[16];
static uint64_t ZOB_EP[65];
static uint64_t ZOB_SIDE;

static const uint8_t CASTLE_MASK[64] = {
    13,15,15,15,12,15,15,14,
    15,15,15,15,15,15,15,15,
    15,15,15,15,15,15,15,15,
    15,15,15,15,15,15,15,15,
    15,15,15,15,15,15,15,15,
    15,15,15,15,15,15,15,15,
    15,15,15,15,15,15,15,15,
     7,15,15,15, 3,15,15,11
};

static uint64_t rng_next(uint64_t *s) {
    uint64_t x = *s;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    *s = x;
    return x * 2685821657736338717ULL;
}

static void init_tables(void) {
    for (int sq = 0; sq < 64; sq++) {
        int r = sq >> 3, f = sq & 7;
        uint64_t na = 0, ka = 0;
        static const int kn[8][2] = {{-2,-1},{-2,1},{-1,-2},{-1,2},{1,-2},{1,2},{2,-1},{2,1}};
        for (int i = 0; i < 8; i++) {
            int nr = r + kn[i][0], nf = f + kn[i][1];
            if ((unsigned)nr < 8u && (unsigned)nf < 8u) na |= 1ULL << (nr * 8 + nf);
        }
        KNIGHT_ATK[sq] = na;
        for (int dr = -1; dr <= 1; dr++)
            for (int df = -1; df <= 1; df++)
                if ((dr || df) && (unsigned)(r + dr) < 8u && (unsigned)(f + df) < 8u)
                    ka |= 1ULL << ((r + dr) * 8 + (f + df));
        KING_ATK[sq] = ka;
        uint64_t wp = 0, bp = 0;
        if (r < 7) {
            if (f > 0) wp |= 1ULL << ((r + 1) * 8 + f - 1);
            if (f < 7) wp |= 1ULL << ((r + 1) * 8 + f + 1);
        }
        if (r > 0) {
            if (f > 0) bp |= 1ULL << ((r - 1) * 8 + f - 1);
            if (f < 7) bp |= 1ULL << ((r - 1) * 8 + f + 1);
        }
        PAWN_ATK[WHITE][sq] = wp;
        PAWN_ATK[BLACK][sq] = bp;
    }
    uint64_t seed = 0x5EED1234CAFEBABEULL;
    for (int c = 0; c < 2; c++)
        for (int p = 0; p < 6; p++)
            for (int s = 0; s < 64; s++)
                ZOB_PIECE[c][p][s] = rng_next(&seed);
    for (int i = 0; i < 16; i++) ZOB_CASTLE[i] = rng_next(&seed);
    for (int i = 0; i < 65; i++) ZOB_EP[i] = rng_next(&seed);
    ZOB_SIDE = rng_next(&seed);
}

/* Fast ray sliding attacks */
static inline uint64_t bishop_attacks(int sq, uint64_t occ) {
    uint64_t atk = 0;
    int r = sq >> 3, f = sq & 7;
    for (int nr = r + 1, nf = f + 1; nr < 8 && nf < 8; nr++, nf++) {
        uint64_t b = 1ULL << (nr * 8 + nf); atk |= b; if (occ & b) break;
    }
    for (int nr = r + 1, nf = f - 1; nr < 8 && nf >= 0; nr++, nf--) {
        uint64_t b = 1ULL << (nr * 8 + nf); atk |= b; if (occ & b) break;
    }
    for (int nr = r - 1, nf = f + 1; nr >= 0 && nf < 8; nr--, nf++) {
        uint64_t b = 1ULL << (nr * 8 + nf); atk |= b; if (occ & b) break;
    }
    for (int nr = r - 1, nf = f - 1; nr >= 0 && nf >= 0; nr--, nf--) {
        uint64_t b = 1ULL << (nr * 8 + nf); atk |= b; if (occ & b) break;
    }
    return atk;
}

static inline uint64_t rook_attacks(int sq, uint64_t occ) {
    uint64_t atk = 0;
    int r = sq >> 3, f = sq & 7;
    for (int nr = r + 1; nr < 8; nr++) {
        uint64_t b = 1ULL << (nr * 8 + f); atk |= b; if (occ & b) break;
    }
    for (int nr = r - 1; nr >= 0; nr--) {
        uint64_t b = 1ULL << (nr * 8 + f); atk |= b; if (occ & b) break;
    }
    for (int nf = f + 1; nf < 8; nf++) {
        uint64_t b = 1ULL << (r * 8 + nf); atk |= b; if (occ & b) break;
    }
    for (int nf = f - 1; nf >= 0; nf--) {
        uint64_t b = 1ULL << (r * 8 + nf); atk |= b; if (occ & b) break;
    }
    return atk;
}

typedef struct {
    uint64_t bb[2][6];
    uint64_t occ[2];
    uint64_t all;
    uint8_t  piece_on[64]; /* NO_PIECE or 0..5 */
    uint8_t  color_on[64]; /* WHITE / BLACK */
    int      side;
    int      castle;
    int      ep;           /* 0..63 or 64 if none */
    int      halfmove;
    uint64_t hash;
} Board;

typedef struct {
    uint8_t  captured;
    int      castle;
    int      ep;
    int      halfmove;
    uint64_t hash;
} Undo;

static void board_rehash(Board *b) {
    uint64_t h = 0;
    for (int c = 0; c < 2; c++)
        for (int p = 0; p < 6; p++) {
            uint64_t m = b->bb[c][p];
            while (m) { int sq = ctz64(m); m &= m - 1; h ^= ZOB_PIECE[c][p][sq]; }
        }
    h ^= ZOB_CASTLE[b->castle & 15];
    h ^= ZOB_EP[b->ep];
    if (b->side == BLACK) h ^= ZOB_SIDE;
    b->hash = h;
}

static int board_from_fen(Board *b, const char *fen) {
    memset(b, 0, sizeof(*b));
    memset(b->piece_on, NO_PIECE, 64);
    b->ep = 64;
    const char *p = fen;
    int r = 7, f = 0;
    while (*p && *p != ' ') {
        char c = *p++;
        if (c == '/') { r--; f = 0; continue; }
        if (c >= '1' && c <= '8') { f += c - '0'; continue; }
        int col = isupper((unsigned char)c) ? WHITE : BLACK;
        int pt = NO_PIECE;
        switch (tolower((unsigned char)c)) {
            case 'p': pt = PAWN; break;
            case 'n': pt = KNIGHT; break;
            case 'b': pt = BISHOP; break;
            case 'r': pt = ROOK; break;
            case 'q': pt = QUEEN; break;
            case 'k': pt = KING; break;
            default: return 0;
        }
        int sq = r * 8 + f;
        b->bb[col][pt] |= 1ULL << sq;
        b->occ[col]    |= 1ULL << sq;
        b->all         |= 1ULL << sq;
        b->piece_on[sq] = (uint8_t)pt;
        b->color_on[sq] = (uint8_t)col;
        f++;
    }
    while (*p == ' ') p++;
    b->side = (*p == 'b') ? BLACK : WHITE;
    while (*p && *p != ' ') p++;
    while (*p == ' ') p++;
    b->castle = 0;
    if (*p != '-') {
        while (*p && *p != ' ') {
            if (*p == 'K') b->castle |= 1;
            else if (*p == 'Q') b->castle |= 2;
            else if (*p == 'k') b->castle |= 4;
            else if (*p == 'q') b->castle |= 8;
            p++;
        }
    } else p++;
    while (*p == ' ') p++;
    if (*p >= 'a' && *p <= 'h' && p[1] >= '1' && p[1] <= '8') {
        b->ep = (p[1] - '1') * 8 + (p[0] - 'a');
        p += 2;
    } else if (*p == '-') p++;
    while (*p == ' ') p++;
    if (isdigit((unsigned char)*p)) b->halfmove = atoi(p);
    board_rehash(b);
    return 1;
}

static inline int is_attacked(const Board *b, int sq, int by) {
    if (PAWN_ATK[by ^ 1][sq] & b->bb[by][PAWN]) return 1;
    if (KNIGHT_ATK[sq] & b->bb[by][KNIGHT]) return 1;
    if (KING_ATK[sq] & b->bb[by][KING]) return 1;
    uint64_t bq = b->bb[by][BISHOP] | b->bb[by][QUEEN];
    if (bq && (bishop_attacks(sq, b->all) & bq)) return 1;
    uint64_t rq = b->bb[by][ROOK] | b->bb[by][QUEEN];
    if (rq && (rook_attacks(sq, b->all) & rq)) return 1;
    return 0;
}

static inline void put_piece(Board *b, int c, int p, int sq) {
    uint64_t bit = 1ULL << sq;
    b->bb[c][p] |= bit; b->occ[c] |= bit; b->all |= bit;
    b->piece_on[sq] = (uint8_t)p; b->color_on[sq] = (uint8_t)c;
    b->hash ^= ZOB_PIECE[c][p][sq];
}

static inline void rem_piece(Board *b, int c, int p, int sq) {
    uint64_t bit = 1ULL << sq;
    b->bb[c][p] &= ~bit; b->occ[c] &= ~bit; b->all &= ~bit;
    b->piece_on[sq] = NO_PIECE;
    b->hash ^= ZOB_PIECE[c][p][sq];
}

static int make_move(Board *b, uint16_t m, Undo *u) {
    int us = b->side, them = us ^ 1;
    int from = mv_from(m), to = mv_to(m), fl = mv_flags(m);
    int pt = b->piece_on[from];

    u->castle   = b->castle;
    u->ep       = b->ep;
    u->halfmove = b->halfmove;
    u->hash     = b->hash;
    u->captured = NO_PIECE;

    b->hash ^= ZOB_CASTLE[b->castle & 15];
    b->hash ^= ZOB_EP[b->ep];
    b->ep = 64;
    b->halfmove++;

    if (fl == MF_EP) {
        int cap_sq = (us == WHITE) ? (to - 8) : (to + 8);
        rem_piece(b, them, PAWN, cap_sq);
        u->captured = PAWN;
    } else if (fl & MF_CAPTURE) {
        int cap = b->piece_on[to];
        rem_piece(b, them, cap, to);
        u->captured = (uint8_t)cap;
        b->halfmove = 0;
    }

    rem_piece(b, us, pt, from);
    if (fl & 8) {
        put_piece(b, us, mv_promo_pt(m), to);
        b->halfmove = 0;
    } else {
        put_piece(b, us, pt, to);
        if (pt == PAWN) b->halfmove = 0;
    }

    if (fl == MF_DBL_PAWN) {
        b->ep = (us == WHITE) ? (from + 8) : (from - 8);
    } else if (fl == MF_KCASTLE) {
        if (us == WHITE) { rem_piece(b, WHITE, ROOK, 7);  put_piece(b, WHITE, ROOK, 5);  }
        else             { rem_piece(b, BLACK, ROOK, 63); put_piece(b, BLACK, ROOK, 61); }
    } else if (fl == MF_QCASTLE) {
        if (us == WHITE) { rem_piece(b, WHITE, ROOK, 0);  put_piece(b, WHITE, ROOK, 3);  }
        else             { rem_piece(b, BLACK, ROOK, 56); put_piece(b, BLACK, ROOK, 59); }
    }

    b->castle &= CASTLE_MASK[from] & CASTLE_MASK[to];
    b->hash ^= ZOB_CASTLE[b->castle & 15];
    b->hash ^= ZOB_EP[b->ep];
    b->side = them;
    b->hash ^= ZOB_SIDE;

    int ksq = ctz64(b->bb[us][KING]);
    if (is_attacked(b, ksq, them)) {
        /* Illegal: undo immediately */
        b->side = us;
        if (fl == MF_KCASTLE) {
            if (us == WHITE) { rem_piece(b, WHITE, ROOK, 5);  put_piece(b, WHITE, ROOK, 7);  }
            else             { rem_piece(b, BLACK, ROOK, 61); put_piece(b, BLACK, ROOK, 63); }
        } else if (fl == MF_QCASTLE) {
            if (us == WHITE) { rem_piece(b, WHITE, ROOK, 3);  put_piece(b, WHITE, ROOK, 0);  }
            else             { rem_piece(b, BLACK, ROOK, 59); put_piece(b, BLACK, ROOK, 56); }
        }
        int placed = (fl & 8) ? mv_promo_pt(m) : pt;
        rem_piece(b, us, placed, to);
        put_piece(b, us, pt, from);
        if (fl == MF_EP) {
            int cap_sq = (us == WHITE) ? (to - 8) : (to + 8);
            put_piece(b, them, PAWN, cap_sq);
        } else if (u->captured != NO_PIECE) {
            put_piece(b, them, u->captured, to);
        }
        b->castle   = u->castle;
        b->ep       = u->ep;
        b->halfmove = u->halfmove;
        b->hash     = u->hash;
        return 0;
    }
    return 1;
}

static void unmake_move(Board *b, uint16_t m, const Undo *u) {
    int them = b->side, us = them ^ 1;
    int from = mv_from(m), to = mv_to(m), fl = mv_flags(m);
    b->side = us;
    if (fl == MF_KCASTLE) {
        if (us == WHITE) { rem_piece(b, WHITE, ROOK, 5);  put_piece(b, WHITE, ROOK, 7);  }
        else             { rem_piece(b, BLACK, ROOK, 61); put_piece(b, BLACK, ROOK, 63); }
    } else if (fl == MF_QCASTLE) {
        if (us == WHITE) { rem_piece(b, WHITE, ROOK, 3);  put_piece(b, WHITE, ROOK, 0);  }
        else             { rem_piece(b, BLACK, ROOK, 59); put_piece(b, BLACK, ROOK, 56); }
    }
    int placed = b->piece_on[to];
    int orig   = (fl & 8) ? PAWN : placed;
    rem_piece(b, us, placed, to);
    put_piece(b, us, orig, from);
    if (fl == MF_EP) {
        int cap_sq = (us == WHITE) ? (to - 8) : (to + 8);
        put_piece(b, them, PAWN, cap_sq);
    } else if (u->captured != NO_PIECE) {
        put_piece(b, them, u->captured, to);
    }
    b->castle   = u->castle;
    b->ep       = u->ep;
    b->halfmove = u->halfmove;
    b->hash     = u->hash;
}

/* Pseudo-legal move generator (caps_only=1 for quiescence) */
static int gen_moves(const Board *b, uint16_t *out, int caps_only) {
    int n = 0, us = b->side, them = us ^ 1;
    uint64_t enemy = b->occ[them], empty = ~b->all;

    /* Pawns */
    uint64_t pawns = b->bb[us][PAWN];
    while (pawns) {
        int sq = ctz64(pawns); pawns &= pawns - 1;
        int r = sq >> 3;
        if (us == WHITE) {
            int to = sq + 8;
            if (!caps_only && ((empty >> to) & 1ULL)) {
                if (r == 6) {
                    out[n++] = mk_move(sq, to, MF_PROMO_Q);
                    out[n++] = mk_move(sq, to, MF_PROMO_R);
                    out[n++] = mk_move(sq, to, MF_PROMO_B);
                    out[n++] = mk_move(sq, to, MF_PROMO_N);
                } else {
                    out[n++] = mk_move(sq, to, MF_QUIET);
                    if (r == 1 && ((empty >> (sq + 16)) & 1ULL))
                        out[n++] = mk_move(sq, sq + 16, MF_DBL_PAWN);
                }
            } else if (caps_only && r == 6 && ((empty >> to) & 1ULL)) {
                out[n++] = mk_move(sq, to, MF_PROMO_Q);
            }
            uint64_t caps = PAWN_ATK[WHITE][sq] & enemy;
            while (caps) {
                int cto = ctz64(caps); caps &= caps - 1;
                if (r == 6) {
                    out[n++] = mk_move(sq, cto, MF_PCAP_Q);
                    out[n++] = mk_move(sq, cto, MF_PCAP_R);
                    out[n++] = mk_move(sq, cto, MF_PCAP_B);
                    out[n++] = mk_move(sq, cto, MF_PCAP_N);
                } else out[n++] = mk_move(sq, cto, MF_CAPTURE);
            }
            if (b->ep < 64 && (PAWN_ATK[WHITE][sq] & (1ULL << b->ep)))
                out[n++] = mk_move(sq, b->ep, MF_EP);
        } else {
            int to = sq - 8;
            if (!caps_only && ((empty >> to) & 1ULL)) {
                if (r == 1) {
                    out[n++] = mk_move(sq, to, MF_PROMO_Q);
                    out[n++] = mk_move(sq, to, MF_PROMO_R);
                    out[n++] = mk_move(sq, to, MF_PROMO_B);
                    out[n++] = mk_move(sq, to, MF_PROMO_N);
                } else {
                    out[n++] = mk_move(sq, to, MF_QUIET);
                    if (r == 6 && ((empty >> (sq - 16)) & 1ULL))
                        out[n++] = mk_move(sq, sq - 16, MF_DBL_PAWN);
                }
            } else if (caps_only && r == 1 && ((empty >> to) & 1ULL)) {
                out[n++] = mk_move(sq, to, MF_PROMO_Q);
            }
            uint64_t caps = PAWN_ATK[BLACK][sq] & enemy;
            while (caps) {
                int cto = ctz64(caps); caps &= caps - 1;
                if (r == 1) {
                    out[n++] = mk_move(sq, cto, MF_PCAP_Q);
                    out[n++] = mk_move(sq, cto, MF_PCAP_R);
                    out[n++] = mk_move(sq, cto, MF_PCAP_B);
                    out[n++] = mk_move(sq, cto, MF_PCAP_N);
                } else out[n++] = mk_move(sq, cto, MF_CAPTURE);
            }
            if (b->ep < 64 && (PAWN_ATK[BLACK][sq] & (1ULL << b->ep)))
                out[n++] = mk_move(sq, b->ep, MF_EP);
        }
    }

    uint64_t target = caps_only ? enemy : ~b->occ[us];

    /* Knights */
    uint64_t kn = b->bb[us][KNIGHT];
    while (kn) {
        int sq = ctz64(kn); kn &= kn - 1;
        uint64_t atk = KNIGHT_ATK[sq] & target;
        while (atk) {
            int to = ctz64(atk); atk &= atk - 1;
            out[n++] = mk_move(sq, to, (enemy & (1ULL << to)) ? MF_CAPTURE : MF_QUIET);
        }
    }
    /* Bishops */
    uint64_t bi = b->bb[us][BISHOP];
    while (bi) {
        int sq = ctz64(bi); bi &= bi - 1;
        uint64_t atk = bishop_attacks(sq, b->all) & target;
        while (atk) {
            int to = ctz64(atk); atk &= atk - 1;
            out[n++] = mk_move(sq, to, (enemy & (1ULL << to)) ? MF_CAPTURE : MF_QUIET);
        }
    }
    /* Rooks */
    uint64_t rk = b->bb[us][ROOK];
    while (rk) {
        int sq = ctz64(rk); rk &= rk - 1;
        uint64_t atk = rook_attacks(sq, b->all) & target;
        while (atk) {
            int to = ctz64(atk); atk &= atk - 1;
            out[n++] = mk_move(sq, to, (enemy & (1ULL << to)) ? MF_CAPTURE : MF_QUIET);
        }
    }
    /* Queens */
    uint64_t qn = b->bb[us][QUEEN];
    while (qn) {
        int sq = ctz64(qn); qn &= qn - 1;
        uint64_t atk = (bishop_attacks(sq, b->all) | rook_attacks(sq, b->all)) & target;
        while (atk) {
            int to = ctz64(atk); atk &= atk - 1;
            out[n++] = mk_move(sq, to, (enemy & (1ULL << to)) ? MF_CAPTURE : MF_QUIET);
        }
    }
    /* King + Castling */
    int ksq = ctz64(b->bb[us][KING]);
    uint64_t katk = KING_ATK[ksq] & target;
    while (katk) {
        int to = ctz64(katk); katk &= katk - 1;
        out[n++] = mk_move(ksq, to, (enemy & (1ULL << to)) ? MF_CAPTURE : MF_QUIET);
    }
    if (!caps_only) {
        if (us == WHITE) {
            if ((b->castle & 1) && !(b->all & ((1ULL << 5) | (1ULL << 6))) &&
                !is_attacked(b, 4, BLACK) && !is_attacked(b, 5, BLACK) && !is_attacked(b, 6, BLACK))
                out[n++] = mk_move(4, 6, MF_KCASTLE);
            if ((b->castle & 2) && !(b->all & ((1ULL << 1) | (1ULL << 2) | (1ULL << 3))) &&
                !is_attacked(b, 4, BLACK) && !is_attacked(b, 3, BLACK) && !is_attacked(b, 2, BLACK))
                out[n++] = mk_move(4, 2, MF_QCASTLE);
        } else {
            if ((b->castle & 4) && !(b->all & ((1ULL << 61) | (1ULL << 62))) &&
                !is_attacked(b, 60, WHITE) && !is_attacked(b, 61, WHITE) && !is_attacked(b, 62, WHITE))
                out[n++] = mk_move(60, 62, MF_KCASTLE);
            if ((b->castle & 8) && !(b->all & ((1ULL << 57) | (1ULL << 58) | (1ULL << 59))) &&
                !is_attacked(b, 60, WHITE) && !is_attacked(b, 59, WHITE) && !is_attacked(b, 58, WHITE))
                out[n++] = mk_move(60, 58, MF_QCASTLE);
        }
    }
    return n;
}

/* ============================================================================
 * Tapered PeSTO Evaluation (MG/EG material + PST, indexed from Black perspective a8=0 -> flip for White)
 * ============================================================================ */
static const int MG_VAL[6] = { 82, 337, 365, 477, 1025, 0 };
static const int EG_VAL[6] = { 94, 281, 297, 512,  936, 0 };
static const int PHASE_W[6]= {  0,   1,   1,   2,    4, 0 };

/* PSTs ordered rank 8 down to rank 1 (a8=0 .. h1=63) -> index for WHITE = sq ^ 56, BLACK = sq */
static const int MG_PST[6][64] = {
    { /* PAWN */
        0,  0,  0,  0,  0,  0,  0,  0,
       98,134, 61, 95, 68,126, 34,-11,
       -6,  7, 26, 31, 65, 56, 25,-20,
      -14, 13,  6, 21, 23, 12, 17,-23,
      -27, -2, -5, 12, 17,  6, 10,-25,
      -26, -4, -4,-10,  3,  3, 33,-12,
      -35, -1,-20,-23,-15, 24, 38,-22,
        0,  0,  0,  0,  0,  0,  0,  0
    },
    { /* KNIGHT */
     -167,-89,-34,-49, 61,-97,-15,-107,
      -73,-41, 72, 36, 23, 62,  7, -17,
      -47, 60, 37, 65, 84,129, 73,  44,
       -9, 17, 19, 53, 37, 69, 18,  22,
      -13,  4, 16, 13, 28, 19, 21,  -8,
      -23, -9, 12, 10, 19, 17, 25, -16,
      -29,-53,-12, -3, -1, 18,-14, -19,
     -105,-21,-58,-33,-17,-28,-19, -23
    },
    { /* BISHOP */
      -29,  4,-82,-37,-25,-42,  7,  -8,
      -26, 16,-18,-13, 30, 59, 18, -47,
      -16, 37, 43, 40, 35, 50, 37,  -2,
       -4,  5, 19, 50, 37, 37,  7,  -2,
       -6, 13, 13, 26, 34, 12, 10,   4,
        0, 15, 15, 15, 14, 27, 18,  10,
        4, 15, 16,  0,  7, 21, 33,   1,
      -33, -3,-14,-21,-13,-12,-39, -21
    },
    { /* ROOK */
       32, 42, 32, 51, 63,  9, 31,  43,
       27, 32, 58, 62, 80, 67, 26,  44,
       -5, 19, 26, 36, 17, 45, 61,  16,
      -24,-11,  7, 26, 24, 35, -8, -20,
      -36,-26,-12, -1,  9, -7,  6, -23,
      -45,-25,-16,-17,  3,  0, -5, -33,
      -44,-16,-20, -9, -1, 11, -6, -71,
      -19,-13,  1, 17, 16,  7,-37, -26
    },
    { /* QUEEN */
      -28,  0, 29, 12, 59, 44, 43,  45,
      -24,-39, -5,  1,-16, 57, 28,  54,
      -13,-17,  7,  8, 29, 56, 47,  57,
      -27,-27,-16,-16, -1, 17, -2,   1,
       -9,-26, -9,-10, -2, -4,  3,  -3,
      -14,  2,-11, -2, -5,  2, 14,   5,
      -35, -8, 11,  2,  8, 15, -3,   1,
       -1,-18, -9, 10,-15,-25,-31, -50
    },
    { /* KING */
      -65, 23, 16,-15,-56,-34,  2,  13,
       29, -1,-20, -7, -8, -4,-38, -29,
       -9, 24,  2,-16,-20,  6, 22, -22,
      -17,-20,-12,-27,-30,-25,-14, -36,
      -49, -1,-27,-39,-46,-44,-33, -51,
      -14,-14,-22,-46,-44,-30,-15, -27,
        1,  7, -8,-64,-43,-16,  9,   8,
      -15, 36, 12,-54,  8,-28, 24,  14
    }
};

static const int EG_PST[6][64] = {
    { /* PAWN */
        0,  0,  0,  0,  0,  0,  0,  0,
      178,173,158,134,147,132,165,187,
       94,100, 85, 67, 56, 53, 82, 84,
       32, 24, 13,  5, -2,  4, 17, 17,
       13,  9, -3, -7, -7, -8,  3, -1,
        4,  7, -6,  1,  0, -5, -1, -8,
       13,  8,  8, 10, 13,  0,  2, -7,
        0,  0,  0,  0,  0,  0,  0,  0
    },
    { /* KNIGHT */
      -58,-38,-13,-28,-31,-27,-63,-99,
      -25, -8,-25, -2, -9,-25,-24,-52,
      -24,-20, 10,  9, -1, -9,-19,-41,
      -17,  3, 22, 22, 22, 11,  8,-18,
      -18, -6, 16, 25, 16, 17,  4,-18,
      -23, -3, -1, 15, 10, -3,-20,-22,
      -42,-20,-10, -5, -2,-20,-23,-44,
      -29,-51,-23,-15,-22,-18,-50,-64
    },
    { /* BISHOP */
      -14,-21,-11, -8, -7, -9,-17,-24,
       -8, -4,  7,-12, -3,-13, -4,-14,
        2, -8,  0, -1, -2,  6,  0,  4,
       -3,  9, 12,  9, 14, 10,  3,  2,
       -6,  3, 13, 19,  7, 10, -3, -9,
      -12, -3,  8, 10, 13,  3, -7,-15,
      -14,-18, -7, -1,  4, -9,-15,-27,
      -23, -9,-23, -5, -9,-16, -5,-17
    },
    { /* ROOK */
       13, 10, 18, 15, 12, 12,  8,  5,
       11, 13, 13, 11, -3,  3,  8,  3,
        7,  7,  7,  5,  4, -3, -5, -3,
        4,  3, 13,  1,  2,  1, -1,  2,
        3,  5,  8,  4, -5, -6, -8,-11,
       -4,  0, -5, -1, -7,-12, -8,-16,
       -6, -6,  0,  2, -9, -9,-11, -3,
       -9,  2,  3, -1, -5,-13,  4,-20
    },
    { /* QUEEN */
       -9, 22, 22, 27, 27, 19, 10, 20,
      -17, 20, 32, 41, 58, 25, 30,  0,
      -20,  6,  9, 49, 47, 35, 19,  9,
        3, 22, 24, 45, 57, 40, 57, 36,
      -18, 28, 19, 47, 31, 34, 39, 23,
      -16,-27, 15,  6,  9, 17, 10,  5,
      -22,-23,-30,-16,-16,-23,-36,-32,
      -33,-28,-22,-43, -5,-32,-20,-41
    },
    { /* KING */
      -74,-35,-18,-18,-11, 15,  4,-17,
      -12, 17, 14, 17, 17, 38, 23, 11,
       10, 17, 23, 15, 20, 45, 44, 13,
       -8, 22, 24, 27, 26, 33, 26,  3,
      -18, -4, 21, 24, 27, 23,  9,-11,
      -19, -3, 11, 21, 23, 16,  7, -9,
      -27,-11,  4, 13, 14,  4, -5,-17,
      -53,-34,-21,-11,-28,-14,-24,-43
    }
};

static int eval_board(const Board *b) {
    int mg[2] = {0, 0}, eg[2] = {0, 0}, phase = 0;
    for (int c = 0; c < 2; c++) {
        for (int p = 0; p < 6; p++) {
            uint64_t m = b->bb[c][p];
            while (m) {
                int sq = ctz64(m); m &= m - 1;
                int idx = (c == WHITE) ? (sq ^ 56) : sq;
                mg[c] += MG_VAL[p] + MG_PST[p][idx];
                eg[c] += EG_VAL[p] + EG_PST[p][idx];
                phase += PHASE_W[p];
            }
        }
        /* Bishop pair bonus */
        if (popc64(b->bb[c][BISHOP]) >= 2) { mg[c] += 28; eg[c] += 42; }
    }
    if (phase > 24) phase = 24;
    int mg_sc = mg[b->side] - mg[b->side ^ 1];
    int eg_sc = eg[b->side] - eg[b->side ^ 1];
    return (mg_sc * phase + eg_sc * (24 - phase)) / 24 + 12; /* tempo */
}

/* ============================================================================
 * Alpha-Beta + Quiescence + Atom16 TT + Killers + History + NMP + LMR
 * ============================================================================ */
#define INF_SC  30000
#define MATE_SC 29000
#define MAX_PLY 96

typedef struct {
    uint64_t nodes;
    double   deadline;
    int      stopped;
    uint16_t killers[MAX_PLY][2];
    int      history[2][64][64];
    uint64_t rep[512];
    int      rep_ply;
} SearchCtx;

static inline int is_rep(const SearchCtx *sc, uint64_t hash, int halfmove) {
    int lo = sc->rep_ply - halfmove;
    if (lo < 0) lo = 0;
    for (int i = sc->rep_ply - 2; i >= lo; i -= 2)
        if (sc->rep[i] == hash) return 1;
    return 0;
}

static const int MVV_VAL[7] = { 100, 320, 330, 500, 900, 20000, 0 };

static inline int score_move(const Board *b, const SearchCtx *sc, int ply, uint16_t m, uint16_t tt_m) {
    if (m == tt_m) return 2000000;
    int fl = mv_flags(m);
    if (fl & MF_CAPTURE) {
        int vic = (fl == MF_EP) ? PAWN : b->piece_on[mv_to(m)];
        int att = b->piece_on[mv_from(m)];
        return 1000000 + MVV_VAL[vic] * 10 - MVV_VAL[att];
    }
    if (fl & 8) return 900000 + MVV_VAL[mv_promo_pt(m)];
    if (ply < MAX_PLY) {
        if (m == sc->killers[ply][0]) return 800000;
        if (m == sc->killers[ply][1]) return 700000;
    }
    return sc->history[b->side][mv_from(m)][mv_to(m)];
}

static int qsearch(Board *b, SearchCtx *sc, int alpha, int beta, int ply) {
    if ((sc->nodes & 4095u) == 0u && now_sec() >= sc->deadline) { sc->stopped = 1; return 0; }
    sc->nodes++;
    int stand = eval_board(b);
    if (stand >= beta) return beta;
    if (stand > alpha) alpha = stand;
    if (ply >= MAX_PLY - 1) return stand;

    uint16_t moves[256];
    int nm = gen_moves(b, moves, 1);
    int scores[256];
    for (int i = 0; i < nm; i++) scores[i] = score_move(b, sc, ply, moves[i], 0);

    for (int i = 0; i < nm; i++) {
        int best = i;
        for (int j = i + 1; j < nm; j++) if (scores[j] > scores[best]) best = j;
        uint16_t tm = moves[i]; moves[i] = moves[best]; moves[best] = tm;
        int ts = scores[i]; scores[i] = scores[best]; scores[best] = ts;

        Undo u;
        if (!make_move(b, moves[i], &u)) continue;
        int val = -qsearch(b, sc, -beta, -alpha, ply + 1);
        unmake_move(b, moves[i], &u);
        if (sc->stopped) return 0;
        if (val >= beta) return beta;
        if (val > alpha) alpha = val;
    }
    return alpha;
}

static int negamax(Board *b, SearchCtx *sc, int depth, int alpha, int beta, int ply, int allow_null) {
    if ((sc->nodes & 4095u) == 0u && now_sec() >= sc->deadline) { sc->stopped = 1; return 0; }
    if (ply > 0 && (b->halfmove >= 100 || is_rep(sc, b->hash, b->halfmove))) return 0;
    if (ply >= MAX_PLY - 1) return eval_board(b);

    int in_check = is_attacked(b, ctz64(b->bb[b->side][KING]), b->side ^ 1);
    if (in_check) depth++;
    if (depth <= 0) return qsearch(b, sc, alpha, beta, ply);

    sc->nodes++;
    int orig_alpha = alpha;

    /* Atom16 TT probe */
    ChessTTAtom16 *tte = &g_tt[b->hash & TT_MASK];
    uint16_t tt_move = 0;
    if (tte->key == b->hash) {
        tt_move = tte->move;
        if (tte->depth >= depth && ply > 0) {
            int tt_sc = tte->score;
            if (tt_sc > MATE_SC - 200) tt_sc -= ply;
            else if (tt_sc < -MATE_SC + 200) tt_sc += ply;
            if (tte->flag == TT_EXACT) return tt_sc;
            if (tte->flag == TT_ALPHA && tt_sc <= alpha) return alpha;
            if (tte->flag == TT_BETA  && tt_sc >= beta)  return beta;
        }
    }

    /* Null-Move Pruning (safe when non-pawn material exists & not in check) */
    uint64_t non_pawn = b->bb[b->side][KNIGHT] | b->bb[b->side][BISHOP] | b->bb[b->side][ROOK] | b->bb[b->side][QUEEN];
    if (allow_null && !in_check && depth >= 3 && ply > 0 && non_pawn) {
        int old_ep = b->ep;
        uint64_t old_h = b->hash;
        b->hash ^= ZOB_EP[b->ep];
        b->ep = 64;
        b->hash ^= ZOB_EP[64];
        b->side ^= 1;
        b->hash ^= ZOB_SIDE;
        int nsc = -negamax(b, sc, depth - 3, -beta, -beta + 1, ply + 1, 0);
        b->side ^= 1;
        b->ep = old_ep;
        b->hash = old_h;
        if (sc->stopped) return 0;
        if (nsc >= beta) return beta;
    }

    uint16_t moves[256];
    int nm = gen_moves(b, moves, 0);
    int scores[256];
    for (int i = 0; i < nm; i++) scores[i] = score_move(b, sc, ply, moves[i], tt_move);

    int legal = 0, best_sc = -INF_SC;
    uint16_t best_mv = 0;
    sc->rep[sc->rep_ply++] = b->hash;

    for (int i = 0; i < nm; i++) {
        int bi = i;
        for (int j = i + 1; j < nm; j++) if (scores[j] > scores[bi]) bi = j;
        uint16_t m = moves[bi]; moves[bi] = moves[i]; moves[i] = m;
        int ts = scores[bi]; scores[bi] = scores[i]; scores[i] = ts;

        Undo u;
        if (!make_move(b, m, &u)) continue;
        legal++;

        int val;
        if (legal == 1) {
            val = -negamax(b, sc, depth - 1, -beta, -alpha, ply + 1, 1);
        } else {
            /* Late Move Reductions on quiet non-check moves */
            int R = (depth >= 3 && legal >= 4 && !in_check && !mv_is_cap(m) && !mv_is_promo(m)) ? 1 : 0;
            val = -negamax(b, sc, depth - 1 - R, -alpha - 1, -alpha, ply + 1, 1);
            if (val > alpha && R > 0)
                val = -negamax(b, sc, depth - 1, -alpha - 1, -alpha, ply + 1, 1);
            if (val > alpha && val < beta)
                val = -negamax(b, sc, depth - 1, -beta, -alpha, ply + 1, 1);
        }
        unmake_move(b, m, &u);
        if (sc->stopped) { sc->rep_ply--; return 0; }

        if (val > best_sc) {
            best_sc = val;
            best_mv = m;
            if (val > alpha) {
                alpha = val;
                if (alpha >= beta) {
                    if (!mv_is_cap(m) && !mv_is_promo(m) && ply < MAX_PLY) {
                        sc->killers[ply][1] = sc->killers[ply][0];
                        sc->killers[ply][0] = m;
                        sc->history[b->side][mv_from(m)][mv_to(m)] += depth * depth;
                        if (sc->history[b->side][mv_from(m)][mv_to(m)] > 500000)
                            sc->history[b->side][mv_from(m)][mv_to(m)] >>= 1;
                    }
                    break;
                }
            }
        }
    }
    sc->rep_ply--;

    if (legal == 0) return in_check ? (-MATE_SC + ply) : 0;

    /* Store into Atom16 TT */
    int store_sc = best_sc;
    if (store_sc > MATE_SC - 200) store_sc += ply;
    else if (store_sc < -MATE_SC + 200) store_sc -= ply;
    uint8_t flag = (best_sc <= orig_alpha) ? TT_ALPHA : (best_sc >= beta ? TT_BETA : TT_EXACT);
    if (tte->key != b->hash || depth >= tte->depth || tte->gen != g_tt_gen) {
        tte->key   = b->hash;
        tte->score = (int16_t)store_sc;
        tte->move  = best_mv;
        tte->depth = (uint8_t)depth;
        tte->flag  = flag;
        tte->gen   = g_tt_gen;
    }
    return best_sc;
}

static void move_to_uci(uint16_t m, char *out) {
    if (!m) { strcpy(out, "0000"); return; }
    int f = mv_from(m), t = mv_to(m);
    out[0] = (char)('a' + (f & 7));
    out[1] = (char)('1' + (f >> 3));
    out[2] = (char)('a' + (t & 7));
    out[3] = (char)('1' + (t >> 3));
    if (mv_is_promo(m)) {
        static const char pc[4] = {'n','b','r','q'};
        out[4] = pc[(mv_flags(m)) & 3];
        out[5] = 0;
    } else out[4] = 0;
}

static uint16_t parse_uci_move(Board *b, const char *s) {
    uint16_t moves[256];
    int nm = gen_moves(b, moves, 0);
    for (int i = 0; i < nm; i++) {
        char u[8];
        move_to_uci(moves[i], u);
        if (strncmp(u, s, strlen(u)) == 0 && (s[strlen(u)] == 0 || s[strlen(u)] == ' ' || s[strlen(u)] == '\n' || s[strlen(u)] == '\r')) {
            Undo ud;
            if (make_move(b, moves[i], &ud)) { unmake_move(b, moves[i], &ud); return moves[i]; }
        }
    }
    return 0;
}

static uint16_t search_best(Board *b, int max_ms, int max_depth, int *out_score, int *out_depth, uint64_t *out_nodes) {
    SearchCtx sc;
    memset(&sc, 0, sizeof(sc));
    sc.deadline = now_sec() + (double)max_ms / 1000.0;
    g_tt_gen++;

    uint16_t best_mv = 0;
    int best_sc = 0, reached = 0;
    for (int d = 1; d <= max_depth; d++) {
        int val = negamax(b, &sc, d, -INF_SC, INF_SC, 0, 1);
        if (sc.stopped && d > 1) break;
        ChessTTAtom16 *tte = &g_tt[b->hash & TT_MASK];
        if (tte->key == b->hash && tte->move) best_mv = tte->move;
        best_sc = val;
        reached = d;
        if (best_sc > MATE_SC - 100 || best_sc < -MATE_SC + 100) break;
    }
    if (!best_mv) {
        uint16_t moves[256];
        int nm = gen_moves(b, moves, 0);
        for (int i = 0; i < nm; i++) {
            Undo u;
            if (make_move(b, moves[i], &u)) { unmake_move(b, moves[i], &u); best_mv = moves[i]; break; }
        }
    }
    if (out_score) *out_score = best_sc;
    if (out_depth) *out_depth = reached;
    if (out_nodes) *out_nodes = sc.nodes;
    return best_mv;
}

/* Textbook 1-ply Greedy Material ALGO baseline (for head-to-head match proof) */
static uint16_t algo_greedy_move(Board *b, uint64_t *rng) {
    uint16_t moves[256];
    int nm = gen_moves(b, moves, 0);
    uint16_t best = 0;
    int best_sc = -999999;
    for (int i = 0; i < nm; i++) {
        Undo u;
        if (!make_move(b, moves[i], &u)) continue;
        int sc = -eval_board(b) + (int)(rng_next(rng) % 15);
        unmake_move(b, moves[i], &u);
        if (sc > best_sc) { best_sc = sc; best = moves[i]; }
    }
    return best;
}

/* ============================================================================
 * Perft Exact FIDE Verification + Tactical & Match Benchmark + UCI
 * ============================================================================ */
static uint64_t perft(Board *b, int depth) {
    if (depth == 0) return 1;
    uint16_t moves[256];
    int nm = gen_moves(b, moves, 0);
    uint64_t nodes = 0;
    for (int i = 0; i < nm; i++) {
        Undo u;
        if (!make_move(b, moves[i], &u)) continue;
        nodes += perft(b, depth - 1);
        unmake_move(b, moves[i], &u);
    }
    return nodes;
}

static int run_perft_suite(void) {
    static const uint64_t exp_start[5] = { 20, 400, 8902, 197281, 4865609 };
    static const uint64_t exp_kiwi[4]  = { 48, 2039, 97862, 4085603 };
    Board b;
    int fail = 0;

    printf("KELL_CHESS_PERFT | Atom16_TT=%zuB (%u entries) | FIDE exactness proof\n",
           sizeof(ChessTTAtom16), TT_SIZE);
    board_from_fen(&b, "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1");
    for (int d = 1; d <= 5; d++) {
        double t0 = now_sec();
        uint64_t n = perft(&b, d);
        double dt = now_sec() - t0;
        int ok = (n == exp_start[d - 1]);
        if (!ok) fail++;
        printf("  startpos d=%d | nodes=%10llu (exp=%10llu) | %s | %.2f M_nodes/s (%.3fs)\n",
               d, (unsigned long long)n, (unsigned long long)exp_start[d - 1],
               ok ? "EXACT" : "FAIL", dt > 0 ? n / dt / 1e6 : 0.0, dt);
    }
    board_from_fen(&b, "r3k2r/p1ppqpb1/bn2pnp1/3PN3/1p2P3/2N2Q1p/PPPBBPPP/R3K2R w KQkq - 0 1");
    for (int d = 1; d <= 4; d++) {
        double t0 = now_sec();
        uint64_t n = perft(&b, d);
        double dt = now_sec() - t0;
        int ok = (n == exp_kiwi[d - 1]);
        if (!ok) fail++;
        printf("  kiwipete d=%d | nodes=%10llu (exp=%10llu) | %s | %.2f M_nodes/s (%.3fs)\n",
               d, (unsigned long long)n, (unsigned long long)exp_kiwi[d - 1],
               ok ? "EXACT" : "FAIL", dt > 0 ? n / dt / 1e6 : 0.0, dt);
    }
    printf("PERFT_VERDICT=%s\n", fail == 0 ? "PERFT_ALL_PASS" : "PERFT_FAIL");
    return fail ? 1 : 0;
}

static int run_bench_suite(int ms_per_move) {
    printf("KELL_CHESS_BENCH | Atom16_TT=64MB | ms=%d\n", ms_per_move);
    /* 1) Tactical Mate / Winning Tactic Suite */
    struct { const char *name; const char *fen; const char *expect; } puzzles[5] = {
        {"MateIn1_BackRank", "6k1/5ppp/8/8/8/8/5PPP/3R2K1 w - - 0 1", "d1d8"},
        {"MateIn2_Morphy",   "r2qkb1r/pp2nppp/3p4/2pNN1B1/2BnP3/3P4/PPP2PPP/R2bK2R w KQkq - 1 1", "d5f6"},
        {"MateIn2_Smother",  "r1b1kb1r/pppp1ppp/5q2/4n3/3KP3/2N3PN/PPP4P/R1BQ1B1R b kq - 0 1", "f8c5"},
        {"MateIn2_Sac",      "2bqkbn1/2pppp2/np2N3/r3P1p1/p2N2B1/5Q2/PPPPKPP1/RNB2r2 w - - 0 1", "f3f7"},
        {"WinQueen_Fork",    "r1bqk2r/pppp1ppp/2n2n2/2b1p2Q/2B1P3/8/PPPP1PPP/RNB1K1NR w KQkq - 4 4", "h5f7"},
    };
    int solved = 0;
    for (int i = 0; i < 5; i++) {
        Board b;
        board_from_fen(&b, puzzles[i].fen);
        int sc = 0, dp = 0; uint64_t nd = 0;
        double t0 = now_sec();
        uint16_t mv = search_best(&b, ms_per_move, 20, &sc, &dp, &nd);
        double dt = now_sec() - t0;
        char u[8]; move_to_uci(mv, u);
        int ok = (strcmp(u, puzzles[i].expect) == 0);
        if (ok) solved++;
        printf("  TACTIC %-16s | best=%s (exp=%s) | %s | score=%+6d d=%2d | %.2f M_nodes/s\n",
               puzzles[i].name, u, puzzles[i].expect, ok ? "SOLVED" : "ALT",
               sc, dp, dt > 0 ? nd / dt / 1e6 : 0.0);
    }

    /* 2) Live 6-Game Match: Kell Chess vs Textbook 1-Ply Greedy ALGO (alternating colors) */
    int kell_w = 0, draws = 0, algo_w = 0;
    uint64_t rng = 0x1122334455667788ULL;
    for (int g = 0; g < 6; g++) {
        Board b;
        board_from_fen(&b, "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1");
        int kell_side = g & 1;
        int result = 0; /* +1 kell, -1 algo, 0 draw */
        for (int ply = 0; ply < 220; ply++) {
            uint16_t mv = (b.side == kell_side)
                ? search_best(&b, ms_per_move / 3 > 25 ? ms_per_move / 3 : 25, 10, NULL, NULL, NULL)
                : algo_greedy_move(&b, &rng);
            if (!mv) {
                int in_chk = is_attacked(&b, ctz64(b.bb[b.side][KING]), b.side ^ 1);
                if (in_chk) result = (b.side == kell_side) ? -1 : 1;
                else result = 0;
                break;
            }
            Undo u;
            make_move(&b, mv, &u);
            if (b.halfmove >= 100) { result = 0; break; }
        }
        if (result > 0) kell_w++; else if (result < 0) algo_w++; else draws++;
    }
    printf("MATCH_VS_ALGO_GREEDY games=6 | KELL_WINS=%d DRAWS=%d ALGO_WINS=%d | tactics=%d/5\n",
           kell_w, draws, algo_w, solved);
    return (kell_w >= 5 && algo_w == 0) ? 0 : 1;
}

static void run_uci(void) {
    Board b;
    board_from_fen(&b, "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1");
    char line[4096];
    while (fgets(line, sizeof(line), stdin)) {
        if (!strncmp(line, "uci", 3) && (line[3] == '\n' || line[3] == '\r' || line[3] == 0)) {
            printf("id name KellChess_Atom16_v1\nid author George_HM1_BrianKing\nuciok\n");
            fflush(stdout);
        } else if (!strncmp(line, "isready", 7)) {
            printf("readyok\n"); fflush(stdout);
        } else if (!strncmp(line, "ucinewgame", 10)) {
            memset(g_tt, 0, TT_SIZE * sizeof(ChessTTAtom16));
        } else if (!strncmp(line, "position ", 9)) {
            char *p = line + 9;
            if (!strncmp(p, "startpos", 8)) {
                board_from_fen(&b, "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1");
                p += 8;
            } else if (!strncmp(p, "fen ", 4)) {
                p += 4;
                board_from_fen(&b, p);
            }
            char *mp = strstr(p, "moves ");
            if (mp) {
                mp += 6;
                while (*mp) {
                    while (*mp == ' ') mp++;
                    if (!*mp || *mp == '\n' || *mp == '\r') break;
                    uint16_t m = parse_uci_move(&b, mp);
                    if (m) { Undo u; make_move(&b, m, &u); }
                    while (*mp && *mp != ' ' && *mp != '\n' && *mp != '\r') mp++;
                }
            }
        } else if (!strncmp(line, "go", 2)) {
            int mt = 300, md = 18;
            char *p;
            if ((p = strstr(line, "movetime "))) mt = atoi(p + 9);
            if ((p = strstr(line, "depth "))) { md = atoi(p + 6); mt = 30000; }
            int sc = 0, dp = 0; uint64_t nd = 0;
            uint16_t best = search_best(&b, mt, md, &sc, &dp, &nd);
            char u[8]; move_to_uci(best, u);
            printf("info depth %d score cp %d nodes %llu\nbestmove %s\n", dp, sc, (unsigned long long)nd, u);
            fflush(stdout);
        } else if (!strncmp(line, "quit", 4)) {
            break;
        }
    }
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    init_tables();
    g_tt = (ChessTTAtom16 *)calloc(TT_SIZE, sizeof(ChessTTAtom16));
    if (!g_tt) return 1;

    const char *mode = (argc >= 2) ? argv[1] : "bench";
    int rc = 0;
    if (strcmp(mode, "perft") == 0) {
        rc = run_perft_suite();
    } else if (strcmp(mode, "uci") == 0) {
        run_uci();
    } else if (strcmp(mode, "move") == 0 && argc >= 3) {
        Board b;
        if (!board_from_fen(&b, argv[2])) { fprintf(stderr, "BAD_FEN\n"); free(g_tt); return 2; }
        int ms = (argc >= 4) ? atoi(argv[3]) : 400;
        int sc = 0, dp = 0; uint64_t nd = 0;
        double t0 = now_sec();
        uint16_t mv = search_best(&b, ms, 20, &sc, &dp, &nd);
        double dt = now_sec() - t0;
        char u[8]; move_to_uci(mv, u);
        printf("KELL_CHESS_MOVE best=%s score_cp=%+d depth=%d nodes=%llu speed=%.2fM/s ms=%.1f\n",
               u, sc, dp, (unsigned long long)nd, dt > 0 ? nd / dt / 1e6 : 0.0, dt * 1000.0);
    } else {
        int ms = (argc >= 3) ? atoi(argv[2]) : 250;
        rc = run_bench_suite(ms);
    }
    free(g_tt);
    return rc;
}
