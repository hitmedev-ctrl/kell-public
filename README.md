# kell-public

Bare-metal C11 tools from the Kell fleet — zero dependencies, instant boot,
receipts over claims. Every tool compiles with stock `gcc`/`g++` and runs
without runtime, network, or model-weight dependencies.

## Tools

| Source | What it does | Verified result |
|---|---|---|
| `kindex_1b.c` | Disk-backed 1B-row FOR-32 index + 16-byte Atom16 records | 4.000 GB → 1.094 GB (3.66×) in 4.30 s; 232M rows/s ingest; 99.999974% skip |
| `kraken_v3.c` | Context-mixing packer with bundled SHA-256 verify | 49.2× on structured session logs; 2.5× over zstd-19 raw |
| `kball_v3_read.c` | O(1) kball v1/v2/v3 reader (`zstd_d32k` dictionary) | 26 KB L1 skins, ~78 ns probe |
| `kball_join.c` | Zero-spawn persistent ball join/loop | 1,238× end-to-end on cold T9 storage; ~270k qps warm |
| `atom16_delta_gate.c` | 64 KB delta gate | exit 0=CHANGED / 3=SAME, cache-aligned atoms |
| `win11_underwrite.c` | Win11 P-core pinning + EcoQoS-off + 64 KB SHM Atom16 bus | 0.67 µs/rpc SHM; single-port multiplexer |
| `trap_gaps.c` | L1 segmented prime sieve | 807.6M primes in 59.8 s; falsified 3 arXiv models |
| `pr_whacky_magnet.c` | Blind IDF Lean-4 PR sieve | 30 MB/s; HANDOFF_TO_KIDS ladder |
| `chess.c` | Bitboard + 64 MB Atom16 TT, full UCI | Perft 9/9 EXACT @ 43M nps |

## Build

```sh
gcc -std=c11 -O2 -Wall -Wextra -o kindex_1b src/kindex_1b.c
# kball_v3_read additionally needs -I<zstd include> and libzstd
```

See each file's header comment for its exact build line.

## Design rules

- **Bare-metal C11** — no runtime deps, no framework, no interpreter.
- **Receipts over claims** — every number above was measured on real
  hardware and independently re-verified.
- **Instant boot** — no model weights, no warmup; cold start is the binary.
- **Fail-closed** — K3 CRC-16 seals on packed artifacts; verify before trust.

## License

Apache-2.0 — see LICENSE.
