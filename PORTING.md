# Platform support

| Tool | Linux (x86-64) | Windows | Notes |
|---|---|---|---|
| `kindex_1b.c` | needs port (MapViewOfFile) | yes | mmap() port is straightforward |
| `kraken_v3.c` | needs port | yes | Win32 file/console APIs |
| `kball_v3_read.c` | needs port | yes | bcrypt + bundled zstd dll |
| `kell_time.h` shim | n/a | n/a | POSIX bridge: QPC timing + FindFirstFileA via dirent |
| `kball_join.c` | yes* | yes | *patched to kell_time.h; verify on target |
| `atom16_delta_gate.c` | yes | yes | pure C11 (no shim needed) |
| `win11_underwrite.c` | NO | yes | Windows-only by design |
| `trap_gaps.c` | yes* | yes | *patched to kell_time.h; -lm |
| `pr_whacky_magento.c` → `pr_whacky_magnet.c` | yes | yes | pass `--dir` |
| `chess.c` | yes* | yes | *patched to kell_time.h; UCI on stdin |

## Linux quickstart (tested target: EndeavourOS, x86-64)

```sh
sudo pacman -S gcc make          # or: sudo dnf install gcc
cd kell-public

# guaranteed portable set
gcc -std=c11 -O2 -Wall -Wextra -o trap_gaps src/KIDS_KELL_TRAP_GAPS_14.c -lm
# patched tools include src/kell_time.h automatically (same dir)
gcc -std=c11 -O2 -Wall -Wextra -o chess src/KIDS_KELL_CHESS.c -lm
gcc -std=c11 -O2 -Wall -Wextra -o delta_gate src/KIDS_ATOM16_DELTA_GATE.c
gcc -std=c11 -O2 -Wall -Wextra -o pr_magnet src/KIDS_KELL_PR_WHACKY_MAGNET.c

./trap_gaps --help                # 807.6M primes / 59.8s class sieve
./chess                             # UCI: try `position startpos` `go perft 5`
```

Kaby Lake i3 (AVX2, no AVX-512) is fine — tools target baseline x86-64.
32 GB RAM is far above every tool's footprint (largest ~64 MB TT).
