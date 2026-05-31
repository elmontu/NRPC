# RobustNRPC

A C++14 reference implementation of **Robust Noise-aware Ramp Polar Codes** —
a storage construction that combines an information-theoretic linear ramp
secret-sharing layer with a key-dependent polar-coded sanitisation layer for
long-term storage of cryptographic shares on noisy media.

The construction targets the dual problem of (i) information-theoretic
confidentiality up to a configurable threshold and (ii) bit-error correction
under realistic media degradation, without relying on present-day
computational hardness for secrecy.

See the companion paper: *"Information-Theoretic Privacy for Long-Term Share
Storage on Noisy Media"* (E.X. Huang, H. Wang, K.-Y. Lam).

## What this repository contains

| File                | Purpose                                            |
| ------------------- | -------------------------------------------------- |
| `RobustNRPC.hpp/cpp`| Library implementation (encode / decode API)       |
| `main.cpp`          | Single-payload roundtrip demo (`demo` executable)  |
| `full_suite.cpp`    | Full evaluation suite (`full_suite` executable)    |
| `plot.py`           | Reproduces the paper's figures from CSV output     |
| `CMakeLists.txt`    | Build configuration                                |
| `requirements.txt`  | Python deps for `plot.py`                          |

## Dependencies

Both must be present before invoking CMake.

### AFF3CT (polar codec)

This project links against AFF3CT 4.1.0 as a static library. Build AFF3CT
from source and tell CMake where it lives via `AFF3CT_ROOT`:

```bash
# 1. Fetch and build AFF3CT (one-time setup).
git clone --recursive https://github.com/aff3ct/aff3ct.git
cd aff3ct
mkdir build && cd build
cmake .. -DAFF3CT_COMPILE_STATIC_LIB=ON
make -j

# 2. Point this project at it.
export AFF3CT_ROOT=/absolute/path/to/aff3ct
```

If you have a different AFF3CT version, pass `-DAFF3CT_LIB_NAME=aff3ct-X.Y.Z`
to `cmake` (matching the library file `libaff3ct-X.Y.Z.a` inside
`$AFF3CT_ROOT/build/lib/`).

### libsodium

For BLAKE2b session-key derivation and ChaCha20 PRG masking.

| Platform        | Install command                                    |
| --------------- | -------------------------------------------------- |
| Ubuntu / Debian | `sudo apt install libsodium-dev pkg-config`        |
| Arch / Manjaro  | `sudo pacman -S libsodium pkgconf`                 |
| macOS (Homebrew)| `brew install libsodium pkg-config`                |
| Fedora / RHEL   | `sudo dnf install libsodium-devel pkgconfig`       |

Windows is supported only via WSL at present (`full_suite.cpp` uses
`getrusage`, which is guarded but unavailable on native MSVC).

## Build

```bash
cmake -S . -B build -DAFF3CT_ROOT=$AFF3CT_ROOT
cmake --build build -j
```

This produces two executables in `build/`:

- `build/demo` — 1 MB payload round-trip, prints encode/decode throughput.
- `build/full_suite` — full evaluation suite (reliability waterfall, burst
  sweep, throughput, latency, ramp-overhead sweep, forgery test). Writes
  `results_*.csv` next to where it's invoked.

### Build options

| Option                     | Default | Effect                                        |
| -------------------------- | ------- | --------------------------------------------- |
| `-DAFF3CT_ROOT=…`          | env var | Path to AFF3CT source tree                    |
| `-DAFF3CT_LIB_NAME=…`      | `aff3ct-4.1.0` | Static-library base name              |
| `-DROBUSTNRPC_NATIVE_ARCH=OFF` | `ON` | Drop `-march=native` for portable builds   |
| `-DCMAKE_BUILD_TYPE=Debug` | Release | Disable `-O3`, enable assertions              |

## Run

```bash
./build/demo
./build/full_suite              # ~5 minutes; writes results_*.csv
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python plot.py                  # produces fig_*.pdf from results_*.csv
```

## API at a glance

```cpp
#include "RobustNRPC.hpp"

// (n=5 shares, t1=1 privacy threshold, k_recon=4 reconstruction threshold,
//  N=2048 polar block, K_phy=1024 polar info bits, list size 8)
RobustNRPC codec(5, 1, 4, 2048, 1024, 8);

// Convenience form — generates a random nonce internally.
auto [shares, nonce] = codec.encode(plaintext);

// Explicit form — caller is responsible for nonce uniqueness per payload.
auto shares2 = codec.encode(plaintext, my_nonce);

// Decode is identical for both forms.
auto recovered = codec.decode(shares, nonce);
```

The 16-byte nonce is **public** and must be stored alongside the shares —
`decode` re-derives the session key as `K = BLAKE2b(nonce, key=master_key)`.

## Known limitations

- **AFF3CT pointer leak.** AFF3CT 4.1.0's Encoder/Decoder factory builders
  return owning raw pointers that double-free at process exit when we
  `delete` them. We delete the CRC (safe) and document the encoder/decoder
  leak in `~PolarWorker`. Expect ASAN/Valgrind to flag a few KB of leaked
  memory per codec instance.
- **Hard-decision LLRs.** The decoder maps stored hard bits to ±4 LLR. True
  soft information from the storage medium (e.g., NAND read margins) is not
  supported — would buy ~1.5–2 dB additional waterfall headroom.
- **Windows native (MSVC).** Not currently supported. Build on WSL or Linux.

## Citation

If you use this code in academic work, please cite the paper (see
`CITATION.cff`).

## License

MIT (see [LICENSE](LICENSE)).
