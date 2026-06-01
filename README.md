# RobustNRPC

A C++14 reference implementation of **Robust Noise-aware Ramp Polar Codes** —
a coded threshold secret-sharing construction that combines an
information-theoretic linear ramp layer with a key-dependent polar-coded
sanitisation layer, for storage and transmission of cryptographic shares
on noisy or intercept-vulnerable media.

The construction simultaneously delivers three properties that no extant
primitive provides at once on a single share:

1. **Information-theoretic confidentiality** against any coalition of
   ≤ `t₁` shareholders.
2. **Threshold reconstruction** from any `k` of `n` shares.
3. **Per-share bit-error tolerance** (CA-SCL polar decoding + outer CRC).

Companion paper: *"Information-Theoretic Privacy for Long-Term Share
Storage on Noisy Media"* (E. X. Huang, H. Wang, K.-Y. Lam).

---

## Table of contents

- [Repository layout](#repository-layout)
- [Library architecture](#library-architecture)
- [Threat model](#threat-model)
- [Dependencies](#dependencies)
- [Build](#build)
- [Run](#run)
- [Tests](#tests)
- [API at a glance](#api-at-a-glance)
- [Constructor contract](#constructor-contract)
- [Pipeline summary](#pipeline-summary)
- [Performance](#performance)
- [Known limitations](#known-limitations)
- [Extension points](#extension-points)
- [Citation](#citation)
- [License](#license)

---

## Repository layout

```
RobustNRPC.hpp                  # public API (one header)
src/
  RobustNRPC.cpp                # public class implementation
  internal/                     # implementation modules (not for direct inclusion)
    constants.hpp               # file-scope sizes (nonce, key, header)
    gf256.{hpp,cpp}             # GF(2⁸) tables + AVX2/scalar MAC
    keyed_concealer.{hpp,cpp}   # the cryptographic bridge (mask + interleaver)
    polar_worker.{hpp,cpp}      # AFF3CT-facing per-share polar codec
    thread_pool.{hpp,cpp}       # internal NRPCThreadPool for encode/decode fan-out
main.cpp                        # demo: 1 MB roundtrip → 'demo' executable
full_suite.cpp                  # evaluation harness → 'full_suite' executable
tests/
  test_robustnrpc.cpp           # 24 property tests on the public API
  test_keyed_concealer.cpp      # 12 property tests on the bridge module
plot.py                         # reproduces paper figures from results_*.csv
requirements.txt                # Python deps for plot.py
CMakeLists.txt                  # build configuration (CTest-enabled)
CITATION.cff
LICENSE                         # MIT
```

All internal headers live in the `nrpc::detail::` namespace. Consumers
include `RobustNRPC.hpp` only; the `src/internal/` directory is private
to the library implementation.

## Library architecture

The codec is a four-stage pipeline, each stage as a separate module:

```
            ┌───────────────────┐
   secret → │  RobustNRPC       │  (public API; src/RobustNRPC.cpp)
            │  ─ ramp pad       │
            │  ─ MDS / Cauchy   │
            │  ─ header build   │      thread pool dispatches per-share work
            └─────────┬─────────┘
                      │
                      ▼  one task per share
            ┌───────────────────┐
            │  PolarWorker      │  (src/internal/polar_worker.cpp)
            │  ─ CRC32 + polar  │   wraps AFF3CT factories
            │    encode/decode  │
            └─────────┬─────────┘
                      │
                      ▼  per (share, block)
            ┌───────────────────┐
            │  KeyedConcealer   │  (src/internal/keyed_concealer.cpp)
            │  ─ keyed mask     │   ChaCha20-derived
            │  ─ keyed perm     │   ChaCha20-derived (Fisher–Yates)
            └─────────┬─────────┘
                      │
                      ▼
                  byte share
```

The **`KeyedConcealer`** module is the load-bearing novelty: it conceals
the structure of *any* linear codeword (the polar code is the default,
but the abstraction admits Reed–Solomon, RM, etc.) from observers
without the per-payload session key. Its security reduction (paper
Lemmas 2/3/5) bounds adversary distinguishing advantage by the PRF /
PRP advantages of the underlying ChaCha20 stream.

`PolarWorker` owns the AFF3CT CRC + Encoder + Decoder factory pointers
(one worker per share). `RobustNRPC::encode` / `::decode` use the
internal `NRPCThreadPool` to fan share-level work across cores.

## Threat model

| Adversary capability | Resistance |
|---|---|
| Passively observe ≤ `t₁` shares | **Information-theoretic** — no information about the secret leaks |
| Passively observe `t₁ < m ≤ n` shares | Computational — distinguishing advantage bounded by `m·(Adv^PRF + Adv^PRP)` of the ChaCha20-derived mask + permutation |
| Forge a share (random bytes) | Rejected by 16-byte header Rep_3 + CRC16 outer + CRC32 inner with overwhelming probability |
| Flip up to BER ≈ 10⁻²–10⁻³ on each share's bits | Recovered by CA-SCL list-8 polar decoder up to the waterfall point of the (N=2048, K_phy=1024) construction |
| Substitute up to `n − k` shares | Rejected by CRC16 outer; decoder skips bad shares and proceeds with surviving k |
| Adaptive coalitions, side-channel leakage, quantum-capable attacker | **Out of scope** for the current implementation; see "Extension points" |

The 16-byte nonce is **public**. Session-key derivation is
`K = BLAKE2b(nonce, key=master_key)`; the master key never leaves the
codec process. The codec is **move-only** — `worker_pool` and `pool_`
own unique resources.

## Dependencies

Both must be present before invoking CMake.

### AFF3CT 4.1.0 (polar codec)

This project links against AFF3CT 4.1.0 as a static library. Build
AFF3CT from source and tell CMake where it lives via `AFF3CT_ROOT`:

```bash
# 1. Fetch and build AFF3CT (one-time setup).
git clone --recursive https://github.com/aff3ct/aff3ct.git
cd aff3ct
git checkout v4.1.0
mkdir build && cd build
cmake .. -DAFF3CT_COMPILE_STATIC_LIB=ON \
         -DAFF3CT_COMPILE_EXE=OFF       \
         -DCMAKE_BUILD_TYPE=Release
make -j

# 2. Point this project at it.
export AFF3CT_ROOT=/absolute/path/to/aff3ct
```

If you used a shallow clone (no git tags), pass
`-DAFF3CT_OVERRIDE_VERSION=v4.1.0-0 -DSPU_OVERRIDE_VERSION=v1.0.0-0` to
the AFF3CT cmake invocation; in that case the produced library is
`libaff3ct-4.1.0-0.a` and you must also pass
`-DAFF3CT_LIB_NAME=aff3ct-4.1.0-0` when configuring this project.

### libsodium (BLAKE2b + ChaCha20)

| Platform        | Install command                              |
| --------------- | -------------------------------------------- |
| Ubuntu / Debian | `sudo apt install libsodium-dev pkg-config`  |
| Arch / Manjaro  | `sudo pacman -S libsodium pkgconf`           |
| macOS (Homebrew)| `brew install libsodium pkg-config`          |
| Fedora / RHEL   | `sudo dnf install libsodium-devel pkgconfig` |

Windows native (MSVC) is not currently supported — build on WSL2 or
Linux. `full_suite.cpp` uses `getrusage`, which is guarded but
unavailable on native MSVC.

## Build

```bash
cmake -S . -B build -DAFF3CT_ROOT=$AFF3CT_ROOT -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

This produces four artefacts in `build/`:

| Artefact | Type | Description |
|---|---|---|
| `libnrpc_lib.a` | static library | The codec; consumers link against this |
| `demo` | executable | 1 MB single-payload roundtrip; prints encode/decode throughput |
| `full_suite` | executable | Full evaluation suite (reliability waterfall, burst sweep, throughput, latency, ramp overhead, forgery test). Writes `results_*.csv` |
| `test_robustnrpc` | executable | 24 property tests on the public API |
| `test_keyed_concealer` | executable | 12 property tests on the `KeyedConcealer` module |

### Build options

| Option | Default | Effect |
|---|---|---|
| `-DAFF3CT_ROOT=…` | env var | Path to AFF3CT source tree |
| `-DAFF3CT_LIB_NAME=…` | `aff3ct-4.1.0` | Static-library base name (override if AFF3CT was built with `-DAFF3CT_OVERRIDE_VERSION=…`) |
| `-DROBUSTNRPC_NATIVE_ARCH=OFF` | `ON` | Drop `-march=native` for portable builds |
| `-DCMAKE_BUILD_TYPE=Debug` | Release | Disable `-O3`, enable assertions |

## Run

```bash
./build/demo
./build/full_suite              # ~5 minutes; writes results_*.csv
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python plot.py                  # produces fig_*.pdf from results_*.csv
```

`demo` output (example, 24-core box):

```
===========================================
   C++ SECURE ROBUST NRPC (Product Grade)
===========================================
Payload: 1.04858 MB
Encode:  14.5 MB/s (Secure)
Decode:  4.0 MB/s  (Secure)
[OK] VERIFIED: IT-Security & Integrity Checks passed.
```

## Tests

```bash
cd build
ctest --output-on-failure
# or per-suite:
./test_robustnrpc
./test_keyed_concealer
```

Both targets register as CTest tests (`robustnrpc_unit`,
`keyed_concealer_unit`) and complete in well under a second together.

### `test_robustnrpc` (24 tests)

Constructor input validation:

- `n = 0`, `k_recon > n`, `k_recon = 0`, `k_recon < 2·t₁`, `t₁ < 0`,
  `polar_n` not a power of two, `polar_k` out of bounds,
  `list_size` not a power of two, `master_key` wrong size,
  nonce wrong size on encode, nonce wrong size on decode.

Decode robustness:

- Insufficient shares (< `k_recon`) → throws.
- Empty shares vector → throws.
- Wrong nonce *content* (correct size) → rejected by Rep_3 gate.
- Inconsistent share sizes → handled (either decodes from survivors or
  throws, never crashes).

Roundtrips:

- 16-byte secret, 4 KB pseudo-random secret, empty secret.

Fault tolerance:

- One share dropped → decodes from the remaining `k`.
- One share fully corrupted (every byte XOR 0xFF) → rejected by CRC,
  decodes from survivors.
- Two shares corrupted (exceeds `n − k`) → fails correctly.

Forgery rejection:

- `k_recon` shares of random bytes → rejected by Rep_3 header gate.

Other:

- Ramp-pad randomisation: two encodes under the same `(master_key,
  nonce, secret)` produce different shares (the t₁ random rows are
  freshly sampled per encode); both decode to the original secret.
- Encode-generated nonce: returned nonce is exactly 16 bytes and
  non-zero (CSPRNG-derived).

### `test_keyed_concealer` (12 tests)

Targets the `KeyedConcealer` module in isolation. Properties verified:

- Roundtrip: `reveal(conceal(x)) == x` for random and all-zero codewords.
- Statelessness: identical `(key, share_idx, block_idx, codeword)` →
  byte-identical output.
- Bit-error non-amplification: one flipped bit in the concealed share
  produces exactly one flipped bit in the canonical output.
- Permutation correctness: the keyed permutation is a valid bijection
  of `[0, N)`.
- Mask balance: Hamming weight of the mask stream ≈ N/2 (verified
  at N = 4096 within a ±5% band).
- Label separation: mask stream and permutation stream are
  uncorrelated (different ChaCha20 nonce labels).
- Key, share-idx, and block-idx separation: each gives ~N/2 Hamming
  distance from the baseline, confirming independent keystreams.
- Input validation: `N ≤ 0` rejected; key of length ≠ 32 rejected;
  empty key rejected.

## API at a glance

```cpp
#include "RobustNRPC.hpp"

// (n=5 shares, t1=1 privacy threshold, k_recon=4 reconstruction threshold,
//  polar_n=2048, polar_k=1024, list_size=8,
//  master_key=auto-generated, eb_n0_db=2.5 design SNR)
RobustNRPC codec(5, 1, 4, 2048, 1024, 8);

// Convenience form — codec generates a fresh 16-byte nonce internally.
auto [shares, nonce] = codec.encode(plaintext);

// Explicit form — caller is responsible for nonce uniqueness per payload.
auto shares2 = codec.encode(plaintext, my_nonce);

// Decode is identical for both forms; pass the public nonce back in.
auto recovered = codec.decode(shares, nonce);
```

The 16-byte nonce is **public** and must be stored alongside the shares.
`decode` re-derives the session key as `K = BLAKE2b(nonce, key=master_key)`.

The codec is **move-only**:

```cpp
RobustNRPC codec(/* … */);
RobustNRPC moved = std::move(codec);    // OK
RobustNRPC copy  = codec;               // compile error (deleted)
```

## Constructor contract

The constructor validates all inputs and throws `std::invalid_argument`
on violations — no silent fallbacks:

| Parameter   | Constraint |
|-------------|-----|
| `n`         | `>= 1` and `n + k_recon <= 256` (GF(2⁸) Cauchy bound) |
| `k_recon`   | `>= 1`, `<= n`, `>= 2 · t₁` (ramp soundness, paper §4) |
| `t₁`        | `>= 0` |
| `polar_n`   | positive power of two |
| `polar_k`   | `INTERNAL_CRC_BITS (32) < polar_k < polar_n` |
| `list_size` | positive power of two (CA-SCL list size) |
| `master_key`| empty (auto-generate via libsodium CSPRNG) **or** exactly 32 bytes |
| `eb_n0_db`  | polar design SNR in dB (default 2.5) |

`encode(secret, nonce)` and `decode(shares, nonce)` additionally enforce
that `nonce.size() == 16` and the internally-derived session key is
exactly 32 bytes.

## Pipeline summary

**Encode** of secret `s ∈ {0,1}^*`:

1. Pad `s` into a `k_recon × chunk_size` byte matrix; the last `t₁`
   rows are fresh random bytes from libsodium's CSPRNG (paper Lemma 1).
2. Apply Cauchy MDS over GF(2⁸): `mds_shares[i] = ∑_j G[i][j] · row_j`
   for `i ∈ [n]`. AVX2 PSHUFB inner loop; scalar fallback.
3. Per share `i` (parallel via `NRPCThreadPool`):
   a. Compute CRC16 over the MDS share for the outer integrity check.
   b. Run `PolarWorker[i].encode_buffer`: CRC32-aided polar encode →
      `KeyedConcealer::conceal_bits` (XOR with keyed mask z_K[i], apply
      keyed permutation π_K[i]) → pack to bytes.
   c. Build 16-byte header `[secret_len(4) | chunk_size(4) | CRC16(2) | id(1) | reserved(5)]`.
   d. Rep_3 byte-protect the header → ChaCha20-mask it under label=2.
   e. Concatenate: `share[i] = encrypted_header || codeword_bytes`.

**Decode** with input shares + 16-byte nonce:

1. Re-derive session key from the master key + nonce.
2. Scan input shares to recover metadata: try each candidate id
   `0..n_shares-1` against each share's first 48 bytes, accepting the
   first where the Rep_3 majority passes (≤ 25% no-majority triplets)
   AND `recovered_header[10] == candidate_id`.
3. Per share (parallel): identify share id via the header, run
   `PolarWorker.decode_buffer` (unpack → `KeyedConcealer::reveal_bits` →
   ±4 LLRs → CA-SCL list-8 decode), check CRC16 against the header.
   Surviving shares are added to a thread-safe `valid_shares` vector.
4. Sort `valid_shares` by id, keep the first `k_recon`.
5. Invert the corresponding `k_recon × k_recon` submatrix of the Cauchy
   `G` via Gauss–Jordan over GF(2⁸); apply to recover the augmented
   secret matrix in parallel (AVX2 PSHUFB MAC again).
6. Return the first `secret_len` bytes.

## Performance

Measured on a 24-core x86_64 (Linux, AFF3CT 4.1.0, libsodium 1.0.18,
gcc 13.3.0, `-O3 -march=native`):

| Stage | Throughput |
|---|---|
| Encode (1 MB payload) | ≈ 14 MB/s |
| Decode (1 MB payload) | ≈ 4 MB/s |

Encode is bottlenecked by polar encoding + keystream generation per
share; decode is bottlenecked by the polar SCL list-8 decoder. The
asymmetry is expected.

Wall-time examples at the default parameter point
`(n=5, t₁=1, k=4, N=2048, K_phy=1024, L=8)`:

| Payload | Encode | Decode |
|---|---|---|
| 16 B    | < 1 ms  | < 1 ms  |
| 4 KB    | < 1 ms  | ~2 ms   |
| 1 MB    | ~70 ms  | ~250 ms |
| 100 MB  | ~7 s    | ~25 s   |

For higher throughput, see the **Extension points** section below.

## Known limitations

- **AFF3CT pointer leak.** AFF3CT 4.1.0's `Encoder_polar` /
  `Decoder_SIHO` factory builders return owning raw pointers that
  double-free at process exit when we `delete` them. We delete the
  CRC (safe) and document the encoder/decoder leak in
  `~PolarWorker`. ASAN / Valgrind will flag a few KB of leaked memory
  per codec instance, bounded by `n_shares × #codecs_constructed`.
- **Hard-decision LLRs.** The decoder maps stored hard bits to ±4 LLR.
  True soft information from the storage / channel (e.g., NAND read
  margins, AWGN log-likelihoods) is not exposed — would buy roughly
  1.5–2 dB of additional waterfall headroom.
- **Windows native (MSVC).** Not currently supported. Build on
  WSL2 or Linux.
- **Throughput ceiling.** ~14 MB/s encode is fine for LEO-class
  satellite downlinks (~100 Mbps) and any storage workload, but well
  under high-end GEO / inter-satellite link rates. SIMD / GPU
  acceleration of the polar SCL and the GF(2⁸) MAC is future work.

## Extension points

The modular layout under `src/internal/` is designed so future inner
codes and security extensions plug in without touching the public API.

- **Alternate inner codes.** `KeyedConcealer::conceal_bits` /
  `reveal_bits` operate on `int*` bit arrays of length `N`; any linear
  code that produces an `N`-bit codeword can wrap them. A folded
  Reed–Solomon variant (for adversarial-error tolerance) or a
  Reed–Muller variant (for hardware-friendly decoding) can replace
  `PolarWorker` with no changes elsewhere.
- **Alternate ramp layers.** The Cauchy MDS in `src/RobustNRPC.cpp`
  could be replaced with an algebraic-geometry ramp for
  local-leakage-resilience over a constant-size alphabet.
- **Alternate PRFs.** `KeyedConcealer` uses ChaCha20 via libsodium.
  Swapping in an LWE-based PRF (BPR-LWR) for post-quantum hardness is
  localized to `keyed_concealer.cpp` and a single internal helper.
- **Threshold encode / decode.** The current `encode` runs in one
  process with the master key in memory. An MPC variant — using DPF
  for the keystream, secret-shared shuffle for the permutation, and
  Shamir-shared master key — is a known research direction; the
  modular layout means the substitution is in `keyed_concealer.cpp`
  and the thread-pool dispatch in `RobustNRPC.cpp`.
- **Proactive share refresh.** HJKY-style ramp-row refresh plus
  session-key rotation can be added as a free function `refresh_share`
  in the public header; no internal changes needed beyond the helper.

## Citation

If you use this code in academic work, please cite the paper (see
`CITATION.cff`).

## License

MIT — see [LICENSE](LICENSE).
