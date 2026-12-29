# RSA-2048 DKIM Signing & Verification Engineering Review

**Status:** Internal defensive engineering review (baseline `origin/main` `d74854e`).  
**Audit disclaimer:** This document records an internal code review, compiler disassembly check, hardening pass, and expanded regression test suite. **It does not replace an independent external cryptographic firm audit.**

## Scope & Environment

Reviewed components:
- `pkg/ossl/rsa_lanes.h` — AArch64 NEON 2-lane radix-$2^{29}$ Montgomery arithmetic and portable 128-bit C scalar 11-limb Montgomery arithmetic (for 3-prime RSA-2048 `p3`)
- `pkg/ossl/rsa_fast.h` — RSA-2048 key preparation, blinding, CRT recombination, PKCS#1 v1.5 framing, public-key self-verification, and portable OpenSSL fallback (`RSA_NO_LANES`)
- `pkg/ossl/ossl_shim.c` — PEM key loading, startup benchmark/agreement gate (`choose_signer`), bounded concurrent signing slot pool (`SIGNERS = 32`), and OpenSSL fallback
- `pkg/ossl/verify_shim.c` — Inbound DKIM RSA-SHA256 DER SPKI and Ed25519 verification with bounded per-thread cache
- `pkg/ossl/ossl.blood`, `pkg/ossl/signer.blood`, `pkg/dkim/*` — Blood FFI wrappers, `RsaSigner`/`DkimVerifier` layers, and RFC 6376 canonicalization/signing

Verification environment:
- Linux `aarch64` (`ubuntu:24.04` container)
- `Ubuntu clang version 18.1.3` (including `-fno-gnu-inline-asm` for external Blood consumer builds)
- `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0`
- `OpenSSL 3.0.13`
- `Blood 0.0.23`

---

## 1. Constant-Time Codegen Verification (Linux arm64)

`pkg/ossl/ossl_shim.c` was compiled with `clang -O2 -fno-gnu-inline-asm`, `gcc -O2`, and `-DRSA_NO_LANES` and inspected with `objdump -d`:

| Kernel / Path | Clang 18 `-O2 -fno-gnu-inline-asm` | GCC 13 `-O2` | Notes |
| --- | --- | --- | --- |
| `lanes_raw_mul_12`, `lanes_raw_mul_18`, `lanes_raw_sqr_18` | 0 branches, 0 divs, 0 reg-idx loads | 0 branches, 0 divs, 0 reg-idx loads | Fully unrolled NEON `umlal`/`umlal2` |
| `lanes_mul_1024`, `lanes_sqr_1024`, `lanes_mul_683`, `lanes_sqr_683` | 0 branches, 0 divs, 0 reg-idx loads | 1 `__stack_chk_fail` epilogue check, 0 divs, 0 reg-idx loads | Straight-line Karatsuba/direct + Montgomery reduction |
| `scalar_mul_683`, `lanes_mul_683_p3_rev`, `lanes_sqr_683_p3` | 0 branches, 0 divs, 0 reg-idx loads | 0–1 `__stack_chk_fail` epilogue check, 0 divs, 0 reg-idx loads | PR #5 portable `unsigned __int128` `SCALAR_MULADD11`/`SCALAR_REDUCE11` lowers to `mul`/`umulh`/`adds`/`adcs`/`cinc`; `LANES_BARRIER()` (`atomic_signal_fence`) emits zero instructions |
| `lanes_lookup_1024`, `lanes_lookup_683`, `lanes_lookup_683_p3` | 1 fixed loop branch (`e = 1..31`), 0 reg-idx loads | 1 fixed loop branch (`e = 1..31`), 0 reg-idx loads | Unconditionally scans all 32 entries using NEON `cmeq` + `bit` |
| `fast_recombine_words` (`keep = fast_ct_mask(borrow)`) | Branchless NEON `cmeq`/`bit` + scalar `csel` | Branchless `neg`/`sub`/`and`/`orr` | Protected by `volatile uint64_t` mask barrier |
| `lanes_power_3prime` Horner carry (`msk = lanes_ct_mask(carry)`) | Branchless `and` + `adcs` | Branchless `neg` + `and` + `adds`/`cinc` | Protected by `volatile uint64_t` mask barrier |
| Whole `ossl_shim.o` | **0 `udiv`/`sdiv`** | **0 `udiv`/`sdiv`** | Eliminated public-operand `sdiv` from `lanes_power` |

An automated `test_aarch64_constant_time_codegen` check in `tests/test_rsa.py` now enforces these disassembly invariants on every CI run on arm64.

---

## 2. Correctness, Cryptographic Invariants & Protocol Framing

### Montgomery & Karatsuba bounds (`rsa_lanes.h`)
- **2-prime NEON (1024-bit primes):** 36 limbs of 29 bits ($R = 2^{1044} > 2^{20} p_i$). `lanes_carry` keeps output limbs $\le 2^{29} + 64$. In `lanes_kproduct_36`, middle columns of `p1` may wrap modulo $2^{64}$, but each recombined column of $a \cdot b$ sums at most $36 \cdot (2^{29} + 128)^2 < 2^{63.2} < 2^{64}$, so modular cancellation is exact.
- **3-prime NEON (685-bit primes `p1`, `p2`):** 24 limbs of 29 bits ($R = 2^{696} > 2^{11} p_i$). Top-limb product during Horner ($a_{23} < 2^{29} + 2^{19}$, $b_{23} < 2^{18}$) produces `high[23] < 2^{18.01}`, so final carries `c.first` and `c.second` at column $2n - 1$ are strictly zero.
- **Carry-skipping Montgomery reduction (`lanes_reduce_inline`):** Because $\text{low} + q \cdot N \equiv 0 \pmod{B^n}$, the carry $C_{n-2}$ satisfies $0 \le C_{n-2} < 35 \cdot 2^{29} < 2^{35}$. Initializing column $n - 2$ with $G = 2^{38} < B^2 = 2^{58}$ satisfies $C_{n-2} \le G < C_{n-2} + B^2$, guaranteeing exact carry recovery $C_n$ without overflowing `uint64_t`.
- **3-prime scalar `p3` ($\le 685$ bits):** 11 limbs of 64 bits ($R_{64} = 2^{704} \ge 2^{19} p_3$). In CIOS (`scalar_mul_683`, `lanes_mul_683_p3_rev`), intermediate $T_{i+1} < 2^{687} \ll 2^{704}$, so `c_hi` is always 0 with $\ge 17$ bits of headroom. In Horner reduction, after absorbing a carry out of `w->sx + chunk` by conditionally adding `sp->one` ($< p_3$), the sum is $< 2^{687} \ll 2^{704}$ and cannot carry a second time.
- **CRT recombination (`fast_recombine_words`):**
  - `RSA_LANES`: `pwords = 17/12`, `owords = 17/22` (covering $2 \times 685 = 1370 \le 1408 = 22 \times 64$ bits for 3-prime `others[i]`), with `rounds = 6` constant-time subtractions (handles sum $< 7n$ vs maximum $< 5.03n$).
  - `RSA_NO_LANES`: `pwords = 16/11`, `owords = 16/22`, with `rounds = primes` (each term $< n$).

### Blinding & Fault-Attack Protection (`rsa_fast.h`, `ossl_shim.c`)
- **Base blinding:** Generated with `BN_priv_rand_range` and constant-time `BN_mod_inverse` (`k->modulus_ct` carries `BN_FLG_CONSTTIME`). Stored in Montgomery form ($r^e R \bmod n$, $r^{-1} R \bmod n$), updated by squaring on each call, and refreshed every `FAST_BLIND_LIMIT = 256` calls or immediately on `getpid()` change (`fork()`).
- **Mandatory public-key verification:** Before writing to `out`, `fast_sign` checks `0 <= s < n` and $s^e \bmod n = m_{\text{orig}}$ (with specialized Montgomery square-and-multiply for $e = 65537$ and $e = 3$, and `BN_mod_exp_mont` otherwise). On any fault in CRT shares or verification, `fast_sign` returns `0` without writing `out`, `blodmta_rsa_sign` destroys the slot's `fast_state`, and OpenSSL `EVP_PKEY_sign` signs the digest instead.
- **Startup agreement gate:** `choose_signer` compares 6 signatures from `fast_sign` bit-for-bit against OpenSSL `EVP_PKEY_sign` before enabling the fast path.

### PKCS#1 v1.5 & RFC 6376 Framing (`rsa_fast.h`, `pkg/dkim/*`)
- `fast_pkcs1_block` encodes `0x00 || 0x01 || 0xff * 202 || 0x00 || DigestInfo(SHA-256, 19 bytes) || digest(32 bytes)` (256 bytes total), matching RFC 8017 §9.2 (`30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20`) and strictly less than any 2048-bit modulus.
- `pkg/dkim/sign.blood` and `canon.blood` implement RFC 6376 relaxed/relaxed canonicalization, bottom-up repeated header selection, oversigning, and hashing the `DKIM-Signature` header with an empty `b=` tag and without its trailing CRLF.

---

## 3. Hardening Gaps Found and Fixed

1. **Private-kernel stack scrubbing (`pkg/ossl/rsa_fast.h`):**
   - *Finding:* Disassembly showed that `lanes_mul_1024` / `lanes_sqr_1024` / `lanes_mul_683_p3_rev` / `lanes_sqr_683_p3` / `scalar_mul_683` use up to ~4.1 KiB of stack frame for secret-derived intermediates (`low`, `high`, `q`, `p0..p2`, `sa`, `sb`, `sw`, register spills) that were not zeroized on return. `fast_sign` also left `block[256]` and `s->m_orig` uncleared, `choose_signer` left stack buffers uncleared, and `fast_put` returned early without cleansing `words` on error.
   - *Fix:* Added a single `noinline` `fast_scrub_stack()` pass (`OPENSSL_cleanse` over 4608 bytes) at the end of `fast_private`, cleansed `block` and `s->m_orig` at the end of `fast_sign`, cleansed `words` unconditionally in `fast_put`, cleared each temporary `BIGNUM` individually in `fast_lane`/`fast_scalar`/`fast_portable_prime`, and cleansed stack buffers in `choose_signer`.
2. **Key and CRT parameter validation (`pkg/ossl/ossl_shim.c`, `pkg/ossl/rsa_fast.h`, `pkg/ossl/verify_shim.c`):**
   - *Finding:* `blodmta_rsa_load` accepted mathematically inconsistent RSA private keys (such as corrupted CRT exponents, `p * q != n`, or even `e`) because `PEM_read_bio_PrivateKey` only parses ASN.1 integers. `fast_key_new` did not check for negative BIGNUMs, zero/out-of-range CRT exponents (`d_i >= p_i - 1`), or `e * d_i ≡ 1 (mod p_i - 1)`, and could leave a spurious error on OpenSSL's error queue when probing for a 3rd prime on 2-prime keys. `blodmta_rsa_verify_der` did not reject even or negative moduli before caching keys. `blodmta_rsa_load` and `blodmta_rsa_verify` lacked explicit NULL-pointer checks.
   - *Fix:* Added `EVP_PKEY_check` (private keys) and `EVP_PKEY_public_check_quick` (public keys) in `keep_rsa`; added sign, range, and `e * d_i ≡ 1 (mod p_i - 1)` CRT verification plus `ERR_set_mark`/`ERR_pop_to_mark` in `fast_key_new`; added odd/positive/bit-length modulus validation in `blodmta_rsa_verify_der`; added explicit NULL/length guards in `blodmta_rsa_load` and `blodmta_rsa_verify`.
3. **Compiler constant-time hardening (`pkg/ossl/rsa_lanes.h`, `pkg/ossl/rsa_fast.h`):**
   - *Finding:* `0 - borrow` (in `fast_recombine_words`) and `0 - carry` (in `lanes_power_3prime`) relied on current compilers not folding boolean `{0, 1}` masks into branches, and `lanes_power` emitted a public-operand `sdiv` instruction for `pieces`.
   - *Fix:* Added `fast_ct_mask` / `lanes_ct_mask` using a `volatile uint64_t` barrier (portable, `-fno-gnu-inline-asm`-safe), replaced `(2048 + n * LIMB - 1) / (n * LIMB)` with public constants (`2` or `3`), and replaced `% ENTRIES` with `& (ENTRIES - 1)`.

---

## 4. Regression & Verification Coverage

Expanded `tests/rsa_fast.c` and `tests/test_rsa.py` with:
- Boundary-limb and carry-boundary raw private-op vectors against OpenSSL `BN_mod_exp`: `0`, `1`, `2`, `n-1..n-3`, `p_i +/- 1`, `p1*p2 +/- 1`, powers of two and all-1 prefixes at 29-bit / 64-bit / Horner-chunk boundaries (`2^29`, `2^64`, `2^696`, `2^704`, `2^1044`, `2^1392`, `2^1408`, `2^2047`), alternating all-1/all-0 64-bit words and 29-bit limbs, plus randomized inputs.
- Direct NEON (`lanes_mul`, `lanes_sqr`) and scalar/interleaved 3-prime (`scalar_mul_683`, `lanes_mul_683_p3_rev`, `lanes_sqr_683_p3`) boundary-limb cross-verification against OpenSSL.
- Malformed key rejection tests: corrupted `dP`/`d3` (`+1`, `0`, `p-1`), corrupted odd/even `n`, even `e` and `e = 1`, duplicate prime factors (`p == q`), 4-prime and 33-bit-`e` OpenSSL fallback verification, public-key PEM and NULL/empty guardrails, and even-modulus DER SPKI rejection.
- Multi-threaded concurrent signing (12 threads with fault injection + 36-thread overflow past `SIGNERS = 32` on both 2-prime and 3-prime keys) under Clang `-O2`, Clang `-O2 -fno-gnu-inline-asm`, GCC `-O2`, ASan+UBSan, TSan, and `-DRSA_NO_LANES`.
- Automated arm64 `objdump -d` constant-time codegen assertions (`test_aarch64_constant_time_codegen`).

---

## 5. Remaining Limitations & Follow-Ups

- **No independent external cryptographic audit:** This review was conducted internally. High-assurance deployments requiring formal third-party assurance should wait for an independent cryptographic firm audit or compile with `-DRSA_NO_LANES` (or rely solely on OpenSSL).
- **Architecture scope:** Assembly inspection was performed on Linux arm64 (`clang 18.1.3`, `gcc 13.3.0`). On x86-64, signing uses OpenSSL's `BN_mod_exp_mont_consttime(_x2)` (`RSA_NO_LANES`) plus `fast_recombine_words`.
- **Blinding refresh cadence:** `FAST_BLIND_LIMIT = 256` refreshes blinding less frequently than OpenSSL's `BN_BLINDING_COUNTER = 32`. Because the underlying exponentiation and recombination are constant-time and blinding refreshes on PID changes, 256 is acceptable defense-in-depth, though lowering it to 32 is an easy option if stricter parity with OpenSSL is desired.
- **Stack/heap zeroization limits:** `fast_scrub_stack()` is best-effort C-level stack scrubbing and cannot guarantee zeroization of callee-saved CPU registers or OpenSSL's own internal stack frames. Additionally, PEM private key bytes passed into Blood's `ossl.RsaSigner` (`NamedKey.pem`) remain in the Blood heap `Vec<u8>` until the layer ends.
- **Dynamic side-channel testing:** Statistical timing tests (e.g., `dudect`) and physical EM/power measurements were not run.
