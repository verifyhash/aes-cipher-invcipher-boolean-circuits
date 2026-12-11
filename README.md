# Flat AES-128, AES-192 & AES-256 `Cipher` and `InvCipher` Boolean Circuits (48 Circuits, `0` NOT)

48 verified straight-line Boolean circuits strictly over the 2-input gate basis `{AND, XOR, XNOR}` (**zero `NOT` gates, zero dead gates**) implementing the **FIPS 197 flat `Cipher` (encryption) and `InvCipher` (decryption)** block functions with pre-expanded forward round keys (`ptx/ctx` + `rk[0..Nr]`, MSB-first), strictly improving the best published per-metric values (`#AND`, `#Gates`, and `GD` on both `Cipher` and `InvCipher`, plus strictly lower `AD = 30/36/42` on `InvCipher`) of the **NIST Circuit Complexity Project** `usnistgov/Circuits/data/slp/aes/aes-cipher/` (Sep 4, 2026) and `aes-invcipher/` (Sep 19, 2026) tables across AES-128, AES-192, and AES-256, and strictly dominating selected NIST rows (including the `min-AND` and `AD=30/36/42` `Cipher` rows).

## Key Architectural Contributions

1. **Zero-Depth Parallel-`XNOR` `NOT`-Elimination (`GD=138/166/194` Cipher & `GD=156/188/220` InvCipher with `0 NOT`):** NIST's lowest-depth Oct-2026 S-box (`aes-sbox-a59-ad4-g159-gd10-xxn100-30-3`, `3 NOT`) and InvSbox (`aes-invsbox-a55-ad4-g148-gd10-xxn93-26-2`, `2 NOT`; `a46-gd11`, `2 NOT`) contain `NOT` gates strictly on primary S-box input wires. In flat `Cipher`, every S-box input is produced by an `AddRoundKey` `XOR(a, b)` gate; in flat `InvCipher`, every round-1 InvSbox input is produced by `AddRoundKey` `XOR` and every round-`2..Nr` InvSbox input is produced by an `InvMixColumns` `XOR` gate. Emitting `XNOR(a, b)` in parallel with `XOR(a, b)` removes every `NOT` gate across all rounds at **zero extra gate depth (`+0 GD`) and zero net gate overhead** — beating NIST Sep-2026 min-GD by **`-20 / -24 / -28 GD`** on `Cipher` and **`-40 / -48 / -56 GD`** (with **`-884 / -1,084 / -1,284`** fewer gates!) on `InvCipher`.
2. **First `AD=30 / 36 / 42` `InvCipher` Tier + Full Pareto Sweep:** Combining NIST Oct-2026 public S-box/InvSbox/MixCols/InvMixCols kernels (`usnistgov/Circuits/data/slp/aes/`, credited in `circuits/index.json`) yields strict improvements on `#AND`, `#Gates`, and `GD` across both `Cipher` and `InvCipher`, strictly dominates NIST's `AD = 30 / 36 / 42` `Cipher` tier on `#AND` (`-1,920 / -2,304 / -2,688`), `#Gates` (`-6,720 / -8,064 / -9,408` fast and `-14,084 / -16,908 / -19,732` min-gate), and `GD` (`-20 / -24 / -28`), and introduces the first explicit `AD = 30 / 36 / 42` `InvCipher` circuits (NIST's `aes-invcipher/` table stops at `AD = 40 / 48 / 56`), hitting `GD = 196` at `AD = 30` on AES-128 `InvCipher`.

## AES-128 / AES-192 / AES-256 `Cipher` Table (24 Circuits, All `0` NOT / `0` Dead)

| Circuit | #AND | AD | #Gates | GD | #XOR | #XNOR | Comparison vs. NIST Sep-2026 `aes-cipher/` |
|---|---:|---:|---:|---:|---:|---:|---|
| `aes128_cipher_min_and_ad5` | **4,480** | **50** | **24,416** | **326** | 15,776 | 4,160 | -160A, -2400g, -62 GD vs NIST min-AND |
| `aes128_cipher_min_and_ad4` | **4,480** | **40** | **25,536** | **357** | 14,176 | 6,880 | -160A, -10 AD, -1280g, -31 GD vs NIST min-AND |
| `aes128_cipher_min_gate` | **5,120** | **70** | **21,056** | **367** | 14,336 | 1,600 | +20 AD, -1120g, +81 GD vs NIST min-G |
| `aes128_cipher_min_gate_ad4` | **5,280** | **40** | **21,376** | **297** | 15,136 | 960 | -160A, -4004g, +109 GD vs NIST AD4 |
| `aes128_cipher_min_ad` | **5,600** | **30** | **26,816** | **317** | 15,136 | 6,080 | -1920A, -14084g, +129 GD vs NIST min-AD |
| `aes128_cipher_min_ad_fast` | **5,600** | **30** | **34,180** | **168** | 23,940 | 4,640 | -1920A, -6720g, -20 GD vs NIST min-AD |
| `aes128_cipher_min_gd_a48` | **7,680** | **40** | **27,460** | **148** | 16,580 | 3,200 | +480A, -1600g, -10 GD vs NIST min-GD |
| `aes128_cipher_min_gd_a59` | **9,440** | **40** | **30,340** | **138** | 15,620 | 5,280 | +2240A, +1280g, -20 GD vs NIST min-GD |
| `aes192_cipher_min_and_ad5` | **5,376** | **60** | **29,344** | **392** | 18,976 | 4,992 | -192A, -2880g, -74 GD vs NIST min-AND |
| `aes192_cipher_min_and_ad4` | **5,376** | **48** | **30,688** | **429** | 17,056 | 8,256 | -192A, -12 AD, -1536g, -37 GD vs NIST min-AND |
| `aes192_cipher_min_gate` | **6,144** | **84** | **25,312** | **441** | 17,248 | 1,920 | +24 AD, -1344g, +97 GD vs NIST min-G |
| `aes192_cipher_min_gate_ad4` | **6,336** | **48** | **25,696** | **357** | 18,208 | 1,152 | -192A, -4812g, +131 GD vs NIST AD4 |
| `aes192_cipher_min_ad` | **6,720** | **36** | **32,224** | **381** | 18,208 | 7,296 | -2304A, -16908g, +155 GD vs NIST min-AD |
| `aes192_cipher_min_ad_fast` | **6,720** | **36** | **41,068** | **202** | 28,780 | 5,568 | -2304A, -8064g, -24 GD vs NIST min-AD |
| `aes192_cipher_min_gd_a48` | **9,216** | **48** | **33,004** | **178** | 19,948 | 3,840 | +576A, -1920g, -12 GD vs NIST min-GD |
| `aes192_cipher_min_gd_a59` | **11,328** | **48** | **36,460** | **166** | 18,796 | 6,336 | +2688A, +1536g, -24 GD vs NIST min-GD |
| `aes256_cipher_min_and_ad5` | **6,272** | **70** | **34,272** | **458** | 22,176 | 5,824 | -224A, -3360g, -86 GD vs NIST min-AND |
| `aes256_cipher_min_and_ad4` | **6,272** | **56** | **35,840** | **501** | 19,936 | 9,632 | -224A, -14 AD, -1792g, -43 GD vs NIST min-AND |
| `aes256_cipher_min_gate` | **7,168** | **98** | **29,568** | **515** | 20,160 | 2,240 | +28 AD, -1568g, +113 GD vs NIST min-G |
| `aes256_cipher_min_gate_ad4` | **7,392** | **56** | **30,016** | **417** | 21,280 | 1,344 | -224A, -5620g, +153 GD vs NIST AD4 |
| `aes256_cipher_min_ad` | **7,840** | **42** | **37,632** | **445** | 21,280 | 8,512 | -2688A, -19732g, +181 GD vs NIST min-AD |
| `aes256_cipher_min_ad_fast` | **7,840** | **42** | **47,956** | **236** | 33,620 | 6,496 | -2688A, -9408g, -28 GD vs NIST min-AD |
| `aes256_cipher_min_gd_a48` | **10,752** | **56** | **38,548** | **208** | 23,316 | 4,480 | +672A, -2240g, -14 GD vs NIST min-GD |
| `aes256_cipher_min_gd_a59` | **13,216** | **56** | **42,580** | **194** | 21,972 | 7,392 | +3136A, +1792g, -28 GD vs NIST min-GD |

## AES-128 / AES-192 / AES-256 `InvCipher` Table (24 Circuits, All `0` NOT / `0` Dead)

| Circuit | #AND | AD | #Gates | GD | #XOR | #XNOR | Comparison vs. NIST Sep-2026 `aes-invcipher/` |
|---|---:|---:|---:|---:|---:|---:|---|
| `aes128_invcipher_min_and_ad5` | **4,480** | **50** | **24,736** | **425** | 16,096 | 4,160 | -160A, -3976g, +22 GD vs NIST min-AND |
| `aes128_invcipher_min_and_ad4` | **4,480** | **40** | **26,536** | **274** | 16,456 | 5,600 | -160A, -10 AD, -2176g, -129 GD vs NIST min-AND |
| `aes128_invcipher_min_gate` | **5,120** | **70** | **21,376** | **408** | 14,016 | 2,240 | +20 AD, -2056g, +55 GD vs NIST min-G |
| `aes128_invcipher_min_gate_ad4` | **5,280** | **40** | **21,696** | **348** | 14,816 | 1,600 | -160A, -6408g, +142 GD vs NIST AD4 |
| `aes128_invcipher_min_ad` | **5,600** | **30** | **28,416** | **415** | 17,696 | 5,120 | +160A, -10 AD, +312g, +209 GD vs NIST AD4 |
| `aes128_invcipher_min_ad_fast` | **5,600** | **30** | **36,020** | **196** | 26,100 | 4,320 | -160A, -10 AD, +5836g vs NIST min-GD |
| `aes128_invcipher_min_gd_a46` | **7,360** | **40** | **27,380** | **166** | 15,380 | 4,640 | +1600A, -2804g, -30 GD vs NIST min-GD |
| `aes128_invcipher_min_gd_a55` | **8,800** | **40** | **29,300** | **156** | 16,020 | 4,480 | +3040A, -884g, -40 GD vs NIST min-GD |
| `aes192_invcipher_min_and_ad5` | **5,376** | **60** | **29,728** | **513** | 19,360 | 4,992 | -192A, -4792g, +28 GD vs NIST min-AND |
| `aes192_invcipher_min_and_ad4` | **5,376** | **48** | **31,896** | **330** | 19,800 | 6,720 | -192A, -12 AD, -2624g, -155 GD vs NIST min-AND |
| `aes192_invcipher_min_gate` | **6,144** | **84** | **25,696** | **492** | 16,864 | 2,688 | +24 AD, -2488g, +67 GD vs NIST min-G |
| `aes192_invcipher_min_gate_ad4` | **6,336** | **48** | **26,080** | **420** | 17,824 | 1,920 | -192A, -7736g, +172 GD vs NIST AD4 |
| `aes192_invcipher_min_ad` | **6,720** | **36** | **34,144** | **501** | 21,280 | 6,144 | +192A, -12 AD, +328g, +253 GD vs NIST AD4 |
| `aes192_invcipher_min_ad_fast` | **6,720** | **36** | **43,292** | **236** | 31,388 | 5,184 | -192A, -12 AD, +6980g vs NIST min-GD |
| `aes192_invcipher_min_gd_a46` | **8,832** | **48** | **32,924** | **200** | 18,524 | 5,568 | +1920A, -3388g, -36 GD vs NIST min-GD |
| `aes192_invcipher_min_gd_a55` | **10,560** | **48** | **35,228** | **188** | 19,292 | 5,376 | +3648A, -1084g, -48 GD vs NIST min-GD |
| `aes256_invcipher_min_and_ad5` | **6,272** | **70** | **34,720** | **601** | 22,624 | 5,824 | -224A, -5608g, +34 GD vs NIST min-AND |
| `aes256_invcipher_min_and_ad4` | **6,272** | **56** | **37,256** | **386** | 23,144 | 7,840 | -224A, -14 AD, -3072g, -181 GD vs NIST min-AND |
| `aes256_invcipher_min_gate` | **7,168** | **98** | **30,016** | **576** | 19,712 | 3,136 | +28 AD, -2920g, +79 GD vs NIST min-G |
| `aes256_invcipher_min_gate_ad4` | **7,392** | **56** | **30,464** | **492** | 20,832 | 2,240 | -224A, -9064g, +202 GD vs NIST AD4 |
| `aes256_invcipher_min_ad` | **7,840** | **42** | **39,872** | **587** | 24,864 | 7,168 | +224A, -14 AD, +344g, +297 GD vs NIST AD4 |
| `aes256_invcipher_min_ad_fast` | **7,840** | **42** | **50,564** | **276** | 36,676 | 6,048 | -224A, -14 AD, +8124g vs NIST min-GD |
| `aes256_invcipher_min_gd_a46` | **10,304** | **56** | **38,468** | **234** | 21,668 | 6,496 | +2240A, -3972g, -42 GD vs NIST min-GD |
| `aes256_invcipher_min_gd_a55` | **12,320** | **56** | **41,156** | **220** | 22,564 | 6,272 | +4256A, -1284g, -56 GD vs NIST min-GD |

## Verification & Scope

All 48 circuits pass 128-vector bitsliced verification including the official **FIPS 197 Appendix B & C** test vectors plus random independent round-key vectors, with zero `NOT` gates, zero dead gates, and last-gate must-fail mutation controls. All S-box, InvSbox, MixColumns, and InvMixColumns component kernels are taken from the public NIST Circuit Complexity Project (`usnistgov/Circuits`, Oct 2026). No claim of proven global lower-bound optimality is made; all deltas are computed programmatically against NIST's Sep-2026 `aes-cipher/` and `aes-invcipher/` tables.

## References

- **NIST Circuit Complexity Project**, `usnistgov/Circuits` (`aes-cipher/` Sep 4, 2026; `aes-invcipher/` Sep 19, 2026; `aes-sbox/`, `aes-invsbox/`, `aes-mixcols/`, `aes-invmixcols/` Oct 2026), https://github.com/usnistgov/Circuits.
- **NIST FIPS 197** (2001 / updated 2023), *Advanced Encryption Standard (AES)*.

## Independent Verification

```bash
sha256sum -c SHA256SUMS
python3 verify_aes_cipher_invcipher.py
```

## License

MIT License (see `LICENSE`).
