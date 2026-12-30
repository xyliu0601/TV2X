# TV2X Measured Evaluation Artifact Log

- **Hardware**: Intel Core Ultra 9 185H (hybrid 6 P-cores up to 5.1 GHz + 8 E-cores + 2 LP-E cores, 22 threads, 45W TDP, 32 GB RAM)
- **Software**: Go 1.23.4 (`windows/amd64`), `gnark` v0.11.0 / `gnark-crypto` v0.14.0, Tamarin Prover 1.10.0 / Maude 3.1 (WSL2)

## 1. Tamarin Mechanized Verification (`formal/tv2x.spthy`, Table II)
- **Total Verification Time**: `274.78 s` (all 22 lemmas verified automatically under built-in `"S"` heuristic over one-way hash chain `rk_{w+1} = step(rk_w)`, HSM-private `h_id = h(<iduniq, ~snf>)`, and epoch migration token `tau_e = h(<epidxT, h_id, $ep>)`)
- **Step Counts**:
  - **Class S (`exists-trace`)**: `Executable_FullIssuance`: 34 | `Executable_QuotaReplacement`: 49 | `Executable_AdjudicatedDeanon`: 60 | `Executable_RevocationActivation`: 40 | `Executable_DeviceAdmission`: 4 | `Executable_EpochMigration`: 8
  - **Class F (`all-traces`)**: `IdentityHandleUnique`: 2 | `DeviceLineageUnique`: 2 | `EpochSuccessorUnique`: 2 | `AnchorAgreement`: 16 | `SessionUnique`: 8 | `SessionAgreement`: 4
  - **Class P (`all-traces`)**: `MandatoryLogging`: 8 | `NoGhostEntries`: 7 | `ReplacementAccounting`: 21 | `OrphanSingleUse`: 12 | `EscrowSecrecy`: 46 | `DeanonAuthorized`: 40 | `ActivationAuthorized`: 17 | `RevocationContinuity`: 739 | `RevocFinalReleaseGate`: 12 | `NoPostFreezeMigration`: 3

## 2. Road Wire Size & BSM Verification (`TestReportWireCosts`, Tables III & IV)
- `Cert_p` COER size: `77 B` (`0 B` extra proof; verified bit-for-bit against `rasn-its` v0.30.0 COER)
- Signed SPDU size: `133 B` (`HashedId8` digest) / `204 B` (full `Cert_p`)
- One-time `Q_joint` addition: `4.5 us` (`4.47 us`)
- COER parsing + P-256 `RCT` decompression + `H_cert` hashing: `7.1 us` (`7.05 us`)
- `PK` reconstruction: `53.3 us` (`53.28 us` TV2X cached `Q_joint` vs `53.81 us` SCMS baseline)
- BSM verification: `126.1 us` (certificate-carrying frame; `7.05 + 53.28 + 64.82 + 0.95 = 126.1 us`), `64.8 us` (cached `pk` frame), `77.1 us` (5-frame SAE J2945/1 500 ms window average; `64.8 us` steady-state across a 5-min pseudonym lifetime)

## 3. zkSNARK Circuits & Batch Optimizations (`TestReportCircuitAndBatchCosts`, Table V & Fig. 8, Depth 28, Freeze Depth 16, N=20)
- Isolated post-GC single-thread (`GOMAXPROCS=1`) latencies:
  - `pi_reg`: `38,845` R1CS, Prove `997.4 ms`, Verify `0.91 ms`
  - `pi_rereg` (`tau_e` + `R_freeze` + 64 B `C^ep_e`, QAP-anchored): `50,626` R1CS, Prove `1,249.8 ms`, Verify `1.30 ms`
  - `pi_RA` (`R_freeze` non-membership): `39,255` R1CS, Prove `981.6 ms`, Verify `0.82 ms`
  - `pi_mem` (`R_freeze` + 16-week forward `rk_i`): `44,860` R1CS, Prove `1,065.4 ms`, Verify `0.99 ms`
  - `pi_LA`: `20,881` R1CS, Prove `632.5 ms`, Verify `0.80 ms`
  - `pi_PCA` (monolithic + 128 B `C_esc`): `60,990` R1CS, Prove `1,289.1 ms`, Verify `1.09 ms`
  - `pi^slot_PCA` (CP split + 128 B `C_esc`, QAP-anchored): `16,153` R1CS, Prove `424.2 ms`, Verify `1.11 ms`
  - `pi_rep` (`R_freeze` + forward `rk_i` + 128 B `C_esc`, QAP-anchored): `61,669` R1CS, Prove `1,296.7 ms`, Verify `0.96 ms`
  - `pi_bl` (Mode 0 `C*_esc` & Mode 1 `C^ep_{e'}` + `2N` tags): `39,316` R1CS, Prove `1,365.1 ms`, Verify `1.93 ms`
  - `FreezeTree` scaling: `FrzDepth=20` (`2^20`): `pi_RA=41,907`, `pi_mem=47,512`, `pi_rereg=53,278` R1CS; `FrzDepth=24` (`2^24`): `pi_RA=44,559`, `pi_mem=50,164`, `pi_rereg=55,930` R1CS
  - Algebraic CP re-randomization & linking `(pi_mem,iota, D_mem,iota, D_slot,iota, pi_eq,iota)`: `0.60 ms` (0 R1CS)
  - OBU proving keys (`TestReportAllKeySizes`): `pk_mem=7.40 MB` (`vk=652 B`), `pk_slot=2.36 MB` (`vk=940 B`) -> `9.76 MB` CP pair; `+ pk_RA=6.74 MB + pk_LA=3.60 MB = 20.10 MB` active weekly keys; `+ pk_reg=6.62 MB + pk_rereg=8.03 MB + pk_rep=9.35 MB = 44.09 MB` total on flash
- Client Weekly Batch (`N=20`, end-to-end wall-clock, Fig. 8):
  - Naive (1 thread): `87.41 s` (`4,370.4 ms`/cert, `1.0x`)
  - Opt 1: Session & LA reuse (1 thread): `26.62 s` (`1,330.8 ms`/cert, `3.3x`)
  - Opt 2: + Linkable CP split (1 thread): `11.43 s` (`571.4 ms`/cert, `7.6x`)
  - Opt 3: + Multi-thread worker pool: `6.60 s` (2T, `13.2x`), `4.95 s` (4T, `17.7x`, peak `225.7 MB` live heap / `301.5 MB` RSS), `3.98 s` (8T, `21.9x`), `3.03 s` (16T, `28.8x`)
- Backend Batch Verification & End-to-End Issuance (Section VII-C & VII-F):
  - Folded 640 B CP dual-equation batch verification (`N=20`, 1 P-core thread): `0.63 ms`/slot (`1,590` slot-verif/s/P-core; vs `2.61 ms` unbatched)
  - 16-thread server verification throughput: `7,733` slot-verif/s
  - End-to-end backend 20-cert batch (dual-LA + PCA + Log checks + 20 per-entry `1,603 B` `Cert_log` WAL `fsync`s): `105.1--146.7 ms` (`136--190 certs/s`, vs SCMS baseline `5.6--8.0 ms`)

## 4. Cascading Bloom Filter Scaling (`TestReportFilterScale`, Fig. 9)
- `|U_w|=10^6, |R|=10^3`: 12 layers, `2.3 KB`, Build `91 ms`, Query `140 ns`
- `|U_w|=10^6, |R|=10^4`: 19 layers, `16.9 KB`, Build `118 ms`, Query `209 ns`
- `|U_w|=10^6, |R|=10^5`: 26 layers, `107.4 KB`, Build `164 ms`, Query `183 ns`
- `|U_w|=10^7, |R|=10^5`: 26 layers, `168.1 KB`, Build `0.33 s`, Query `218 ns`
- `|U_w|=2*10^8, |R|=2*10^5`: 28 layers, `454.0 KB`, Build `2.50 s`, Query `311 ns`
- `|U_w|=2*10^8, |R|=2*10^6`: 32 layers (+41 res.), `3.29 MB`, Build `3.60 s`, Query `312 ns`
