# TV2X Reference Prototype Implementation

Reference Go 1.23.4 + [`gnark` v0.11.0](https://github.com/consensys/gnark) (Groth16 / BN254) prototype of **TV2X**, implementing all five protocol stages (Section V) and reproducing all experimental benchmarks (Section VII).

## Package Layout

| Package | Description |
| :--- | :--- |
| [`oer`](./oer) | IEEE Std 1609.2-2022 COER encoder/decoder (77 B implicit `CertificateBase`, 133 B / 204 B `SignedData` SPDUs, field-by-field byte-offset tests) |
| [`forest`](./forest) | Sparse two-level MiMC Merkle Credential Forest (`2^28` capacity) and permanent sorted-interval `FreezeTree` (`2^16` default capacity, archived historical roots) |
| [`xcrypto`](./xcrypto) | Log-coupled additive ECQV (NIST P-256), 64 B Schnorr PoKs (`pi_dl`, `pi_aud`), receipt signing, cocoon PRF expansion, SCMS seed chains, 128 B 2-of-3 Baby Jubjub identity escrow (`C_esc` + Chaum-Pedersen DLEQ), 64 B epoch escrow (`C^ep_e`), and 368 B audit ciphertexts (`C_aud`) |
| [`circuits`](./circuits) | All nine zkSNARK R1CS circuits (`pi_reg`, `pi_rereg`, `pi_RA`, `pi_mem`, `pi_LA`, `pi_PCA`, `pi^slot_PCA`, `pi_rep`, `pi_bl`), 640 B Linkable Commit-and-Prove (`CP-Groth16`) splitting, 6-scalar-mul algebraic re-randomization, QAP public-input disjointness checks, and folded dual-equation batch verification |
| [`logsrv`](./logsrv) | Weekly sharded `CertLog` Merkle tree (`1,603 B` `Cert_log` entries), `2^16`-bucket `TagIndex` Merkle tree (padded `3,384`-record bucket replies), ordered persistence-before-release sessions, atomic shadow-slot replacement, and tag blacklisting |
| [`revoke`](./revoke) | Closed-universe Cascading Bloom Filter (`CascadeBF`) over 9-byte public linkage values up to regional scale (`|U_w| = 2 * 10^8`), priority overlay deny-delta (`Delta_w`), and single-seal exact-list fallback |
| [`system`](./system) | End-to-end integration of Stages A--E across all authorities, end-to-end LOP-relayed encrypted channels, 2-of-3 co-signed snapshots (`VS_v`), and 17-scenario adversarial test suite |
| [`bench`](./bench) | Complete Section VII benchmark suite (Tables III--V, Figs. 8--9, memory/key footprints, and WAL throughput) |

## Quick Start & Reproducing Section VII Benchmarks

```bash
cd impl

# 1. Run 77 B IEEE 1609.2 COER byte-layout tests, CP-Groth16 circuit tests, and Stages A--E + adversarial regression suite
go test ./oer/ ./circuits/ ./system/ -v

# 2. Reproduce Tables III & IV (77 B wire profile, 133/204 B SPDUs, ECQV key reconstruction, full & cached BSM verify)
go test ./bench/ -run TestReportWireCosts -v

# 3. Reproduce Table V & Fig. 8 (all 9 zkSNARK circuits at depth 28, CP-Groth16 splitting, multi-thread proving & batch verify)
go test ./bench/ -run TestReportCircuitAndBatchCosts -v -timeout 30m

# 4. Reproduce Fig. 9 (Cascading Bloom Filter scaling from 10^6 to 2*10^8 active certificates)
go test ./bench/ -run TestReportFilterScale -v -timeout 30m

# 5. Reproduce Section VII-A & VII-F proving-key sizes, 4-thread heap footprint, and WAL-committed batch throughput
go test ./bench/ -run "TestReportAllKeySizes|TestReportMemoryAndWALTPS" -v -timeout 30m
```

## Optional Cross-Compilation for ARM64 OBUs / Cloud ARM Instances

To build a standalone Linux ARM64 benchmark binary (e.g., for Raspberry Pi 4/5, NVIDIA Jetson, AWS Graviton, Oracle Ampere A1, or GitHub Actions `ubuntu-24.04-arm`):

```bash
GOOS=linux GOARCH=arm64 go test -c ./bench/ -o tv2x_bench_linux_arm64
# On the ARM64 device:
./tv2x_bench_linux_arm64 -test.v -test.run "TestReportWireCosts|TestReportCircuitAndBatchCosts"
```
