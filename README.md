# TV2X: Transparent and Efficient Pseudonym Certificate Issuance and Revocation for V2X

Open-source artifact accompanying the paper **"TV2X: Transparent and Efficient Pseudonym Certificate Issuance and Revocation for V2X"**, comprising:

- **[`formal/`](./formal)** — Unified mechanized symbolic specification ([`tv2x.spthy`](./formal/tv2x.spthy)) and verification transcript ([`tamarin_verify_log.txt`](./formal/tamarin_verify_log.txt)) in **Tamarin Prover v1.10.0** (Maude 3.1), automatically verifying all **22 lemmas** across unbounded concurrent sessions and dynamic per-authority corruption (`274.78 s`, built-in `"S"` heuristic).
- **[`impl/`](./impl)** — End-to-end **Go 1.23.4 / `gnark` v0.11.0** (BN254 Groth16) reference prototype implementing all five protocol stages (hardware-rooted anonymous admission and epoch migration, blinded dual-LA pre-linkage and 640 B linkable CP-Groth16 splitting, log-coupled 77 B IEEE Std 1609.2-2022 COER ECQV co-issuance, receipt-gated shadow-slot packet-loss replacement, and 2-of-3 threshold accountability with closed-universe Cascading Bloom Filters up to $2 \times 10^8$ active certificates).

## Quick Verification

### 1. End-to-End Prototype & Adversarial Test Suite (Go 1.23.4+)

```bash
cd impl
go test ./oer/ ./circuits/ ./system/ -v
```

### 2. Reproducing Experimental Benchmarks

```bash
cd impl
# Wire-format profile & BSM verification latency
go test ./bench/ -run TestReportWireCosts -v

# All 9 zkSNARK circuits, CP-Groth16 splitting, multi-thread pipeline & batch verification
go test ./bench/ -run TestReportCircuitAndBatchCosts -v -timeout 30m

# Cascading Bloom Filter scaling up to |U_w| = 2 * 10^8
go test ./bench/ -run TestReportFilterScale -v -timeout 30m
```

### 3. Mechanized Symbolic Verification (Tamarin Prover v1.10.0 / Maude 3.1)

```bash
cd formal
tamarin-prover --prove --heuristic=S --derivcheck-timeout=0 tv2x.spthy +RTS -N6 -RTS
```

See [`formal/README.md`](./formal/README.md), [`impl/README.md`](./impl/README.md), and [`impl/BENCHMARK_RESULTS.md`](./impl/BENCHMARK_RESULTS.md) for detailed package documentation and benchmark logs.
