# TV2X Mechanized Symbolic Model (Tamarin Prover)

This directory contains the unified mechanized symbolic model [`tv2x.spthy`](./tv2x.spthy) corresponding to **Section VI-B** (Fig. 7 and Table II) of the paper:

> **TV2X: Transparent and Efficient Pseudonym Certificate Issuance and Revocation for V2X**

## Verified Scope & Abstractions

`tv2x.spthy` models all five protocol stages under an active Dolev-Yao network adversary with unbounded concurrent sessions and dynamic per-authority corruption (`Corrupt(R)`):

1. **Stage A — Hardware-Rooted Admission, Lineage Uniqueness & Epoch Migration:** DCM device certification (`DCM_CertifyDevice`), zero-knowledge admission (`pi_reg` with `ZK_Soundness`), public auditor verification of EA `OpLog` roots (`Audited_Root`), monotonic deduplication of `nf_dev`, `h_id`, and per-epoch migration token `tau_e`, and atomic `R_freeze` checks (`FreezeTreeEAEnforced`).
2. **Stage B — Anonymous Batch Request & Dual-LA Pre-Linkage:** Session challenge-response (`pi_RA`) with `R_freeze` non-membership, forward weekly rate keys `rk_i`, cocoon key generation, 2-of-3 threshold identity escrow `C_esc`, ownership anchor `Lambda_iota`, and dual-LA pre-linkage bundles over blinded anchors `LambdaHat_{x,iota}`.
3. **Stage C — Ordered Log-Coupled ECQV Co-Issuance:** Template fixing and Schnorr PoK verification before returning `P_log`, atomic `CertLog` persistence before releasing `r_log`, final-release blacklist gating (`BlocklistFinalReleaseEnforced`), and receipt-gated HSM key activation.
4. **Stage D — Receipt-Gated Atomic Replacement:** Single-use undelivered flags (`OrphanMark`) and shadow-slot replacement proofs (`pi_rep`) binding `Tag_orig` and `Tag_new` to the same committed `rk_i`.
5. **Stage E — Evidence-Logged 2-of-3 Quorum Accountability & Forward Revocation:** Misbehavior evidence logging, 2-of-3 `{MA, PCA, RA}` threshold recovery with backward hash-chain secrecy, permanent `h_id` freezing, and forward `Tag` blacklisting (`BlocklistEnforced`).

## Reproducing All 22 Lemmas

Verified with **Tamarin Prover v1.10.0** and **Maude 3.1** using the built-in `"S"` heuristic (zero custom Python oracles required):

```bash
tamarin-prover --prove --heuristic=S --derivcheck-timeout=0 tv2x.spthy +RTS -N6 -RTS
```

All **22 lemmas** (6 reachability `exists-trace`, 6 functional consistency `all-traces`, and 10 security `all-traces` lemmas) verify automatically in **274.78 s** with zero counterexamples (full output archived in [`tamarin_verify_log.txt`](./tamarin_verify_log.txt)).
