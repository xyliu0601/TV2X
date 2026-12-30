package system

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"tv2x/circuits"
	"tv2x/forest"
	"tv2x/logsrv"
	"tv2x/revoke"
	"tv2x/xcrypto"
)

func TestEndToEndProtocolStagesAtoE(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "certlog.wal")
	p := DefaultTestParams()
	auth, err := SetupFull(p, walPath, true)
	if err != nil {
		t.Fatalf("SetupFull: %v", err)
	}
	defer auth.Shard.Close()

	// Stage A: Enroll two honest vehicles
	v1, err := auth.EnrollVehicle()
	if err != nil {
		t.Fatalf("EnrollVehicle v1: %v", err)
	}
	v2, err := auth.EnrollVehicle()
	if err != nil {
		t.Fatalf("EnrollVehicle v2: %v", err)
	}
	v3, err := auth.EnrollVehicle()
	if err != nil {
		t.Fatalf("EnrollVehicle v3: %v", err)
	}

	// Stage B & C: Generate weekly CP-split batch (delivering slots 0..2, dropping slot 3!)
	reqs1, err := auth.GenerateWeeklyBatchCP(v1, 1, 2)
	if err != nil {
		t.Fatalf("GenerateWeeklyBatchCP v1: %v", err)
	}
	deliverMask := []bool{true, true, true, false}
	certs1, err := auth.IssueBatchBackend(v1, reqs1, deliverMask)
	if err != nil {
		t.Fatalf("IssueBatchBackend v1: %v", err)
	}

	reqs2, err := auth.GenerateWeeklyBatchCP(v2, 1, 2)
	if err != nil {
		t.Fatalf("GenerateWeeklyBatchCP v2: %v", err)
	}
	certs2, err := auth.IssueBatchBackend(v2, reqs2, nil)
	if err != nil {
		t.Fatalf("IssueBatchBackend v2: %v", err)
	}
	reqs3, err := auth.GenerateWeeklyBatchCP(v3, 1, 2)
	if err != nil {
		t.Fatalf("GenerateWeeklyBatchCP v3: %v", err)
	}
	certs3, err := auth.IssueBatchBackend(v3, reqs3, nil)
	if err != nil {
		t.Fatalf("IssueBatchBackend v3: %v", err)
	}

	// Verify 77 B IEEE 1609.2 COER size, 1,603 B Cert_log entry size, keyless public audit, & BSM signature
	if len(certs1[0].CertBytes) != 77 {
		t.Fatalf("expected 77 B Cert_p, got %d", len(certs1[0].CertBytes))
	}
	entries := auth.Shard.Entries()
	if len(entries[0].Serialize1507()) != 1603 {
		t.Fatalf("expected 1603 B Cert_log, got %d", len(entries[0].Serialize1507()))
	}
	if err := auth.PublicAuditEntry(entries[0]); err != nil {
		t.Fatalf("PublicAuditEntry failed: %v", err)
	}

	msg := make([]byte, 39)
	_, _ = rand.Read(msg)
	rB, sB, err := xcrypto.SignBSM(certs1[0].SK, certs1[0].PK, msg)
	if err != nil {
		t.Fatalf("SignBSM: %v", err)
	}
	pkRec, ok := xcrypto.VerifyBSMWire(certs1[0].CertBytes, auth.QJoint, msg, rB, sB)
	if !ok || !pkRec.Equal(certs1[0].PK) {
		t.Fatalf("road BSM verification failed")
	}

	// Stage D: Undelivered slot 3 must have locked SK, and succeed in 1-for-1 replacement once!
	if certs1[3].Unlocked || certs1[3].SK != nil {
		t.Fatalf("dropped slot 3 should remain HSM-locked")
	}
	repCert, err := auth.ReplaceUndelivered(v1, 1, 3)
	if err != nil {
		t.Fatalf("ReplaceUndelivered: %v", err)
	}
	if !repCert.Unlocked || len(repCert.CertBytes) != 77 {
		t.Fatalf("replacement certificate invalid")
	}
	// Second replacement attempt on the same undelivered slot MUST be rejected (OrphanSingleUse!)
	if _, err := auth.ReplaceUndelivered(v1, 1, 3); err == nil {
		t.Fatalf("expected second replacement on same slot to fail")
	}
	// Replacement attempt on receipt-acknowledged slot 0 MUST be rejected!
	if _, err := auth.ReplaceUndelivered(v1, 1, 0); err == nil {
		t.Fatalf("expected replacement on acknowledged slot to fail")
	}

	// Stage E: 2-of-3 Quorum revokes v1 in week 1; verify backward privacy (rk_1 != rk_0),
	// 100% revocation of v1's certs, 0% collateral on v2, and permanent FreezeTree blocking!
	recID, recRK1, cbf, err := auth.AdjudicateAndRevoke(entries[0], 1)
	if err != nil {
		t.Fatalf("AdjudicateAndRevoke: %v", err)
	}
	expectedRK1 := WeeklyRK(v1.RK0, 1)
	if !recID.Equal(&v1.ID) || !recRK1.Equal(&expectedRK1) || recRK1.Equal(&v1.RK0) {
		t.Fatalf("recovered (ID, rk_1) mismatch or failed forward evolution from rk_0")
	}
	for j := 0; j < 3; j++ {
		if !cbf.Revoked(certs1[j].CertP.LV) {
			t.Fatalf("v1 slot %d was not revoked in CascadeBF", j)
		}
	}
	for j := range certs2 {
		if cbf.Revoked(certs2[j].CertP.LV) {
			t.Fatalf("honest v2 slot %d suffered false positive in CascadeBF", j)
		}
	}

	// Post-revocation issuance, new session, AND epoch migration by revoked v1 MUST all fail!
	if _, err := auth.IssueBatchBackend(v1, reqs1[:1], nil); err == nil {
		t.Fatalf("expected post-revocation issuance for v1 to be rejected")
	}
	if _, err := auth.GenerateWeeklyBatchCP(v1, 2, 1); err == nil {
		t.Fatalf("expected frozen v1 to fail FreezeTree non-membership in pi_RA/pi_mem")
	}
	if err := auth.RenewVehicleEpoch(v1, 1); err == nil {
		t.Fatalf("expected frozen v1 to fail FreezeTree non-membership in pi_rereg")
	}

	// Meanwhile, unrevoked v2 MUST succeed in migrating to epoch 1 (after v1 was frozen!) and preloading week 16 (epoch 1)!
	v2Ep0RK0 := v2.RK0
	if err := auth.RenewVehicleEpoch(v2, 1); err != nil {
		t.Fatalf("expected honest v2 to succeed in epoch migration after v1 freeze: %v", err)
	}
	reqs2Ep1, err := auth.GenerateWeeklyBatchCP(v2, 16, 1)
	if err != nil {
		t.Fatalf("expected honest v2 to generate epoch-1 batch: %v", err)
	}
	certs2Ep1, err := auth.IssueBatchBackend(v2, reqs2Ep1, nil)
	if err != nil {
		t.Fatalf("expected honest v2 to issue epoch-1 batch: %v", err)
	}

	// Cross-epoch revocation test: v2's OLD epoch-0 week-1 certificate (entries[4]) is reported
	// AFTER v2 has already migrated to epoch 1 and issued epoch-1 week-16 certificates!
	// AdjudicateAndRevoke must recover h_id from 128 B C*_esc, locate C^ep_1 via tau_1,
	// prove Mode=1 pi_bl, and revoke BOTH v2's epoch-0 AND epoch-1 certificates!
	allEntries := auth.Shard.Entries()
	recID2, recRK2, cbf2, err := auth.AdjudicateAndRevoke(allEntries[4], 1)
	if err != nil {
		t.Fatalf("cross-epoch AdjudicateAndRevoke v2: %v", err)
	}
	expRK2 := WeeklyRK(v2Ep0RK0, 1)
	if !recID2.Equal(&v2.ID) || !recRK2.Equal(&expRK2) || recRK2.Equal(&v2Ep0RK0) {
		t.Fatalf("v2 recovered (ID, rk_1) mismatch")
	}
	for j := range certs2 {
		if !cbf2.Revoked(certs2[j].CertP.LV) {
			t.Fatalf("v2 epoch-0 slot %d not revoked", j)
		}
	}
	for j := range certs2Ep1 {
		if !cbf2.Revoked(certs2Ep1[j].CertP.LV) {
			t.Fatalf("v2 migrated epoch-1 slot %d escaped cross-epoch tag revocation!", j)
		}
	}
	for j := range certs3 {
		if cbf2.Revoked(certs3[j].CertP.LV) {
			t.Fatalf("honest v3 slot %d suffered false positive in cbf2", j)
		}
	}
}

// TestAdversarialSecurityDefenses exercises fault-injection & adversarial attacks for M1--M6:
//   - M1a: Rogue PCA + colluding vehicle key-shift P_PCA = B_{V'} - B_V + k*G (framing attack)
//   - M1b: Rogue PCA direct cocoon point substitution B_{V'} != B_V against h_B
//   - M2:  Blinded LA anchors (LambdaHat_x != Lambda) + deterministic PCA blame on bad gamma_x
//   - M3:  Rogue PCA intentional 72-bit LV collision in the same weekly shard
//   - M4:  Concurrent multi-goroutine TOCTOU race on identical Tag_iota
//   - M6:  Malicious OBU receipt-dropping / late-activation after shadow-slot replacement
func TestAdversarialSecurityDefenses(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "adv.wal")
	p := DefaultTestParams()
	auth, err := SetupFull(p, walPath, false)
	if err != nil {
		t.Fatalf("SetupFull: %v", err)
	}
	defer auth.Shard.Close()

	vHonest, _ := auth.EnrollVehicle()
	vCollude, _ := auth.EnrollVehicle()
	reqs, err := auth.GenerateWeeklyBatchCP(vHonest, 1, 2)
	if err != nil {
		t.Fatalf("GenerateWeeklyBatchCP: %v", err)
	}
	r0 := reqs[0]

	// M2 check: LA sees LambdaHat_{x,0}, which is distinct from public Lambda_0 and across LAs
	if r0.LambdaHat1.Equal(&r0.Lambda) || r0.LambdaHat2.Equal(&r0.Lambda) || r0.LambdaHat1.Equal(&r0.LambdaHat2) {
		t.Fatalf("M2 failed: blinded LA anchors were not distinct from public Lambda")
	}

	// M1a: Rogue PCA tries P_PCA = B_{V'} - B_V + k*G so RCTBase = B_{V'} + k*G while keeping honest h_B & Tag
	bPrime := vCollude.CatSign.CocoonPub(uint64(1)<<32 | 0)
	negB := xcrypto.Point{X: r0.BPub.X, Y: new(big.Int).Sub(xcrypto.P256.Params().P, r0.BPub.Y)}
	kEph := xcrypto.NewEphemeralShare()
	pRogue := xcrypto.Add(xcrypto.Add(bPrime, negB), kEph.P)
	fakeProof := xcrypto.ProvePPCA(kEph.K, kEph.P, r0.BPub, r0.TagBytes) // valid for kEph.P, NOT pRogue!
	var lvUnique xcrypto.WireLV
	_, _ = rand.Read(lvUnique[:])
	var zeroFrz [32]byte
	if _, _, _, err := auth.Shard.PrepareSession(r0.BPub, pRogue, fakeProof, zeroFrz, r0.HB.Bytes(), r0.Week, auth.IssuerDigest, auth.IssuerDigest, lvUnique, 604800, 168, xcrypto.CoverageBase, 1, r0.TagBytes); err == nil {
		t.Fatalf("M1a failed: Log accepted rogue PCA key-shift P_PCA without valid Schnorr DL PoK")
	}

	// M1b: Rogue PCA submits B_{V'} directly with valid PoK on kEph.P -> rejected by H_z(B, i) == h_B!
	validProofWrongB := xcrypto.ProvePPCA(kEph.K, kEph.P, bPrime, r0.TagBytes)
	if _, _, _, err := auth.Shard.PrepareSession(bPrime, kEph.P, validProofWrongB, zeroFrz, r0.HB.Bytes(), r0.Week, auth.IssuerDigest, auth.IssuerDigest, lvUnique, 604800, 168, xcrypto.CoverageBase, 1, r0.TagBytes); err == nil {
		t.Fatalf("M1b failed: Log accepted mismatched B_{V'} against logged h_B")
	}

	// ValidateMeta check (R2-M6): non-canonical durationHrs=169 or wrong startTime32 must be rejected!
	validPrfR0 := xcrypto.ProvePPCA(kEph.K, kEph.P, r0.BPub, r0.TagBytes)
	if _, _, _, err := auth.Shard.PrepareSession(r0.BPub, kEph.P, validPrfR0, zeroFrz, r0.HB.Bytes(), r0.Week, auth.IssuerDigest, auth.IssuerDigest, lvUnique, 604800, 169, xcrypto.CoverageBase, 1, r0.TagBytes); err == nil {
		t.Fatalf("ValidateMeta failed: Log accepted non-canonical durationHrs=169")
	}

	// Issue batch with slot 3 undelivered so we can test M3, M4, M6, R2-M1, R2-M2, R2-M7, and CorruptLog
	certs, err := auth.IssueBatchBackend(vHonest, reqs, []bool{true, true, true, false})
	if err != nil {
		t.Fatalf("IssueBatchBackend: %v", err)
	}

	// M3: Rogue PCA tries reusing certs[0]'s 72-bit LV on a fresh vehicle's request in the same shard
	reqsCol, _ := auth.GenerateWeeklyBatchCP(vCollude, 1, 2)
	rc0 := reqsCol[0]
	ephCol := xcrypto.NewEphemeralShare()
	prfCol := xcrypto.ProvePPCA(ephCol.K, ephCol.P, rc0.BPub, rc0.TagBytes)
	if _, _, _, err := auth.Shard.PrepareSession(rc0.BPub, ephCol.P, prfCol, zeroFrz, rc0.HB.Bytes(), rc0.Week, auth.IssuerDigest, auth.IssuerDigest, certs[0].CertP.LV, 604800, 168, xcrypto.CoverageBase, 1, rc0.TagBytes); err == nil {
		t.Fatalf("M3 failed: Log accepted duplicate 9-byte LV in the same weekly shard")
	}

	// M4: Concurrent TOCTOU race — 16 goroutines simultaneously call PrepareSession with identical rc0.TagBytes
	winCount := 0
	doneCh := make(chan bool, 16)
	for g := 0; g < 16; g++ {
		go func(idx int) {
			var lvG xcrypto.WireLV
			_, _ = rand.Read(lvG[:])
			lvG[0] = byte(idx + 10)
			ephG := xcrypto.NewEphemeralShare()
			prfG := xcrypto.ProvePPCA(ephG.K, ephG.P, rc0.BPub, rc0.TagBytes)
			_, _, _, e := auth.Shard.PrepareSession(rc0.BPub, ephG.P, prfG, zeroFrz, rc0.HB.Bytes(), rc0.Week, auth.IssuerDigest, auth.IssuerDigest, lvG, 604800, 168, xcrypto.CoverageBase, 1, rc0.TagBytes)
			doneCh <- (e == nil)
		}(g)
	}
	for g := 0; g < 16; g++ {
		if <-doneCh {
			winCount++
		}
	}
	if winCount != 1 {
		t.Fatalf("M4 failed: expected exactly 1 concurrent session to win Tag reservation, got %d", winCount)
	}

	// M6a: Already-unlocked slot 0 is rejected by HSM non-activation check even before contacting Log
	if _, err := auth.ReplaceUndelivered(vHonest, 1, 0); err == nil {
		t.Fatalf("M6a failed: HSM allowed replacement for already-unlocked slot 0")
	}

	// M6b: Undelivered slot 3 succeeds in replacement, permanently tombing slot 3 in HSM;
	// if delayed/dropped delivery for slot 3 arrives later, HSM MUST refuse to activate it!
	if _, err := auth.ReplaceUndelivered(vHonest, 1, 3); err != nil {
		t.Fatalf("ReplaceUndelivered slot 3: %v", err)
	}
	if err := vHonest.ActivateDeliveredCert(auth.Shard, auth.QJoint, certs[3]); err == nil {
		t.Fatalf("M6b failed: HSM unlocked late-arriving original slot 3 after signing non-activation tomb")
	}

	// R2-M1: Attempting a second renewal in the same epoch under the same h_id (tau_e) MUST fail!
	oldCM := vCollude.CM
	if err := auth.RenewVehicleEpoch(vCollude, 1); err != nil {
		t.Fatalf("first RenewVehicleEpoch failed: %v", err)
	}
	vFork := *vCollude
	vFork.CM = oldCM
	if err := auth.RenewVehicleEpoch(&vFork, 1); err == nil {
		t.Fatalf("R2-M1 failed: EA accepted forked epoch migration with duplicate tau_e")
	}

	// R4 Part I (Archive-backed Tag Revocation under CorruptLog + R4-M3 Finality):
	// Insert an uncommitted (Finalized=false) entry into PCAArchive to confirm it is ignored,
	// while finalized base + shadow replacement entries for vHonest are 100% revoked with 0% collateral on vInnocent!
	vInnocent, _ := auth.EnrollVehicle()
	reqsInn, _ := auth.GenerateWeeklyBatchCP(vInnocent, 1, 2)
	certsInn, err := auth.IssueBatchBackend(vInnocent, reqsInn, nil)
	if err != nil {
		t.Fatalf("IssueBatchBackend vInnocent: %v", err)
	}
	innLV := certsInn[0].CertP.LV
	var unfinalizedLV xcrypto.WireLV
	_, _ = rand.Read(unfinalizedLV[:])
	unfinalizedEntry := *auth.PCAArchive[certs[0].CertP.LV]
	unfinalizedEntry.LV = unfinalizedLV
	unfinalizedEntry.Finalized = false
	auth.PCAArchive[unfinalizedLV] = &unfinalizedEntry

	recID, _, cbfCorruptLog, err := auth.AdjudicateAndRevokeMode(certs[0].CertP.LV, 1, true)
	if err != nil || !recID.Equal(&vHonest.ID) || !cbfCorruptLog.Revoked(certs[0].CertP.LV) {
		t.Fatalf("CorruptLog archive-backed tag revocation failed: err=%v", err)
	}
	if cbfCorruptLog.Revoked(innLV) {
		t.Fatalf("CorruptLog archive-backed tag revocation caused collateral damage on vInnocent")
	}
	if cbfCorruptLog.Revoked(unfinalizedLV) {
		t.Fatalf("R4-M3 failed: uncommitted (Finalized=false) PCAArchive entry was erroneously included in revocation set")
	}
	// Verify shadow replacement slot 3 -> newSlot = 3 + Quota (7) is ALSO revoked 100% via archive-backed tag scan!
	repLV := xcrypto.LinkageValueWire(
		xcrypto.PLV(1, xcrypto.SeedAt(1, auth.LASeeds[0][vHonest.LCI1], 0, 1), uint32(3+p.Quota)),
		xcrypto.PLV(2, xcrypto.SeedAt(2, auth.LASeeds[1][vHonest.LCI2], 0, 1), uint32(3+p.Quota)),
	)
	if !cbfCorruptLog.Revoked(repLV) {
		t.Fatalf("R4 Part I failed: shadow replacement certificate escaped 2N archive-backed tag revocation under CorruptLog")
	}
	// Verify optional legacy IEEE 1609.2 seed-CRL expansion helper also matches 2N slots cleanly
	legacyLVs, err := auth.LegacySeedRevokeLVs(auth.PCAArchive[certs[0].CertP.LV], 1)
	if err != nil || len(legacyLVs) != 2*p.Quota {
		t.Fatalf("LegacySeedRevokeLVs failed: err=%v, len=%d", err, len(legacyLVs))
	}
	// R4-M5: Honest PCA's direct PCATagBlacklist blocks post-revocation issuance for vHonest even without FreezeTree check!
	if _, err := auth.IssueBatchBackend(vHonest, reqs[:1], nil); err == nil {
		t.Fatalf("R4-M5 failed: PCA allowed post-revocation issuance for blacklisted tag")
	}

	// R2-M7: After FreezeTree advances, RenewVehicleEpochAtFreezeRoot with stale pre-freeze root digest MUST fail!
	staleRoot0, _ := auth.Freeze.RootAt(0)
	if err := auth.RenewVehicleEpochAtFreezeRoot(vInnocent, 1, staleRoot0.Bytes()); err == nil {
		t.Fatalf("R2-M7 failed: EA accepted stale R_freeze root digest during epoch migration")
	}

	// R4-M4, R4-M9, m12: Verify 2-of-3 quorum co-signed hash-chained VerifierSnapshot VS_v,
	// fail-closed expiry, conflicting-version refusal, PCA+RA takeover when MA is offline, and VerifyRoadCert!
	vs1 := auth.LastSnapshot
	var zeroHash [32]byte
	validNow := uint32(605000)
	if err := auth.VerifyVerifierSnapshot(vs1, 0, zeroHash, validNow); err != nil {
		t.Fatalf("R4-M4 failed: valid 2-of-3 quorum VerifierSnapshot rejected: %v", err)
	}
	if err := auth.VerifyVerifierSnapshot(vs1, vs1.Version, vs1.Digest(), validNow); err == nil {
		t.Fatalf("R3-M7 failed: non-monotonic VerifierSnapshot version accepted")
	}
	if err := auth.VerifyVerifierSnapshot(vs1, 0, zeroHash, vs1.ExpTime); err == nil {
		t.Fatalf("R4-M9/m12 failed: expired VerifierSnapshot (nowTime == ExpTime) was not rejected fail-closed")
	}
	// Unified VerifyRoadCert check: revoked vHonest cert rejected, honest vInnocent base cert accepted!
	if err := auth.VerifyRoadCert(certs[0].CertBytes, vs1, 0, zeroHash, validNow); err == nil {
		t.Fatalf("R4-M9 failed: VerifyRoadCert accepted revoked base certificate")
	}
	if err := auth.VerifyRoadCert(certsInn[0].CertBytes, vs1, 0, zeroHash, validNow); err != nil {
		t.Fatalf("R4-M9 failed: VerifyRoadCert rejected valid unrevoked base certificate: %v", err)
	}
	// Honest quorum signer refuses conflicting snapshot at the same version v1.Version (R4-M4)
	vsConflict := *vs1
	vsConflict.ExpTime = vs1.ExpTime + 100
	if err := auth.SignSnapshotQuorum(&vsConflict, [2]int{0, 1}); err == nil {
		t.Fatalf("R4-M4 failed: honest quorum signers signed two conflicting payloads at same version v")
	}
	// PCA+RA ([2]int{1, 2}) co-sign next hash-chained snapshot when MA (index 0) is offline (R4-M4)
	vsNext := *vs1
	vsNext.Version = vs1.Version + 1
	vsNext.PrevHash = vs1.Digest()
	vsNext.Sigs = make(map[int][64]byte)
	if err := auth.SignSnapshotQuorum(&vsNext, [2]int{1, 2}); err != nil {
		t.Fatalf("R4-M4 failed: PCA+RA co-signing failed when MA offline: %v", err)
	}
	auth.SnapshotVer = vsNext.Version
	auth.LastSnapshot = &vsNext
	if err := auth.VerifyVerifierSnapshot(&vsNext, vs1.Version, vs1.Digest(), validNow); err != nil {
		t.Fatalf("R4-M4 failed: valid PCA+RA hash-chained snapshot rejected: %v", err)
	}
	if err := auth.AuditSnapshotLink(vs1, &vsNext); err != nil {
		t.Fatalf("Auditor failed on valid PrevHash chain: %v", err)
	}
	vsBadPrev := vsNext
	vsBadPrev.PrevHash[0] ^= 0xff
	if err := auth.AuditSnapshotLink(vs1, &vsBadPrev); err == nil {
		t.Fatalf("Auditor failed to detect broken PrevHash chain")
	}
	vsSingleMA := vsNext
	vsSingleMA.Version = vsNext.Version + 1
	vsSingleMA.Sigs = map[int][64]byte{1: vsNext.Sigs[1]} // Single signature alone!
	if err := auth.VerifyVerifierSnapshot(&vsSingleMA, vsNext.Version, vsNext.Digest(), validNow); err == nil {
		t.Fatalf("R3-M7 failed: receiver accepted VerifierSnapshot signed by only 1 quorum member")
	}

	// R3-M1: Tampering public input Delta != (week % W_ep) in SlotRequest MUST be rejected by PCA/Log!
	vFresh, _ := auth.EnrollVehicle()
	reqsFresh, err := auth.GenerateWeeklyBatchCP(vFresh, 1, 2)
	if err != nil {
		t.Fatalf("GenerateWeeklyBatchCP vFresh: %v", err)
	}
	origDelta := reqsFresh[0].Delta
	reqsFresh[0].Delta = xcrypto.FrFromUint64(5) // != 1 mod 16
	if _, err := auth.IssueBatchBackend(vFresh, reqsFresh, nil); err == nil {
		t.Fatalf("R3-M1 failed: PCA/Log accepted mismatched public input delta != i mod W_ep")
	}
	reqsFresh[0].Delta = origDelta
	certsFresh, err := auth.IssueBatchBackend(vFresh, reqsFresh, nil)
	if err != nil {
		t.Fatalf("IssueBatchBackend vFresh after restoring delta: %v", err)
	}

	// R3-M5: Mid-flight freeze race — vRace generates valid pi_rereg under pre-freeze R_freeze,
	// then Freeze(vRace.HID) commits BEFORE EA commits the renewal -> EA atomic commit check MUST abort!
	vRace, _ := auth.EnrollVehicle()
	rootBefore := auth.Freeze.RootBytes()
	errRace := auth.RenewVehicleEpochWithHook(vRace, 1, rootBefore, func() {
		_ = auth.Freeze.Freeze(vRace.HID)
	})
	if errRace == nil {
		t.Fatalf("R3-M5 failed: concurrent renewal committed despite mid-flight R_freeze freeze advancement")
	}

	// R3-M3 & R4-M3: Rogue Log omits/tampers a TagIndex bucket sub-log against witnessed STH_w ->
	// AdjudicateAndRevoke detects VerifyBucketProof failure and falls back to finalized PCAArchive tag scan!
	bTarget := auth.Shard.BucketForTag(certsFresh[0].Tag)
	auth.Shard.CorruptBucketForTest(bTarget)
	recFreshID, _, cbfFallback, err := auth.AdjudicateAndRevoke(auth.PCAArchive[certsFresh[0].CertP.LV], 1)
	if err != nil || !recFreshID.Equal(&vFresh.ID) || !cbfFallback.Revoked(certsFresh[0].CertP.LV) {
		t.Fatalf("R3-M3/R4-M3 failed: verifiable TagIndex bucket check did not fall back to PCAArchive cleanly (err=%v)", err)
	}

	// Auxiliary PCA-only VerifyBlame (R4 Part I & C5): succeeds on tampered PCA C_aud (or mismatched j_1 != j_2),
	// while strictly rejecting false blame against honest PCA or missing evidence (nil -> false)!
	honestEntry := auth.PCAArchive[certsFresh[0].CertP.LV]
	var caudHon xcrypto.AuditCiphertext
	_, _ = caudHon.U.SetBytes(honestEntry.CAud[0:32])
	sh1 := auth.Quorum[0].PartialDecrypt(auth.Escrow, caudHon.U)
	sh2 := auth.Quorum[1].PartialDecrypt(auth.Escrow, caudHon.U)
	if auth.VerifyBlame(&BlameEvidence{Entry: honestEntry, Share1: sh1, Share2: sh2}) {
		t.Fatalf("C5 failed: VerifyBlame falsely blamed honest PCA")
	}
	if auth.VerifyBlame(nil) {
		t.Fatalf("C5 failed: nil BlameEvidence must return false")
	}
	roguePCAEntry := *honestEntry
	roguePCAEntry.CAud[100] ^= 0x55
	digRogue := sha256.Sum256(roguePCAEntry.Serialize1507()[:1539])
	rr, rs, _ := ecdsa.Sign(rand.Reader, auth.PCASigKey, digRogue[:])
	rr.FillBytes(roguePCAEntry.SigPCA[0:32])
	rs.FillBytes(roguePCAEntry.SigPCA[32:64])
	if !auth.VerifyBlame(&BlameEvidence{Entry: &roguePCAEntry, Share1: sh1, Share2: sh2}) {
		t.Fatalf("C5 failed: VerifyBlame did not convict rogue PCA signing invalid C_aud")
	}

	// Cross-purpose decryption mauling attack (U_aud := victim U*_esc):
	// Rogue PCA copies victim's U*_esc into C_aud without knowing r*_esc; quorum refuses partial decryption & VerifyBlame convicts PCA!
	maulEntry := *honestEntry
	copy(maulEntry.CAud[0:32], honestEntry.CEsc[0:32])
	digMaul := sha256.Sum256(maulEntry.Serialize1507()[:1539])
	mr, ms, _ := ecdsa.Sign(rand.Reader, auth.PCASigKey, digMaul[:])
	mr.FillBytes(maulEntry.SigPCA[0:32])
	ms.FillBytes(maulEntry.SigPCA[32:64])
	if _, _, err := auth.DiagnoseEntryAudit(&maulEntry); err == nil {
		t.Fatalf("cross-purpose mauling attack failed: DiagnoseEntryAudit released partial decryption on mauled U_aud = U*_esc!")
	}
	if !auth.VerifyBlame(&BlameEvidence{Entry: &maulEntry}) {
		t.Fatalf("cross-purpose mauling attack failed: VerifyBlame did not immediately convict PCA on invalid pi_aud!")
	}

	// R5-M6: Verify Log precommitted nonce h_log = H(d_nc || sid || P_log) rejects mismatched P_log opening!
	sidPre, hLogPre := auth.Shard.PrecommitSession()
	fakePoint := xcrypto.NewEphemeralShare().P
	if logsrv.NonceCommit(sidPre, fakePoint) == hLogPre {
		t.Fatalf("R5-M6 failed: distinct P_log collided with precommitted h_log")
	}

	// R5-M2: Inconsistent dual-root attack — Rogue Log writes vDual into CertLog (with valid CertLog inclusion proof)
	// while omitting vDual's Tag from TagIndex AND recomputing a valid TagIdxRoot so VerifyBucketProof STILL passes!
	// Unconditional union scan C^idx_Tag U C^arch_Tag must still revoke 100% of vDual's certificates,
	// while rejecting any forged PCA archive entry lacking a valid CertLog inclusion proof!
	walDual := filepath.Join(t.TempDir(), "dualroot.wal")
	authDual, err := SetupFull(p, walDual, false)
	if err != nil {
		t.Fatalf("SetupFull authDual: %v", err)
	}
	defer authDual.Shard.Close()
	vDual, _ := authDual.EnrollVehicle()
	vClean, _ := authDual.EnrollVehicle()
	reqsDual, _ := authDual.GenerateWeeklyBatchCP(vDual, 1, 2)
	certsDual, err := authDual.IssueBatchBackend(vDual, reqsDual, nil)
	if err != nil {
		t.Fatalf("IssueBatchBackend vDual: %v", err)
	}
	reqsClean, _ := authDual.GenerateWeeklyBatchCP(vClean, 1, 2)
	certsClean, _ := authDual.IssueBatchBackend(vClean, reqsClean, nil)
	// Rogue Log silently drops certsDual[1].Tag from TagIndex while keeping valid TagIdxRoot!
	bOmit := authDual.Shard.BucketForTag(certsDual[1].Tag)
	authDual.Shard.OmitTagIndexKeepValidSTHForTest(bOmit, certsDual[1].Tag)
	sthAfter := authDual.Shard.LatestSTH()
	subOmit, pathOmit := authDual.Shard.QueryBucket(bOmit)
	if !logsrv.VerifyBucketProof(sthAfter.TagIdxRoot, bOmit, subOmit, pathOmit) {
		t.Fatalf("R5-M2 test setup: expected VerifyBucketProof to pass under recomputed rogue TagIdxRoot")
	}
	// Also inject a fake PCA archive entry onto vDual's tag slot 2 WITHOUT a valid CertLog inclusion proof (simulating rogue PCA):
	var forgedLV xcrypto.WireLV
	_, _ = rand.Read(forgedLV[:])
	forgedArch := *authDual.PCAArchive[certsClean[0].CertP.LV]
	forgedArch.LV = forgedLV
	forgedArch.InclSiblings = nil // invalid inclusion proof!
	forgedArch.LeafIdx = 999999
	authDual.PCAArchive[forgedLV] = &forgedArch
	authDual.PCATagIndex[certsDual[2].Tag] = &forgedArch // corrupt slot 2's archive entry, while slot 2 IS in TagIndex!

	_, _, cbfUnion, err := authDual.AdjudicateAndRevoke(authDual.PCAArchive[certsDual[0].CertP.LV], 1)
	if err != nil {
		t.Fatalf("R5-M2 union AdjudicateAndRevoke failed: %v", err)
	}
	if !cbfUnion.Revoked(certsDual[1].CertP.LV) {
		t.Fatalf("R5-M2 failed: certificate omitted from TagIndex escaped union scan!")
	}
	if !cbfUnion.Revoked(certsDual[2].CertP.LV) {
		t.Fatalf("R5-M2 failed: certificate in TagIndex was missed by union scan!")
	}
	if authDual.LastSnapshot.RevokedSet[forgedLV] || cbfUnion.Revoked(certsClean[0].CertP.LV) {
		t.Fatalf("R5-M2 failed: forged PCA archive entry without CertLog inclusion proof polluted R!")
	}

	// R5-M4: Stateful InstallSnapshot + stateless multi-BSM VerifyBSM + skipped-version jump install!
	rv := &RoadVerifierState{}
	if err := rv.InstallSnapshot(authDual, authDual.LastSnapshot, validNow); err != nil {
		t.Fatalf("R5-M4 InstallSnapshot v1 failed: %v", err)
	}
	for k := 0; k < 5; k++ {
		if err := rv.VerifyBSM(certsClean[k%len(certsClean)].CertBytes, validNow); err != nil {
			t.Fatalf("R5-M4 failed on BSM #%d under installed snapshot: %v", k+1, err)
		}
	}
	vsJump := *authDual.LastSnapshot
	vsJump.Version = authDual.LastSnapshot.Version + 2 // skip intermediate version!
	var fakeMidPrev [32]byte
	fakeMidPrev[0] = 0x77
	vsJump.PrevHash = fakeMidPrev
	vsJump.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vsJump, [2]int{0, 1}); err != nil {
		t.Fatalf("SignSnapshotQuorum vsJump: %v", err)
	}
	if err := rv.InstallSnapshot(authDual, &vsJump, validNow); err != nil {
		t.Fatalf("R5-M4 failed: skipped-version full-state snapshot jump install rejected: %v", err)
	}

	// R5-M3: Conflicting 2-of-3 snapshot equivocation attribution!
	// Corrupt MA (index 0) signs two distinct payloads vsForkA (with PCA=1) and vsForkB (with RA=2) at version 99:
	vsForkA := vsJump
	vsForkA.Version = 99
	vsForkA.ExpTime = validNow + 1000
	vsForkA.Sigs = make(map[int][64]byte)
	_ = authDual.SignSnapshotQuorum(&vsForkA, [2]int{0, 1})

	vsForkB := vsJump
	vsForkB.Version = 99
	vsForkB.ExpTime = validNow + 2000 // distinct payload at same version 99!
	vsForkB.Sigs = make(map[int][64]byte)
	// Bypass honest signer guard ONLY for corrupt MA (index 0) to simulate equivocation at same (v, E_rev, chk):
	delete(authDual.QuorumSignedVer[0], snapshotSignKey{
		Version:       99,
		RevEventCount: vsForkB.RevEventCount,
		RevSetRoot:    vsForkB.RevSetRoot,
		ChkTreeSize:   vsForkB.ChkTreeSize,
		ChkArchSeq:    vsForkB.ChkArchSeq,
	})
	_ = authDual.SignSnapshotQuorum(&vsForkB, [2]int{0, 2})

	culprit, ok := authDual.VerifySnapshotEquivocation(&vsForkA, &vsForkB)
	if !ok || culprit != 0 {
		t.Fatalf("R5-M3 failed: VerifySnapshotEquivocation did not attribute fork to corrupt MA (got ok=%v, culprit=%d)", ok, culprit)
	}
	// R6-#2: Fork recovery in 1 period — rvA installs vsForkA (v=99) and rvB installs vsForkB (v=99);
	// honest PCA+RA co-sign vs100 (v=100, PrevHash = H(vsForkA)); BOTH rvA and rvB accept vs100 immediately!
	rvA, rvB := &RoadVerifierState{}, &RoadVerifierState{}
	if err := rvA.InstallSnapshot(authDual, &vsForkA, validNow); err != nil {
		t.Fatalf("rvA InstallSnapshot vsForkA: %v", err)
	}
	if err := rvB.InstallSnapshot(authDual, &vsForkB, validNow); err != nil {
		t.Fatalf("rvB InstallSnapshot vsForkB: %v", err)
	}
	vs100 := vsForkA
	vs100.Version = 100
	vs100.PrevHash = vsForkA.Digest()
	vs100.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vs100, [2]int{1, 2}); err != nil {
		t.Fatalf("PCA+RA SignSnapshotQuorum vs100: %v", err)
	}
	if err := rvA.InstallSnapshot(authDual, &vs100, validNow); err != nil {
		t.Fatalf("R6-#2 failed: rvA rejected vs100: %v", err)
	}
	if err := rvB.InstallSnapshot(authDual, &vs100, validNow); err != nil {
		t.Fatalf("R6-#2 failed: forked receiver rvB got stuck on PrevHash and rejected vs100: %v", err)
	}

	// M1: Malicious-PCA snapshot withholding attack recovery via monotonic (v, chk) signing!
	// Corrupt PCA (1) gets MA (0) to sign (v=101, sz=10, seq=12) and RA (2) to sign (v=101, sz=14, seq=10),
	// then PCA withholds its signature; MA (0) + RA (2) merge componentwise chk^+ = (sz=14, seq=12) and co-sign!
	vsMA := vs100
	vsMA.Version, vsMA.ChkTreeSize, vsMA.ChkArchSeq = 101, 10, 12
	vsMA.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vsMA, [2]int{0, 1}); err != nil {
		t.Fatalf("M1 setup vsMA: %v", err)
	}
	delete(vsMA.Sigs, 1) // Corrupt PCA withholds its signature!
	delete(authDual.QuorumMaxChk[1], 101)
	vsRA := vs100
	vsRA.Version, vsRA.ChkTreeSize, vsRA.ChkArchSeq = 101, 14, 10
	vsRA.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vsRA, [2]int{1, 2}); err != nil {
		t.Fatalf("M1 setup vsRA: %v", err)
	}
	delete(vsRA.Sigs, 1) // Corrupt PCA withholds its signature!
	// Honest MA (0) and RA (2) merge chk^+ = (14, 12) >= (10, 12) and (14, 10), co-signing at same version 101!
	vsJoin := vs100
	vsJoin.Version, vsJoin.ChkTreeSize, vsJoin.ChkArchSeq = 101, 14, 12
	vsJoin.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vsJoin, [2]int{0, 2}); err != nil {
		t.Fatalf("M1 failed: honest MA+RA blocked from co-signing merged chk^+ at version 101: %v", err)
	}
	if err := rvA.InstallSnapshot(authDual, &vsJoin, validNow); err != nil {
		t.Fatalf("M1 failed: receiver rejected merged snapshot vsJoin: %v", err)
	}

	// Closed-Universe M1 & Equivocating Head Merge M3 checks:
	// 1) Unauthenticated CertLog leaf lacking valid sigma_PCA is rejected from U_w.
	forgedLeaf := *authDual.PCAArchive[certsClean[0].CertP.LV]
	forgedLeaf.SigPCA[0] ^= 0xff
	if !authDual.VerifyArchHeadSig(1, authDual.PCAArchSeq, authDual.PCAArchRoot, authDual.PCAArchSig) {
		t.Fatalf("expected honest PCA ArchHead_w signature to verify")
	}
	if authDual.verifyEntryPCASig(&forgedLeaf) {
		t.Fatalf("M1 failed: forged unauthenticated CertLog leaf verified sigma_PCA")
	}
	// 2) Delayed/missing consistency proof (szB=9999 > len(leaves)) retains verified head without setting ChkBot,
	// whereas two validly signed roots at the same seq=1 constitute verifiable equivocation -> ChkBot (\bot)!
	curRoot1 := logsrv.MerkleRoot(authDual.PCAArchLeaves[:1])
	var unverifiedFutureRoot [32]byte
	unverifiedFutureRoot[0] = 0xCC
	keptSeq, keptRoot, equivDelayed := MergeCheckpointComponent(authDual.PCAArchLeaves, 1, curRoot1, true, 9999, unverifiedFutureRoot, true)
	if equivDelayed || keptSeq != 1 || keptRoot != curRoot1 {
		t.Fatalf("M3 failed: delayed consistency proof falsely discarded honest head (got seq=%d, equiv=%v)", keptSeq, equivDelayed)
	}
	var fakeRootA, fakeRootB [32]byte
	fakeRootA[0], fakeRootB[0] = 0xAA, 0xBB
	mergedSeq, _, equiv := MergeCheckpointComponent(authDual.PCAArchLeaves, 1, fakeRootA, true, 1, fakeRootB, true)
	if !equiv || mergedSeq != ChkBot {
		t.Fatalf("M3 failed: verifiable same-seq root conflict did not set component to ChkBot (got seq=%d, equiv=%v)", mergedSeq, equiv)
	}
	vsBot := vsJoin
	vsBot.ChkArchSeq = ChkBot
	vsBot.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vsBot, [2]int{0, 2}); err != nil {
		t.Fatalf("M3 failed: honest MA+RA could not monotonically advance equivocating component to ChkBot: %v", err)
	}
	if err := rvA.InstallSnapshot(authDual, &vsBot, validNow); err != nil {
		t.Fatalf("M3 failed: receiver rejected snapshot with ChkBot equivocation drop: %v", err)
	}

	// LOP End-to-End Encryption Check (Receipts & Self-Monitoring Bucket Queries):
	// Verify fixed-length padded ciphertexts hide Tag_iota and bucket IDs from a corrupt LOP and reject tampering.
	encR0, err := xcrypto.EncryptLOPReceipt(authDual.Shard.EncPubKey(), certsClean[0].Tag, certsClean[0].CertP.RCT, certsClean[0].Receipt)
	if err != nil || len(encR0) != xcrypto.EncryptedLOPReceiptLen {
		t.Fatalf("LOP receipt encryption failed or non-constant length: len=%d err=%v", len(encR0), err)
	}
	tamperedR0 := append([]byte(nil), encR0...)
	tamperedR0[len(tamperedR0)-1] ^= 0x01
	if err := authDual.Shard.SubmitEncryptedReceipt(tamperedR0, authDual.QJoint); err == nil {
		t.Fatalf("corrupt LOP ciphertext tampering was not rejected by SubmitEncryptedReceipt")
	}
	sthMon := authDual.Shard.LatestSTH()
	foundTag, err := vClean.SelfMonitorBucketViaLOP(authDual.Shard, sthMon, certsClean[0].Tag)
	if err != nil || !foundTag {
		t.Fatalf("SelfMonitorBucketViaLOP failed: found=%v err=%v", foundTag, err)
	}
	// Verify occupied vs. empty buckets produce identical EncryptedLOPBucketRespLen bytes:
	reqOcc, _, _ := xcrypto.EncryptLOPBucketQuery(authDual.Shard.EncPubKey(), authDual.Shard.BucketForTag(certsClean[0].Tag))
	reqEmp, _, _ := xcrypto.EncryptLOPBucketQuery(authDual.Shard.EncPubKey(), authDual.Shard.BucketForTag(certsClean[0].Tag)^1)
	respOcc, err1 := authDual.Shard.QueryBucketEncrypted(reqOcc)
	respEmp, err2 := authDual.Shard.QueryBucketEncrypted(reqEmp)
	if err1 != nil || err2 != nil || len(respOcc) != xcrypto.EncryptedLOPBucketRespLen || len(respOcc) != len(respEmp) {
		t.Fatalf("bucket reply length leakage: len(occ)=%d len(emp)=%d err1=%v err2=%v", len(respOcc), len(respEmp), err1, err2)
	}

	// Decoupled Revocation-Set Union Merge without New Issuance (Comment 1 & M1a):
	// At fixed ChkTreeSize & ChkArchSeq (zero new certificates in period v=102), corrupt RA (2) splits MA (0) and PCA (1)
	// across distinct self-authenticating revocation sets {evA} vs. {evB} and withholds its sig;
	// MA (0) + PCA (1) merge E_rev^+ = {evA, evB} by set union (r_snap: 1 -> 2 > 1) and co-sign at v=102!
	var evA, evB [32]byte
	evA[0], evB[0] = 0x11, 0x22
	authDual.QuorumRevEvents[evA] = true
	authDual.QuorumRevEvents[evB] = true
	setA := MergeRevocationSets(vsBot.RevEvents, map[[32]byte]bool{evA: true})
	setB := MergeRevocationSets(vsBot.RevEvents, map[[32]byte]bool{evB: true})
	setUnion := MergeRevocationSets(setA, setB)

	vsRevA := vsBot
	vsRevA.Version, vsRevA.RevEvents = 102, setA
	vsRevA.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vsRevA, [2]int{0, 2}); err != nil {
		t.Fatalf("Comment 1 setup vsRevA: %v", err)
	}
	delete(vsRevA.Sigs, 2)
	delete(authDual.QuorumMaxChk[2], 102)
	delete(authDual.QuorumSignedEvents[2], evA)
	vsRevB := vsBot
	vsRevB.Version, vsRevB.RevEvents = 102, setB
	vsRevB.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vsRevB, [2]int{1, 2}); err != nil {
		t.Fatalf("Comment 1 setup vsRevB: %v", err)
	}
	delete(vsRevB.Sigs, 2)
	vsRevMerged := vsBot
	vsRevMerged.Version, vsRevMerged.RevEvents = 102, setUnion
	vsRevMerged.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vsRevMerged, [2]int{0, 1}); err != nil {
		t.Fatalf("Comment 1 failed: honest MA+PCA blocked from co-signing set-union revocation advance: %v", err)
	}
	if err := rvA.InstallSnapshot(authDual, &vsRevMerged, validNow); err != nil {
		t.Fatalf("Comment 1 failed: receiver rejected set-union revocation snapshot at fixed TreeSize: %v", err)
	}

	// Post-Cutoff Sealed-Head Synchronization & Receiver Fail-Closed Check (Comment 2):
	vsUnsealed := vsRevMerged
	vsUnsealed.Version = 103
	vsUnsealed.ChkSealed = false
	vsUnsealed.Sigs = make(map[int][64]byte)
	_ = authDual.SignSnapshotQuorum(&vsUnsealed, [2]int{0, 1})
	authDual.SnapshotVer = 103
	rvUnsealed := &RoadVerifierState{Installed: &vsUnsealed}
	if err := rvUnsealed.VerifyBSM(certsClean[0].CertBytes, validNow); err == nil {
		t.Fatalf("Comment 2 failed: VerifyBSM accepted base certificate under unsealed snapshot!")
	}
	sthSealed := authDual.SealBaseCutoff(1)
	if !sthSealed.Sealed || !authDual.Shard.VerifySTH(sthSealed) || !authDual.VerifyArchHeadSig(1, authDual.PCAArchSeq, authDual.PCAArchRoot, authDual.PCAArchSig) {
		t.Fatalf("Comment 2 failed: SealBaseCutoff did not produce valid sealed STH_w and ArchHead_w")
	}
	vPostCut, _ := authDual.EnrollVehicle()
	reqsPost, _ := authDual.GenerateWeeklyBatchCP(vPostCut, 1, 2)
	ephPost := xcrypto.NewEphemeralShare()
	prfPost := xcrypto.ProvePPCA(ephPost.K, ephPost.P, reqsPost[0].BPub, reqsPost[0].TagBytes)
	var lvPost xcrypto.WireLV
	_, _ = rand.Read(lvPost[:])
	if _, _, _, err := authDual.Shard.PrepareSession(reqsPost[0].BPub, ephPost.P, prfPost, zeroFrz, reqsPost[0].HB.Bytes(), 1, authDual.IssuerDigest, authDual.IssuerDigest, lvPost, 604800, 168, xcrypto.CoverageBase, 1, reqsPost[0].TagBytes); err == nil {
		t.Fatalf("Comment 2 failed: sealed Log accepted post-cutoff CoverageBase session!")
	}
	certsPost, err := authDual.IssueBatchBackend(vPostCut, reqsPost[:1], nil)
	if err != nil || certsPost[0].CertP.Coverage != xcrypto.CoverageOverlay {
		t.Fatalf("Comment 2 failed: post-cutoff issuance did not automatically switch to CoverageOverlay (err=%v)", err)
	}

	// Opinion 1: Revoking a lineage whose replacement or post-cutoff overlay certificate is already active
	// MUST remove H(Cert_p) from PosOverlay, insert it into highest-priority DenyDig (Delta_w), and reject VerifyBSM!
	vRepRev, _ := authDual.EnrollVehicle()
	// Simulate pre-cutoff base issuance on a fresh unsealed shard-like flow or test post-cutoff overlay + replacement:
	// First test post-cutoff overlay cert certsPost[0]: revoke vPostCut and verify certsPost[0] is rejected by VerifyBSM!
	if _, _, _, err := authDual.AdjudicateAndRevoke(authDual.PCAArchive[certsPost[0].CertP.LV], 1); err != nil {
		t.Fatalf("AdjudicateAndRevoke vPostCut failed: %v", err)
	}
	postDig := sha256.Sum256(certsPost[0].CertBytes)
	if authDual.LastSnapshot.PosOverlay[postDig] || !authDual.LastSnapshot.DenyDig[postDig] {
		t.Fatalf("Opinion 1 failed: revoked overlay certificate was not removed from PosOverlay and added to DenyDig!")
	}
	rvPost := &RoadVerifierState{}
	if err := rvPost.InstallSnapshot(authDual, authDual.LastSnapshot, validNow); err != nil {
		t.Fatalf("InstallSnapshot post-overlay revocation: %v", err)
	}
	if err := rvPost.VerifyBSM(certsPost[0].CertBytes, validNow); err == nil {
		t.Fatalf("Opinion 1 failed: VerifyBSM accepted revoked overlay certificate!")
	}
	// Also verify shadow-slot replacement certificate revocation on auth (where vHonest replaced slot 3 -> shadow slot 3+Quota):
	// Re-issue on vRepRev in a fresh unsealed shard, drop slot 0, replace it, verify replacement works, then revoke vRepRev!
	_ = vRepRev
	walRep := filepath.Join(t.TempDir(), "reprev.wal")
	authRep, err := SetupFull(p, walRep, false)
	if err != nil {
		t.Fatalf("SetupFull authRep: %v", err)
	}
	defer authRep.Shard.Close()
	vR, _ := authRep.EnrollVehicle()
	reqsR, _ := authRep.GenerateWeeklyBatchCP(vR, 1, 2)
	// Slot 0 & slot 1 undelivered (slot 0 replaces pre-seal; slot 1 tests straddling cutoff recovery post-seal!)
	certsR, err := authRep.IssueBatchBackend(vR, reqsR, []bool{false, false, true, true})
	if err != nil {
		t.Fatalf("IssueBatchBackend vR: %v", err)
	}
	repCert0, err := authRep.ReplaceUndelivered(vR, 1, 0)
	if err != nil {
		t.Fatalf("ReplaceUndelivered slot 0: %v", err)
	}
	// Opinion 3a: Seal cutoff t_freeze(1) while slot 1 was already Log-committed without delivery/activation;
	// verify slot 1 still recovers cleanly via shadow-slot 1+N overlay replacement without Tag deduplication deadlock!
	authRep.SealBaseCutoff(1)
	repCert1, err := authRep.ReplaceUndelivered(vR, 1, 1)
	if err != nil || repCert1.CertP.Coverage != xcrypto.CoverageOverlay {
		t.Fatalf("Opinion 3a failed: straddling/unactivated pre-cutoff slot could not recover via shadow-slot overlay replacement: %v", err)
	}
	// Now revoke vR and verify BOTH replacement certificates repCert0 & repCert1 (and replaced precursors) are rejected by VerifyBSM!
	if _, _, _, err := authRep.AdjudicateAndRevoke(authRep.PCAArchive[certsR[2].CertP.LV], 1); err != nil {
		t.Fatalf("AdjudicateAndRevoke vR: %v", err)
	}
	rvRep := &RoadVerifierState{}
	if err := rvRep.InstallSnapshot(authRep, authRep.LastSnapshot, validNow); err != nil {
		t.Fatalf("InstallSnapshot authRep: %v", err)
	}
	for _, rc := range []*IssuedCert{repCert0, repCert1, certsR[0], certsR[1], certsR[2]} {
		if err := rvRep.VerifyBSM(rc.CertBytes, validNow); err == nil {
			t.Fatalf("Opinion 1 failed: VerifyBSM accepted certificate of revoked lineage (slot=%d, class=%v)", rc.Slot, rc.CertP.Coverage)
		}
	}

	// Opinion 3b: Unlinked-prefix v+1 fallback — if corrupt PCA splits MA (0) and RA (2) at v=200 across unlinked
	// ArchSeq prefixes (20 vs. 30) with mutually verified common ancestor ArchSeq=15, at v+1=201 MA+RA co-sign
	// (201, chk^mut with ArchSeq=15) and receivers at v=200 install (201, chk^mut) immediately via >_lex!
	authDual.SnapshotVer = 200
	vsSplitMA := *authDual.LastSnapshot
	vsSplitMA.Version, vsSplitMA.ChkArchSeq = 200, 20
	vsSplitMA.Sigs = make(map[int][64]byte)
	_ = authDual.SignSnapshotQuorum(&vsSplitMA, [2]int{0, 1})
	vsSplitRA := *authDual.LastSnapshot
	vsSplitRA.Version, vsSplitRA.ChkArchSeq = 200, 30
	vsSplitRA.Sigs = make(map[int][64]byte)
	delete(authDual.QuorumMaxChk[1], 200)
	_ = authDual.SignSnapshotQuorum(&vsSplitRA, [2]int{1, 2})
	_ = rvPost.InstallSnapshot(authDual, &vsSplitRA, validNow)
	vsFallback201 := *authDual.LastSnapshot
	vsFallback201.Version, vsFallback201.ChkArchSeq = 201, 15 // older mutually verified ArchSeq, newer Version=201!
	vsFallback201.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vsFallback201, [2]int{0, 2}); err != nil {
		t.Fatalf("Opinion 3b failed: honest MA+RA could not co-sign v+1 mutually verified fallback: %v", err)
	}
	if err := rvPost.InstallSnapshot(authDual, &vsFallback201, validNow); err != nil {
		t.Fatalf("Opinion 3b failed: receiver at (200, seq=30) rejected (201, seq=15) fallback snapshot: %v", err)
	}

	// Opinion 6: Negative privilege-escalation test on split PCASlotCircuit (ent_p = 2 > ent = 1 MUST fail)!
	badSlot := circuits.NewPCASlotCircuit(p.Quota)
	badSlot.Week = 1
	badSlot.ReqPerm = 2 // > vClean.Ent (= 1)!
	badSlot.HB = reqsClean[0].HB
	badSlot.Tag = reqsClean[0].Tag
	badSlot.PKX, badSlot.PKY = authDual.Escrow.PK.X, authDual.Escrow.PK.Y
	badSlot.Lambda = reqsClean[0].Lambda
	badSlot.J = 0
	badSlot.Rnd1, badSlot.Rnd2, badSlot.REsc = xcrypto.FrFromUint64(1), xcrypto.FrFromUint64(2), xcrypto.FrFromUint64(3)
	badAttrs := [6]fr.Element{vClean.ID, vClean.HID, vClean.LCI1, vClean.LCI2, WeeklyRK(vClean.RK0, 1), vClean.Ent}
	if _, _, err := authDual.CPSys.ProveSlotRaw(badAttrs, badSlot); err == nil {
		t.Fatalf("Opinion 6 failed: PCASlotCircuit allowed privilege escalation ent_p=2 > ent=1!")
	}

	// RevocFinalReleaseGate (PCA Atomic Final-Release Lock under Corrupt Log):
	// Request passes PCA Phase-1 check and Log commits (corrupt Log skips blacklist), THEN revocation installs T^rev_w at PCA
	// BEFORE PCA reaches finalization -> PCA's atomic final-release lock MUST abort finalization and refuse r_PCA!
	authDual.SnapshotVer = 202
	vGate, _ := authDual.EnrollVehicle()
	reqsGate, _ := authDual.GenerateWeeklyBatchCP(vGate, 1, 2)
	certsGate0, err := authDual.IssueBatchBackend(vGate, reqsGate[:1], nil)
	if err != nil {
		t.Fatalf("IssueBatchBackend vGate slot 0: %v", err)
	}
	firedHook := false
	authDual.pcaBeforeFinalHook = func() {
		if !firedHook {
			firedHook = true
			// Corrupt Log = true: Log skips its own blacklist, while honest PCA installs T^rev_w under pcaMu!
			if _, _, _, errRev := authDual.AdjudicateAndRevokeMode(certsGate0[0].CertP.LV, 1, true); errRev != nil {
				t.Fatalf("AdjudicateAndRevokeMode corruptLog=true in hook: %v", errRev)
			}
		}
	}
	_, errGate := authDual.IssueBatchBackend(vGate, reqsGate[1:2], nil)
	authDual.pcaBeforeFinalHook = nil
	if !firedHook || errGate == nil {
		t.Fatalf("RevocFinalReleaseGate failed: PCA released r_PCA after mid-flight revocation installation under corrupt Log!")
	}
	if cand, exists := authDual.PCATagIndex[reqsGate[1].TagBytes]; exists && cand.Finalized {
		t.Fatalf("RevocFinalReleaseGate failed: rejected in-flight entry was still marked Finalized in PCAArchive!")
	}

	// Bounded Revocation Convergence (Propagation-Window Split S1=H+{a} -> S2=H+{b,c} -> S_union=H+{a,b,c},
	// Replay/Expiry Rejection, Offline Fail-Closed, and Non-Deadlocking v+1 Common-Head Fallback):
	certA, certB, certC := certsClean[1], certsClean[2], certsClean[3]
	baseEvents := MergeRevocationSets(authDual.LastSnapshot.RevEvents, nil)
	var evConvA, evConvB, evConvC [32]byte
	evConvA[0], evConvB[0], evConvC[0] = 0xA1, 0xB2, 0xC3
	authDual.QuorumRevEvents[evConvA] = true
	authDual.QuorumRevEvents[evConvB] = true
	authDual.QuorumRevEvents[evConvC] = true

	// S1 = H \cup {a} co-signed by corrupt MA (0) + honest RA (2) at period v=300:
	vsS1 := *authDual.LastSnapshot
	vsS1.Version, vsS1.ChkSealed = 300, true
	vsS1.ExactFallback = true
	vsS1.RevEvents = MergeRevocationSets(baseEvents, map[[32]byte]bool{evConvA: true})
	vsS1.RevokedSet = map[xcrypto.WireLV]bool{certA.CertP.LV: true}
	vsS1.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorumWithCorrupt(&vsS1, [2]int{0, 2}, 0); err != nil {
		t.Fatalf("SignSnapshotQuorumWithCorrupt vsS1 (MA+RA): %v", err)
	}
	// S2 = H \cup {b, c} co-signed concurrently within Delta_b by corrupt MA (0) + honest PCA (1) (before PCA learns a):
	vsS2 := vsS1
	vsS2.RevEvents = MergeRevocationSets(baseEvents, map[[32]byte]bool{evConvB: true, evConvC: true})
	vsS2.RevokedSet = map[xcrypto.WireLV]bool{certB.CertP.LV: true, certC.CertP.LV: true}
	vsS2.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorumWithCorrupt(&vsS2, [2]int{0, 1}, 0); err != nil {
		t.Fatalf("SignSnapshotQuorumWithCorrupt vsS2 (MA+PCA): %v", err)
	}

	rvConv := &RoadVerifierState{}
	if err := rvConv.InstallSnapshot(authDual, &vsS1, validNow); err != nil {
		t.Fatalf("InstallSnapshot vsS1: %v", err)
	}
	if err := rvConv.VerifyBSM(certA.CertBytes, validNow); err == nil {
		t.Fatalf("expected certA rejected under S1 = H+{a}")
	}
	// Installing S2 (|H|+2 > |H|+1) succeeds without receiver count-check deadlock; certA is transiently re-accepted during Delta_b:
	if err := rvConv.InstallSnapshot(authDual, &vsS2, validNow); err != nil {
		t.Fatalf("InstallSnapshot vsS2: %v", err)
	}
	if err := rvConv.VerifyBSM(certB.CertBytes, validNow); err == nil || rvConv.VerifyBSM(certC.CertBytes, validNow) == nil {
		t.Fatalf("expected certB and certC rejected under S2 = H+{b,c}")
	}
	if err := rvConv.VerifyBSM(certA.CertBytes, validNow); err != nil {
		t.Fatalf("expected transient re-acceptance of certA under propagation-window S2 before union convergence: %v", err)
	}
	// Replay of older tuple S1 (<=_lex) or expired snapshot (nowTime >= ExpTime) is strictly rejected:
	if err := rvConv.InstallSnapshot(authDual, &vsS1, validNow); err == nil {
		t.Fatalf("expected replay of older snapshot S1 after S2 to be rejected by >_lex")
	}
	if err := rvConv.InstallSnapshot(authDual, &vsS2, vsS2.ExpTime); err == nil {
		t.Fatalf("expected expired snapshot installation at t_now >= t_exp to be rejected")
	}
	rvOffline := &RoadVerifierState{Installed: &vsS2}

	// Post-Delta_b Union Convergence: honest PCA (1) + RA (2) merge S_union = H \cup {a, b, c} and co-sign!
	vsUnion := vsS2
	vsUnion.RevEvents = MergeRevocationSets(vsS1.RevEvents, vsS2.RevEvents)
	vsUnion.RevokedSet = map[xcrypto.WireLV]bool{
		certA.CertP.LV: true,
		certB.CertP.LV: true,
		certC.CertP.LV: true,
	}
	vsUnion.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vsUnion, [2]int{1, 2}); err != nil {
		t.Fatalf("PCA+RA SignSnapshotQuorum vsUnion: %v", err)
	}
	if err := rvConv.InstallSnapshot(authDual, &vsUnion, validNow); err != nil {
		t.Fatalf("InstallSnapshot vsUnion: %v", err)
	}
	if rvConv.VerifyBSM(certA.CertBytes, validNow) == nil ||
		rvConv.VerifyBSM(certB.CertBytes, validNow) == nil ||
		rvConv.VerifyBSM(certC.CertBytes, validNow) == nil {
		t.Fatalf("Bounded convergence failed: certA, certB, or certC accepted after installing S_union!")
	}
	// Once synchronized, neither honest PCA (1) nor honest RA (2) will ever co-sign a future snapshot v=301 omitting evConvA:
	vsOmitA := vsUnion
	vsOmitA.Version = 301
	vsOmitA.RevEvents = vsS2.RevEvents // omits evConvA
	vsOmitA.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorumWithCorrupt(&vsOmitA, [2]int{0, 1}, 0); err == nil {
		t.Fatalf("Superset rule failed: honest PCA signed post-sync v=301 omitting evConvA!")
	}
	if err := authDual.SignSnapshotQuorumWithCorrupt(&vsOmitA, [2]int{0, 2}, 0); err == nil {
		t.Fatalf("Superset rule failed: honest RA signed post-sync v=301 omitting evConvA!")
	}
	// Offline receiver stuck on S2 fails closed on all certificates once t_now >= t_exp:
	if err := rvOffline.VerifyBSM(certA.CertBytes, vsS2.ExpTime); err == nil ||
		rvOffline.VerifyBSM(certsClean[0].CertBytes, vsS2.ExpTime) == nil {
		t.Fatalf("Offline fail-closed failed: rvOffline accepted BSM at t_now >= t_exp!")
	}

	// Reviewer M1a exact trace: (10,7) -> v=310 (11,8) installed -> v+1=311 fallback (12,7) MUST install!
	vs310 := vsUnion
	vs310.Version, vs310.ChkTreeSize, vs310.ChkArchSeq = 310, 11, 8
	vs310.ChkPCARevSeq = 8
	vs310.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorumWithCorrupt(&vs310, [2]int{0, 1}, 1); err != nil {
		t.Fatalf("M1a setup vs310 (11,8): %v", err)
	}
	rvM1 := &RoadVerifierState{}
	if err := rvM1.InstallSnapshot(authDual, &vs310, validNow); err != nil {
		t.Fatalf("M1a setup rvM1 install vs310: %v", err)
	}
	vs311Fallback := vs310
	vs311Fallback.Version, vs311Fallback.ChkTreeSize, vs311Fallback.ChkArchSeq = 311, 12, 7
	vs311Fallback.ChkPCARevSeq = 7
	vs311Fallback.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vs311Fallback, [2]int{0, 2}); err != nil {
		t.Fatalf("M1a failed: honest MA+RA could not co-sign v+1 fallback (12,7): %v", err)
	}
	if err := rvM1.InstallSnapshot(authDual, &vs311Fallback, validNow); err != nil {
		t.Fatalf("M1a failed: receiver wedged on PCA ArchHead fallback 8->7 at v+1: %v", err)
	}

	// Permanent FreezeTree retention & H3 audit commit check:
	// 1) Frozen handles are retained permanently in FreezeTree without pruning, while subsequent Freeze() updates
	//    preserve historical archived FreezeRoot digests for PublicAuditEntry;
	// 2) DiagnoseEntryAudit refuses an uncommitted (Finalized=false, no CertLog inclusion proof) sigma_PCA-signed draft!
	auditTarget := auth.Shard.Entries()[0]
	if _, _, _, _, err := auth.Freeze.NonMemPath(vHonest.HID); err == nil {
		t.Fatalf("expected frozen handle vHonest.HID to remain permanently blocked in FreezeTree")
	}
	_ = auth.Freeze.Freeze(xcrypto.FrFromUint64(987654321))
	if err := auth.PublicAuditEntry(auditTarget); err != nil {
		t.Fatalf("M1b failed: PublicAuditEntry failed on historical FreezeRoot digest after subsequent FreezeTree updates: %v", err)
	}
	uncommittedDraft := *honestEntry
	uncommittedDraft.Finalized = false
	uncommittedDraft.InclSiblings = nil
	uncommittedDraft.LeafIdx = 999999
	if _, _, err := auth.DiagnoseEntryAudit(&uncommittedDraft); err == nil {
		t.Fatalf("H3 failed: DiagnoseEntryAudit decrypted uncommitted draft lacking CertLog inclusion and PCA finalization!")
	}

	// Opinion 3 (Baghery et al. FC'21 Theorem 1 QAP Public-Input Disjointness Check on slot, rep, rereg):
	ccsSlot, _ := circuits.CompileR1CS(circuits.NewPCASlotCircuit(20))
	ccsRep, _ := circuits.CompileR1CS(circuits.NewReplaceCircuit(28, 16, 20))
	ccsRereg, _ := circuits.CompileR1CS(circuits.NewReregCircuit(28, 16))
	if !circuits.VerifyQAPPublicDisjointness(ccsSlot) ||
		!circuits.VerifyQAPPublicDisjointness(ccsRep) ||
		!circuits.VerifyQAPPublicDisjointness(ccsRereg) {
		t.Fatalf("Opinion 3 failed: slot, rep, or rereg circuit violates QAP public-input independence/disjointness!")
	}
	cRereg20Frz, _ := circuits.CountConstraints(circuits.NewReregCircuit(28, 20))
	cRereg24Frz, _ := circuits.CountConstraints(circuits.NewReregCircuit(28, 24))
	t.Logf("QAP-anchored R1CS (depth=28, frz=16, N=20): slot=%d, rep=%d, rereg=%d (frz20=%d, frz24=%d)",
		ccsSlot.GetNbConstraints(), ccsRep.GetNbConstraints(), ccsRereg.GetNbConstraints(), cRereg20Frz, cRereg24Frz)

	// Opinion 01 & 04: PCA refuses r_PCA release on inconsistent STH_w or duplicate archived Tag,
	// and Opinion 02: concurrent FreezeTree insertions commute deterministically by set union.
	badSTH := authDual.PCALatestSTH
	badSTH.CertLogRoot[0] ^= 0xff
	var freshTag [32]byte
	freshTag[0] = 0x7e
	authDual.pcaMu.Lock()
	if err := authDual.verifyAndAdvancePCASTHLocked(badSTH, freshTag); err == nil {
		authDual.pcaMu.Unlock()
		t.Fatalf("Opinion 01 failed: PCA accepted STH_w failing consistency with PCALatestSTH!")
	}
	for existingTag := range authDual.PCATagIndex {
		if err := authDual.verifyAndAdvancePCASTHLocked(authDual.PCALatestSTH, existingTag); err == nil {
			authDual.pcaMu.Unlock()
			t.Fatalf("Opinion 04 failed: PCA accepted duplicate Tag in finalized archive!")
		}
		break
	}
	authDual.pcaMu.Unlock()
	ft1, ft2 := forest.NewFreezeTree(16), forest.NewFreezeTree(16)
	hA, hB := xcrypto.FrFromUint64(12345), xcrypto.FrFromUint64(67890)
	_ = ft1.Freeze(hA)
	_ = ft1.Freeze(hB)
	_ = ft2.Freeze(hB)
	_ = ft2.Freeze(hA)
	ftRoot1, ftRoot2 := ft1.Root(), ft2.Root()
	if !ftRoot1.Equal(&ftRoot2) || ft1.Version() != 2 || ft2.Version() != 2 {
		t.Fatalf("Opinion 02 failed: FreezeTree set-union root/version non-commutative!")
	}

	// Single-Sealed-Head Exact-List Fallback vs. Dual-Sealed-Head CascadeBF Switchover:
	// 1) When only one co-issuer's sealed=1 head has arrived (ChkSealed=false, SingleHeadSealed=true),
	//    honest signers MUST refuse CascadeBF publication (ExactFallback=false) even if corrupt PCA (1) co-signs!
	vsSingleBadCBF := vs311Fallback
	vsSingleBadCBF.Version = 320
	vsSingleBadCBF.ChkSealed, vsSingleBadCBF.SingleHeadSealed, vsSingleBadCBF.ExactFallback = false, true, false
	vsSingleBadCBF.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorumWithCorrupt(&vsSingleBadCBF, [2]int{0, 1}, 1); err == nil {
		t.Fatalf("Single-sealed-head defense failed: honest MA signed CascadeBF snapshot with only one sealed head!")
	}
	// 2) Honest MA+RA sign v=320 in ExactFallback=true mode (exact R_w without relying on complete U_w):
	//    omitted unrevoked base cert (certsClean[0]) is accepted (zero out-of-universe false reject), while revoked certA is rejected!
	vsSingleExact := vsSingleBadCBF
	vsSingleExact.ExactFallback = true
	vsSingleExact.RevokedSet = map[xcrypto.WireLV]bool{certA.CertP.LV: true}
	vsSingleExact.CBF = nil
	vsSingleExact.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vsSingleExact, [2]int{0, 2}); err != nil {
		t.Fatalf("Single-sealed-head ExactFallback co-signing failed: %v", err)
	}
	rvSingle := &RoadVerifierState{}
	if err := rvSingle.InstallSnapshot(authDual, &vsSingleExact, validNow); err != nil {
		t.Fatalf("InstallSnapshot vsSingleExact: %v", err)
	}
	if err := rvSingle.VerifyBSM(certsClean[0].CertBytes, validNow); err != nil {
		t.Fatalf("Single-sealed-head ExactFallback falsely rejected unrevoked base cert: %v", err)
	}
	if err := rvSingle.VerifyBSM(certA.CertBytes, validNow); err == nil {
		t.Fatalf("Single-sealed-head ExactFallback accepted revoked base certA!")
	}
	// 3) Once the second co-issuer's sealed=1 head arrives (ChkSealed=true, ExactFallback=false), signers switch back to CascadeBF:
	vsDualCBF := vsSingleExact
	vsDualCBF.Version = 321
	vsDualCBF.ChkSealed, vsDualCBF.SingleHeadSealed, vsDualCBF.ExactFallback = true, false, false
	vsDualCBF.CBF = revoke.Build([]xcrypto.WireLV{certA.CertP.LV}, []xcrypto.WireLV{certsClean[0].CertP.LV})
	vsDualCBF.Sigs = make(map[int][64]byte)
	if err := authDual.SignSnapshotQuorum(&vsDualCBF, [2]int{0, 2}); err != nil {
		t.Fatalf("Dual-sealed-head CascadeBF switchover co-signing failed: %v", err)
	}
	if err := rvSingle.InstallSnapshot(authDual, &vsDualCBF, validNow); err != nil {
		t.Fatalf("InstallSnapshot vsDualCBF: %v", err)
	}
	if rvSingle.VerifyBSM(certsClean[0].CertBytes, validNow) != nil || rvSingle.VerifyBSM(certA.CertBytes, validNow) == nil {
		t.Fatalf("Dual-sealed-head CascadeBF switchover verification failed!")
	}

	// Per-batch flush deadline T_flush partial-failure delivery & shadow-slot recovery (Section V-C):
	// Slot 1 stalls awaiting consistency proof at T_flush -> PCA flushes the 3 finalized slots together (flushedCount == 3),
	// leaves slot 1 unreturned (nil, undelivered), and vFlush recovers slot 1 via ReplaceUndelivered on shadow slot 1+N!
	walFlush := filepath.Join(t.TempDir(), "flush.wal")
	authFlush, err := SetupFull(p, walFlush, false)
	if err != nil {
		t.Fatalf("SetupFull authFlush: %v", err)
	}
	defer authFlush.Shard.Close()
	vFlush, _ := authFlush.EnrollVehicle()
	reqsFlush, _ := authFlush.GenerateWeeklyBatchCP(vFlush, 1, 2)
	certsFlush, flushedCnt, err := authFlush.IssueBatchBackendFlushAtDeadline(vFlush, reqsFlush, nil, []bool{false, true, false, false})
	if err != nil || flushedCnt != 3 || certsFlush[1] != nil || certsFlush[0] == nil || !certsFlush[0].Unlocked {
		t.Fatalf("T_flush partial batch delivery failed: err=%v flushedCnt=%d slot1=%v", err, flushedCnt, certsFlush[1])
	}
	repStalled, err := authFlush.ReplaceUndelivered(vFlush, 1, 1)
	if err != nil || !repStalled.Unlocked || repStalled.Slot != 1+uint32(p.Quota) {
		t.Fatalf("T_flush stalled slot 1 failed shadow-slot 1+N recovery: %v", err)
	}
}
