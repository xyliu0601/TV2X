// Package bench reproduces all experimental tables and figures in Section VII:
//   - TestReportWireCosts:            Tables III & IV (77 B cert, 133/204 B SPDU, ECQV key recon, full & cached BSM verify)
//   - TestReportCircuitAndBatchCosts: Table V & Fig. 8 (R1CS & 1T Prove/Verify across all 9 circuits at depth 28, CP-split, multi-thread pipeline, batch verify, E2E vs SCMS)
//   - TestReportFilterScale:          Fig. 9 (CascadeBF from |U_w|=10^6 up to regional scale |U_w|=2*10^8)
package bench

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	tedc "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/logger"

	"tv2x/circuits"
	"tv2x/forest"
	"tv2x/oer"
	"tv2x/revoke"
	"tv2x/system"
	"tv2x/xcrypto"
)

func init() {
	logger.Disable()
}

func TestReportWireCosts(t *testing.T) {
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)
	pca, logI := xcrypto.NewIssuer(), xcrypto.NewIssuer()
	qJoint := xcrypto.QSum(pca.Q, logI.Q)
	cat := xcrypto.NewCaterpillar()
	iota := uint64(1)<<32 | 3
	bPub := cat.CocoonPub(iota)
	ps, ls := xcrypto.NewEphemeralShare(), xcrypto.NewEphemeralShare()
	cert := &xcrypto.CertP{
		RCT: xcrypto.Add(bPub, xcrypto.Add(ps.P, ls.P)),
		Week: 1, StartTime32: 604800, DurationHrs: 168,
	}
	certBytes := cert.Encode()
	e := xcrypto.HashCert(certBytes)
	r := xcrypto.CombineShares(pca.ReconstructionShare(e, ps.K), logI.ReconstructionShare(e, ls.K))
	sk, pk, err := xcrypto.VehicleKey(cert, e, cat.CocoonSec(iota), r, qJoint)
	if err != nil {
		t.Fatal(err)
	}

	msg := make([]byte, 40)
	_, _ = rand.Read(msg)
	rB, sB, _ := xcrypto.SignBSM(sk, pk, msg)
	var cDig [8]byte
	spduDigest := oer.EncodeSignedBSM(msg, nil, cDig, rB, sB, 0x20, 1000)
	spduFull := oer.EncodeSignedBSM(msg, certBytes, cDig, rB, sB, 0x20, 1000)

	const reps = 50000
	measureNs := func(fn func()) float64 {
		fn()
		t0 := time.Now()
		for i := 0; i < reps; i++ {
			fn()
		}
		return float64(time.Since(t0).Nanoseconds()) / float64(reps)
	}

	const blocks = 50
	const perBlock = 1000
	qAddNs := measureNs(func() { _ = xcrypto.QSum(pca.Q, logI.Q) })
	// Interleave all wire-verification components in 50 blocks so P-core Turbo frequency matches identically
	var dParseHash, dBase, dPre, dCached, dFull time.Duration
	_, _, _ = xcrypto.ParseAndHashCert(certBytes)
	_ = xcrypto.Add(xcrypto.Mult(cert.RCT, e), pca.Q)
	_ = xcrypto.ReconstructPKPre(cert, e, qJoint)
	_ = xcrypto.VerifyBSMCachedPK(pk, msg, rB, sB)
	_, _ = xcrypto.VerifyBSMWire(certBytes, qJoint, msg, rB, sB)
	for b := 0; b < blocks; b++ {
		tP := time.Now()
		for i := 0; i < perBlock; i++ {
			if _, _, ok := xcrypto.ParseAndHashCert(certBytes); !ok {
				t.Fatal("parse failed")
			}
		}
		dParseHash += time.Since(tP)

		t0 := time.Now()
		for i := 0; i < perBlock; i++ {
			_ = xcrypto.Add(xcrypto.Mult(cert.RCT, e), pca.Q)
		}
		dBase += time.Since(t0)

		t1 := time.Now()
		for i := 0; i < perBlock; i++ {
			_ = xcrypto.ReconstructPKPre(cert, e, qJoint)
		}
		dPre += time.Since(t1)

		t2 := time.Now()
		for i := 0; i < perBlock; i++ {
			if !xcrypto.VerifyBSMCachedPK(pk, msg, rB, sB) {
				t.Fatal("cached verify failed")
			}
		}
		dCached += time.Since(t2)

		t3 := time.Now()
		for i := 0; i < perBlock; i++ {
			if _, ok := xcrypto.VerifyBSMWire(certBytes, qJoint, msg, rB, sB); !ok {
				t.Fatal("wire verify failed")
			}
		}
		dFull += time.Since(t3)
	}
	parseHashNs := float64(dParseHash.Nanoseconds()) / float64(blocks*perBlock)
	reconBaseNs := float64(dBase.Nanoseconds()) / float64(blocks*perBlock)
	reconPreNs := float64(dPre.Nanoseconds()) / float64(blocks*perBlock)
	cachedBsmNs := float64(dCached.Nanoseconds()) / float64(blocks*perBlock)
	fullBsmNs := float64(dFull.Nanoseconds()) / float64(blocks*perBlock)
	amortizedUs := (fullBsmNs/1e3 + 4.0*(cachedBsmNs/1e3)) / 5.0

	fmt.Printf("\n=== [Table III] Road Wire Size & BSM Verification ===\n")
	fmt.Printf("Cert_p COER size              = %d B\n", len(certBytes))
	fmt.Printf("SPDU (HashedId8 / Full Cert)  = %d B / %d B\n", len(spduDigest), len(spduFull))
	fmt.Printf("One-time Q_joint addition     = %.2f us\n", qAddNs/1e3)
	fmt.Printf("COER parse + RCT decomp + H_c = %.2f us\n", parseHashNs/1e3)
	fmt.Printf("PK recon (SCMS baseline)      = %.2f us\n", reconBaseNs/1e3)
	fmt.Printf("PK recon (TV2X cached Q_joint)= %.2f us\n", reconPreNs/1e3)
	fmt.Printf("BSM verify (full cert frame)  = %.2f us (sum=%.2f us)\n", fullBsmNs/1e3, (parseHashNs+reconPreNs+cachedBsmNs)/1e3)
	fmt.Printf("BSM verify (cached PK frame)  = %.2f us\n", cachedBsmNs/1e3)
	fmt.Printf("BSM verify (5-frame 500ms avg)= %.2f us\n", amortizedUs)
}

func measureSingleCoreCircuit(t *testing.T, name string, sys *circuits.System, assign frontend.Circuit, reps int) {
	time.Sleep(2 * time.Second)
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)

	// 3 untimed warm-up proves pre-warm heap arenas and promote thread to P-core
	prf, pub, err := circuits.Prove(sys, assign)
	if err != nil {
		t.Fatalf("%s warm-up prove: %v", name, err)
	}
	if err := circuits.Verify(sys, prf, pub); err != nil {
		t.Fatalf("%s warm-up verify: %v", name, err)
	}
	for w := 0; w < 2; w++ {
		if prf, pub, err = circuits.Prove(sys, assign); err != nil {
			t.Fatal(err)
		}
	}

	var pTot, vTot time.Duration
	for i := 0; i < reps; i++ {
		t0 := time.Now()
		prf, pub, err = circuits.Prove(sys, assign)
		if err != nil {
			t.Fatal(err)
		}
		pTot += time.Since(t0)
	}
	const vReps = 50
	t1 := time.Now()
	for i := 0; i < vReps; i++ {
		if err := circuits.Verify(sys, prf, pub); err != nil {
			t.Fatal(err)
		}
	}
	vTot = time.Since(t1)
	fmt.Printf("%-34s R1CS=%-7d Prove=%7.1f ms  Verify=%5.2f ms\n",
		name, sys.CCS.GetNbConstraints(),
		float64(pTot.Nanoseconds())/float64(reps)/1e6,
		float64(vTot.Nanoseconds())/float64(vReps)/1e6)
}

func TestReportCircuitAndBatchCosts(t *testing.T) {
	p := system.ProductionParams()
	walPath := filepath.Join(t.TempDir(), "bench.wal")
	auth, err := system.SetupFull(p, walPath, true)
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Shard.Close()

	v, err := auth.EnrollVehicle()
	if err != nil {
		t.Fatal(err)
	}

	// Build concrete valid assignments for all circuits at Depth=28, FrzDepth=16, N=20
	cmNf := xcrypto.MiMCHash(v.SNf)
	devLeaf := xcrypto.MiMCHash(v.PkDev, cmNf, v.Ent)
	devSib, devBits, _ := auth.DCMTree.Path(devLeaf)
	nfDev := xcrypto.MiMCHash(v.SNf, xcrypto.FrFromUint64(circuits.DDevice))

	regA := circuits.NewRegCircuit(p.DevDepth)
	regA.DevRoot, regA.Cm, regA.NfDev, regA.Ent = auth.DCMTree.Root(), v.CM, nfDev, v.Ent
	regA.LA1Pub.Assign(tedc.BN254, auth.LAAllocPriv[0].Public().Bytes())
	regA.LA2Pub.Assign(tedc.BN254, auth.LAAllocPriv[1].Public().Bytes())
	regA.PkDev, regA.SNf, regA.LCI1, regA.LCI2, regA.RK0, regA.Rho = v.PkDev, v.SNf, v.LCI1, v.LCI2, v.RK0, v.Rho
	regA.LA1Sig.Assign(tedc.BN254, v.LA1Sig)
	regA.LA2Sig.Assign(tedc.BN254, v.LA2Sig)
	for i := range devSib {
		regA.Sib[i], regA.Bits[i] = devSib[i], devBits[i]
	}

	sib, bits, _ := auth.Forest.Path(v.CM)
	root := auth.Forest.Root()
	lLow, lHigh, frzSib, frzBits, _ := auth.Freeze.NonMemPath(v.HID)
	frzRoot := auth.Freeze.Root()
	delta1 := uint32(1)
	deltaFr := xcrypto.FrFromUint64(uint64(delta1))
	rk1 := system.WeeklyRK(v.RK0, delta1)

	rkNew := xcrypto.FrFromUint64(88888)
	rhoNew := xcrypto.FrFromUint64(99999)
	epCT1, rEp1 := auth.Escrow.EncryptEpochRK(rkNew, 1)
	reregA := circuits.NewReregCircuit(p.Depth, p.FrzDepth)
	reregA.OldRoot = root
	reregA.FreezeRoot = frzRoot
	reregA.Epoch = 1
	reregA.CmNew = forest.Commit(v.ID, v.HID, v.LCI1, v.LCI2, rkNew, v.Ent, rhoNew)
	reregA.TauEpoch = xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DEpIdx), v.HID, xcrypto.FrFromUint64(1))
	reregA.EpUX, reregA.EpUY = epCT1.U.X, epCT1.U.Y
	reregA.EpC0 = epCT1.C0
	reregA.PKX, reregA.PKY = auth.Escrow.PK.X, auth.Escrow.PK.Y
	reregA.PkDev, reregA.SNf, reregA.LCI1, reregA.LCI2 = v.PkDev, v.SNf, v.LCI1, v.LCI2
	reregA.RKOld, reregA.RKNew, reregA.Ent = v.RK0, rkNew, v.Ent
	reregA.RhoOld, reregA.RhoNew = v.Rho, rhoNew
	reregA.REp = rEp1
	reregA.LLow, reregA.LHigh = lLow, lHigh
	for i := range sib {
		reregA.Sib[i], reregA.Bits[i] = sib[i], bits[i]
	}
	for i := range frzSib {
		reregA.FrzSib[i], reregA.FrzBits[i] = frzSib[i], frzBits[i]
	}

	sessA := circuits.NewSessionCircuit(p.Depth, p.FrzDepth)
	sessA.Root, sessA.FreezeRoot, sessA.Nonce = root, frzRoot, xcrypto.FrFromUint64(42)
	sessA.ID, sessA.HID, sessA.LCI1, sessA.LCI2, sessA.RK0, sessA.Ent, sessA.Rho = v.ID, v.HID, v.LCI1, v.LCI2, v.RK0, v.Ent, v.Rho
	sessA.LLow, sessA.LHigh = lLow, lHigh
	for i := range sib {
		sessA.Sib[i], sessA.Bits[i] = sib[i], bits[i]
	}
	for i := range frzSib {
		sessA.FrzSib[i], sessA.FrzBits[i] = frzSib[i], frzBits[i]
	}

	lciA := circuits.NewLCICircuit(p.Depth)
	lciA.Root, lciA.Week, lciA.BatchDigest, lciA.Disclosed, lciA.Which = root, 1, xcrypto.FrFromUint64(77), v.LCI1, 0
	lciA.ID, lciA.HID, lciA.LCI1, lciA.LCI2, lciA.RK, lciA.Ent, lciA.Rho = v.ID, v.HID, v.LCI1, v.LCI2, v.RK0, v.Ent, v.Rho
	for i := range sib {
		lciA.Sib[i], lciA.Bits[i] = sib[i], bits[i]
	}

	iota0 := uint64(1)<<32 | 0
	bPub0 := v.CatSign.CocoonPub(iota0)
	b33 := bPub0.Bytes33()
	var hi, lo fr.Element
	hi.SetBytes(b33[0:16])
	lo.SetBytes(b33[16:33])
	hB0 := xcrypto.MiMCHash(hi, lo, xcrypto.FrFromUint64(1))
	tag0 := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DTag), rk1, xcrypto.FrFromUint64(iota0))
	rnd1, rnd2 := xcrypto.FrFromUint64(11), xcrypto.FrFromUint64(22)
	beta1 := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DBeta), v.LCI1, rnd1)
	beta2 := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DBeta), v.LCI2, rnd2)
	lam0 := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DLambda), beta1, beta2, hB0)
	cesc0, rEsc0 := auth.Escrow.EncryptEscrow(v.ID, rk1, v.HID)

	pcaA := circuits.NewPCACircuit(p.Depth, p.FrzDepth, p.Quota)
	pcaA.Root, pcaA.FreezeRoot, pcaA.Delta = root, frzRoot, delta1
	pcaA.Week, pcaA.ReqPerm, pcaA.HB, pcaA.Tag = 1, 1, hB0, tag0
	pcaA.UX, pcaA.UY, pcaA.C0, pcaA.C1, pcaA.C2 = cesc0.U.X, cesc0.U.Y, cesc0.C0, cesc0.C1, cesc0.C2
	pcaA.PKX, pcaA.PKY, pcaA.Lambda = auth.Escrow.PK.X, auth.Escrow.PK.Y, lam0
	pcaA.ID, pcaA.HID, pcaA.LCI1, pcaA.LCI2, pcaA.RK0, pcaA.Ent, pcaA.Rho = v.ID, v.HID, v.LCI1, v.LCI2, v.RK0, v.Ent, v.Rho
	pcaA.LLow, pcaA.LHigh = lLow, lHigh
	for i := range sib {
		pcaA.Sib[i], pcaA.Bits[i] = sib[i], bits[i]
	}
	for i := range frzSib {
		pcaA.FrzSib[i], pcaA.FrzBits[i] = frzSib[i], frzBits[i]
	}
	pcaA.J, pcaA.Rnd1, pcaA.Rnd2, pcaA.REsc = 0, rnd1, rnd2, rEsc0

	slotA := circuits.NewPCASlotCircuit(p.Quota)
	slotA.Week, slotA.ReqPerm, slotA.HB, slotA.Tag = 1, 1, hB0, tag0
	slotA.UX, slotA.UY, slotA.C0, slotA.C1, slotA.C2 = cesc0.U.X, cesc0.U.Y, cesc0.C0, cesc0.C1, cesc0.C2
	slotA.PKX, slotA.PKY, slotA.Lambda = auth.Escrow.PK.X, auth.Escrow.PK.Y, lam0
	slotA.BridgeID, slotA.BridgeHID, slotA.BridgeLCI1, slotA.BridgeLCI2, slotA.BridgeRK, slotA.BridgeEnt = v.ID, v.HID, v.LCI1, v.LCI2, rk1, v.Ent
	slotA.BridgeBlind = xcrypto.FrFromUint64(55)
	slotA.J, slotA.Rnd1, slotA.Rnd2, slotA.REsc = 0, rnd1, rnd2, rEsc0

	iota20 := uint64(1)<<32 | uint64(p.Quota)
	tag20 := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DTag), rk1, xcrypto.FrFromUint64(iota20))
	repA := circuits.NewReplaceCircuit(p.Depth, p.FrzDepth, p.Quota)
	repA.PCA = *pcaA
	repA.PCA.J = p.Quota
	repA.PCA.Tag = tag20
	repA.TagOrig = tag0
	repA.JOrig = 0

	d1 := auth.Quorum[0].PartialDecrypt(auth.Escrow, cesc0.U)
	d2 := auth.Quorum[1].PartialDecrypt(auth.Escrow, cesc0.U)
	_, _, _, sPt, _ := auth.Escrow.RecoverEscrow(cesc0, d1, d2)
	blA := circuits.NewBlocklistCircuit(p.Quota)
	blA.RecordHash = xcrypto.FrFromUint64(12345)
	blA.Mode = 0
	blA.Epoch = 0
	blA.TauEpoch = 0
	blA.UX, blA.UY, blA.C0, blA.C1, blA.C2 = cesc0.U.X, cesc0.U.Y, cesc0.C0, cesc0.C1, cesc0.C2
	blA.HID = v.HID
	blA.BlockWeek = 1
	blA.Steps = 0
	for j := 0; j < 2*p.Quota; j++ {
		blA.Tags[j] = xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DTag), rk1, xcrypto.FrFromUint64(uint64(1)<<32|uint64(j)))
	}
	blA.SX, blA.SY, blA.ID = sPt.X, sPt.Y, v.ID

	memA := circuits.NewMemCommitCircuit(p.Depth, p.FrzDepth)
	memA.Root, memA.FreezeRoot, memA.Delta = root, frzRoot, delta1
	memA.BridgeID, memA.BridgeHID, memA.BridgeLCI1, memA.BridgeLCI2, memA.BridgeRK, memA.BridgeEnt = v.ID, v.HID, v.LCI1, v.LCI2, rk1, v.Ent
	memA.BridgeBlind, memA.BridgeBlindCopy = xcrypto.FrFromUint64(5), xcrypto.FrFromUint64(5)
	memA.RK0, memA.Rho = v.RK0, v.Rho
	memA.LLow, memA.LHigh = lLow, lHigh
	memA.Sib, memA.Bits = sessA.Sib, sessA.Bits
	memA.FrzSib, memA.FrzBits = sessA.FrzSib, sessA.FrzBits

	fmt.Printf("\n=== [Table V] Circuit R1CS & Single-Core Latency (Depth=%d, FrzDepth=%d, N=%d) ===\n", p.Depth, p.FrzDepth, p.Quota)
	runtime.GC()
	time.Sleep(8 * time.Second) // Let CPU cool completely to baseline after 9-circuit Groth16 SetupFull
	measureSingleCoreCircuit(t, "pi_reg (admission + 2x EdDSA)", auth.SysReg, regA, 6)
	measureSingleCoreCircuit(t, "pi_rereg (epoch migration + freeze)", auth.SysRereg, reregA, 6)
	measureSingleCoreCircuit(t, "pi_RA (session + freeze)", auth.SysSess, sessA, 6)
	measureSingleCoreCircuit(t, "pi_mem (CP base + freeze + rk_i)", auth.CPSys.MemSys, memA, 6)
	measureSingleCoreCircuit(t, "pi_LA (dual-LA batch)", auth.SysLCI, lciA, 6)
	measureSingleCoreCircuit(t, "pi_PCA (monolithic issuance)", auth.SysPCA, pcaA, 6)
	measureSingleCoreCircuit(t, "pi^slot_PCA (CP slot predicate)", auth.CPSys.SlotSys, slotA, 6)
	measureSingleCoreCircuit(t, "pi_rep (shadow-slot replace)", auth.SysRep, repA, 6)
	measureSingleCoreCircuit(t, "pi_bl (forward rk_w + 2N tags)", auth.SysBL, blA, 6)

	// Report FreezeTree scaling R1CS at FrzDepth = 20 (1.05M capacity) and 24 (16.8M capacity)
	for _, fd := range []int{20, 24} {
		cRA, _ := circuits.CountConstraints(circuits.NewSessionCircuit(p.Depth, fd))
		cMem, _ := circuits.CountConstraints(circuits.NewMemCommitCircuit(p.Depth, fd))
		cRereg, _ := circuits.CountConstraints(circuits.NewReregCircuit(p.Depth, fd))
		fmt.Printf("FreezeTree FrzDepth=%d (2^%d): pi_RA=%d, pi_mem=%d, pi_rereg=%d R1CS\n", fd, fd, cRA, cMem, cRereg)
	}

	// Measure CP algebraic re-randomization cost (< 0.5 ms)
	attrs := [6]fr.Element{v.ID, v.HID, v.LCI1, v.LCI2, rk1, v.Ent}
	baseMem, err := auth.CPSys.ProveBaseMembership(root, frzRoot, deltaFr, v.RK0, attrs, v.Rho, sib, bits, lLow, lHigh, frzSib, frzBits)
	if err != nil {
		t.Fatal(err)
	}
	tRerand := time.Now()
	const rerandReps = 500
	for i := 0; i < rerandReps; i++ {
		_, _, _, _, _ = auth.CPSys.RerandomizeMem(baseMem)
	}
	rerandMs := float64(time.Since(tRerand).Nanoseconds()) / rerandReps / 1e6
	fmt.Printf("\nCP algebraic re-randomization (pi_mem, D) = %.3f ms\n", rerandMs)

	// === [Fig. 8] Client Weekly Batch Proving Across Optimization Levels ===
	fmt.Printf("\n=== [Fig. 8] Client Proving Time for Weekly Batch (N=%d) ===\n", p.Quota)
	runtime.GC()
	time.Sleep(4 * time.Second)

	// Opt 2 (1 core): 1 warm-up batch so heap arenas match Table IV, then timed run
	prev := runtime.GOMAXPROCS(1)
	_, _ = auth.GenerateWeeklyBatchCP(v, 1, 1)
	tOpt2 := time.Now()
	if _, err := auth.GenerateWeeklyBatchCP(v, 2, 1); err != nil {
		t.Fatal(err)
	}
	opt2Sec := time.Since(tOpt2).Seconds()
	runtime.GOMAXPROCS(prev)

	// Opt 1 (1 core) with identical 4s cooldown before multi-core runs
	runtime.GC()
	time.Sleep(4 * time.Second)
	prev = runtime.GOMAXPROCS(1)
	tOpt1 := time.Now()
	_, _, _ = circuits.Prove(auth.SysSess, sessA)
	_, _, _ = circuits.Prove(auth.SysLCI, lciA)
	_, _, _ = circuits.Prove(auth.SysLCI, lciA)
	for j := 0; j < p.Quota; j++ {
		_, _, _ = circuits.Prove(auth.SysPCA, pcaA)
	}
	opt1Sec := time.Since(tOpt1).Seconds()
	runtime.GOMAXPROCS(prev)

	var reqsBatch []*system.SlotRequest
	opt3Secs := make(map[int]float64)
	for _, cores := range []int{2, 4, 8, 16} {
		runtime.GC()
		time.Sleep(3 * time.Second)
		prevC := runtime.GOMAXPROCS(cores)
		_, _ = auth.GenerateWeeklyBatchCP(v, 3, cores)
		const runs = 3
		tStart := time.Now()
		for r := 0; r < runs; r++ {
			reqsBatch, err = auth.GenerateWeeklyBatchCP(v, uint32(10+r), cores)
			if err != nil {
				t.Fatal(err)
			}
		}
		opt3Secs[cores] = time.Since(tStart).Seconds() / runs
		runtime.GOMAXPROCS(prevC)
	}

	// Naive (1 core) measured last after 4s cooldown
	runtime.GC()
	time.Sleep(4 * time.Second)
	prev = runtime.GOMAXPROCS(1)
	tNaive := time.Now()
	for j := 0; j < p.Quota; j++ {
		_, _, _ = circuits.Prove(auth.SysSess, sessA)
		_, _, _ = circuits.Prove(auth.SysLCI, lciA)
		_, _, _ = circuits.Prove(auth.SysLCI, lciA)
		_, _, _ = circuits.Prove(auth.SysPCA, pcaA)
	}
	naiveSec := time.Since(tNaive).Seconds()
	runtime.GOMAXPROCS(prev)

	fmt.Printf("Naive baseline (1 core)         Batch=%6.2f s  Per-Cert=%6.1f ms  Speedup=1.0x\n", naiveSec, naiveSec*1000/float64(p.Quota))
	fmt.Printf("Opt 1: Session & LA reuse (1c)  Batch=%6.2f s  Per-Cert=%6.1f ms  Speedup=%.1fx\n", opt1Sec, opt1Sec*1000/float64(p.Quota), naiveSec/opt1Sec)
	fmt.Printf("Opt 2: + Linkable CP split (1c) Batch=%6.2f s  Per-Cert=%6.1f ms  Speedup=%.1fx\n", opt2Sec, opt2Sec*1000/float64(p.Quota), naiveSec/opt2Sec)
	for _, cores := range []int{2, 4, 8, 16} {
		sec := opt3Secs[cores]
		fmt.Printf("Opt 3: + %2d-core x86 pipeline   Batch=%6.2f s  Per-Cert=%6.1f ms  Speedup=%.1fx\n",
			cores, sec, sec*1000/float64(p.Quota), naiveSec/sec)
	}

	runtime.GC()
	time.Sleep(3 * time.Second)

	// Backend CP dual-equation batch verification latency & 16-core throughput
	roots := make([]fr.Element, p.Quota)
	frzRoots := make([]fr.Element, p.Quota)
	deltas := make([]fr.Element, p.Quota)
	pubsList := make([][12]fr.Element, p.Quota)
	cpProofs := make([]*circuits.CPSlotProof, p.Quota)
	for i, r := range reqsBatch {
		roots[i] = root
		frzRoots[i] = frzRoot
		deltas[i] = xcrypto.FrFromUint64(uint64(r.Week % uint32(circuits.EpochWeeks)))
		pubsList[i] = r.SlotPubs
		cpProofs[i] = r.CPProof
	}

	prev1 := runtime.GOMAXPROCS(1)
	const vReps = 20
	tSingleV := time.Now()
	for i := 0; i < vReps; i++ {
		if err := auth.CPSys.VerifyCPSlot(root, frzRoot, deltas[0], pubsList[0], cpProofs[0]); err != nil {
			t.Fatal(err)
		}
	}
	singlePairMs := float64(time.Since(tSingleV).Nanoseconds()) / vReps / 1e6

	tBatchV := time.Now()
	for i := 0; i < vReps; i++ {
		if err := auth.CPSys.VerifyCPSlotBatch(roots, frzRoots, deltas, pubsList, cpProofs); err != nil {
			t.Fatal(err)
		}
	}
	batchPerSlotMs := float64(time.Since(tBatchV).Nanoseconds()) / float64(vReps*p.Quota) / 1e6
	runtime.GOMAXPROCS(prev1)

	// Measure 16-core concurrent batch verification throughput
	prev16 := runtime.GOMAXPROCS(16)
	const parBatches = 160 // 160 * 20 = 3,200 slot verifications
	var wgV sync.WaitGroup
	bCh := make(chan int, parBatches)
	for b := 0; b < parBatches; b++ {
		bCh <- b
	}
	close(bCh)
	tPar := time.Now()
	for w := 0; w < 16; w++ {
		wgV.Add(1)
		go func() {
			defer wgV.Done()
			for range bCh {
				_ = auth.CPSys.VerifyCPSlotBatch(roots, frzRoots, deltas, pubsList, cpProofs)
			}
		}()
	}
	wgV.Wait()
	parElapsed := time.Since(tPar).Seconds()
	txPerSec16 := float64(parBatches*p.Quota) / parElapsed
	runtime.GOMAXPROCS(prev16)

	// End-to-end backend issuance for a 20-certificate batch (TV2X vs SCMS baseline)
	tE2E := time.Now()
	if _, err := auth.IssueBatchBackend(v, reqsBatch, nil); err != nil {
		t.Fatal(err)
	}
	e2eMs := float64(time.Since(tE2E).Nanoseconds()) / 1e6

	tSCMS := time.Now()
	for k := 0; k < 10; k++ {
		if err := auth.IssueBatchSCMSBaseline(v, 1); err != nil {
			t.Fatal(err)
		}
	}
	scmsMs := float64(time.Since(tSCMS).Nanoseconds()) / 10.0 / 1e6

	fmt.Printf("\n=== Backend Verification & End-to-End Batch Issuance ===\n")
	fmt.Printf("CP single-slot dual-eq verify (1c) = %.2f ms/slot\n", singlePairMs)
	fmt.Printf("CP batched verify (N=20, 1 core)   = %.2f ms/slot (%.0f verif/s/core)\n", batchPerSlotMs, 1000.0/batchPerSlotMs)
	fmt.Printf("16-core server verify throughput   = %.0f tx/s\n", txPerSec16)
	fmt.Printf("E2E backend 20-cert batch (TV2X)   = %.1f ms (vs SCMS baseline %.1f ms)\n", e2eMs, scmsMs)
}

func TestReportPipelineClean(t *testing.T) {
	p := system.ProductionParams()
	walPath := filepath.Join(t.TempDir(), "pipe.wal")
	auth, err := system.SetupFull(p, walPath, false)
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Shard.Close()
	v, err := auth.EnrollVehicle()
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	time.Sleep(3 * time.Second)

	prev := runtime.GOMAXPROCS(1)
	_, _ = auth.GenerateWeeklyBatchCP(v, 1, 1)
	tOpt2 := time.Now()
	reqsBatch, err := auth.GenerateWeeklyBatchCP(v, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	opt2Sec := time.Since(tOpt2).Seconds()
	runtime.GOMAXPROCS(prev)
	fmt.Printf("\n=== [Clean Cold-CPU Pipeline Scaling] ===\n")
	fmt.Printf("Opt 2 (1 thread)   Batch=%6.2f s  Per-Cert=%6.1f ms\n", opt2Sec, opt2Sec*1000/float64(p.Quota))

	for _, cores := range []int{2, 4, 6, 8, 16} {
		runtime.GC()
		time.Sleep(2 * time.Second)
		prevC := runtime.GOMAXPROCS(cores)
		_, _ = auth.GenerateWeeklyBatchCP(v, 3, cores)
		const runs = 2
		tStart := time.Now()
		for r := 0; r < runs; r++ {
			reqsBatch, err = auth.GenerateWeeklyBatchCP(v, uint32(10+r), cores)
			if err != nil {
				t.Fatal(err)
			}
		}
		sec := time.Since(tStart).Seconds() / runs
		runtime.GOMAXPROCS(prevC)
		fmt.Printf("Opt 3 (%2d threads) Batch=%6.2f s  Per-Cert=%6.1f ms\n", cores, sec, sec*1000/float64(p.Quota))
	}

	runtime.GC()
	time.Sleep(3 * time.Second)
	roots := make([]fr.Element, p.Quota)
	frzRoots := make([]fr.Element, p.Quota)
	deltas := make([]fr.Element, p.Quota)
	pubsList := make([][12]fr.Element, p.Quota)
	cpProofs := make([]*circuits.CPSlotProof, p.Quota)
	root, frzRoot := auth.Forest.Root(), auth.Freeze.Root()
	for i, r := range reqsBatch {
		roots[i], frzRoots[i] = root, frzRoot
		deltas[i] = xcrypto.FrFromUint64(uint64(r.Week % uint32(circuits.EpochWeeks)))
		pubsList[i], cpProofs[i] = r.SlotPubs, r.CPProof
	}
	prev1 := runtime.GOMAXPROCS(1)
	tBatchV := time.Now()
	for i := 0; i < 30; i++ {
		if err := auth.CPSys.VerifyCPSlotBatch(roots, frzRoots, deltas, pubsList, cpProofs); err != nil {
			t.Fatal(err)
		}
	}
	batchPerSlotMs := float64(time.Since(tBatchV).Nanoseconds()) / float64(30*p.Quota) / 1e6
	runtime.GOMAXPROCS(prev1)

	prev16 := runtime.GOMAXPROCS(16)
	const parBatches = 160
	var wgV sync.WaitGroup
	bCh := make(chan int, parBatches)
	for b := 0; b < parBatches; b++ {
		bCh <- b
	}
	close(bCh)
	tPar := time.Now()
	for w := 0; w < 16; w++ {
		wgV.Add(1)
		go func() {
			defer wgV.Done()
			for range bCh {
				_ = auth.CPSys.VerifyCPSlotBatch(roots, frzRoots, deltas, pubsList, cpProofs)
			}
		}()
	}
	wgV.Wait()
	txPerSec16 := float64(parBatches*p.Quota) / time.Since(tPar).Seconds()
	runtime.GOMAXPROCS(prev16)

	tE2E := time.Now()
	if _, err := auth.IssueBatchBackend(v, reqsBatch, nil); err != nil {
		t.Fatal(err)
	}
	e2eMs := float64(time.Since(tE2E).Nanoseconds()) / 1e6
	fmt.Printf("CP batched verify (1c) = %.2f ms/slot (%.0f verif/s/core), 16-thread = %.0f tx/s, E2E = %.1f ms\n",
		batchPerSlotMs, 1000.0/batchPerSlotMs, txPerSec16, e2eMs)
}

func makeDeterministicLV(idx uint64) xcrypto.WireLV {
	var lv xcrypto.WireLV
	// Bijective splitmix64 mixing + high byte so all 2*10^8 9-byte LVs are distinct & uniform!
	z := idx + 0x9e3779b97f4a7c15
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	z = z ^ (z >> 31)
	binary.LittleEndian.PutUint64(lv[0:8], z)
	lv[8] = byte(idx >> 24)
	return lv
}

func TestReportFilterScale(t *testing.T) {
	fmt.Printf("\n=== [Fig. 9] Cascading Bloom Filter Scaling (|U_w| up to 2*10^8) ===\n")
	configs := []struct {
		uTotal int
		nRev   int
	}{
		{1_000_000, 1_000},
		{1_000_000, 10_000},
		{1_000_000, 100_000},
		{10_000_000, 100_000},
		{200_000_000, 200_000},
		{200_000_000, 2_000_000},
	}

	for _, cfg := range configs {
		nValid := cfg.uTotal - cfg.nRev
		rev := make([]xcrypto.WireLV, cfg.nRev)
		val := make([]xcrypto.WireLV, nValid)
		for i := 0; i < cfg.nRev; i++ {
			rev[i] = makeDeterministicLV(uint64(i))
		}
		for i := 0; i < nValid; i++ {
			val[i] = makeDeterministicLV(uint64(cfg.nRev + i))
		}

		t0 := time.Now()
		cbf := revoke.Build(rev, val)
		buildSec := time.Since(t0).Seconds()

		// Spot-check 0% FP & 0% FN
		for i := 0; i < 1000 && i < len(rev); i++ {
			if !cbf.Revoked(rev[i]) {
				t.Fatalf("FN at i=%d", i)
			}
		}
		for i := 0; i < 5000 && i < len(val); i++ {
			if cbf.Revoked(val[i]) {
				t.Fatalf("FP at i=%d", i)
			}
		}

		const qReps = 200_000
		tQ := time.Now()
		for i := 0; i < qReps; i++ {
			_ = cbf.Revoked(val[(i*7919)%len(val)])
		}
		queryNs := time.Since(tQ).Nanoseconds() / qReps

		szBytes := cbf.SizeBytes()
		var szStr string
		if szBytes >= 1024*1024 {
			szStr = fmt.Sprintf("%.2f MB (%d B)", float64(szBytes)/(1024*1024), szBytes)
		} else {
			szStr = fmt.Sprintf("%.1f KB (%d B)", float64(szBytes)/1024.0, szBytes)
		}
		fmt.Printf("|U_w|=%-10d |R|=%-8d Layers=%-2d Residual=%-2d Size=%-22s Build=%6.3f s  Query=%d ns\n",
			cfg.uTotal, cfg.nRev, cbf.Layers(), cbf.ResidualLen(), szStr, buildSec, queryNs)

		// Free slices explicitly before next 2e8 run
		rev = nil
		val = nil
		runtime.GC()
	}
}

func TestReportMemoryAndWALTPS(t *testing.T) {
	p := system.ProductionParams()
	walPath := filepath.Join(t.TempDir(), "wal_tps.wal")
	auth, err := system.SetupFull(p, walPath, false)
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Shard.Close()

	v, err := auth.EnrollVehicle()
	if err != nil {
		t.Fatal(err)
	}

	// Measure peak live heap allocation during 4-thread OBU weekly batch proving (N=20, Depth=28)
	runtime.GC()
	var mBefore, mPeak runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	stopSample := make(chan struct{})
	var sampWG sync.WaitGroup
	sampWG.Add(1)
	go func() {
		defer sampWG.Done()
		for {
			select {
			case <-stopSample:
				return
			default:
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				if ms.HeapInuse > mPeak.HeapInuse {
					mPeak = ms
				}
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()

	prev := runtime.GOMAXPROCS(4)
	_, err = auth.GenerateWeeklyBatchCP(v, 1, 4)
	runtime.GOMAXPROCS(prev)
	close(stopSample)
	sampWG.Wait()
	if err != nil {
		t.Fatal(err)
	}

	// Also measure worst-case CascadeBF lookup on an element hitting the residual sorted array D_res
	const uTest = 1_000_000
	const rTest = 10_000
	rev := make([]xcrypto.WireLV, rTest)
	val := make([]xcrypto.WireLV, uTest-rTest)
	for i := 0; i < rTest; i++ {
		rev[i] = makeDeterministicLV(uint64(i))
	}
	for i := 0; i < uTest-rTest; i++ {
		val[i] = makeDeterministicLV(uint64(rTest + i))
	}
	cbf := revoke.Build(rev, val)
	// Query across revoked & valid elements to check max-layer traversal
	tWorst := time.Now()
	const wReps = 200_000
	for i := 0; i < wReps; i++ {
		_ = cbf.Revoked(rev[i%len(rev)])
	}
	revQueryNs := time.Since(tWorst).Nanoseconds() / wReps

	// Measure single-shard WAL-fsync committed batch throughput across 10 consecutive 20-cert batches (200 entries)
	const nBatches = 10
	vehs := make([]*system.Vehicle, nBatches)
	batches := make([][]*system.SlotRequest, nBatches)
	vehs[0] = v
	for b := 1; b < nBatches; b++ {
		vehs[b], _ = auth.EnrollVehicle()
	}
	for b := 0; b < nBatches; b++ {
		rb, err := auth.GenerateWeeklyBatchCP(vehs[b], 1, 8)
		if err != nil {
			t.Fatal(err)
		}
		batches[b] = rb
	}

	tCommit := time.Now()
	for b := 0; b < nBatches; b++ {
		if _, err := auth.IssueBatchBackend(vehs[b], batches[b], nil); err != nil {
			t.Fatal(err)
		}
	}
	commitSec := time.Since(tCommit).Seconds()
	committedTPS := float64(nBatches*p.Quota) / commitSec

	fmt.Printf("\n=== [Memory, Worst-Case CascadeBF, & WAL-Committed TPS] ===\n")
	fmt.Printf("OBU 4-thread peak HeapInuse / Sys  = %.1f MB / %.1f MB (baseline HeapInuse=%.1f MB)\n",
		float64(mPeak.HeapInuse)/(1024*1024), float64(mPeak.Sys)/(1024*1024), float64(mBefore.HeapInuse)/(1024*1024))
	fmt.Printf("CascadeBF revoked-path query       = %d ns (layers=%d, D_res=%d)\n",
		revQueryNs, cbf.Layers(), cbf.ResidualLen())
	fmt.Printf("Single-shard E2E WAL-committed TPS = %.0f certs/s (%.1f ms per 20-cert batch incl. fsync + STH)\n",
		committedTPS, commitSec*1000.0/float64(nBatches))
}

func TestReportReregAndE2EAC(t *testing.T) {
	p := system.ProductionParams()
	walPath := filepath.Join(t.TempDir(), "r2_e2e.wal")
	auth, err := system.SetupFull(p, walPath, false)
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Shard.Close()

	sysRereg, err := circuits.Compile(circuits.NewReregCircuit(p.Depth, p.FrzDepth))
	if err != nil {
		t.Fatal(err)
	}
	cBl, _ := circuits.CountConstraints(circuits.NewBlocklistCircuit(p.Quota))
	cRereg20, _ := circuits.CountConstraints(circuits.NewReregCircuit(p.Depth, 20))
	cRereg24, _ := circuits.CountConstraints(circuits.NewReregCircuit(p.Depth, 24))
	fmt.Printf("\n=== [R2 Calibrated ReregCircuit & AC E2E 20-Cert Batch] ===\n")
	fmt.Printf("BlocklistCircuit R1CS=%d, ReregCircuit FrzDepth=16/20/24 R1CS=%d / %d / %d\n",
		cBl, sysRereg.CCS.GetNbConstraints(), cRereg20, cRereg24)

	const nVeh = 6
	vehs := make([]*system.Vehicle, nVeh)
	for i := 0; i < nVeh; i++ {
		vehs[i], _ = auth.EnrollVehicle()
	}
	v := vehs[0]
	sib, bits, _ := auth.Forest.Path(v.CM)
	lLow, lHigh, frzSib, frzBits, _ := auth.Freeze.NonMemPath(v.HID)
	rkNew := xcrypto.FrFromUint64(88888)
	rhoNew := xcrypto.FrFromUint64(99999)
	epCT1, rEp1 := auth.Escrow.EncryptEpochRK(rkNew, 1)
	reregA := circuits.NewReregCircuit(p.Depth, p.FrzDepth)
	reregA.OldRoot, reregA.FreezeRoot, reregA.Epoch = auth.Forest.Root(), auth.Freeze.Root(), 1
	reregA.CmNew = forest.Commit(v.ID, v.HID, v.LCI1, v.LCI2, rkNew, v.Ent, rhoNew)
	reregA.TauEpoch = xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DEpIdx), v.HID, xcrypto.FrFromUint64(1))
	reregA.EpUX, reregA.EpUY, reregA.EpC0 = epCT1.U.X, epCT1.U.Y, epCT1.C0
	reregA.PKX, reregA.PKY = auth.Escrow.PK.X, auth.Escrow.PK.Y
	reregA.PkDev, reregA.SNf, reregA.LCI1, reregA.LCI2 = v.PkDev, v.SNf, v.LCI1, v.LCI2
	reregA.RKOld, reregA.RKNew, reregA.Ent = v.RK0, rkNew, v.Ent
	reregA.RhoOld, reregA.RhoNew, reregA.REp = v.Rho, rhoNew, rEp1
	reregA.LLow, reregA.LHigh = lLow, lHigh
	for i := range sib {
		reregA.Sib[i], reregA.Bits[i] = sib[i], bits[i]
	}
	for i := range frzSib {
		reregA.FrzSib[i], reregA.FrzBits[i] = frzSib[i], frzBits[i]
	}
	runtime.GC()
	measureSingleCoreCircuit(t, "pi_rereg (tau_e + R_freeze + C^ep_e)", sysRereg, reregA, 6)

	batches := make([][]*system.SlotRequest, nVeh)
	for i := 0; i < nVeh; i++ {
		batches[i], err = auth.GenerateWeeklyBatchCP(vehs[i], 1, 8)
		if err != nil {
			t.Fatal(err)
		}
	}
	// 1 warm-up batch, then average 5 consecutive E2E 20-cert batches (incl. pi_dl, pi_aud, ValidateMeta, LV dedup, 1,603B WAL fsync)
	_, err = auth.IssueBatchBackend(vehs[0], batches[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	for i := 1; i < nVeh; i++ {
		if _, err := auth.IssueBatchBackend(vehs[i], batches[i], nil); err != nil {
			t.Fatal(err)
		}
	}
	e2eMs := float64(time.Since(t0).Nanoseconds()) / float64(nVeh-1) / 1e6

	tSCMS := time.Now()
	for k := 0; k < 20; k++ {
		if err := auth.IssueBatchSCMSBaseline(v, 1); err != nil {
			t.Fatal(err)
		}
	}
	scmsMs := float64(time.Since(tSCMS).Nanoseconds()) / 20.0 / 1e6
	fmt.Printf("E2E backend 20-cert batch (TV2X, 1603B WAL fsync) = %.1f ms (vs SCMS %.1f ms)\n", e2eMs, scmsMs)
}

func TestReportAllKeySizes(t *testing.T) {
	p := system.ProductionParams()
	entries := []struct {
		name string
		circ frontend.Circuit
	}{
		{"pk_mem (CP base)", circuits.NewMemCommitCircuit(p.Depth, p.FrzDepth)},
		{"pk_slot (CP slot)", circuits.NewPCASlotCircuit(p.Quota)},
		{"pk_RA (session)", circuits.NewSessionCircuit(p.Depth, p.FrzDepth)},
		{"pk_LA (dual-LA)", circuits.NewLCICircuit(p.Depth)},
		{"pk_reg (admission)", circuits.NewRegCircuit(p.DevDepth)},
		{"pk_rereg (migration)", circuits.NewReregCircuit(p.Depth, p.FrzDepth)},
		{"pk_rep (replacement)", circuits.NewReplaceCircuit(p.Depth, p.FrzDepth, p.Quota)},
	}
	var weeklyBytes, totalBytes int64
	for i, item := range entries {
		sys, err := circuits.Compile(item.circ)
		if err != nil {
			t.Fatal(err)
		}
		pkN, _ := sys.PK.WriteTo(io.Discard)
		vkN, _ := sys.VK.WriteTo(io.Discard)
		if i < 4 {
			weeklyBytes += pkN
		}
		totalBytes += pkN
		fmt.Printf("%-22s PK = %8.2f MB (%9d B)   VK = %d B\n", item.name, float64(pkN)/(1024*1024), pkN, vkN)
	}
	fmt.Printf("Weekly routine active (mem+slot+RA+LA): %.2f MB; Full all-7 OBU PKs on flash: %.2f MB\n",
		float64(weeklyBytes)/(1024*1024), float64(totalBytes)/(1024*1024))
}
