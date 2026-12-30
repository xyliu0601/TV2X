package circuits

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	bn254 "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	g16bn254 "github.com/consensys/gnark/backend/groth16/bn254"
)

// CPSystem manages the Linkable Commit-and-Prove (CP-Groth16) split proving and
// verification keys for MemCommitCircuit (pi_mem) and PCASlotCircuit (pi^slot_PCA).
type CPSystem struct {
	MemSys  *System
	SlotSys *System

	memPK  *g16bn254.ProvingKey
	memVK  *g16bn254.VerifyingKey
	slotPK *g16bn254.ProvingKey
	slotVK *g16bn254.VerifyingKey

	// Algebraic blinding basis satisfying e(memHBlind, Gamma_mem) * e(memLBlind, Delta_mem) == 1
	memHBlind  bn254.G1Affine
	memLBlind  bn254.G1Affine
	slotHBlind bn254.G1Affine

	memDeltaNeg  bn254.G2Affine
	memGammaNeg  bn254.G2Affine
	slotDeltaNeg bn254.G2Affine
	slotGammaNeg bn254.G2Affine

	memAlphaBeta  bn254.GT
	slotAlphaBeta bn254.GT
	memVKID       [32]byte
	slotVKID      [32]byte
}

// BaseMemProof holds the once-per-week depth-28 membership + freeze non-membership
// + forward rk_i derivation proof (pi_mem, D_mem) before per-slot re-randomization.
type BaseMemProof struct {
	Ar, Krs    bn254.G1Affine
	Bs         bn254.G2Affine
	DMem       bn254.G1Affine
	Root       fr.Element
	FreezeRoot fr.Element
	Delta      fr.Element
	Attrs      [6]fr.Element // (ID, h_id, LCI_1, LCI_2, rk_i, ent)
	Blind0     fr.Element
}

// SigmaEqProof proves in zero knowledge that D_mem,iota and D_slot,iota commit
// to the exact same 6-tuple (ID, h_id, LCI_1, LCI_2, rk_i, ent) across the two VK bases.
type SigmaEqProof struct {
	RMem   bn254.G1Affine
	RSlot  bn254.G1Affine
	SAttrs [6]fr.Element
	SBlind [2]fr.Element
}

// CPSlotProof packages the per-slot re-randomized membership proof, committed
// bridge points, per-slot Groth16 proof, and witness-equality Sigma proof.
type CPSlotProof struct {
	MemAr, MemKrs   bn254.G1Affine
	MemBs           bn254.G2Affine
	DMem            bn254.G1Affine
	SlotAr, SlotKrs bn254.G1Affine
	SlotBs          bn254.G2Affine
	DSlot           bn254.G1Affine
	Eq              SigmaEqProof
}

// Compressed640 returns the complete 640-byte compressed CP-linked proof representation
// (128 B pi_mem + 32 B D_mem + 128 B pi^slot_PCA + 32 B D_slot + 320 B pi_eq) stored in Cert_log (R4-F4).
func (p *CPSlotProof) Compressed640() [640]byte {
	var out [640]byte
	a1 := p.MemAr.Bytes()
	b1 := p.MemBs.Bytes()
	c1 := p.MemKrs.Bytes()
	d1 := p.DMem.Bytes()
	a2 := p.SlotAr.Bytes()
	b2 := p.SlotBs.Bytes()
	c2 := p.SlotKrs.Bytes()
	d2 := p.DSlot.Bytes()
	r1 := p.Eq.RMem.Bytes()
	r2 := p.Eq.RSlot.Bytes()
	copy(out[0:32], a1[:])
	copy(out[32:96], b1[:])
	copy(out[96:128], c1[:])
	copy(out[128:160], d1[:])
	copy(out[160:192], a2[:])
	copy(out[192:256], b2[:])
	copy(out[256:288], c2[:])
	copy(out[288:320], d2[:])
	copy(out[320:352], r1[:])
	copy(out[352:384], r2[:])
	off := 384
	for k := 0; k < 6; k++ {
		sb := p.Eq.SAttrs[k].Bytes()
		copy(out[off:off+32], sb[:])
		off += 32
	}
	for k := 0; k < 2; k++ {
		sb := p.Eq.SBlind[k].Bytes()
		copy(out[off:off+32], sb[:])
		off += 32
	}
	return out
}

func findBlindWire(pk *g16bn254.ProvingKey, vk *g16bn254.VerifyingKey, pubIdx int) (bn254.G1Affine, error) {
	hBlind := vk.G1.K[pubIdx]
	if hBlind.IsInfinity() {
		return bn254.G1Affine{}, errors.New("cp_groth16: public blind basis point is infinity")
	}
	for i := 0; i < len(pk.G1.K); i++ {
		cand := pk.G1.K[i]
		if cand.IsInfinity() {
			continue
		}
		gt, err := bn254.Pair([]bn254.G1Affine{hBlind, cand}, []bn254.G2Affine{vk.G2.Gamma, vk.G2.Delta})
		if err == nil && gt.IsOne() {
			return cand, nil
		}
	}
	return bn254.G1Affine{}, errors.New("cp_groth16: could not locate matching private blind wire")
}

func hashVK(vk *g16bn254.VerifyingKey) [32]byte {
	h := sha256.New()
	a := vk.G1.Alpha.Bytes()
	b := vk.G2.Beta.Bytes()
	g := vk.G2.Gamma.Bytes()
	d := vk.G2.Delta.Bytes()
	h.Write(a[:])
	h.Write(b[:])
	h.Write(g[:])
	h.Write(d[:])
	for i := range vk.G1.K {
		kb := vk.G1.K[i].Bytes()
		h.Write(kb[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// NewCPSystem compiles MemCommitCircuit and PCASlotCircuit and extracts their CP parameters.
func NewCPSystem(depth, frzDepth, quota int) (*CPSystem, error) {
	memSys, err := Compile(NewMemCommitCircuit(depth, frzDepth))
	if err != nil {
		return nil, err
	}
	slotSys, err := Compile(NewPCASlotCircuit(quota))
	if err != nil {
		return nil, err
	}

	memPK := memSys.PK.(*g16bn254.ProvingKey)
	memVK := memSys.VK.(*g16bn254.VerifyingKey)
	slotPK := slotSys.PK.(*g16bn254.ProvingKey)
	slotVK := slotSys.VK.(*g16bn254.VerifyingKey)

	// MemCommitCircuit public wires: [0]=ONE, [1]=Root, [2]=FreezeRoot, [3]=Delta, [4..9]=Attrs(6), [10]=BridgeBlind
	lBlind, err := findBlindWire(memPK, memVK, 10)
	if err != nil {
		return nil, err
	}

	memAB, err := bn254.Pair([]bn254.G1Affine{memVK.G1.Alpha}, []bn254.G2Affine{memVK.G2.Beta})
	if err != nil {
		return nil, err
	}
	slotAB, err := bn254.Pair([]bn254.G1Affine{slotVK.G1.Alpha}, []bn254.G2Affine{slotVK.G2.Beta})
	if err != nil {
		return nil, err
	}

	cp := &CPSystem{
		MemSys:        memSys,
		SlotSys:       slotSys,
		memPK:         memPK,
		memVK:         memVK,
		slotPK:        slotPK,
		slotVK:        slotVK,
		memHBlind:     memVK.G1.K[10],
		memLBlind:     lBlind,
		slotHBlind:    slotVK.G1.K[19], // [0]=ONE, [1..12]=slotPublics, [13..18]=Attrs(6), [19]=BridgeBlind
		memAlphaBeta:  memAB,
		slotAlphaBeta: slotAB,
		memVKID:       hashVK(memVK),
		slotVKID:      hashVK(slotVK),
	}
	cp.memDeltaNeg.Neg(&memVK.G2.Delta)
	cp.memGammaNeg.Neg(&memVK.G2.Gamma)
	cp.slotDeltaNeg.Neg(&slotVK.G2.Delta)
	cp.slotGammaNeg.Neg(&slotVK.G2.Gamma)
	return cp, nil
}

func randNonZeroFr() fr.Element {
	for {
		var x fr.Element
		if _, err := x.SetRandom(); err != nil {
			panic(err)
		}
		if !x.IsZero() {
			return x
		}
	}
}

// ProveBaseMembership runs once per week on the OBU (depth-28 Merkle + FreezeTree + forward rk_i).
func (cp *CPSystem) ProveBaseMembership(
	root, freezeRoot, delta, rk0 fr.Element,
	attrs [6]fr.Element, rho fr.Element,
	sib []fr.Element, bits []int,
	lLow, lHigh fr.Element, frzSib []fr.Element, frzBits []int,
) (*BaseMemProof, error) {
	blind0 := randNonZeroFr()
	assign := NewMemCommitCircuit(len(sib), len(frzSib))
	assign.Root = root
	assign.FreezeRoot = freezeRoot
	assign.Delta = delta
	assign.BridgeID = attrs[0]
	assign.BridgeHID = attrs[1]
	assign.BridgeLCI1 = attrs[2]
	assign.BridgeLCI2 = attrs[3]
	assign.BridgeRK = attrs[4]
	assign.BridgeEnt = attrs[5]
	assign.BridgeBlind = blind0
	assign.BridgeBlindCopy = blind0
	assign.RK0 = rk0
	assign.Rho = rho
	assign.LLow = lLow
	assign.LHigh = lHigh
	for i := range sib {
		assign.Sib[i] = sib[i]
		assign.Bits[i] = bits[i]
	}
	for i := range frzSib {
		assign.FrzSib[i] = frzSib[i]
		assign.FrzBits[i] = frzBits[i]
	}

	prf, _, err := Prove(cp.MemSys, assign)
	if err != nil {
		return nil, err
	}
	gPrf := prf.(*g16bn254.Proof)

	// Compute D_mem = sum_{k=0..5} attrs[k]*K[4+k] + blind0*K[10]
	scalars := []fr.Element{attrs[0], attrs[1], attrs[2], attrs[3], attrs[4], attrs[5], blind0}
	var dJac bn254.G1Jac
	if _, err := dJac.MultiExp(cp.memVK.G1.K[4:11], scalars, ecc.MultiExpConfig{}); err != nil {
		return nil, err
	}
	var dAff bn254.G1Affine
	dAff.FromJacobian(&dJac)

	return &BaseMemProof{
		Ar:         gPrf.Ar,
		Krs:        gPrf.Krs,
		Bs:         gPrf.Bs,
		DMem:       dAff,
		Root:       root,
		FreezeRoot: freezeRoot,
		Delta:      delta,
		Attrs:      attrs,
		Blind0:     blind0,
	}, nil
}

// RerandomizeMem algebraically re-randomizes (pi_mem, D_mem) -> (pi_mem,iota, D_mem,iota)
// outside the circuit in 6 elliptic-curve scalar multiplications (zero R1CS constraints!).
func (cp *CPSystem) RerandomizeMem(base *BaseMemProof) (ar, krs bn254.G1Affine, bs bn254.G2Affine, dMem bn254.G1Affine, blindIota fr.Element) {
	deltaRho := randNonZeroFr()
	zeta := randNonZeroFr()
	eta := randNonZeroFr()
	var zetaInv fr.Element
	zetaInv.Inverse(&zeta)

	var drBig, zBig, ziBig, etaBig big.Int
	deltaRho.BigInt(&drBig)
	zeta.BigInt(&zBig)
	zetaInv.BigInt(&ziBig)
	eta.BigInt(&etaBig)

	// 1) D_{mem,iota} = D_mem + deltaRho * H_blind
	var shiftD bn254.G1Affine
	shiftD.ScalarMultiplication(&cp.memHBlind, &drBig)
	dMem.Add(&base.DMem, &shiftD)

	// 2) A_iota = zeta * A
	ar.ScalarMultiplication(&base.Ar, &zBig)

	// 3) B_iota = zeta^{-1} * B + eta * Delta_2
	var bScaled, bShift bn254.G2Affine
	bScaled.ScalarMultiplication(&base.Bs, &ziBig)
	bShift.ScalarMultiplication(&cp.memVK.G2.Delta, &etaBig)
	bs.Add(&bScaled, &bShift)

	// 4) Krs_iota = Krs + eta * A_iota + deltaRho * L_blind
	var etaA, rhoL, tmp bn254.G1Affine
	etaA.ScalarMultiplication(&ar, &etaBig)
	rhoL.ScalarMultiplication(&cp.memLBlind, &drBig)
	tmp.Add(&base.Krs, &etaA)
	krs.Add(&tmp, &rhoL)

	blindIota.Add(&base.Blind0, &deltaRho)
	return
}

// sigmaChallenge hashes the full Fiat-Shamir transcript: domain tag, both VK identifiers,
// (D_mem, D_slot, R_1, R_2), base context (SignedRoot_i, R_freeze, delta), and all 12 slot public inputs (R5-M7).
func (cp *CPSystem) sigmaChallenge(dMem, dSlot, rMem, rSlot *bn254.G1Affine, root, freezeRoot, delta fr.Element, slotPubs []fr.Element) fr.Element {
	h := sha256.New()
	h.Write([]byte("TV2X-CP-Link-v2"))
	h.Write(cp.memVKID[:])
	h.Write(cp.slotVKID[:])
	for _, p := range []*bn254.G1Affine{dMem, dSlot, rMem, rSlot} {
		b := p.Bytes()
		h.Write(b[:])
	}
	for _, x := range []fr.Element{root, freezeRoot, delta} {
		b := x.Bytes()
		h.Write(b[:])
	}
	for _, x := range slotPubs {
		b := x.Bytes()
		h.Write(b[:])
	}
	dig := h.Sum(nil)
	var ch fr.Element
	ch.SetBytes(dig[:])
	return ch
}

// RawSlotProof is the pre-linked Groth16 proof of PCASlotCircuit.
type RawSlotProof = g16bn254.Proof

// ProveSlotRaw generates only the per-slot Groth16 proof on SlotSys (independent of BaseMemProof)
// so all 20 slot proofs can run concurrently in the same pipeline as pi_RA, pi_LA, and pi_mem.
func (cp *CPSystem) ProveSlotRaw(attrs [6]fr.Element, slotAssign *PCASlotCircuit) (*RawSlotProof, fr.Element, error) {
	blindSlot := randNonZeroFr()
	slotAssign.BridgeID = attrs[0]
	slotAssign.BridgeHID = attrs[1]
	slotAssign.BridgeLCI1 = attrs[2]
	slotAssign.BridgeLCI2 = attrs[3]
	slotAssign.BridgeRK = attrs[4]
	slotAssign.BridgeEnt = attrs[5]
	slotAssign.BridgeBlind = blindSlot

	sPrf, _, err := Prove(cp.SlotSys, slotAssign)
	if err != nil {
		return nil, fr.Element{}, err
	}
	return sPrf.(*g16bn254.Proof), blindSlot, nil
}

// LinkSlotProof attaches a re-randomized (pi_{mem,iota}, D_{mem,iota}) and Sigma equality proof
// to a pre-computed per-slot Groth16 proof in <1 ms outside the circuit.
func (cp *CPSystem) LinkSlotProof(base *BaseMemProof, gSlot *g16bn254.Proof, blindSlot fr.Element, slotPubs [12]fr.Element) (*CPSlotProof, error) {
	singleCfg := ecc.MultiExpConfig{NbTasks: 1}
	memAr, memKrs, memBs, dMem, blindMem := cp.RerandomizeMem(base)

	slotScalars := []fr.Element{base.Attrs[0], base.Attrs[1], base.Attrs[2], base.Attrs[3], base.Attrs[4], base.Attrs[5], blindSlot}
	var dSlotJac bn254.G1Jac
	if _, err := dSlotJac.MultiExp(cp.slotVK.G1.K[13:20], slotScalars, singleCfg); err != nil {
		return nil, err
	}
	var dSlot bn254.G1Affine
	dSlot.FromJacobian(&dSlotJac)

	var kAttrs [6]fr.Element
	for i := 0; i < 6; i++ {
		kAttrs[i] = randNonZeroFr()
	}
	kB1 := randNonZeroFr()
	kB2 := randNonZeroFr()

	var rMemJac, rSlotJac bn254.G1Jac
	_, _ = rMemJac.MultiExp(cp.memVK.G1.K[4:11], []fr.Element{kAttrs[0], kAttrs[1], kAttrs[2], kAttrs[3], kAttrs[4], kAttrs[5], kB1}, singleCfg)
	_, _ = rSlotJac.MultiExp(cp.slotVK.G1.K[13:20], []fr.Element{kAttrs[0], kAttrs[1], kAttrs[2], kAttrs[3], kAttrs[4], kAttrs[5], kB2}, singleCfg)
	var rMem, rSlot bn254.G1Affine
	rMem.FromJacobian(&rMemJac)
	rSlot.FromJacobian(&rSlotJac)

	ch := cp.sigmaChallenge(&dMem, &dSlot, &rMem, &rSlot, base.Root, base.FreezeRoot, base.Delta, slotPubs[:])
	var eq SigmaEqProof
	eq.RMem = rMem
	eq.RSlot = rSlot
	for i := 0; i < 6; i++ {
		var prod fr.Element
		prod.Mul(&ch, &base.Attrs[i])
		eq.SAttrs[i].Add(&kAttrs[i], &prod)
	}
	var p1, p2 fr.Element
	p1.Mul(&ch, &blindMem)
	eq.SBlind[0].Add(&kB1, &p1)
	p2.Mul(&ch, &blindSlot)
	eq.SBlind[1].Add(&kB2, &p2)

	return &CPSlotProof{
		MemAr:   memAr,
		MemKrs:  memKrs,
		MemBs:   memBs,
		DMem:    dMem,
		SlotAr:  gSlot.Ar,
		SlotKrs: gSlot.Krs,
		SlotBs:  gSlot.Bs,
		DSlot:   dSlot,
		Eq:      eq,
	}, nil
}

// ProveSlot generates the per-slot CP-linked proof package pi_{PCA,iota} = (pi_{mem,iota}, D_iota, pi^slot_{PCA,iota}).
func (cp *CPSystem) ProveSlot(base *BaseMemProof, slotAssign *PCASlotCircuit, slotPubs [12]fr.Element) (*CPSlotProof, error) {
	gSlot, blindSlot, err := cp.ProveSlotRaw(base.Attrs, slotAssign)
	if err != nil {
		return nil, err
	}
	return cp.LinkSlotProof(base, gSlot, blindSlot, slotPubs)
}

func (cp *CPSystem) verifySigmaLink(p *CPSlotProof, root, freezeRoot, delta fr.Element, slotPubs []fr.Element) bool {
	singleCfg := ecc.MultiExpConfig{NbTasks: 1}
	ch := cp.sigmaChallenge(&p.DMem, &p.DSlot, &p.Eq.RMem, &p.Eq.RSlot, root, freezeRoot, delta, slotPubs)
	var negCh fr.Element
	negCh.Neg(&ch)

	// Check sum s_i*K_mem[i] - ch*D_mem == R_mem
	bases1 := append([]bn254.G1Affine(nil), cp.memVK.G1.K[4:11]...)
	bases1 = append(bases1, p.DMem)
	sc1 := []fr.Element{p.Eq.SAttrs[0], p.Eq.SAttrs[1], p.Eq.SAttrs[2], p.Eq.SAttrs[3], p.Eq.SAttrs[4], p.Eq.SAttrs[5], p.Eq.SBlind[0], negCh}
	var lhs1Jac bn254.G1Jac
	_, _ = lhs1Jac.MultiExp(bases1, sc1, singleCfg)
	var lhs1 bn254.G1Affine
	lhs1.FromJacobian(&lhs1Jac)
	if !lhs1.Equal(&p.Eq.RMem) {
		return false
	}

	bases2 := append([]bn254.G1Affine(nil), cp.slotVK.G1.K[13:20]...)
	bases2 = append(bases2, p.DSlot)
	sc2 := []fr.Element{p.Eq.SAttrs[0], p.Eq.SAttrs[1], p.Eq.SAttrs[2], p.Eq.SAttrs[3], p.Eq.SAttrs[4], p.Eq.SAttrs[5], p.Eq.SBlind[1], negCh}
	var lhs2Jac bn254.G1Jac
	_, _ = lhs2Jac.MultiExp(bases2, sc2, singleCfg)
	var lhs2 bn254.G1Affine
	lhs2.FromJacobian(&lhs2Jac)
	return lhs2.Equal(&p.Eq.RSlot)
}

// VerifyCPSlot verifies a single CP-linked proof pair (pi_{mem,iota}, D_iota, pi^slot_{PCA,iota})
// via dual-equation random linear combination using a SINGLE FinalExponentiation.
func (cp *CPSystem) VerifyCPSlot(root, freezeRoot, delta fr.Element, slotPubs [12]fr.Element, p *CPSlotProof) error {
	singleCfg := ecc.MultiExpConfig{NbTasks: 1}
	if !cp.verifySigmaLink(p, root, freezeRoot, delta, slotPubs[:]) {
		return errors.New("cp_groth16: witness commitment link verification failed")
	}

	var zBuf [16]byte
	_, _ = rand.Read(zBuf[:])
	zBig := new(big.Int).SetBytes(zBuf[:])
	if zBig.Sign() == 0 {
		zBig.SetInt64(1)
	}

	var pubMemJac bn254.G1Jac
	_, _ = pubMemJac.MultiExp(cp.memVK.G1.K[1:4], []fr.Element{root, freezeRoot, delta}, singleCfg)
	pubMemJac.AddMixed(&cp.memVK.G1.K[0])
	pubMemJac.AddMixed(&p.DMem)
	var pubMem bn254.G1Affine
	pubMem.FromJacobian(&pubMemJac)

	var pubSlotJac bn254.G1Jac
	_, _ = pubSlotJac.MultiExp(cp.slotVK.G1.K[1:13], slotPubs[:], singleCfg)
	pubSlotJac.AddMixed(&cp.slotVK.G1.K[0])
	pubSlotJac.AddMixed(&p.DSlot)
	var pubSlot bn254.G1Affine
	pubSlot.FromJacobian(&pubSlotJac)

	var zSlotAr, zSlotKrs, zPubSlot bn254.G1Affine
	zSlotAr.ScalarMultiplication(&p.SlotAr, zBig)
	zSlotKrs.ScalarMultiplication(&p.SlotKrs, zBig)
	zPubSlot.ScalarMultiplication(&pubSlot, zBig)

	ml, err := bn254.MillerLoop(
		[]bn254.G1Affine{p.MemAr, p.MemKrs, pubMem, zSlotAr, zSlotKrs, zPubSlot},
		[]bn254.G2Affine{p.MemBs, cp.memDeltaNeg, cp.memGammaNeg, p.SlotBs, cp.slotDeltaNeg, cp.slotGammaNeg},
	)
	if err != nil {
		return err
	}
	lhs := bn254.FinalExponentiation(&ml)

	var rhsSlot, rhs bn254.GT
	rhsSlot.Exp(cp.slotAlphaBeta, zBig)
	rhs.Mul(&cp.memAlphaBeta, &rhsSlot)
	if !lhs.Equal(&rhs) {
		return errors.New("cp_groth16: dual-equation Groth16 pairing check failed")
	}
	return nil
}

// VerifyCPSlotBatch batch-verifies a batch of CP-linked slot proofs using folded scalar accumulators.
func (cp *CPSystem) VerifyCPSlotBatch(roots, freezeRoots, deltas []fr.Element, slotPubsList [][12]fr.Element, proofs []*CPSlotProof) error {
	n := len(proofs)
	if n == 0 {
		return nil
	}
	singleCfg := ecc.MultiExpConfig{NbTasks: 1}

	var foldSAttrs [6]fr.Element
	var foldSB1, foldSB2 fr.Element
	dMemPts := make([]bn254.G1Affine, n)
	dSlotPts := make([]bn254.G1Affine, n)
	rMemPts := make([]bn254.G1Affine, n)
	rSlotPts := make([]bn254.G1Affine, n)
	wScalars := make([]fr.Element, n)
	negWChScalars := make([]fr.Element, n)

	g1s := make([]bn254.G1Affine, 0, 2*n+4)
	g2s := make([]bn254.G2Affine, 0, 2*n+4)

	memKrsPts := make([]bn254.G1Affine, n)
	slotKrsPts := make([]bn254.G1Affine, n)
	z1Frs := make([]fr.Element, n)
	z2Frs := make([]fr.Element, n)

	var sumZ1Fr, sumZ2Fr, sumZ1RootFr, sumZ1FrzFr, sumZ1DeltaFr fr.Element
	var foldSlotPubs [12]fr.Element
	sumZMem := new(big.Int)
	sumZSlot := new(big.Int)

	for idx := 0; idx < n; idx++ {
		if proofs[idx] == nil {
			return errors.New("cp_groth16: nil slot proof in batch")
		}
		dMemPts[idx] = proofs[idx].DMem
		dSlotPts[idx] = proofs[idx].DSlot
		rMemPts[idx] = proofs[idx].Eq.RMem
		rSlotPts[idx] = proofs[idx].Eq.RSlot
		memKrsPts[idx] = proofs[idx].MemKrs
		slotKrsPts[idx] = proofs[idx].SlotKrs
	}
	// Verifier samples all random linear-combination weights strictly AFTER receiving the full batch (R5-M7)!
	rndAll := make([]byte, 64*n)
	_, _ = rand.Read(rndAll)
	w2Scalars := make([]fr.Element, n)
	negW2ChScalars := make([]fr.Element, n)
	var foldSAttrs2 [6]fr.Element
	for idx := 0; idx < n; idx++ {
		p := proofs[idx]
		rndBuf := rndAll[64*idx : 64*(idx+1)]

		var w1Fr, w2Fr fr.Element
		w1Fr.SetBytes(rndBuf[0:16])
		w2Fr.SetBytes(rndBuf[16:32])
		if w1Fr.IsZero() {
			w1Fr.SetOne()
		}
		if w2Fr.IsZero() {
			w2Fr.SetOne()
		}
		ch := cp.sigmaChallenge(&p.DMem, &p.DSlot, &p.Eq.RMem, &p.Eq.RSlot, roots[idx], freezeRoots[idx], deltas[idx], slotPubsList[idx][:])
		wScalars[idx] = w1Fr
		w2Scalars[idx] = w2Fr
		var w1Ch, w2Ch fr.Element
		w1Ch.Mul(&w1Fr, &ch)
		negWChScalars[idx].Neg(&w1Ch)
		w2Ch.Mul(&w2Fr, &ch)
		negW2ChScalars[idx].Neg(&w2Ch)

		for k := 0; k < 6; k++ {
			var tmp1, tmp2 fr.Element
			tmp1.Mul(&w1Fr, &p.Eq.SAttrs[k])
			foldSAttrs[k].Add(&foldSAttrs[k], &tmp1)
			tmp2.Mul(&w2Fr, &p.Eq.SAttrs[k])
			foldSAttrs2[k].Add(&foldSAttrs2[k], &tmp2)
		}
		var tb1, tb2 fr.Element
		tb1.Mul(&w1Fr, &p.Eq.SBlind[0])
		foldSB1.Add(&foldSB1, &tb1)
		tb2.Mul(&w2Fr, &p.Eq.SBlind[1])
		foldSB2.Add(&foldSB2, &tb2)

		z1 := new(big.Int).SetBytes(rndBuf[32:48])
		z2 := new(big.Int).SetBytes(rndBuf[48:64])
		if z1.Sign() == 0 {
			z1.SetInt64(1)
		}
		if z2.Sign() == 0 {
			z2.SetInt64(1)
		}
		sumZMem.Add(sumZMem, z1)
		sumZSlot.Add(sumZSlot, z2)
		z1Frs[idx].SetBigInt(z1)
		z2Frs[idx].SetBigInt(z2)

		sumZ1Fr.Add(&sumZ1Fr, &z1Frs[idx])
		sumZ2Fr.Add(&sumZ2Fr, &z2Frs[idx])
		var z1Root, z1Frz, z1Del fr.Element
		z1Root.Mul(&z1Frs[idx], &roots[idx])
		sumZ1RootFr.Add(&sumZ1RootFr, &z1Root)
		z1Frz.Mul(&z1Frs[idx], &freezeRoots[idx])
		sumZ1FrzFr.Add(&sumZ1FrzFr, &z1Frz)
		z1Del.Mul(&z1Frs[idx], &deltas[idx])
		sumZ1DeltaFr.Add(&sumZ1DeltaFr, &z1Del)

		for k := 0; k < 12; k++ {
			var zp fr.Element
			zp.Mul(&z2Frs[idx], &slotPubsList[idx][k])
			foldSlotPubs[k].Add(&foldSlotPubs[k], &zp)
		}

		var z1MemAr, z2SlotAr bn254.G1Affine
		z1MemAr.ScalarMultiplication(&p.MemAr, z1)
		z2SlotAr.ScalarMultiplication(&p.SlotAr, z2)
		g1s = append(g1s, z1MemAr, z2SlotAr)
		g2s = append(g2s, p.MemBs, p.SlotBs)
	}

	sigBases1 := make([]bn254.G1Affine, 0, 7+2*n)
	sigBases1 = append(sigBases1, cp.memVK.G1.K[4:11]...)
	sigBases1 = append(sigBases1, dMemPts...)
	sigBases1 = append(sigBases1, rMemPts...)
	sigScalars1 := make([]fr.Element, 0, 7+2*n)
	sigScalars1 = append(sigScalars1, foldSAttrs[0], foldSAttrs[1], foldSAttrs[2], foldSAttrs[3], foldSAttrs[4], foldSAttrs[5], foldSB1)
	sigScalars1 = append(sigScalars1, negWChScalars...)
	negWScalars := make([]fr.Element, n)
	for i := range wScalars {
		negWScalars[i].Neg(&wScalars[i])
	}
	sigScalars1 = append(sigScalars1, negWScalars...)
	var chk1 bn254.G1Jac
	_, _ = chk1.MultiExp(sigBases1, sigScalars1, singleCfg)
	var chk1Aff bn254.G1Affine
	chk1Aff.FromJacobian(&chk1)
	if !chk1Aff.IsInfinity() {
		return errors.New("cp_groth16: batched D_mem sigma link failed")
	}

	negW2Scalars := make([]fr.Element, n)
	for i := range w2Scalars {
		negW2Scalars[i].Neg(&w2Scalars[i])
	}
	sigBases2 := make([]bn254.G1Affine, 0, 7+2*n)
	sigBases2 = append(sigBases2, cp.slotVK.G1.K[13:20]...)
	sigBases2 = append(sigBases2, dSlotPts...)
	sigBases2 = append(sigBases2, rSlotPts...)
	sigScalars2 := make([]fr.Element, 0, 7+2*n)
	sigScalars2 = append(sigScalars2, foldSAttrs2[0], foldSAttrs2[1], foldSAttrs2[2], foldSAttrs2[3], foldSAttrs2[4], foldSAttrs2[5], foldSB2)
	sigScalars2 = append(sigScalars2, negW2ChScalars...)
	sigScalars2 = append(sigScalars2, negW2Scalars...)
	var chk2 bn254.G1Jac
	_, _ = chk2.MultiExp(sigBases2, sigScalars2, singleCfg)
	var chk2Aff bn254.G1Affine
	chk2Aff.FromJacobian(&chk2)
	if !chk2Aff.IsInfinity() {
		return errors.New("cp_groth16: batched D_slot sigma link failed")
	}

	var accMemKrs, accSlotKrs, accMemPub, accSlotPub bn254.G1Jac
	_, _ = accMemKrs.MultiExp(memKrsPts, z1Frs, singleCfg)
	_, _ = accSlotKrs.MultiExp(slotKrsPts, z2Frs, singleCfg)

	memPubBases := make([]bn254.G1Affine, 0, 4+n)
	memPubBases = append(memPubBases, cp.memVK.G1.K[0:4]...)
	memPubBases = append(memPubBases, dMemPts...)
	memPubSc := make([]fr.Element, 0, 4+n)
	memPubSc = append(memPubSc, sumZ1Fr, sumZ1RootFr, sumZ1FrzFr, sumZ1DeltaFr)
	memPubSc = append(memPubSc, z1Frs...)
	_, _ = accMemPub.MultiExp(memPubBases, memPubSc, singleCfg)

	slotPubBases := make([]bn254.G1Affine, 0, 13+n)
	slotPubBases = append(slotPubBases, cp.slotVK.G1.K[0:13]...)
	slotPubBases = append(slotPubBases, dSlotPts...)
	slotPubSc := make([]fr.Element, 0, 13+n)
	slotPubSc = append(slotPubSc, sumZ2Fr)
	slotPubSc = append(slotPubSc, foldSlotPubs[:]...)
	slotPubSc = append(slotPubSc, z2Frs...)
	_, _ = accSlotPub.MultiExp(slotPubBases, slotPubSc, singleCfg)

	var mKrs, mPub, sKrs, sPub bn254.G1Affine
	mKrs.FromJacobian(&accMemKrs)
	mPub.FromJacobian(&accMemPub)
	sKrs.FromJacobian(&accSlotKrs)
	sPub.FromJacobian(&accSlotPub)

	g1s = append(g1s, mKrs, mPub, sKrs, sPub)
	g2s = append(g2s, cp.memDeltaNeg, cp.memGammaNeg, cp.slotDeltaNeg, cp.slotGammaNeg)

	ml, err := bn254.MillerLoop(g1s, g2s)
	if err != nil {
		return err
	}
	lhs := bn254.FinalExponentiation(&ml)

	var rhs1, rhs2, rhs bn254.GT
	rhs1.Exp(cp.memAlphaBeta, sumZMem)
	rhs2.Exp(cp.slotAlphaBeta, sumZSlot)
	rhs.Mul(&rhs1, &rhs2)
	if !lhs.Equal(&rhs) {
		return errors.New("cp_groth16: batched dual-equation pairing failed")
	}
	return nil
}
