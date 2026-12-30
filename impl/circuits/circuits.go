// Package circuits implements all zkSNARK relations of TV2X in gnark v0.11.0
// (Groth16 over BN254 with MiMC and Baby Jubjub twisted Edwards gadgets):
//
//   1. RegCircuit       (pi_reg):       DCM Merkle path + 2x Baby Jubjub Schnorr/EdDSA LA alloc sigs
//   2. ReregCircuit     (pi_rereg):     Epoch forest rollover preserving (ID, LCI_1, LCI_2, rk, ent)
//   3. SessionCircuit   (pi_RA):        Depth-28 forest membership bound to session nonce
//   4. LCICircuit       (pi_LA):        Depth-28 forest membership + batch digest + LCI_x disclosure
//   5. PCACircuit       (pi_PCA):       Monolithic issuance (forest + Tag + 128 B C_esc + Lambda)
//   6. MemCommitCircuit (pi_mem):       Linkable CP-split base forest membership (proved once/week)
//   7. PCASlotCircuit   (pi^slot_PCA):  Linkable CP-split per-slot predicate (Tag + C_esc + Lambda)
//   8. ReplaceCircuit   (pi_rep):       Shadow-slot [N, 2N) atomic packet-loss replacement
//   9. BlocklistCircuit (pi_bl):        Complete 2N-slot revocation tag blacklist derivation from C_esc
package circuits

import (
	"github.com/consensys/gnark-crypto/ecc"
	tedc "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/signature/eddsa"
)

// Domain-separation constants over BN254 Fr (compile-time circuit constants).
const (
	DDevice    uint64 = 0x646576726567 // "devreg"
	DIDUniq    uint64 = 0x6964756e6971 // "iduniq" -- h_id = H_z(DIDUniq, s_nf)
	DEpIdx     uint64 = 0x6570696478   // "epidx"  -- tau_e = H_z(DEpIdx, h_id, e)
	DRKStep    uint64 = 0x726b73746570 // "rkstep"
	DTag       uint64 = 0x746167       // "tag"
	DEsc       uint64 = 0x657363       // "esc"
	DEpEsc     uint64 = 0x6570657363   // "epesc"  -- dedicated domain constant d_eep for C^ep_e
	DBeta      uint64 = 0x62657461     // "beta"
	DLambda    uint64 = 0x6c616d626461 // "lambda"
	DLambdaHat uint64 = 0x6c616d686174 // "lamhat" -- blinded LA anchor
	EpochWeeks int    = 16             // 16-week quarterly credential forest epoch
)

func mimcHash(api frontend.API, vars ...frontend.Variable) frontend.Variable {
	h, err := mimc.NewMiMC(api)
	if err != nil {
		panic(err)
	}
	h.Write(vars...)
	return h.Sum()
}

func membership(api frontend.API, leaf frontend.Variable, sib, bits []frontend.Variable, root frontend.Variable) {
	api.AssertIsDifferent(leaf, 0)
	cur := leaf
	for i := range sib {
		api.AssertIsBoolean(bits[i])
		left := api.Select(bits[i], sib[i], cur)
		right := api.Select(bits[i], cur, sib[i])
		cur = mimcHash(api, left, right)
	}
	api.AssertIsEqual(cur, root)
}

func commitCred(api frontend.API, id, hID, lci1, lci2, rk0, ent, rho frontend.Variable) frontend.Variable {
	return mimcHash(api, id, hID, lci1, lci2, rk0, ent, rho)
}

// nonMembershipFreeze verifies HSM-rooted h_id = H_z(DIDUniq, s_nf) lies strictly inside an
// unrevoked sorted interval (l_low < h_id < l_high) authenticated under public FreezeRoot.
func nonMembershipFreeze(api frontend.API, hID, lLow, lHigh frontend.Variable, sib, bits []frontend.Variable, freezeRoot frontend.Variable) {
	api.AssertIsEqual(api.Cmp(lLow, hID), -1)
	api.AssertIsEqual(api.Cmp(hID, lHigh), -1)
	intervalLeaf := mimcHash(api, lLow, lHigh)
	membership(api, intervalLeaf, sib, bits, freezeRoot)
}

// deriveWeeklyRK steps the one-way hash chain rk_{t} = MiMC(DRKStep, rk_{t-1}) up to
// maxWeeks-1 steps and selects rk_{delta} for 0 <= delta < maxWeeks, preserving backward privacy.
func deriveWeeklyRK(api frontend.API, rkBase, delta frontend.Variable, maxWeeks int) frontend.Variable {
	api.AssertIsLessOrEqual(delta, maxWeeks-1)
	cur := rkBase
	selected := cur
	for step := 1; step < maxWeeks; step++ {
		cur = mimcHash(api, DRKStep, cur)
		isTarget := api.IsZero(api.Sub(delta, step))
		selected = api.Select(isTarget, cur, selected)
	}
	return selected
}

// verifyEscrow128 enforces Eq. (4) in-circuit for the 128 B Baby Jubjub ciphertext C_esc = (U_esc, c_0, c_1, c_2)
// encrypting (ID, rk_i, h_id).
func verifyEscrow128(api frontend.API, id, rk, hID, rEsc, pkX, pkY, uX, uY, c0, c1, c2 frontend.Variable) error {
	curve, err := twistededwards.NewEdCurve(api, tedc.BN254)
	if err != nil {
		return err
	}
	params := curve.Params()
	base := twistededwards.Point{X: params.Base[0], Y: params.Base[1]}
	u := curve.ScalarMul(base, rEsc)
	api.AssertIsEqual(u.X, uX)
	api.AssertIsEqual(u.Y, uY)

	pk := twistededwards.Point{X: pkX, Y: pkY}
	s := curve.ScalarMul(pk, rEsc)

	pad0 := mimcHash(api, DEsc, s.X, s.Y, u.X, u.Y, 0)
	pad1 := mimcHash(api, DEsc, s.X, s.Y, u.X, u.Y, 1)
	pad2 := mimcHash(api, DEsc, s.X, s.Y, u.X, u.Y, 2)
	api.AssertIsEqual(api.Add(id, pad0), c0)
	api.AssertIsEqual(api.Add(rk, pad1), c1)
	api.AssertIsEqual(api.Add(hID, pad2), c2)
	return nil
}

// verifyEpochEscrow64 verifies in-circuit that 64 B C^ep_e = (U_ep, c_ep) encrypts fresh rk_{e,0} under Q_esc.
func verifyEpochEscrow64(api frontend.API, rkNew, epoch, rEp, pkX, pkY, uX, uY, c0 frontend.Variable) error {
	curve, err := twistededwards.NewEdCurve(api, tedc.BN254)
	if err != nil {
		return err
	}
	params := curve.Params()
	base := twistededwards.Point{X: params.Base[0], Y: params.Base[1]}
	u := curve.ScalarMul(base, rEp)
	api.AssertIsEqual(u.X, uX)
	api.AssertIsEqual(u.Y, uY)

	pk := twistededwards.Point{X: pkX, Y: pkY}
	s := curve.ScalarMul(pk, rEp)

	pad := mimcHash(api, DEpEsc, s.X, s.Y, u.X, u.Y, epoch)
	api.AssertIsEqual(api.Add(rkNew, pad), c0)
	return nil
}

// ============================================================================
// 1. RegCircuit (pi_reg): Stage A Hardware-Rooted Admission + In-Circuit LA Sigs
//    Note: h_id = H_z(DIDUniq, s_nf) stays PRIVATE inside C_m (never written to OpLog!)
// ============================================================================

type RegCircuit struct {
	DevRoot frontend.Variable `gnark:",public"`
	Cm      frontend.Variable `gnark:",public"`
	NfDev   frontend.Variable `gnark:",public"`
	Ent     frontend.Variable `gnark:",public"`
	LA1Pub  eddsa.PublicKey   `gnark:",public"`
	LA2Pub  eddsa.PublicKey   `gnark:",public"`

	PkDev  frontend.Variable
	SNf    frontend.Variable
	LCI1   frontend.Variable
	LCI2   frontend.Variable
	RK0    frontend.Variable
	Rho    frontend.Variable
	LA1Sig eddsa.Signature
	LA2Sig eddsa.Signature
	Sib    []frontend.Variable
	Bits   []frontend.Variable
}

func NewRegCircuit(devDepth int) *RegCircuit {
	return &RegCircuit{
		Sib:  make([]frontend.Variable, devDepth),
		Bits: make([]frontend.Variable, devDepth),
	}
}

func (c *RegCircuit) Define(api frontend.API) error {
	// 1) DCM certified device leaf (pk_dev, H_z(s_nf), ent) under R_dev
	cmNf := mimcHash(api, c.SNf)
	devLeaf := mimcHash(api, c.PkDev, cmNf, c.Ent)
	membership(api, devLeaf, c.Sib, c.Bits, c.DevRoot)

	// 2) ID, nf_dev, private HSM-rooted h_id = H_z(DIDUniq, s_nf), and commitment C_m
	id := mimcHash(api, c.PkDev)
	nfDev := mimcHash(api, c.SNf, DDevice)
	api.AssertIsEqual(nfDev, c.NfDev)
	hID := mimcHash(api, DIDUniq, c.SNf)

	cm := commitCred(api, id, hID, c.LCI1, c.LCI2, c.RK0, c.Ent, c.Rho)
	api.AssertIsDifferent(cm, 0)
	api.AssertIsEqual(cm, c.Cm)

	// 3) Dual-LA Baby Jubjub Schnorr/EdDSA allocation signatures on (LCI_x || nf_dev)
	curve, err := twistededwards.NewEdCurve(api, tedc.BN254)
	if err != nil {
		return err
	}
	msg1 := mimcHash(api, c.LCI1, c.NfDev)
	h1, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	if err := eddsa.Verify(curve, c.LA1Sig, msg1, c.LA1Pub, &h1); err != nil {
		return err
	}

	msg2 := mimcHash(api, c.LCI2, c.NfDev)
	h2, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	return eddsa.Verify(curve, c.LA2Sig, msg2, c.LA2Pub, &h2)
}

// ============================================================================
// 2. ReregCircuit (pi_rereg): Stage A Unlinkable Epoch Migration + Epoch Escrow C^ep_e
// ============================================================================

type ReregCircuit struct {
	OldRoot    frontend.Variable `gnark:",public"`
	FreezeRoot frontend.Variable `gnark:",public"`
	Epoch      frontend.Variable `gnark:",public"`
	CmNew      frontend.Variable `gnark:",public"`
	TauEpoch   frontend.Variable `gnark:",public"` // H_z(DEpIdx, h_id, Epoch) -- deduplicated by EA (R2-M1)
	EpUX       frontend.Variable `gnark:",public"`
	EpUY       frontend.Variable `gnark:",public"`
	EpC0       frontend.Variable `gnark:",public"`
	PKX        frontend.Variable `gnark:",public"`
	PKY        frontend.Variable `gnark:",public"`

	PkDev   frontend.Variable
	SNf     frontend.Variable
	LCI1    frontend.Variable
	LCI2    frontend.Variable
	RKOld   frontend.Variable
	RKNew   frontend.Variable
	Ent     frontend.Variable
	RhoOld  frontend.Variable
	RhoNew  frontend.Variable
	REp     frontend.Variable
	Sib     []frontend.Variable
	Bits    []frontend.Variable
	LLow    frontend.Variable
	LHigh   frontend.Variable
	FrzSib  []frontend.Variable
	FrzBits []frontend.Variable
}

func NewReregCircuit(depth, frzDepth int) *ReregCircuit {
	return &ReregCircuit{
		Sib:     make([]frontend.Variable, depth),
		Bits:    make([]frontend.Variable, depth),
		FrzSib:  make([]frontend.Variable, frzDepth),
		FrzBits: make([]frontend.Variable, frzDepth),
	}
}

func (c *ReregCircuit) Define(api frontend.API) error {
	id := mimcHash(api, c.PkDev)
	hID := mimcHash(api, DIDUniq, c.SNf)
	cmOld := commitCred(api, id, hID, c.LCI1, c.LCI2, c.RKOld, c.Ent, c.RhoOld)
	membership(api, cmOld, c.Sib, c.Bits, c.OldRoot)
	nonMembershipFreeze(api, hID, c.LLow, c.LHigh, c.FrzSib, c.FrzBits, c.FreezeRoot)

	tauE := mimcHash(api, DEpIdx, hID, c.Epoch)
	api.AssertIsEqual(tauE, c.TauEpoch)

	cmNew := commitCred(api, id, hID, c.LCI1, c.LCI2, c.RKNew, c.Ent, c.RhoNew)
	api.AssertIsDifferent(cmNew, 0)
	api.AssertIsEqual(cmNew, c.CmNew)

	return verifyEpochEscrow64(api, c.RKNew, c.Epoch, c.REp, c.PKX, c.PKY, c.EpUX, c.EpUY, c.EpC0)
}

// ============================================================================
// 3. SessionCircuit (pi_RA) & LCICircuit (pi_LA)
// ============================================================================

type SessionCircuit struct {
	Root       frontend.Variable `gnark:",public"`
	FreezeRoot frontend.Variable `gnark:",public"`
	Nonce      frontend.Variable `gnark:",public"`

	ID      frontend.Variable
	HID     frontend.Variable
	LCI1    frontend.Variable
	LCI2    frontend.Variable
	RK0     frontend.Variable
	Ent     frontend.Variable
	Rho     frontend.Variable
	Sib     []frontend.Variable
	Bits    []frontend.Variable
	LLow    frontend.Variable
	LHigh   frontend.Variable
	FrzSib  []frontend.Variable
	FrzBits []frontend.Variable
}

func NewSessionCircuit(depth, frzDepth int) *SessionCircuit {
	return &SessionCircuit{
		Sib:     make([]frontend.Variable, depth),
		Bits:    make([]frontend.Variable, depth),
		FrzSib:  make([]frontend.Variable, frzDepth),
		FrzBits: make([]frontend.Variable, frzDepth),
	}
}

func (c *SessionCircuit) Define(api frontend.API) error {
	cm := commitCred(api, c.ID, c.HID, c.LCI1, c.LCI2, c.RK0, c.Ent, c.Rho)
	membership(api, cm, c.Sib, c.Bits, c.Root)
	nonMembershipFreeze(api, c.HID, c.LLow, c.LHigh, c.FrzSib, c.FrzBits, c.FreezeRoot)
	api.AssertIsEqual(api.Mul(c.Nonce, 1), c.Nonce)
	return nil
}

type LCICircuit struct {
	Root        frontend.Variable `gnark:",public"`
	Week        frontend.Variable `gnark:",public"`
	BatchDigest frontend.Variable `gnark:",public"`
	Disclosed   frontend.Variable `gnark:",public"`
	Which       frontend.Variable `gnark:",public"` // 0 -> LCI1, 1 -> LCI2

	ID   frontend.Variable
	HID  frontend.Variable
	LCI1 frontend.Variable
	LCI2 frontend.Variable
	RK   frontend.Variable
	Ent  frontend.Variable
	Rho  frontend.Variable
	Sib  []frontend.Variable
	Bits []frontend.Variable
}

func NewLCICircuit(depth int) *LCICircuit {
	return &LCICircuit{Sib: make([]frontend.Variable, depth), Bits: make([]frontend.Variable, depth)}
}

func (c *LCICircuit) Define(api frontend.API) error {
	cm := commitCred(api, c.ID, c.HID, c.LCI1, c.LCI2, c.RK, c.Ent, c.Rho)
	membership(api, cm, c.Sib, c.Bits, c.Root)
	api.AssertIsBoolean(c.Which)
	sel := api.Select(c.Which, c.LCI2, c.LCI1)
	api.AssertIsEqual(sel, c.Disclosed)
	api.AssertIsEqual(api.Mul(c.Week, 1), c.Week)
	api.AssertIsEqual(api.Mul(c.BatchDigest, 1), c.BatchDigest)
	return nil
}

// ============================================================================
// 4. PCACircuit (pi_PCA): Monolithic Main Issuance Circuit
// ============================================================================

type PCACircuit struct {
	Root       frontend.Variable `gnark:",public"`
	FreezeRoot frontend.Variable `gnark:",public"`
	Delta      frontend.Variable `gnark:",public"`
	Week       frontend.Variable `gnark:",public"`
	ReqPerm    frontend.Variable `gnark:",public"`
	HB         frontend.Variable `gnark:",public"`
	Tag        frontend.Variable `gnark:",public"`
	UX         frontend.Variable `gnark:",public"`
	UY         frontend.Variable `gnark:",public"`
	C0         frontend.Variable `gnark:",public"`
	C1         frontend.Variable `gnark:",public"`
	C2         frontend.Variable `gnark:",public"`
	PKX        frontend.Variable `gnark:",public"`
	PKY        frontend.Variable `gnark:",public"`
	Lambda     frontend.Variable `gnark:",public"`

	ID      frontend.Variable
	HID     frontend.Variable
	LCI1    frontend.Variable
	LCI2    frontend.Variable
	RK0     frontend.Variable
	Ent     frontend.Variable
	Rho     frontend.Variable
	Sib     []frontend.Variable
	Bits    []frontend.Variable
	LLow    frontend.Variable
	LHigh   frontend.Variable
	FrzSib  []frontend.Variable
	FrzBits []frontend.Variable
	J       frontend.Variable
	Rnd1    frontend.Variable
	Rnd2    frontend.Variable
	REsc    frontend.Variable

	NQuota int
}

func NewPCACircuit(depth, frzDepth, quota int) *PCACircuit {
	return &PCACircuit{
		Sib:     make([]frontend.Variable, depth),
		Bits:    make([]frontend.Variable, depth),
		FrzSib:  make([]frontend.Variable, frzDepth),
		FrzBits: make([]frontend.Variable, frzDepth),
		NQuota:  quota,
	}
}

func (c *PCACircuit) Define(api frontend.API) error {
	cm := commitCred(api, c.ID, c.HID, c.LCI1, c.LCI2, c.RK0, c.Ent, c.Rho)
	membership(api, cm, c.Sib, c.Bits, c.Root)
	nonMembershipFreeze(api, c.HID, c.LLow, c.LHigh, c.FrzSib, c.FrzBits, c.FreezeRoot)
	rkWeek := deriveWeeklyRK(api, c.RK0, c.Delta, EpochWeeks)
	api.AssertIsLessOrEqual(c.ReqPerm, c.Ent)

	api.AssertIsLessOrEqual(c.J, c.NQuota-1)
	iota := api.Add(api.Mul(c.Week, 1<<32), c.J)
	tag := mimcHash(api, DTag, rkWeek, iota)
	api.AssertIsEqual(tag, c.Tag)

	beta1 := mimcHash(api, DBeta, c.LCI1, c.Rnd1)
	beta2 := mimcHash(api, DBeta, c.LCI2, c.Rnd2)
	lam := mimcHash(api, DLambda, beta1, beta2, c.HB)
	api.AssertIsEqual(lam, c.Lambda)

	return verifyEscrow128(api, c.ID, rkWeek, c.HID, c.REsc, c.PKX, c.PKY, c.UX, c.UY, c.C0, c.C1, c.C2)
}

// ============================================================================
// 5. Linkable CP-Groth16 Split Circuits: MemCommitCircuit & PCASlotCircuit
// ============================================================================

type MemCommitCircuit struct {
	Root        frontend.Variable `gnark:",public"`
	FreezeRoot  frontend.Variable `gnark:",public"`
	Delta       frontend.Variable `gnark:",public"`
	BridgeID    frontend.Variable `gnark:",public"`
	BridgeHID   frontend.Variable `gnark:",public"`
	BridgeLCI1  frontend.Variable `gnark:",public"`
	BridgeLCI2  frontend.Variable `gnark:",public"`
	BridgeRK    frontend.Variable `gnark:",public"`
	BridgeEnt   frontend.Variable `gnark:",public"`
	BridgeBlind frontend.Variable `gnark:",public"`

	BridgeBlindCopy frontend.Variable
	RK0             frontend.Variable
	Rho             frontend.Variable
	Sib             []frontend.Variable
	Bits            []frontend.Variable
	LLow            frontend.Variable
	LHigh           frontend.Variable
	FrzSib          []frontend.Variable
	FrzBits         []frontend.Variable
}

func NewMemCommitCircuit(depth, frzDepth int) *MemCommitCircuit {
	return &MemCommitCircuit{
		Sib:     make([]frontend.Variable, depth),
		Bits:    make([]frontend.Variable, depth),
		FrzSib:  make([]frontend.Variable, frzDepth),
		FrzBits: make([]frontend.Variable, frzDepth),
	}
}

func (c *MemCommitCircuit) Define(api frontend.API) error {
	cm := commitCred(api, c.BridgeID, c.BridgeHID, c.BridgeLCI1, c.BridgeLCI2, c.RK0, c.BridgeEnt, c.Rho)
	membership(api, cm, c.Sib, c.Bits, c.Root)
	nonMembershipFreeze(api, c.BridgeHID, c.LLow, c.LHigh, c.FrzSib, c.FrzBits, c.FreezeRoot)
	rkWeek := deriveWeeklyRK(api, c.RK0, c.Delta, EpochWeeks)
	api.AssertIsEqual(rkWeek, c.BridgeRK)
	diff := api.Sub(c.BridgeBlind, c.BridgeBlindCopy)
	api.AssertIsEqual(api.Mul(diff, diff), 0)
	return nil
}

// PCASlotCircuit proves per-slot predicates (ent_p <= ent, 0 <= j < N, Tag_iota,
// 128 B Baby Jubjub C_esc encrypting (ID, rk_i, h_id), and Lambda_iota).
// Note: Unlike MemCommitCircuit, PCASlotCircuit is proved fresh per slot with fresh BridgeBlind
// (never re-randomized across blindings), so it has NO private BridgeBlindCopy mirror wire and
// anchors every public wire 0..19 with a dedicated QAP identity row satisfying Baghery et al. FC'21 Thm. 1.
type PCASlotCircuit struct {
	Week        frontend.Variable `gnark:",public"`
	ReqPerm     frontend.Variable `gnark:",public"`
	HB          frontend.Variable `gnark:",public"`
	Tag         frontend.Variable `gnark:",public"`
	UX          frontend.Variable `gnark:",public"`
	UY          frontend.Variable `gnark:",public"`
	C0          frontend.Variable `gnark:",public"`
	C1          frontend.Variable `gnark:",public"`
	C2          frontend.Variable `gnark:",public"`
	PKX         frontend.Variable `gnark:",public"`
	PKY         frontend.Variable `gnark:",public"`
	Lambda      frontend.Variable `gnark:",public"`
	BridgeID    frontend.Variable `gnark:",public"`
	BridgeHID   frontend.Variable `gnark:",public"`
	BridgeLCI1  frontend.Variable `gnark:",public"`
	BridgeLCI2  frontend.Variable `gnark:",public"`
	BridgeRK    frontend.Variable `gnark:",public"`
	BridgeEnt   frontend.Variable `gnark:",public"`
	BridgeBlind frontend.Variable `gnark:",public"`

	J    frontend.Variable
	Rnd1 frontend.Variable
	Rnd2 frontend.Variable
	REsc frontend.Variable

	NQuota int
}

func NewPCASlotCircuit(quota int) *PCASlotCircuit {
	return &PCASlotCircuit{NQuota: quota}
}

func (c *PCASlotCircuit) Define(api frontend.API) error {
	api.AssertIsLessOrEqual(c.ReqPerm, c.BridgeEnt)

	api.AssertIsLessOrEqual(c.J, c.NQuota-1)
	iota := api.Add(api.Mul(c.Week, 1<<32), c.J)
	tag := mimcHash(api, DTag, c.BridgeRK, iota)
	api.AssertIsEqual(tag, c.Tag)

	beta1 := mimcHash(api, DBeta, c.BridgeLCI1, c.Rnd1)
	beta2 := mimcHash(api, DBeta, c.BridgeLCI2, c.Rnd2)
	lam := mimcHash(api, DLambda, beta1, beta2, c.HB)
	api.AssertIsEqual(lam, c.Lambda)

	return verifyEscrow128(api, c.BridgeID, c.BridgeRK, c.BridgeHID, c.REsc, c.PKX, c.PKY, c.UX, c.UY, c.C0, c.C1, c.C2)
}

// ============================================================================
// 6. ReplaceCircuit (pi_rep): Stage D Shadow-Slot [N, 2N) Atomic Replacement
// ============================================================================

type ReplaceCircuit struct {
	PCA     PCACircuit
	TagOrig frontend.Variable `gnark:",public"`
	JOrig   frontend.Variable
}

func NewReplaceCircuit(depth, frzDepth, quota int) *ReplaceCircuit {
	return &ReplaceCircuit{PCA: *NewPCACircuit(depth, frzDepth, quota)}
}

func (c *ReplaceCircuit) Define(api frontend.API) error {
	p := &c.PCA
	cm := commitCred(api, p.ID, p.HID, p.LCI1, p.LCI2, p.RK0, p.Ent, p.Rho)
	membership(api, cm, p.Sib, p.Bits, p.Root)
	nonMembershipFreeze(api, p.HID, p.LLow, p.LHigh, p.FrzSib, p.FrzBits, p.FreezeRoot)
	rkWeek := deriveWeeklyRK(api, p.RK0, p.Delta, EpochWeeks)
	api.AssertIsLessOrEqual(p.ReqPerm, p.Ent)

	api.AssertIsLessOrEqual(c.JOrig, p.NQuota-1)
	api.AssertIsEqual(p.J, api.Add(c.JOrig, p.NQuota))

	iotaOrig := api.Add(api.Mul(p.Week, 1<<32), c.JOrig)
	tagOrig := mimcHash(api, DTag, rkWeek, iotaOrig)
	api.AssertIsEqual(tagOrig, c.TagOrig)

	iotaNew := api.Add(api.Mul(p.Week, 1<<32), p.J)
	tagNew := mimcHash(api, DTag, rkWeek, iotaNew)
	api.AssertIsEqual(tagNew, p.Tag)

	beta1 := mimcHash(api, DBeta, p.LCI1, p.Rnd1)
	beta2 := mimcHash(api, DBeta, p.LCI2, p.Rnd2)
	lam := mimcHash(api, DLambda, beta1, beta2, p.HB)
	api.AssertIsEqual(lam, p.Lambda)

	return verifyEscrow128(api, p.ID, rkWeek, p.HID, p.REsc, p.PKX, p.PKY, p.UX, p.UY, p.C0, p.C1, p.C2)
}

// ============================================================================
// 7. BlocklistCircuit (pi_bl): Stage E Forward-Derived 2N-Slot Tag Blacklist Proof
//    Supports Mode=0 (from 128 B Cert_log C*_esc) and Mode=1 (from 64 B OpLog C^ep_{e'})!
// ============================================================================

type BlocklistCircuit struct {
	RecordHash frontend.Variable   `gnark:",public"`
	Mode       frontend.Variable   `gnark:",public"` // 0: C*_esc, 1: C^ep_{e'}
	Epoch      frontend.Variable   `gnark:",public"` // used when Mode=1 (tau_e = H_z(DEpIdx, HID, Epoch))
	TauEpoch   frontend.Variable   `gnark:",public"`
	UX         frontend.Variable   `gnark:",public"`
	UY         frontend.Variable   `gnark:",public"`
	C0         frontend.Variable   `gnark:",public"`
	C1         frontend.Variable   `gnark:",public"`
	C2         frontend.Variable   `gnark:",public"`
	HID        frontend.Variable   `gnark:",public"`
	BlockWeek  frontend.Variable   `gnark:",public"`
	Steps      frontend.Variable   `gnark:",public"` // forward steps w - i_0 (or delta in epoch e')
	Tags       []frontend.Variable `gnark:",public"` // 2N deterministic tags for shard w

	SX frontend.Variable // Quorum-recovered shared Baby Jubjub point S*_esc / S^ep
	SY frontend.Variable
	ID frontend.Variable

	NQuota int
}

func NewBlocklistCircuit(quota int) *BlocklistCircuit {
	return &BlocklistCircuit{
		Tags:   make([]frontend.Variable, 2*quota),
		NQuota: quota,
	}
}

func (c *BlocklistCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.RecordHash, 1), c.RecordHash)
	api.AssertIsBoolean(c.Mode)

	curve, err := twistededwards.NewEdCurve(api, tedc.BN254)
	if err != nil {
		return err
	}
	curve.AssertIsOnCurve(twistededwards.Point{X: c.SX, Y: c.SY})

	// Mode 0: unmask (ID, rk_{i_0}, h_id) from (C0, C1, C2)
	pad0 := mimcHash(api, DEsc, c.SX, c.SY, c.UX, c.UY, 0)
	pad1 := mimcHash(api, DEsc, c.SX, c.SY, c.UX, c.UY, 1)
	pad2 := mimcHash(api, DEsc, c.SX, c.SY, c.UX, c.UY, 2)
	idCheck := api.Sub(api.Add(c.ID, pad0), c.C0)
	api.AssertIsEqual(api.Select(c.Mode, 0, idCheck), 0)
	rkMode0 := api.Sub(c.C1, pad1)
	hidMode0 := api.Sub(c.C2, pad2)
	api.AssertIsEqual(api.Select(c.Mode, c.HID, hidMode0), c.HID)

	// Mode 1: verify TauEpoch == H_z(DEpIdx, HID, Epoch) and unmask rk_{e',0} from EpC0 (passed in C0)
	tauExp := mimcHash(api, DEpIdx, c.HID, c.Epoch)
	api.AssertIsEqual(api.Select(c.Mode, api.Sub(tauExp, c.TauEpoch), 0), 0)
	padEp := mimcHash(api, DEpEsc, c.SX, c.SY, c.UX, c.UY, c.Epoch)
	rkMode1 := api.Sub(c.C0, padEp)

	rkBase := api.Select(c.Mode, rkMode1, rkMode0)
	rkTarget := deriveWeeklyRK(api, rkBase, c.Steps, EpochWeeks)

	shifted := api.Mul(c.BlockWeek, 1<<32)
	for j := range c.Tags {
		tag := mimcHash(api, DTag, rkTarget, api.Add(shifted, j))
		api.AssertIsEqual(tag, c.Tags[j])
	}
	return nil
}

// ============================================================================
// Standard Compile / Prove / Verify Wrapper
// ============================================================================

type System struct {
	CCS constraint.ConstraintSystem
	PK  groth16.ProvingKey
	VK  groth16.VerifyingKey
}

type qapPublicAnchored interface {
	anchorQAPPublics()
}

func (*PCASlotCircuit) anchorQAPPublics() {}
func (*ReplaceCircuit) anchorQAPPublics() {}
func (*ReregCircuit) anchorQAPPublics()   {}

// anchorPublicQAPInputs appends one dedicated single-wire R1C gate (1 * pub_i) * 0 == 0 for each
// public wire i = 0 .. nbPublic-1. On those nbPublic rows, the QAP A-polynomials {u_i(X)}_{i=0}^ell
// evaluate to the identity matrix I_{ell+1} while all private/internal witness polynomials {u_j(X)}_{j>ell}
// evaluate to 0, guaranteeing linear independence of {u_i}_{i=0}^ell and Span{u_i}_{i=0}^ell \cap Span{u_j}_{j>ell} = {0}
// (the exact QAP precondition of Baghery et al., FC 2021, Theorem 1).
func anchorPublicQAPInputs(circuit frontend.Circuit, ccs constraint.ConstraintSystem) {
	if _, ok := circuit.(qapPublicAnchored); !ok {
		return
	}
	r1, ok := ccs.(constraint.R1CS)
	if !ok {
		return
	}
	bID := r1.AddBlueprint(&constraint.BlueprintGenericR1C{})
	cZero := constraint.LinearExpression{constraint.Term{VID: 0, CID: constraint.CoeffIdZero}}
	nbPub := r1.GetNbPublicVariables()
	for i := 0; i < nbPub; i++ {
		cPub := constraint.LinearExpression{constraint.Term{VID: uint32(i), CID: constraint.CoeffIdOne}}
		r1.AddR1C(constraint.R1C{L: cPub, R: cZero, O: cZero}, bID)
	}
}

// VerifyQAPPublicDisjointness checks mechanically on a compiled R1CS that every public wire i in [0, nbPub)
// possesses a dedicated R1C row whose L-expression contains exclusively wire i with non-zero coefficient
// and zero private/internal witness wires, certifying Baghery et al. FC'21 Theorem 1's QAP condition.
func VerifyQAPPublicDisjointness(ccs constraint.ConstraintSystem) bool {
	r1, ok := ccs.(constraint.R1CS)
	if !ok {
		return false
	}
	nbPub := r1.GetNbPublicVariables()
	anchored := make([]bool, nbPub)
	it := r1.GetR1CIterator()
	for c := it.Next(); c != nil; c = it.Next() {
		if len(c.L) == 1 && c.L[0].CoeffID() != constraint.CoeffIdZero {
			wid := c.L[0].WireID()
			if wid < nbPub {
				anchored[wid] = true
			}
		}
	}
	for i := 0; i < nbPub; i++ {
		if !anchored[i] {
			return false
		}
	}
	return true
}

func CompileR1CS(circuit frontend.Circuit) (constraint.ConstraintSystem, error) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, circuit)
	if err != nil {
		return nil, err
	}
	anchorPublicQAPInputs(circuit, ccs)
	return ccs, nil
}

func CountConstraints(circuit frontend.Circuit) (int, error) {
	ccs, err := CompileR1CS(circuit)
	if err != nil {
		return 0, err
	}
	return ccs.GetNbConstraints(), nil
}

func Compile(circuit frontend.Circuit) (*System, error) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, circuit)
	if err != nil {
		return nil, err
	}
	anchorPublicQAPInputs(circuit, ccs)
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return nil, err
	}
	return &System{CCS: ccs, PK: pk, VK: vk}, nil
}

func Prove(sys *System, assignment frontend.Circuit, opts ...backend.ProverOption) (groth16.Proof, witness.Witness, error) {
	w, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		return nil, nil, err
	}
	proof, err := groth16.Prove(sys.CCS, sys.PK, w, opts...)
	if err != nil {
		return nil, nil, err
	}
	pub, err := w.Public()
	if err != nil {
		return nil, nil, err
	}
	return proof, pub, nil
}

func Verify(sys *System, proof groth16.Proof, pub witness.Witness) error {
	return groth16.Verify(proof, sys.VK, pub)
}
