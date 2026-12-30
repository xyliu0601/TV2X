package xcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
	ted "github.com/consensys/gnark-crypto/ecc/bn254/twistededwards"
	"github.com/consensys/gnark-crypto/ecc/bn254/twistededwards/eddsa"
	"golang.org/x/crypto/hkdf"
)

const (
	DEsc            uint64 = 0x657363       // "esc" domain separator for C_esc
	DEpEsc          uint64 = 0x6570657363   // "epesc" dedicated domain separator d_eep for C^ep_e
	DLambdaHat      uint64 = 0x6c616d686174 // "lamhat" domain separator for blinded LA anchor
	EscrowByteSize         = 128            // 32 B compressed U_esc + 32 B c_0 (ID) + 32 B c_1 (rk_i) + 32 B c_2 (h_id)
	EpochEscrowSize        = 64             // 32 B compressed U_ep + 32 B c_ep (rk_{e,0})
	AuditByteSize          = 368            // 32 B U_aud + 304 B CT (2x120 B bun + 2x32 B gamma) + 32 B HMAC
	LABundleSize           = 120            // 16 B plv + 32 B beta + 4 B lamHatTag + 4 B week + 64 B sig
)

// HashPointB computes h_{B,iota} = H_z(B_iota, week) over BN254 Fr.
func HashPointB(pt Point, week uint32) fr.Element {
	b33 := pt.Bytes33()
	var hi, lo fr.Element
	hi.SetBytes(b33[0:16])
	lo.SetBytes(b33[16:33])
	return MiMCHash(hi, lo, FrFromUint64(uint64(week)))
}

// BlindAnchor computes LA-specific blinded anchor LambdaHat_{x,iota} = H_z(d_lamhat, Lambda_iota, gamma_{x,iota}).
func BlindAnchor(lambda, gamma fr.Element) fr.Element {
	return MiMCHash(FrFromUint64(DLambdaHat), lambda, gamma)
}

// MiMCHash computes H_z over BN254 Fr (identical to in-circuit std/hash/mimc).
func MiMCHash(elems ...fr.Element) fr.Element {
	h := mimc.NewMiMC()
	for _, e := range elems {
		b := e.Bytes()
		h.Write(b[:])
	}
	var out fr.Element
	out.SetBytes(h.Sum(nil))
	return out
}

func FrFromUint64(v uint64) fr.Element {
	var e fr.Element
	e.SetUint64(v)
	return e
}

// ---------------------------------------------------------------------------
// 1. Baby Jubjub Schnorr / EdDSA Allocation Signatures (Stage A: sigma^alloc_LA)
// ---------------------------------------------------------------------------

func NewLAAllocKey() (*eddsa.PrivateKey, error) {
	return eddsa.GenerateKey(rand.Reader)
}

func SignLAAlloc(priv *eddsa.PrivateKey, lci, nfDev fr.Element) ([]byte, error) {
	msg := MiMCHash(lci, nfDev)
	mb := msg.Bytes()
	return priv.Sign(mb[:], mimc.NewMiMC())
}

func VerifyLAAlloc(pub *eddsa.PublicKey, lci, nfDev fr.Element, sig []byte) (bool, error) {
	msg := MiMCHash(lci, nfDev)
	mb := msg.Bytes()
	return pub.Verify(sig, mb[:], mimc.NewMiMC())
}

// ---------------------------------------------------------------------------
// 2. 128 B 2-of-3 Baby Jubjub Threshold Identity Escrow C_esc (Eq. 4)
//    and 64 B Cross-Epoch Rate-Seed Escrow C^ep_e
// ---------------------------------------------------------------------------

// EscrowCiphertext represents the 128-byte ciphertext C_esc = (U_esc, c_0, c_1, c_2)
// encrypting (ID, rk_i, h_id).
type EscrowCiphertext struct {
	U          ted.PointAffine // 32 B compressed Baby Jubjub KEM point
	C0, C1, C2 fr.Element      // c_0=ID+pad0, c_1=rk_i+pad1, c_2=h_id+pad2
}

func (c *EscrowCiphertext) Bytes128() [EscrowByteSize]byte {
	var out [EscrowByteSize]byte
	ub := c.U.Bytes()
	c0b := c.C0.Bytes()
	c1b := c.C1.Bytes()
	c2b := c.C2.Bytes()
	copy(out[0:32], ub[:])
	copy(out[32:64], c0b[:])
	copy(out[64:96], c1b[:])
	copy(out[96:128], c2b[:])
	return out
}

// EpochEscrowCiphertext represents the 64-byte ciphertext C^ep_e = (U_ep, c_ep)
// encrypting epoch rate seed rk_{e,0} in OpLog under lookup index tau_e = H_z(d_epidx, h_id, e).
type EpochEscrowCiphertext struct {
	U  ted.PointAffine
	C0 fr.Element
}

type EscrowGroup struct {
	Params ted.CurveParams
	PK     ted.PointAffine // Q_esc = d_esc * G_bjj
}

type EscrowParty struct {
	Index uint64          // 1 (MA), 2 (PCA), 3 (RA)
	Share *big.Int        // Shamir share s_k
	Pub   ted.PointAffine // Q_k = s_k * G_bjj (for Chaum-Pedersen DLEQ verification)
}

// ChaumPedersenProof proves log_G(Pub_k) == log_U(P_k) without revealing s_k.
type ChaumPedersenProof struct {
	Challenge *big.Int
	Response  *big.Int
}

type PartialDec struct {
	Index uint64
	P     ted.PointAffine
	Proof ChaumPedersenProof
}

// SetupEscrow initializes the 2-of-3 Baby Jubjub threshold key Q_esc for {MA, PCA, RA}.
func SetupEscrow() (*EscrowGroup, [3]*EscrowParty) {
	params := ted.GetEdwardsCurve()
	order := &params.Order
	desc, _ := rand.Int(rand.Reader, order)
	if desc.Sign() == 0 {
		desc.SetInt64(1)
	}
	a1, _ := rand.Int(rand.Reader, order)
	var pk ted.PointAffine
	pk.ScalarMultiplication(&params.Base, desc)

	var parties [3]*EscrowParty
	for i := uint64(1); i <= 3; i++ {
		s := new(big.Int).Mul(a1, new(big.Int).SetUint64(i))
		s.Add(s, desc)
		s.Mod(s, order)
		var pubI ted.PointAffine
		pubI.ScalarMultiplication(&params.Base, s)
		parties[i-1] = &EscrowParty{Index: i, Share: s, Pub: pubI}
	}
	return &EscrowGroup{Params: params, PK: pk}, parties
}

// EncryptEscrow encrypts (ID, rk_i, h_id) into 128 B C_esc = (U_esc, c_0, c_1, c_2).
func (g *EscrowGroup) EncryptEscrow(id, rk, hID fr.Element) (EscrowCiphertext, *big.Int) {
	order := &g.Params.Order
	r, _ := rand.Int(rand.Reader, order)
	if r.Sign() == 0 {
		r.SetInt64(1)
	}
	var u, s ted.PointAffine
	u.ScalarMultiplication(&g.Params.Base, r)
	s.ScalarMultiplication(&g.PK, r)

	dEsc := FrFromUint64(DEsc)
	pad0 := MiMCHash(dEsc, s.X, s.Y, u.X, u.Y, FrFromUint64(0))
	pad1 := MiMCHash(dEsc, s.X, s.Y, u.X, u.Y, FrFromUint64(1))
	pad2 := MiMCHash(dEsc, s.X, s.Y, u.X, u.Y, FrFromUint64(2))

	var c0, c1, c2 fr.Element
	c0.Add(&id, &pad0)
	c1.Add(&rk, &pad1)
	c2.Add(&hID, &pad2)
	return EscrowCiphertext{U: u, C0: c0, C1: c1, C2: c2}, r
}

// EncryptEpochRK encrypts fresh epoch rate seed rk_{e,0} into 64 B C^ep_e = (U_ep, c_ep).
func (g *EscrowGroup) EncryptEpochRK(rk0 fr.Element, epoch uint32) (EpochEscrowCiphertext, *big.Int) {
	order := &g.Params.Order
	r, _ := rand.Int(rand.Reader, order)
	if r.Sign() == 0 {
		r.SetInt64(1)
	}
	var u, s ted.PointAffine
	u.ScalarMultiplication(&g.Params.Base, r)
	s.ScalarMultiplication(&g.PK, r)

	pad := MiMCHash(FrFromUint64(DEpEsc), s.X, s.Y, u.X, u.Y, FrFromUint64(uint64(epoch)))
	var c0 fr.Element
	c0.Add(&rk0, &pad)
	return EpochEscrowCiphertext{U: u, C0: c0}, r
}

func cpChallenge(gBase, pub, u, p, a1, a2 *ted.PointAffine) *big.Int {
	h := sha256.New()
	h.Write([]byte("TV2X-CP-DLEQ"))
	for _, pt := range []*ted.PointAffine{gBase, pub, u, p, a1, a2} {
		b := pt.Bytes()
		h.Write(b[:])
	}
	d := h.Sum(nil)
	return new(big.Int).SetBytes(d)
}

// PartialDecrypt computes P_k = s_k * U_esc with a non-interactive Chaum-Pedersen DLEQ proof.
func (p *EscrowParty) PartialDecrypt(g *EscrowGroup, u ted.PointAffine) PartialDec {
	order := &g.Params.Order
	w, _ := rand.Int(rand.Reader, order)
	if w.Sign() == 0 {
		w.SetInt64(1)
	}
	var pkPart, a1, a2 ted.PointAffine
	pkPart.ScalarMultiplication(&u, p.Share)
	a1.ScalarMultiplication(&g.Params.Base, w)
	a2.ScalarMultiplication(&u, w)

	ch := cpChallenge(&g.Params.Base, &p.Pub, &u, &pkPart, &a1, &a2)
	ch.Mod(ch, order)

	resp := new(big.Int).Mul(ch, p.Share)
	resp.Add(resp, w)
	resp.Mod(resp, order)

	return PartialDec{
		Index: p.Index,
		P:     pkPart,
		Proof: ChaumPedersenProof{Challenge: ch, Response: resp},
	}
}

// VerifyPartial verifies a quorum member's Chaum-Pedersen DLEQ proof on P_k.
func (g *EscrowGroup) VerifyPartial(pub ted.PointAffine, u ted.PointAffine, d PartialDec) bool {
	order := &g.Params.Order
	negCh := new(big.Int).Sub(order, new(big.Int).Mod(d.Proof.Challenge, order))

	var rG, negCPub, a1 ted.PointAffine
	rG.ScalarMultiplication(&g.Params.Base, d.Proof.Response)
	negCPub.ScalarMultiplication(&pub, negCh)
	a1.Add(&rG, &negCPub)

	var rU, negCP, a2 ted.PointAffine
	rU.ScalarMultiplication(&u, d.Proof.Response)
	negCP.ScalarMultiplication(&d.P, negCh)
	a2.Add(&rU, &negCP)

	chCheck := cpChallenge(&g.Params.Base, &pub, &u, &d.P, &a1, &a2)
	chCheck.Mod(chCheck, order)
	return chCheck.Cmp(d.Proof.Challenge) == 0
}

// CombineSharedPoint performs 2-of-3 Lagrange interpolation in the Baby Jubjub subgroup.
func (g *EscrowGroup) CombineSharedPoint(d1, d2 PartialDec) (ted.PointAffine, error) {
	if d1.Index == d2.Index {
		return ted.PointAffine{}, errors.New("distinct quorum shares required")
	}
	order := &g.Params.Order
	lagrange := func(i, j uint64) *big.Int {
		num := new(big.Int).SetUint64(j)
		den := new(big.Int).Sub(new(big.Int).SetUint64(j), new(big.Int).SetUint64(i))
		den.Mod(den, order)
		den.ModInverse(den, order)
		out := new(big.Int).Mul(num, den)
		return out.Mod(out, order)
	}
	var t1, t2, s ted.PointAffine
	t1.ScalarMultiplication(&d1.P, lagrange(d1.Index, d2.Index))
	t2.ScalarMultiplication(&d2.P, lagrange(d2.Index, d1.Index))
	s.Add(&t1, &t2)
	return s, nil
}

// RecoverEscrow recovers (ID, rk_i, h_id, S_esc) from 2-of-3 partial decryptions of C_esc.
func (g *EscrowGroup) RecoverEscrow(ct EscrowCiphertext, d1, d2 PartialDec) (fr.Element, fr.Element, fr.Element, ted.PointAffine, error) {
	s, err := g.CombineSharedPoint(d1, d2)
	if err != nil {
		return fr.Element{}, fr.Element{}, fr.Element{}, ted.PointAffine{}, err
	}
	dEsc := FrFromUint64(DEsc)
	pad0 := MiMCHash(dEsc, s.X, s.Y, ct.U.X, ct.U.Y, FrFromUint64(0))
	pad1 := MiMCHash(dEsc, s.X, s.Y, ct.U.X, ct.U.Y, FrFromUint64(1))
	pad2 := MiMCHash(dEsc, s.X, s.Y, ct.U.X, ct.U.Y, FrFromUint64(2))
	var id, rk, hID fr.Element
	id.Sub(&ct.C0, &pad0)
	rk.Sub(&ct.C1, &pad1)
	hID.Sub(&ct.C2, &pad2)
	return id, rk, hID, s, nil
}

// RecoverEpochRK recovers rk_{e,0} from 2-of-3 partial decryptions of C^ep_e (for e > e_0).
func (g *EscrowGroup) RecoverEpochRK(ct EpochEscrowCiphertext, epoch uint32, d1, d2 PartialDec) (fr.Element, ted.PointAffine, error) {
	s, err := g.CombineSharedPoint(d1, d2)
	if err != nil {
		return fr.Element{}, ted.PointAffine{}, err
	}
	pad := MiMCHash(FrFromUint64(DEpEsc), s.X, s.Y, ct.U.X, ct.U.Y, FrFromUint64(uint64(epoch)))
	var rk0 fr.Element
	rk0.Sub(&ct.C0, &pad)
	return rk0, s, nil
}

// ---------------------------------------------------------------------------
// 3. 120 B Signed LA Pre-Linkage Bundle & 368 B Audit Ciphertext C_aud
// ---------------------------------------------------------------------------

// LABundle represents bun_{x,iota} = (plv^x_iota, beta_{x,iota}, LambdaHat_{x,iota}, j, i, sigma_{LA_x})
// signing blinded anchor LambdaHat_{x,iota} and derivation slot j (visible only to PCA via PK^in_PCA, R4-M1)
// in a fixed 120 B wire format (LambdaHat is deterministically reconstructed at PCA/quorum from Lambda, gamma_x).
type LABundle struct {
	PLV       [SeedLen]byte // 16 B
	Beta      fr.Element    // 32 B
	LambdaHat fr.Element    // blinded anchor H_z(d_lamhat, Lambda_iota, gamma_{x,iota})
	Slot      uint32        // 4 B derivation index j in [0, 2N)
	Week      uint32        // 4 B
	SigR      [32]byte      // 32 B
	SigS      [32]byte      // 32 B
}

func laBundleDigest(plv [SeedLen]byte, beta, lamHat fr.Element, slot, week uint32) [32]byte {
	h := sha256.New()
	h.Write([]byte("TV2X-LA-bundle-v3"))
	h.Write(plv[:])
	bb := beta.Bytes()
	lb := lamHat.Bytes()
	h.Write(bb[:])
	h.Write(lb[:])
	var sw [8]byte
	binary.BigEndian.PutUint32(sw[0:4], slot)
	binary.BigEndian.PutUint32(sw[4:8], week)
	h.Write(sw[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func SignLABundle(priv *ecdsa.PrivateKey, plv [SeedLen]byte, beta, lamHat fr.Element, slot, week uint32) (*LABundle, error) {
	dig := laBundleDigest(plv, beta, lamHat, slot, week)
	r, s, err := ecdsa.Sign(rand.Reader, priv, dig[:])
	if err != nil {
		return nil, err
	}
	b := &LABundle{PLV: plv, Beta: beta, LambdaHat: lamHat, Slot: slot, Week: week}
	r.FillBytes(b.SigR[:])
	s.FillBytes(b.SigS[:])
	return b, nil
}

func VerifyLABundle(pub *ecdsa.PublicKey, b *LABundle) bool {
	dig := laBundleDigest(b.PLV, b.Beta, b.LambdaHat, b.Slot, b.Week)
	r := new(big.Int).SetBytes(b.SigR[:])
	s := new(big.Int).SetBytes(b.SigS[:])
	return ecdsa.Verify(pub, dig[:], r, s)
}

// LASeedRelease represents LA_x's signed seed disclosure sigma^{seed}_{LA_x} over (d_seed || LCI_x || i_0 || ls^x(i_0))
// enabling non-frameable public blame verification VerifyBlame (R3-M10).
type LASeedRelease struct {
	LAID uint8
	LCI  fr.Element
	Week uint32
	Seed [SeedLen]byte
	SigR [32]byte
	SigS [32]byte
}

func laSeedReleaseDigest(laID uint8, lci fr.Element, week uint32, seed [SeedLen]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("TV2X-LA-seed-release-v1"))
	h.Write([]byte{laID})
	lb := lci.Bytes()
	h.Write(lb[:])
	var wb [4]byte
	binary.BigEndian.PutUint32(wb[:], week)
	h.Write(wb[:])
	h.Write(seed[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func SignLASeedRelease(priv *ecdsa.PrivateKey, laID uint8, lci fr.Element, week uint32, seed []byte) (*LASeedRelease, error) {
	rel := &LASeedRelease{LAID: laID, LCI: lci, Week: week}
	copy(rel.Seed[:], seed)
	dig := laSeedReleaseDigest(laID, lci, week, rel.Seed)
	r, s, err := ecdsa.Sign(rand.Reader, priv, dig[:])
	if err != nil {
		return nil, err
	}
	r.FillBytes(rel.SigR[:])
	s.FillBytes(rel.SigS[:])
	return rel, nil
}

func VerifyLASeedRelease(pub *ecdsa.PublicKey, rel *LASeedRelease) bool {
	if rel == nil {
		return false
	}
	dig := laSeedReleaseDigest(rel.LAID, rel.LCI, rel.Week, rel.Seed)
	r := new(big.Int).SetBytes(rel.SigR[:])
	s := new(big.Int).SetBytes(rel.SigS[:])
	return ecdsa.Verify(pub, dig[:], r, s)
}

func (b *LABundle) Encode120() [LABundleSize]byte {
	var out [LABundleSize]byte
	copy(out[0:16], b.PLV[:])
	bb := b.Beta.Bytes()
	copy(out[16:48], bb[:])
	binary.BigEndian.PutUint32(out[48:52], b.Slot)
	binary.BigEndian.PutUint32(out[52:56], b.Week)
	copy(out[56:88], b.SigR[:])
	copy(out[88:120], b.SigS[:])
	return out
}

func DecodeLABundle120(raw []byte, expectedLamHat fr.Element) (*LABundle, error) {
	if len(raw) != LABundleSize {
		return nil, errors.New("invalid 120B LA bundle length")
	}
	b := &LABundle{LambdaHat: expectedLamHat}
	copy(b.PLV[:], raw[0:16])
	if err := b.Beta.SetBytesCanonical(raw[16:48]); err != nil {
		return nil, err
	}
	b.Slot = binary.BigEndian.Uint32(raw[48:52])
	b.Week = binary.BigEndian.Uint32(raw[52:56])
	copy(b.SigR[:], raw[56:88])
	copy(b.SigS[:], raw[88:120])
	return b, nil
}

// AuditCiphertext represents the 368 B threshold ciphertext C_aud encrypting (bun_1, bun_2, gamma_1, gamma_2).
type AuditCiphertext struct {
	U   ted.PointAffine
	CT  [304]byte // 120 B bun_1 + 120 B bun_2 + 32 B gamma_1 + 32 B gamma_2
	MAC [32]byte
}

func (a *AuditCiphertext) Bytes368() [AuditByteSize]byte {
	var out [AuditByteSize]byte
	ub := a.U.Bytes()
	copy(out[0:32], ub[:])
	copy(out[32:336], a.CT[:])
	copy(out[336:368], a.MAC[:])
	return out
}

func auditKeys(s *ted.PointAffine, pk *ted.PointAffine) (encKey, macKey [32]byte) {
	sx, sy := s.X.Bytes(), s.Y.Bytes()
	pkb := pk.Bytes()
	r := hkdf.New(sha256.New, append(sx[:], sy[:]...), make([]byte, 32), append([]byte("TV2X-Caud-v2"), pkb[:]...))
	if _, err := io.ReadFull(r, encKey[:]); err != nil {
		panic(err)
	}
	if _, err := io.ReadFull(r, macKey[:]); err != nil {
		panic(err)
	}
	return
}

func auditMAC(u *ted.PointAffine, ct *[304]byte, lambda, hB fr.Element, macKey [32]byte) [32]byte {
	hm := hmac.New(sha256.New, macKey[:])
	hm.Write([]byte("TV2X-Caud-MAC-v2"))
	ub := u.Bytes()
	lb := lambda.Bytes()
	hb := hB.Bytes()
	hm.Write(ub[:])
	hm.Write(ct[:])
	hm.Write(lb[:])
	hm.Write(hb[:])
	var out [32]byte
	copy(out[:], hm.Sum(nil))
	return out
}

func (g *EscrowGroup) EncryptAudit(b1, b2 *LABundle, gamma1, gamma2, lambda, hB fr.Element) (AuditCiphertext, *big.Int) {
	order := &g.Params.Order
	r, _ := rand.Int(rand.Reader, order)
	if r.Sign() == 0 {
		r.SetInt64(1)
	}
	var u, s ted.PointAffine
	u.ScalarMultiplication(&g.Params.Base, r)
	s.ScalarMultiplication(&g.PK, r)

	var plain [304]byte
	r1 := b1.Encode120()
	r2 := b2.Encode120()
	g1 := gamma1.Bytes()
	g2 := gamma2.Bytes()
	copy(plain[0:120], r1[:])
	copy(plain[120:240], r2[:])
	copy(plain[240:272], g1[:])
	copy(plain[272:304], g2[:])

	encKey, macKey := auditKeys(&s, &g.PK)
	blk, _ := aes.NewCipher(encKey[:])
	var ct [304]byte
	cipher.NewCTR(blk, make([]byte, 16)).XORKeyStream(ct[:], plain[:])
	mac := auditMAC(&u, &ct, lambda, hB, macKey)
	return AuditCiphertext{U: u, CT: ct, MAC: mac}, r
}

func auditPoKChallenge(u, rPt *ted.PointAffine, certBytes []byte, tag [32]byte, order *big.Int) *big.Int {
	h := sha256.New()
	h.Write([]byte("aud"))
	ub := u.Bytes()
	rb := rPt.Bytes()
	certDig := sha256.Sum256(certBytes)
	h.Write(ub[:])
	h.Write(rb[:])
	h.Write(certDig[:])
	h.Write(tag[:])
	d := h.Sum(nil)
	ch := new(big.Int).SetBytes(d)
	return ch.Mod(ch, order)
}

// ProveAuditKEM produces a 64 B Baby Jubjub Schnorr PoK pi_{aud,iota} = (R_aud, s_aud)
// proving knowledge of r_aud such that U_aud = r_aud * G_bjj, bound to ("aud", H(Cert_p), Tag_iota).
func ProveAuditKEM(rAud *big.Int, u ted.PointAffine, certBytes []byte, tag [32]byte) [64]byte {
	params := ted.GetEdwardsCurve()
	order := &params.Order
	w, _ := rand.Int(rand.Reader, order)
	if w.Sign() == 0 {
		w.SetInt64(1)
	}
	var rPt ted.PointAffine
	rPt.ScalarMultiplication(&params.Base, w)
	ch := auditPoKChallenge(&u, &rPt, certBytes, tag, order)
	s := new(big.Int).Mul(ch, rAud)
	s.Add(s, w)
	s.Mod(s, order)
	var out [64]byte
	rb := rPt.Bytes()
	copy(out[0:32], rb[:])
	s.FillBytes(out[32:64])
	return out
}

func inPrimeSubgroup(pt *ted.PointAffine, order *big.Int) bool {
	if pt.IsZero() || !pt.IsOnCurve() {
		return false
	}
	var chk ted.PointAffine
	chk.ScalarMultiplication(pt, order)
	return chk.IsZero()
}

// VerifyAuditKEM verifies the 64 B Baby Jubjub Schnorr PoK pi_{aud,iota} BEFORE any quorum member
// releases a partial decryption on U_aud, preventing cross-purpose KEM mauling of C_esc / C^ep_e.
func VerifyAuditKEM(u ted.PointAffine, certBytes []byte, tag [32]byte, proof [64]byte) bool {
	params := ted.GetEdwardsCurve()
	order := &params.Order
	if !inPrimeSubgroup(&u, order) {
		return false
	}
	var rPt ted.PointAffine
	if _, err := rPt.SetBytes(proof[0:32]); err != nil || !inPrimeSubgroup(&rPt, order) {
		return false
	}
	s := new(big.Int).SetBytes(proof[32:64])
	if s.Cmp(order) >= 0 {
		return false
	}
	ch := auditPoKChallenge(&u, &rPt, certBytes, tag, order)
	var lhs, cU, rhs ted.PointAffine
	lhs.ScalarMultiplication(&params.Base, s)
	cU.ScalarMultiplication(&u, ch)
	rhs.Add(&rPt, &cU)
	return lhs.Equal(&rhs)
}

func (g *EscrowGroup) DecryptAudit(aud AuditCiphertext, lambda, hB fr.Element, d1, d2 PartialDec, laPubs [2]*ecdsa.PublicKey) (*LABundle, *LABundle, fr.Element, fr.Element, error) {
	s, err := g.CombineSharedPoint(d1, d2)
	if err != nil {
		return nil, nil, fr.Element{}, fr.Element{}, err
	}
	encKey, macKey := auditKeys(&s, &g.PK)
	expectedMAC := auditMAC(&aud.U, &aud.CT, lambda, hB, macKey)
	if !hmac.Equal(expectedMAC[:], aud.MAC[:]) {
		return nil, nil, fr.Element{}, fr.Element{}, errors.New("C_aud HMAC authentication failed (blame PCA)")
	}
	blk, _ := aes.NewCipher(encKey[:])
	var plain [304]byte
	cipher.NewCTR(blk, make([]byte, 16)).XORKeyStream(plain[:], aud.CT[:])
	var g1, g2 fr.Element
	if err := g1.SetBytesCanonical(plain[240:272]); err != nil {
		return nil, nil, fr.Element{}, fr.Element{}, errors.New("C_aud gamma_1 non-canonical (blame PCA)")
	}
	if err := g2.SetBytesCanonical(plain[272:304]); err != nil {
		return nil, nil, fr.Element{}, fr.Element{}, errors.New("C_aud gamma_2 non-canonical (blame PCA)")
	}
	lamHat1 := BlindAnchor(lambda, g1)
	lamHat2 := BlindAnchor(lambda, g2)
	b1, err := DecodeLABundle120(plain[0:120], lamHat1)
	if err != nil || !VerifyLABundle(laPubs[0], b1) {
		return nil, nil, fr.Element{}, fr.Element{}, errors.New("C_aud bundle 1 invalid (blame PCA)")
	}
	b2, err := DecodeLABundle120(plain[120:240], lamHat2)
	if err != nil || !VerifyLABundle(laPubs[1], b2) {
		return nil, nil, fr.Element{}, fr.Element{}, errors.New("C_aud bundle 2 invalid (blame PCA)")
	}
	return b1, b2, g1, g2, nil
}
