// Package xcrypto implements TV2X off-circuit cryptographic primitives:
//   - Log-coupled additive ECQV implicit certificates over NIST P-256 (77 B COER)
//   - Delivery receipt signing/verification under reconstructed P-256 keys
//   - Cocoon key expansion (AES-128 PRF) and SCMS forward linkage seed chains
//   - 128 B 2-of-3 Baby Jubjub threshold identity escrow + 64 B epoch-migration escrow
//   - 368 B 2-of-3 Baby Jubjub threshold dual-LA audit ciphertext + 64 B KEM Schnorr PoK
package xcrypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"

	"tv2x/oer"
)

var (
	P256  = elliptic.P256()
	p256N = P256.Params().N
)

type Point struct {
	X, Y *big.Int
}

func RandScalar() *big.Int {
	for {
		k, err := rand.Int(rand.Reader, p256N)
		if err != nil {
			panic(err)
		}
		if k.Sign() != 0 {
			return k
		}
	}
}

func BaseMult(k *big.Int) Point {
	x, y := P256.ScalarBaseMult(k.Bytes())
	return Point{x, y}
}

func Add(a, b Point) Point {
	x, y := P256.Add(a.X, a.Y, b.X, b.Y)
	return Point{x, y}
}

func Mult(p Point, k *big.Int) Point {
	x, y := P256.ScalarMult(p.X, p.Y, k.Bytes())
	return Point{x, y}
}

func (p Point) Equal(q Point) bool {
	return p.X.Cmp(q.X) == 0 && p.Y.Cmp(q.Y) == 0
}

func (p Point) Bytes33() [33]byte {
	var out [33]byte
	b := elliptic.MarshalCompressed(P256, p.X, p.Y)
	copy(out[:], b)
	return out
}

func PointFromBytes(b []byte) (Point, error) {
	x, y := elliptic.UnmarshalCompressed(P256, b)
	if x == nil {
		return Point{}, errors.New("invalid P-256 compressed point")
	}
	return Point{x, y}, nil
}

type Issuer struct {
	D *big.Int
	Q Point
}

func NewIssuer() *Issuer {
	d := RandScalar()
	return &Issuer{D: d, Q: BaseMult(d)}
}

type CoverageClass uint8

const (
	CoverageBase CoverageClass = iota
	CoverageOverlay
)

// CertP represents a 77-byte IEEE 1609.2 COER implicit pseudonym certificate.
type CertP struct {
	IssuerDigest [8]byte
	RCT          Point
	LV           WireLV
	Week         uint16
	StartTime32  uint32
	DurationHrs  uint16
	Coverage     CoverageClass
	BsmPsid      uint64
}

// Encode serializes CertP as a canonical 77-byte IEEE Std 1609.2-2022 COER CertificateBase.
func (c *CertP) Encode() []byte {
	series := oer.CrlSeriesBase
	if c.Coverage == CoverageOverlay {
		series = oer.CrlSeriesOverlay
	}
	psid := c.BsmPsid
	if psid == 0 {
		psid = 0x20
	}
	dur := c.DurationHrs
	if dur == 0 {
		dur = 168 // 1 week = 168 hours
	}
	prof := &oer.CertProfile{
		IssuerDigest: c.IssuerDigest,
		ICert:        c.Week,
		LinkageValue: c.LV,
		CracaID:      [3]byte{0x01, 0x02, 0x03},
		CrlSeries:    series,
		StartTime32:  c.StartTime32,
		DurationHrs:  dur,
		RCT:          c.RCT.Bytes33(),
		BsmPsid:      psid,
	}
	return oer.EncodeCert(prof)
}

func HashCert(certBytes []byte) *big.Int {
	h := sha256.Sum256(certBytes)
	e := new(big.Int).SetBytes(h[:])
	e.Mod(e, p256N)
	if e.Sign() == 0 {
		e.SetInt64(1)
	}
	return e
}

type EphemeralShare struct {
	K *big.Int
	P Point
}

func NewEphemeralShare() EphemeralShare {
	k := RandScalar()
	return EphemeralShare{K: k, P: BaseMult(k)}
}

func (is *Issuer) ReconstructionShare(e, k *big.Int) *big.Int {
	r := new(big.Int).Mul(e, k)
	r.Add(r, is.D)
	return r.Mod(r, p256N)
}

func CombineShares(rPCA, rLog *big.Int) *big.Int {
	r := new(big.Int).Add(rPCA, rLog)
	return r.Mod(r, p256N)
}

func QSum(qPCA, qLog Point) Point { return Add(qPCA, qLog) }

func ReconstructPK(cert *CertP, e *big.Int, qPCA, qLog Point) Point {
	return Add(Add(Mult(cert.RCT, e), qPCA), qLog)
}

func ReconstructPKPre(cert *CertP, e *big.Int, qJoint Point) Point {
	return Add(Mult(cert.RCT, e), qJoint)
}

func VehicleKey(cert *CertP, e, cocoonSec, r *big.Int, qJoint Point) (*big.Int, Point, error) {
	sk := new(big.Int).Mul(e, cocoonSec)
	sk.Add(sk, r)
	sk.Mod(sk, p256N)
	pk := ReconstructPKPre(cert, e, qJoint)
	if !BaseMult(sk).Equal(pk) {
		return nil, Point{}, errors.New("ECQV key-pair mismatch: sk*G != pk")
	}
	return sk, pk, nil
}

func SignBSM(sk *big.Int, pk Point, msg []byte) ([32]byte, [32]byte, error) {
	priv := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: P256, X: pk.X, Y: pk.Y},
		D:         sk,
	}
	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	var rB, sB [32]byte
	r.FillBytes(rB[:])
	s.FillBytes(sB[:])
	return rB, sB, nil
}

// ParseAndHashCert parses the 77 B COER CertificateBase, decompresses RCT on NIST P-256,
// and computes e = H_cert(Cert_p) mod n.
func ParseAndHashCert(certBytes []byte) (Point, *big.Int, bool) {
	rctBytes, ok := oer.DecodeRCT(certBytes)
	if !ok {
		return Point{}, nil, false
	}
	rct, err := PointFromBytes(rctBytes[:])
	if err != nil {
		return Point{}, nil, false
	}
	return rct, HashCert(certBytes), true
}

// VerifyBSMWire performs full over-the-air BSM verification from raw 77 B COER certificate bytes:
// COER parse + P-256 point decompression + SHA-256 HashCert + ECQV PK reconstruction + ECDSA verify.
func VerifyBSMWire(certBytes []byte, qJoint Point, msg []byte, rB, sB [32]byte) (Point, bool) {
	rct, e, ok := ParseAndHashCert(certBytes)
	if !ok {
		return Point{}, false
	}
	pk := Add(Mult(rct, e), qJoint)
	return pk, VerifyBSMCachedPK(pk, msg, rB, sB)
}

// VerifyBSMPre reconstructs pk from the 77 B certificate + cached Q_joint and verifies ECDSA.
func VerifyBSMPre(certBytes []byte, rct Point, qJoint Point, msg []byte, rB, sB [32]byte) (Point, bool) {
	e := HashCert(certBytes)
	pk := Add(Mult(rct, e), qJoint)
	return pk, VerifyBSMCachedPK(pk, msg, rB, sB)
}

// VerifyBSMCachedPK verifies a BSM frame reusing a cached reconstructed public key pk (4 of 5 frames per 500ms).
func VerifyBSMCachedPK(pk Point, msg []byte, rB, sB [32]byte) bool {
	pub := &ecdsa.PublicKey{Curve: P256, X: pk.X, Y: pk.Y}
	digest := sha256.Sum256(msg)
	r := new(big.Int).SetBytes(rB[:])
	s := new(big.Int).SetBytes(sB[:])
	return ecdsa.Verify(pub, digest[:], r, s)
}

// SignReceipt produces the HSM delivery receipt sigma_rcpt = Sign_{sk_iota}("TV2X-rcpt" || Tag_iota).
func SignReceipt(sk *big.Int, pk Point, tag [32]byte) ([64]byte, error) {
	var msg [9 + 32]byte
	copy(msg[:9], []byte("TV2X-rcpt"))
	copy(msg[9:], tag[:])
	rB, sB, err := SignBSM(sk, pk, msg[:])
	if err != nil {
		return [64]byte{}, err
	}
	var out [64]byte
	copy(out[:32], rB[:])
	copy(out[32:], sB[:])
	return out, nil
}

// VerifyReceipt checks sigma_rcpt under the public key reconstructed from Cert_p and Q_joint.
func VerifyReceipt(certBytes []byte, rct Point, qJoint Point, tag [32]byte, sig [64]byte) bool {
	var msg [9 + 32]byte
	copy(msg[:9], []byte("TV2X-rcpt"))
	copy(msg[9:], tag[:])
	var rB, sB [32]byte
	copy(rB[:], sig[:32])
	copy(sB[:], sig[32:])
	_, ok := VerifyBSMPre(certBytes, rct, qJoint, msg[:], rB, sB)
	return ok
}

func dlChallenge(pPCA, rPt, bPub Point, tag [32]byte) *big.Int {
	h := sha256.New()
	h.Write([]byte("TV2X-PPCA-DL-v1"))
	pB := pPCA.Bytes33()
	rB := rPt.Bytes33()
	bB := bPub.Bytes33()
	h.Write(pB[:])
	h.Write(rB[:])
	h.Write(bB[:])
	h.Write(tag[:])
	dig := h.Sum(nil)
	c := new(big.Int).SetBytes(dig)
	c.Mod(c, p256N)
	if c.Sign() == 0 {
		c.SetInt64(1)
	}
	return c
}

// ProvePPCA produces a 64-byte Fiat-Shamir Schnorr NIZK proof (c, s) of knowledge of kPCA
// such that pPCA = kPCA * G, bound to (bPub, tag) to prevent rogue-key offset attacks (M1).
func ProvePPCA(kPCA *big.Int, pPCA, bPub Point, tag [32]byte) [64]byte {
	w := RandScalar()
	rPt := BaseMult(w)
	c := dlChallenge(pPCA, rPt, bPub, tag)
	s := new(big.Int).Mul(c, kPCA)
	s.Add(s, w)
	s.Mod(s, p256N)
	var out [64]byte
	c.FillBytes(out[0:32])
	s.FillBytes(out[32:64])
	return out
}

// VerifyPPCA verifies the 64-byte Schnorr NIZK proof (c, s) on pPCA = kPCA * G bound to (bPub, tag).
func VerifyPPCA(pPCA, bPub Point, tag [32]byte, proof [64]byte) bool {
	if pPCA.X == nil || !P256.IsOnCurve(pPCA.X, pPCA.Y) {
		return false
	}
	c := new(big.Int).SetBytes(proof[0:32])
	s := new(big.Int).SetBytes(proof[32:64])
	if c.Sign() <= 0 || c.Cmp(p256N) >= 0 || s.Sign() < 0 || s.Cmp(p256N) >= 0 {
		return false
	}
	// R' = s*G - c*pPCA
	sG := BaseMult(s)
	negC := new(big.Int).Sub(p256N, c)
	negCP := Mult(pPCA, negC)
	rPrime := Add(sG, negCP)
	cExp := dlChallenge(pPCA, rPrime, bPub, tag)
	return c.Cmp(cExp) == 0
}
