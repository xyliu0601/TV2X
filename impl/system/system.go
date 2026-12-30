// Package system integrates all TV2X authorities (DCM, EA, RA, LA_1, LA_2, PCA,
// Sharded Transparency Log, MA, and 2-of-3 Quorum) and OBU/HSM workflows across
// Stages A--E of Section V.
package system

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"sort"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/twistededwards/eddsa"
	tedc "github.com/consensys/gnark-crypto/ecc/twistededwards"

	"tv2x/circuits"
	"tv2x/forest"
	"tv2x/logsrv"
	"tv2x/oer"
	"tv2x/revoke"
	"tv2x/xcrypto"
)

type Params struct {
	DevDepth  int
	SubHeight int
	TopHeight int
	Depth     int
	FrzDepth  int
	Quota     int
}

func DefaultTestParams() Params {
	return Params{DevDepth: 10, SubHeight: 8, TopHeight: 2, Depth: 10, FrzDepth: 8, Quota: 4}
}

func ProductionParams() Params {
	return Params{DevDepth: 28, SubHeight: 24, TopHeight: 4, Depth: 28, FrzDepth: 16, Quota: 20}
}

type Vehicle struct {
	PkDev         fr.Element
	SNf           fr.Element
	ID            fr.Element
	HID           fr.Element
	LCI1          fr.Element
	LCI2          fr.Element
	RK0           fr.Element
	Ent           fr.Element
	Rho           fr.Element
	CM            fr.Element
	Epoch         uint32
	LA1Sig        []byte
	LA2Sig        []byte
	CatSign       *xcrypto.Caterpillar
	CatEnc        *xcrypto.Caterpillar
	UnlockedSlots map[uint64]bool
	TombSlots     map[uint64]bool
}

// WeeklyRK derives the forward-evolving rate key rk_i = H_z^(delta)(rk_{e,0})
// for weekOffset delta = (week % EpochWeeks), preserving backward privacy for i' < i.
func WeeklyRK(rk0 fr.Element, delta uint32) fr.Element {
	cur := rk0
	stepDom := xcrypto.FrFromUint64(circuits.DRKStep)
	for s := uint32(0); s < delta; s++ {
		cur = xcrypto.MiMCHash(stepDom, cur)
	}
	return cur
}

type IssuedCert struct {
	Slot      uint32
	CertP     *xcrypto.CertP
	CertBytes []byte
	SK        *big.Int // Locked (nil) until HSM verifies STH and signs sigma_rcpt!
	pendingSK *big.Int
	PK        xcrypto.Point
	Tag       [32]byte
	TagFr     fr.Element
	STH       logsrv.STH
	Receipt   [64]byte
	Unlocked  bool
}

type Authorities struct {
	P                  Params
	eaMu               sync.Mutex
	pcaMu              sync.Mutex
	pcaBeforeFinalHook func()
	DCMTree      *forest.Forest
	Forest       *forest.Forest
	Freeze       *forest.FreezeTree
	RetiredEpoch map[uint32]bool
	Escrow       *xcrypto.EscrowGroup
	Quorum       [3]*xcrypto.EscrowParty   // [0]=MA, [1]=PCA, [2]=RA
	QuorumSigKey [3]*ecdsa.PrivateKey      // 2-of-3 quorum snapshot signing keys (R3-M7)
	PCAIssuer    *xcrypto.Issuer
	PCASigKey    *ecdsa.PrivateKey
	Shard        *logsrv.Shard
	QJoint       xcrypto.Point
	IssuerDigest [8]byte

	LAAllocPriv  [2]*eddsa.PrivateKey
	LASigPriv    [2]*ecdsa.PrivateKey
	LASeeds      [2]map[fr.Element][]byte
	LAWeeklyUsed [2]map[uint32]map[fr.Element]map[uint32]bool // enforces 2N ceiling: [0,N) base + [N,2N) shadow (R3-M2)

	RegNfSet        map[fr.Element]bool
	RenewSet        map[fr.Element]bool // deduplicates tau_e = H_z(d_epidx, h_id, e) per epoch (R2-M1)
	TauDenylist     map[fr.Element]bool // quorum-installed future-epoch tau_{e'} denylist closing freeze-vs-migration TOCTOU (M2)
	EpochEscrows    map[uint32]map[fr.Element]xcrypto.EpochEscrowCiphertext
	PCAArchive      map[xcrypto.WireLV]*logsrv.Entry // PCA finalized archive of signed Cert_log entries (R4-M3)
	PCATagIndex     map[[32]byte]*logsrv.Entry       // PCA local Tag index over finalized archive for union scan (R5-M2)
	PCATagBlacklist map[[32]byte]bool                // PCA direct tag gate blocking frozen vehicles under corrupt Log (R4-M5)
	PCACutoffClosed map[uint32]bool                  // PCA independent pre-epoch cutoff t_freeze(w) enforcement (M8/M7)
	PCALatestSTH    logsrv.STH                       // latest STH_w witnessed by PCA for freshness checks (R4-M3)
	PCAArchSeq      uint64                           // monotonic sequence number of PCA finalized archive (M2)
	PCAArchLeaves   [][32]byte                       // append-only Merkle leaves of PCA finalized archive (M3)
	PCAArchRoot     [32]byte                         // append-only Merkle root over PCA finalized archive (M2/M3)
	PCARevSeq       uint64                           // monotonic revocation-event count in PCA archive head
	PCARevLeaves    [][32]byte                       // append-only Merkle leaves of PCA installed T^rev events
	PCARevRoot      [32]byte                         // append-only Merkle root over PCA installed T^rev events
	PCAArchSig      [64]byte                         // PCA signature sigma_PCA(w || seq || ArchRoot || revSeq || RevArchRoot || sealed)
	QuorumRevEvents    map[[32]byte]bool                 // self-authenticating 2-of-3-signed revocation events E_rev (decoupled from STH/ArchHead)
	QuorumSignedEvents [3]map[[32]byte]bool              // superset rule: honest signer never drops any previously signed revocation event
	QuorumMaxRevCount  [3]uint64                         // monotonic revocation-event count floor across all periods per honest signer
	QuorumSignedVer    [3]map[snapshotSignKey][32]byte   // honest signers never equivocate at identical (v, E_rev, chk)
	QuorumMaxChk       [3]map[uint64][3]uint64           // per-version highest (RevEventCount, TreeSize, ArchSeq)
	SnapshotVer        uint64
	LastSnapshot       *VerifierSnapshot

	SysReg   *circuits.System
	SysRereg *circuits.System
	SysSess  *circuits.System
	SysLCI   *circuits.System
	SysPCA   *circuits.System
	SysRep   *circuits.System
	SysBL    *circuits.System
	CPSys    *circuits.CPSystem
}

type snapshotSignKey struct {
	Version       uint64
	RevEventCount uint64
	RevSetRoot    [32]byte
	ChkTreeSize   uint64
	ChkArchSeq    uint64
}

// ComputeRevSetRoot computes the canonical cardinality and SHA-256 digest of a self-authenticating
// 2-of-3-signed revocation event set E_rev (decoupled from co-issuer tree heads STH_w / ArchHead_w).
func ComputeRevSetRoot(events map[[32]byte]bool) (uint64, [32]byte) {
	keys := make([][32]byte, 0, len(events))
	for k, ok := range events {
		if ok {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		return bytes.Compare(keys[i][:], keys[j][:]) < 0
	})
	h := sha256.New()
	h.Write([]byte("TV2X-RevEventSet-v1"))
	var cnt [8]byte
	binary.BigEndian.PutUint64(cnt[:], uint64(len(keys)))
	h.Write(cnt[:])
	for _, k := range keys {
		h.Write(k[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return uint64(len(keys)), out
}

// MergeRevocationSets merges two self-authenticating revocation-event sets by set union (never deadlocking).
func MergeRevocationSets(aSet, bSet map[[32]byte]bool) map[[32]byte]bool {
	out := make(map[[32]byte]bool, len(aSet)+len(bSet))
	for k, ok := range aSet {
		if ok {
			out[k] = true
		}
	}
	for k, ok := range bSet {
		if ok {
			out[k] = true
		}
	}
	return out
}

// VerifierSnapshot represents the 2-of-3 quorum co-signed snapshot VS_v decoupling the self-authenticating
// revocation event set E_rev (RevEventCount, RevSetRoot) from co-issuer certificate heads chk_w = (STH_w, ArchHead_w).
type VerifierSnapshot struct {
	Week          uint32
	Version       uint64
	PrevHash      [32]byte
	RevEventCount uint64            // r_snap = |E_rev|: cardinality of known valid 2-of-3-signed revocation events
	RevSetRoot    [32]byte          // canonical digest of self-authenticating revocation event set E_rev
	RevEvents     map[[32]byte]bool // known valid 2-of-3-signed revocation event IDs
	ChkTreeSize   uint64
	ChkRevSeq     uint64   // Log local revocation-tree count (retained for co-issuer audit; not used for receiver non-regression)
	ChkCertRoot   [32]byte
	ChkRevRoot    [32]byte
	ChkArchSeq    uint64   // PCA finalized archive sequence number bound into joint chk_w (M2)
	ChkPCARevSeq  uint64   // PCA local revocation-tree count (retained for co-issuer audit; not used for receiver non-regression)
	ChkArchRoot   [32]byte // PCA finalized archive root bound into joint chk_w (M2)
	ChkPCARevRoot [32]byte
	ChkArchSig       [64]byte // PCA signature ArchHead_w
	ChkSealed        bool     // true iff BOTH co-issuers' verified sealed=1 heads are bound (or one is ChkBot + other sealed=1)
	SingleHeadSealed bool     // true when only one co-issuer's sealed=1 head has arrived (requires ExactFallback=true, forbidding CascadeBF)
	URoot         [32]byte
	BFRoot        [32]byte
	OverlayRoot   [32]byte
	DeltaRoot     [32]byte
	ExpTime       uint32
	ExactFallback bool
	CBF           *revoke.Cascade
	RevokedSet    map[xcrypto.WireLV]bool
	PosOverlay    map[[32]byte]bool
	DenyLV        map[xcrypto.WireLV]bool
	DenyDig       map[[32]byte]bool
	Sigs          map[int][64]byte
}

// ChkBot represents \bot when an equivocating co-issuer's head component is dropped after
// signing incomparable heads without a Merkle consistency proof; ordered strictly above finite sizes (M3).
const ChkBot = ^uint64(0)

func archHeadDigest(week uint32, seq uint64, archRoot [32]byte, revSeq uint64, revRoot [32]byte, sealed bool) [32]byte {
	h := sha256.New()
	h.Write([]byte("TV2X-ArchHead-v2"))
	var buf [21]byte
	binary.BigEndian.PutUint32(buf[0:4], week)
	binary.BigEndian.PutUint64(buf[4:12], seq)
	binary.BigEndian.PutUint64(buf[12:20], revSeq)
	if sealed {
		buf[20] = 1
	}
	h.Write(buf[:])
	h.Write(archRoot[:])
	h.Write(revRoot[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (a *Authorities) signArchHead(week uint32) {
	dig := archHeadDigest(week, a.PCAArchSeq, a.PCAArchRoot, a.PCARevSeq, a.PCARevRoot, a.PCACutoffClosed[week])
	rS, sS, _ := ecdsa.Sign(rand.Reader, a.PCASigKey, dig[:])
	rS.FillBytes(a.PCAArchSig[0:32])
	sS.FillBytes(a.PCAArchSig[32:64])
}

func (a *Authorities) appendAndSignArchHead(week uint32, entryDigests ...[32]byte) {
	for _, d := range entryDigests {
		a.PCAArchLeaves = append(a.PCAArchLeaves, logsrv.LeafHash(d[:]))
		a.PCAArchSeq++
	}
	a.PCAArchRoot = logsrv.MerkleRoot(a.PCAArchLeaves)
	a.signArchHead(week)
}

func (a *Authorities) appendPCARevAndSignArchHead(week uint32, hIDBytes [32]byte, tags [][32]byte) {
	hEv := sha256.New()
	hEv.Write(hIDBytes[:])
	for _, t := range tags {
		hEv.Write(t[:])
	}
	a.PCARevLeaves = append(a.PCARevLeaves, logsrv.LeafHash(hEv.Sum(nil)))
	a.PCARevSeq++
	a.PCARevRoot = logsrv.MerkleRoot(a.PCARevLeaves)
	a.signArchHead(week)
}

// SealBaseCutoff closes pre-epoch base issuance at t_freeze(w) on both Log and PCA, signing sealed STH_w and ArchHead_w.
func (a *Authorities) SealBaseCutoff(week uint32) logsrv.STH {
	sth := a.Shard.SealBaseCutoff()
	a.pcaMu.Lock()
	a.PCACutoffClosed[week] = true
	a.PCALatestSTH = sth
	a.signArchHead(week)
	a.pcaMu.Unlock()
	return sth
}

// VerifyArchHeadSig verifies PCA's signature on ArchHead_w = (w, seq, archRoot, revSeq, revRoot, sealed).
func (a *Authorities) VerifyArchHeadSig(week uint32, seq uint64, archRoot [32]byte, sig [64]byte) bool {
	dig := archHeadDigest(week, seq, archRoot, a.PCARevSeq, a.PCARevRoot, a.PCACutoffClosed[week])
	rS := new(big.Int).SetBytes(sig[0:32])
	sS := new(big.Int).SetBytes(sig[32:64])
	return ecdsa.Verify(&a.PCASigKey.PublicKey, dig[:], rS, sS)
}

// MergeCheckpointComponent updates/merges co-issuer heads under the three-case rule (M3):
// 1) Verified consistency proof present -> adopt the newer head.
// 2) Consistency proof / newer leaves not yet arrived or withheld (len(leaves) < maxSz) -> retain verified head (never set ChkBot).
// 3) Verifiable equivocation (same size/seq with distinct signed roots, or conflicting verified prefixes) -> set ChkBot (\bot).
func MergeCheckpointComponent(leaves [][32]byte, szA uint64, rootA [32]byte, sigAOk bool, szB uint64, rootB [32]byte, sigBOk bool) (uint64, [32]byte, bool) {
	if szA == ChkBot || szB == ChkBot {
		return ChkBot, [32]byte{}, true
	}
	if !sigAOk || !sigBOk {
		if sigAOk {
			return szA, rootA, false
		}
		return szB, rootB, false
	}
	if szA == szB {
		if rootA == rootB {
			return szA, rootA, false
		}
		return ChkBot, [32]byte{}, true
	}
	maxSz := szA
	if szB > maxSz {
		maxSz = szB
	}
	// Case 2: Newer head's consistency proof / leaves have not arrived yet -> retain verified local head (szA, rootA).
	if uint64(len(leaves)) < maxSz {
		if uint64(len(leaves)) >= szA && logsrv.MerkleRoot(leaves[:szA]) == rootA {
			return szA, rootA, false
		}
		if uint64(len(leaves)) >= szB && logsrv.MerkleRoot(leaves[:szB]) == rootB {
			return szB, rootB, false
		}
		return szA, rootA, false
	}
	if logsrv.VerifyPrefixConsistency(leaves, szA, rootA, szB, rootB) {
		if szA >= szB {
			return szA, rootA, false
		}
		return szB, rootB, false
	}
	return ChkBot, [32]byte{}, true
}

func (a *Authorities) verifyEntryPCASig(e *logsrv.Entry) bool {
	if e == nil {
		return false
	}
	raw := e.Serialize1507()
	if len(raw) != 1603 {
		return false
	}
	digPCA := sha256.Sum256(raw[:1539])
	rP := new(big.Int).SetBytes(e.SigPCA[0:32])
	sP := new(big.Int).SetBytes(e.SigPCA[32:64])
	return ecdsa.Verify(&a.PCASigKey.PublicKey, digPCA[:], rP, sP)
}

func (vs *VerifierSnapshot) digest() [32]byte {
	h := sha256.New()
	h.Write([]byte("TV2X-VS-v4"))
	var hdr [37]byte
	binary.BigEndian.PutUint32(hdr[0:4], vs.Week)
	binary.BigEndian.PutUint64(hdr[4:12], vs.Version)
	binary.BigEndian.PutUint64(hdr[12:20], vs.RevEventCount)
	binary.BigEndian.PutUint64(hdr[20:28], vs.ChkTreeSize)
	binary.BigEndian.PutUint64(hdr[28:36], vs.ChkArchSeq)
	if vs.ChkSealed {
		hdr[36] = 1
	}
	h.Write(hdr[:])
	h.Write(vs.PrevHash[:])
	h.Write(vs.RevSetRoot[:])
	h.Write(vs.ChkCertRoot[:])
	h.Write(vs.ChkArchRoot[:])
	h.Write(vs.URoot[:])
	h.Write(vs.BFRoot[:])
	h.Write(vs.OverlayRoot[:])
	h.Write(vs.DeltaRoot[:])
	var exp [5]byte
	binary.BigEndian.PutUint32(exp[0:4], vs.ExpTime)
	if vs.ExactFallback {
		exp[4] = 1
	}
	h.Write(exp[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// signAndVerifyBlacklistQuorum co-signs and verifies the 2-of-3 quorum blacklist authorization binding
// (recordHash/context, h_id, week, T^rev_w) after the approving pair privately verifies pi_CP (Opinion 1),
// and records the self-authenticating revocation event ID in a.QuorumRevEvents.
func (a *Authorities) signAndVerifyBlacklistQuorum(recHash [32]byte, mode uint8, epoch uint32, tauBytes, hIDBytes [32]byte, week uint32, tags [][32]byte, signers [2]int) ([32]byte, error) {
	if signers[0] == signers[1] {
		return [32]byte{}, errors.New("quorum: distinct blacklist signers required")
	}
	h := sha256.New()
	h.Write([]byte("TV2X-Blacklist-Quorum-v1"))
	h.Write(recHash[:])
	var hdr [9]byte
	hdr[0] = mode
	binary.BigEndian.PutUint32(hdr[1:5], epoch)
	binary.BigEndian.PutUint32(hdr[5:9], week)
	h.Write(hdr[:])
	h.Write(tauBytes[:])
	h.Write(hIDBytes[:])
	for _, t := range tags {
		h.Write(t[:])
	}
	var eid [32]byte
	copy(eid[:], h.Sum(nil))
	for _, qIdx := range signers {
		rS, sS, err := ecdsa.Sign(rand.Reader, a.QuorumSigKey[qIdx], eid[:])
		if err != nil {
			return [32]byte{}, err
		}
		if !ecdsa.Verify(&a.QuorumSigKey[qIdx].PublicKey, eid[:], rS, sS) {
			return [32]byte{}, errors.New("quorum: blacklist 2-of-3 co-signature verification failed")
		}
	}
	a.QuorumRevEvents[eid] = true
	return eid, nil
}

// Digest returns the canonical hash of VS_v used to chain h_prev = H(VS_{v-1}) (R4-M4).
func (vs *VerifierSnapshot) Digest() [32]byte {
	return vs.digest()
}

// SignSnapshotQuorum signs VS_v with two honest quorum members (corruptIdx = -1).
func (a *Authorities) SignSnapshotQuorum(vs *VerifierSnapshot, signers [2]int) error {
	return a.SignSnapshotQuorumWithCorrupt(vs, signers, -1)
}

// SignSnapshotQuorumWithCorrupt signs VS_v where corruptIdx (-1 if both honest) may bypass honest-signer checks,
// while every honest signer (qIdx != corruptIdx) enforces the superset rule on E_rev and within-period monotonicity.
func (a *Authorities) SignSnapshotQuorumWithCorrupt(vs *VerifierSnapshot, signers [2]int, corruptIdx int) error {
	if signers[0] == signers[1] {
		return errors.New("quorum: two distinct signers required")
	}
	if len(vs.RevEvents) > 0 {
		cnt, root := ComputeRevSetRoot(vs.RevEvents)
		vs.RevEventCount = cnt
		vs.RevSetRoot = root
	}
	dig := vs.digest()
	if vs.Sigs == nil {
		vs.Sigs = make(map[int][64]byte)
	}
	key := snapshotSignKey{
		Version:       vs.Version,
		RevEventCount: vs.RevEventCount,
		RevSetRoot:    vs.RevSetRoot,
		ChkTreeSize:   vs.ChkTreeSize,
		ChkArchSeq:    vs.ChkArchSeq,
	}
	for _, qIdx := range signers {
		if qIdx == corruptIdx {
			continue
		}
		if !vs.ChkSealed && vs.SingleHeadSealed && !vs.ExactFallback {
			return errors.New("quorum: honest signer refuses CascadeBF publication with only one sealed head; use ExactFallback")
		}
		if vs.RevEventCount < a.QuorumMaxRevCount[qIdx] {
			return errors.New("quorum: honest signer refuses revocation-set regression (superset rule)")
		}
		for prevEv := range a.QuorumSignedEvents[qIdx] {
			if len(vs.RevEvents) > 0 && !vs.RevEvents[prevEv] {
				return errors.New("quorum: honest signer refuses snapshot omitting previously signed revocation event (superset rule)")
			}
		}
		if prevMax, ok := a.QuorumMaxChk[qIdx][vs.Version]; ok {
			if vs.RevEventCount < prevMax[0] || vs.ChkTreeSize < prevMax[1] || vs.ChkArchSeq < prevMax[2] {
				return errors.New("quorum: honest signer refuses non-monotonic (v, E_rev, chk) regression within period v")
			}
		}
		if prevDig, exists := a.QuorumSignedVer[qIdx][key]; exists && prevDig != dig {
			return errors.New("quorum: honest signer refuses conflicting payload at identical (v, E_rev, chk)")
		}
	}
	for _, qIdx := range signers {
		if qIdx != corruptIdx {
			if vs.RevEventCount > a.QuorumMaxRevCount[qIdx] {
				a.QuorumMaxRevCount[qIdx] = vs.RevEventCount
			}
			for ev, ok := range vs.RevEvents {
				if ok {
					a.QuorumSignedEvents[qIdx][ev] = true
				}
			}
			a.QuorumMaxChk[qIdx][vs.Version] = [3]uint64{vs.RevEventCount, vs.ChkTreeSize, vs.ChkArchSeq}
			a.QuorumSignedVer[qIdx][key] = dig
		}
		rS, sS, _ := ecdsa.Sign(rand.Reader, a.QuorumSigKey[qIdx], dig[:])
		var sig64 [64]byte
		rS.FillBytes(sig64[0:32])
		sS.FillBytes(sig64[32:64])
		vs.Sigs[qIdx] = sig64
	}
	return nil
}

func chkLexGreater(vNew, rNew, szNew, seqNew, vOld, rOld, szOld, seqOld uint64) bool {
	if vNew != vOld {
		return vNew > vOld
	}
	if rNew != rOld {
		return rNew > rOld
	}
	if szNew != szOld {
		return szNew > szOld
	}
	return seqNew > seqOld
}

// VerifyVerifierSnapshot enforces single-argument version check (v > lastVer) when no prior state is supplied;
// stateful RoadVerifierState.InstallSnapshot uses VerifyVerifierSnapshotLex over (v, r_snap, chk_w).
func (a *Authorities) VerifyVerifierSnapshot(vs *VerifierSnapshot, lastVer uint64, _ [32]byte, nowTime uint32) error {
	if vs == nil || vs.Version <= lastVer {
		return errors.New("receiver: stale or nil VerifierSnapshot version (R3-M7)")
	}
	return a.VerifyVerifierSnapshotLex(vs, 0, 0, 0, 0, nowTime)
}

func (a *Authorities) VerifyVerifierSnapshotLex(vs *VerifierSnapshot, lastVer, lastRevCount, lastSz, lastSeq uint64, nowTime uint32) error {
	if vs == nil || !chkLexGreater(vs.Version, vs.RevEventCount, vs.ChkTreeSize, vs.ChkArchSeq, lastVer, lastRevCount, lastSz, lastSeq) {
		return errors.New("receiver: stale or nil VerifierSnapshot (v, r_snap, chk_w) tuple")
	}
	if nowTime >= vs.ExpTime {
		return errors.New("receiver: expired VerifierSnapshot rejected fail-closed (R4-M9/m12)")
	}
	dig := vs.digest()
	valid := 0
	seen := make(map[int]bool)
	for idx, sig := range vs.Sigs {
		if idx < 0 || idx >= 3 || seen[idx] {
			continue
		}
		r := new(big.Int).SetBytes(sig[0:32])
		s := new(big.Int).SetBytes(sig[32:64])
		if ecdsa.Verify(&a.QuorumSigKey[idx].PublicKey, dig[:], r, s) {
			seen[idx] = true
			valid++
		}
	}
	if valid < 2 {
		return errors.New("receiver: VerifierSnapshot lacks 2-of-3 quorum co-signatures (R3-M7)")
	}
	return nil
}

// AuditSnapshotLink is used by public auditors to verify adjacent hash-chain continuity h_prev == H(VS_{v-1})
// to detect forks and trigger VerifySnapshotEquivocation (receivers do not run this check).
func (a *Authorities) AuditSnapshotLink(prevVS, nextVS *VerifierSnapshot) error {
	if prevVS == nil || nextVS == nil || nextVS.Version != prevVS.Version+1 {
		return errors.New("auditor: non-adjacent snapshot pair")
	}
	if nextVS.PrevHash != prevVS.Digest() {
		return errors.New("auditor: VerifierSnapshot hash-chain link broken (fork detected)")
	}
	return nil
}

// VerifySnapshotEquivocation checks two conflicting 2-of-3 co-signed snapshots at the same (v, E_rev, chk_w)
// and publicly attributes equivocation to the intersecting corrupt quorum member (M1).
func (a *Authorities) VerifySnapshotEquivocation(vsA, vsB *VerifierSnapshot) (int, bool) {
	if vsA == nil || vsB == nil || vsA.Version != vsB.Version ||
		vsA.RevEventCount != vsB.RevEventCount || vsA.RevSetRoot != vsB.RevSetRoot ||
		vsA.ChkTreeSize != vsB.ChkTreeSize || vsA.ChkArchSeq != vsB.ChkArchSeq {
		return -1, false
	}
	digA := vsA.digest()
	digB := vsB.digest()
	if digA == digB {
		return -1, false
	}
	validSigners := func(vs *VerifierSnapshot, dig [32]byte) map[int]bool {
		m := make(map[int]bool)
		for idx, sig := range vs.Sigs {
			if idx < 0 || idx >= 3 || m[idx] {
				continue
			}
			r := new(big.Int).SetBytes(sig[0:32])
			s := new(big.Int).SetBytes(sig[32:64])
			if ecdsa.Verify(&a.QuorumSigKey[idx].PublicKey, dig[:], r, s) {
				m[idx] = true
			}
		}
		return m
	}
	sA := validSigners(vsA, digA)
	sB := validSigners(vsB, digB)
	if len(sA) < 2 || len(sB) < 2 {
		return -1, false
	}
	for idx := 0; idx < 3; idx++ {
		if sA[idx] && sB[idx] {
			return idx, true
		}
	}
	return -1, false
}

// RoadVerifierState separates stateful snapshot installation (InstallSnapshot) from per-BSM
// stateless verification (VerifyBSM) over the currently installed snapshot (R5-M4).
type RoadVerifierState struct {
	Installed *VerifierSnapshot
}

// InstallSnapshot verifies >=2 quorum signatures, monotonic version/tuple progress (v, r_snap, chk_w) >_lex
// (rejecting older versions/replays while allowing v+1 common-head fallback), and t_now < t_exp.
func (rv *RoadVerifierState) InstallSnapshot(a *Authorities, vs *VerifierSnapshot, nowTime uint32) error {
	var lastVer, lastRevCount, lastSz, lastSeq uint64
	if rv.Installed != nil {
		lastVer = rv.Installed.Version
		lastRevCount = rv.Installed.RevEventCount
		lastSz = rv.Installed.ChkTreeSize
		lastSeq = rv.Installed.ChkArchSeq
	}
	if err := a.VerifyVerifierSnapshotLex(vs, lastVer, lastRevCount, lastSz, lastSeq, nowTime); err != nil {
		return err
	}
	rv.Installed = vs
	return nil
}

// VerifyBSM evaluates the fail-closed revocation predicate against the currently installed snapshot
// without re-running v > v_last, so unlimited BSMs verify cleanly until snapshot expiry t_exp (R5-M4).
func (rv *RoadVerifierState) VerifyBSM(certBytes []byte, nowTime uint32) error {
	vs := rv.Installed
	if vs == nil || nowTime >= vs.ExpTime {
		return errors.New("receiver: missing or expired installed VerifierSnapshot (fail-closed, R5-M4)")
	}
	prof, ok := oer.DecodeCert(certBytes)
	if !ok {
		return errors.New("receiver: invalid 77B COER certificate")
	}
	isOverlay, ok := oer.CoverageClassForCrlSeries(prof.CrlSeries)
	if !ok {
		return errors.New("receiver: unrecognized crlSeries")
	}
	certDig := sha256.Sum256(certBytes)
	var lv xcrypto.WireLV
	copy(lv[:], prof.LinkageValue[:])
	if vs.DenyDig[certDig] || vs.DenyLV[lv] {
		return errors.New("receiver: certificate exact-denied in delta overlay")
	}
	if isOverlay {
		if !vs.PosOverlay[certDig] {
			return errors.New("receiver: overlay certificate absent from positive overlay")
		}
		return nil
	}
	if uint32(prof.ICert) != vs.Week || (!vs.ChkSealed && !(vs.SingleHeadSealed && vs.ExactFallback)) {
		return errors.New("receiver: missing post-cutoff sealed week-w filter or exact-list fallback (fail-closed)")
	}
	if vs.ExactFallback {
		if vs.RevokedSet[lv] {
			return errors.New("receiver: base certificate revoked in exact-list fallback")
		}
		return nil
	}
	if !vs.ChkSealed || vs.CBF == nil || vs.CBF.Revoked(lv) {
		return errors.New("receiver: base certificate revoked in CascadeBF")
	}
	return nil
}

// VerifyRoadCert combines InstallSnapshot + VerifyBSM for single-shot convenience in unit tests.
func (a *Authorities) VerifyRoadCert(certBytes []byte, vs *VerifierSnapshot, lastVer uint64, expectedPrev [32]byte, nowTime uint32) error {
	if err := a.VerifyVerifierSnapshot(vs, lastVer, expectedPrev, nowTime); err != nil {
		return err
	}
	rv := &RoadVerifierState{Installed: vs}
	return rv.VerifyBSM(certBytes, nowTime)
}

// BlameEvidence packages publicly verifiable cryptographic evidence for auxiliary PCA blame VerifyBlame (R4 Part I).
type BlameEvidence struct {
	Entry  *logsrv.Entry
	Share1 xcrypto.PartialDec
	Share2 xcrypto.PartialDec
}

// VerifyBlame implements auxiliary non-frameable public blame against a rogue PCA:
// non-response is strictly a liveness fault (returns false), never cryptographic blame.
func (a *Authorities) VerifyBlame(ev *BlameEvidence) bool {
	if ev == nil || ev.Entry == nil {
		return false
	}
	raw := ev.Entry.Serialize1507()
	if len(raw) != 1603 {
		return false
	}
	digPCA := sha256.Sum256(raw[:1539])
	rP := new(big.Int).SetBytes(ev.Entry.SigPCA[0:32])
	sP := new(big.Int).SetBytes(ev.Entry.SigPCA[32:64])
	if !ecdsa.Verify(&a.PCASigKey.PublicKey, digPCA[:], rP, sP) {
		return false
	}
	var caud xcrypto.AuditCiphertext
	if _, err := caud.U.SetBytes(ev.Entry.CAud[0:32]); err != nil {
		return true
	}
	// If PCA signed an entry whose pi_aud fails verification, PCA is immediately publicly convicted without decryption!
	if !xcrypto.VerifyAuditKEM(caud.U, ev.Entry.CertBytes, ev.Entry.Tag, ev.Entry.ProofAud) {
		return true
	}
	copy(caud.CT[:], ev.Entry.CAud[32:336])
	copy(caud.MAC[:], ev.Entry.CAud[336:368])
	if ev.Share1.Index < 1 || ev.Share1.Index > 3 || ev.Share2.Index < 1 || ev.Share2.Index > 3 || ev.Share1.Index == ev.Share2.Index {
		return false
	}
	if !a.Escrow.VerifyPartial(a.Quorum[ev.Share1.Index-1].Pub, caud.U, ev.Share1) ||
		!a.Escrow.VerifyPartial(a.Quorum[ev.Share2.Index-1].Pub, caud.U, ev.Share2) {
		return false
	}
	var lamFr, hbFr fr.Element
	lamFr.SetBytes(ev.Entry.Lambda[:])
	hbFr.SetBytes(ev.Entry.HB[:])
	laPubs := [2]*ecdsa.PublicKey{&a.LASigPriv[0].PublicKey, &a.LASigPriv[1].PublicKey}
	b1, b2, _, _, err := a.Escrow.DecryptAudit(caud, lamFr, hbFr, ev.Share1, ev.Share2, laPubs)
	if err != nil || b1.Slot != b2.Slot {
		return true
	}
	chkLam := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DLambda), b1.Beta, b2.Beta, hbFr)
	return !chkLam.Equal(&lamFr) || xcrypto.LinkageValueWire(b1.PLV, b2.PLV) != ev.Entry.LV
}

func randFr() fr.Element {
	var x fr.Element
	if _, err := x.SetRandom(); err != nil {
		panic(err)
	}
	return x
}

func SetupFull(p Params, walPath string, compileHeavy bool) (*Authorities, error) {
	a := &Authorities{
		P:               p,
		DCMTree:         forest.New(p.SubHeight, p.TopHeight),
		Forest:          forest.New(p.SubHeight, p.TopHeight),
		Freeze:          forest.NewFreezeTree(p.FrzDepth),
		RetiredEpoch:    make(map[uint32]bool),
		PCAIssuer:       xcrypto.NewIssuer(),
		RegNfSet:        make(map[fr.Element]bool),
		RenewSet:        make(map[fr.Element]bool),
		TauDenylist:     make(map[fr.Element]bool),
		EpochEscrows:    make(map[uint32]map[fr.Element]xcrypto.EpochEscrowCiphertext),
		PCAArchive:      make(map[xcrypto.WireLV]*logsrv.Entry),
		PCATagIndex:     make(map[[32]byte]*logsrv.Entry),
		PCAArchRoot:     logsrv.MerkleRoot(nil),
		PCARevRoot:      logsrv.MerkleRoot(nil),
		PCATagBlacklist: make(map[[32]byte]bool),
		PCACutoffClosed: make(map[uint32]bool),
		QuorumRevEvents: make(map[[32]byte]bool),
	}
	a.Escrow, a.Quorum = xcrypto.SetupEscrow()
	for k := 0; k < 3; k++ {
		a.QuorumSigKey[k], _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		a.QuorumSignedEvents[k] = make(map[[32]byte]bool)
		a.QuorumSignedVer[k] = make(map[snapshotSignKey][32]byte)
		a.QuorumMaxChk[k] = make(map[uint64][3]uint64)
	}
	a.PCASigKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	shard, err := logsrv.NewShard(1, walPath)
	if err != nil {
		return nil, err
	}
	a.Shard = shard
	a.QJoint = xcrypto.QSum(a.PCAIssuer.Q, a.Shard.Issuer.Q)
	qjBytes := a.QJoint.Bytes33()
	qjHash := sha256.Sum256(qjBytes[:])
	copy(a.IssuerDigest[:], qjHash[24:32])

	for x := 0; x < 2; x++ {
		a.LAAllocPriv[x], err = xcrypto.NewLAAllocKey()
		if err != nil {
			return nil, err
		}
		a.LASigPriv[x], _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		a.LASeeds[x] = make(map[fr.Element][]byte)
		a.LAWeeklyUsed[x] = make(map[uint32]map[fr.Element]map[uint32]bool)
	}

	if a.SysSess, err = circuits.Compile(circuits.NewSessionCircuit(p.Depth, p.FrzDepth)); err != nil {
		return nil, err
	}
	if a.SysLCI, err = circuits.Compile(circuits.NewLCICircuit(p.Depth)); err != nil {
		return nil, err
	}
	if a.CPSys, err = circuits.NewCPSystem(p.Depth, p.FrzDepth, p.Quota); err != nil {
		return nil, err
	}
	if compileHeavy {
		if a.SysReg, err = circuits.Compile(circuits.NewRegCircuit(p.DevDepth)); err != nil {
			return nil, err
		}
		if a.SysRereg, err = circuits.Compile(circuits.NewReregCircuit(p.Depth, p.FrzDepth)); err != nil {
			return nil, err
		}
		if a.SysPCA, err = circuits.Compile(circuits.NewPCACircuit(p.Depth, p.FrzDepth, p.Quota)); err != nil {
			return nil, err
		}
		if a.SysRep, err = circuits.Compile(circuits.NewReplaceCircuit(p.Depth, p.FrzDepth, p.Quota)); err != nil {
			return nil, err
		}
		if a.SysBL, err = circuits.Compile(circuits.NewBlocklistCircuit(p.Quota)); err != nil {
			return nil, err
		}
	}
	return a, nil
}

func hashPointB(pt xcrypto.Point, week uint32) fr.Element {
	return xcrypto.HashPointB(pt, week)
}

// EnrollVehicle executes Stage A: DCM hardware leaf certification + dual-LA Baby Jubjub
// allocation signatures + zero-knowledge pi_reg verification + EA Forest insertion.
func (a *Authorities) EnrollVehicle() (*Vehicle, error) {
	v := &Vehicle{
		PkDev:         randFr(),
		SNf:           randFr(),
		RK0:           randFr(),
		Ent:           xcrypto.FrFromUint64(1),
		Rho:           randFr(),
		Epoch:         0,
		CatSign:       xcrypto.NewCaterpillar(),
		CatEnc:        xcrypto.NewCaterpillar(),
		UnlockedSlots: make(map[uint64]bool),
		TombSlots:     make(map[uint64]bool),
	}
	v.ID = xcrypto.MiMCHash(v.PkDev)
	nfDev := xcrypto.MiMCHash(v.SNf, xcrypto.FrFromUint64(circuits.DDevice))
	// h_id = H_z(d_iduniq, s_nf) derived from HSM-only seed s_nf (immune to pk_dev dictionary scan!)
	v.HID = xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DIDUniq), v.SNf)

	// 1. DCM certifies hardware leaf (pk_dev, H_z(s_nf), ent) in R_dev
	cmNf := xcrypto.MiMCHash(v.SNf)
	devLeaf := xcrypto.MiMCHash(v.PkDev, cmNf, v.Ent)
	if _, err := a.DCMTree.Insert(devLeaf); err != nil {
		return nil, err
	}

	// 2. Dual-LA allocation over nf_dev
	for x := 0; x < 2; x++ {
		seed0 := make([]byte, xcrypto.SeedLen)
		_, _ = rand.Read(seed0)
		lci := randFr()
		a.LASeeds[x][lci] = seed0
		sig, err := xcrypto.SignLAAlloc(a.LAAllocPriv[x], lci, nfDev)
		if err != nil {
			return nil, err
		}
		if x == 0 {
			v.LCI1, v.LA1Sig = lci, sig
		} else {
			v.LCI2, v.LA2Sig = lci, sig
		}
	}

	v.CM = forest.Commit(v.ID, v.HID, v.LCI1, v.LCI2, v.RK0, v.Ent, v.Rho)

	// 3. Prove & verify pi_reg if compiled (h_id stays strictly private inside C_m!)
	if a.SysReg != nil {
		sib, bits, err := a.DCMTree.Path(devLeaf)
		if err != nil {
			return nil, err
		}
		rc := circuits.NewRegCircuit(a.P.DevDepth)
		rc.DevRoot = a.DCMTree.Root()
		rc.Cm = v.CM
		rc.NfDev = nfDev
		rc.Ent = v.Ent
		rc.LA1Pub.Assign(tedc.BN254, a.LAAllocPriv[0].Public().Bytes())
		rc.LA2Pub.Assign(tedc.BN254, a.LAAllocPriv[1].Public().Bytes())
		rc.PkDev = v.PkDev
		rc.SNf = v.SNf
		rc.LCI1 = v.LCI1
		rc.LCI2 = v.LCI2
		rc.RK0 = v.RK0
		rc.Rho = v.Rho
		rc.LA1Sig.Assign(tedc.BN254, v.LA1Sig)
		rc.LA2Sig.Assign(tedc.BN254, v.LA2Sig)
		for i := range sib {
			rc.Sib[i] = sib[i]
			rc.Bits[i] = bits[i]
		}
		prf, pub, err := circuits.Prove(a.SysReg, rc)
		if err != nil {
			return nil, err
		}
		if err := circuits.Verify(a.SysReg, prf, pub); err != nil {
			return nil, errors.New("EA: pi_reg verification failed")
		}
	}

	if a.RegNfSet[nfDev] {
		return nil, errors.New("EA: duplicate nf_dev")
	}
	a.RegNfSet[nfDev] = true

	if _, err := a.Forest.Insert(v.CM); err != nil {
		return nil, err
	}
	return v, nil
}

// RenewVehicleEpoch executes Stage A Epoch Forest Migration (pi_rereg) under the latest R_freeze digest.
func (a *Authorities) RenewVehicleEpoch(v *Vehicle, newEpoch uint32) error {
	return a.RenewVehicleEpochAtFreezeRoot(v, newEpoch, a.Freeze.RootBytes())
}

// RenewVehicleEpochAtFreezeRoot enforces exact latest FreezeTree root digest (M1), EA deduplication
// on tau_e = H_z(d_epidx, h_id, e) (R2-M1), and atomic freeze-root re-verification at commit (R3-M5).
func (a *Authorities) RenewVehicleEpochAtFreezeRoot(v *Vehicle, newEpoch uint32, freezeRoot [32]byte) error {
	return a.RenewVehicleEpochWithHook(v, newEpoch, freezeRoot, nil)
}

func (a *Authorities) RenewVehicleEpochWithHook(v *Vehicle, newEpoch uint32, freezeRoot [32]byte, beforeCommit func()) error {
	if freezeRoot != a.Freeze.RootBytes() {
		return errors.New("EA: stale R_freeze root digest rejected; regenerate pi_rereg")
	}
	sib, bits, err := a.Forest.Path(v.CM)
	if err != nil {
		return err
	}
	lLow, lHigh, frzSib, frzBits, err := a.Freeze.NonMemPath(v.HID)
	if err != nil {
		return err
	}
	tauE := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DEpIdx), v.HID, xcrypto.FrFromUint64(uint64(newEpoch)))
	if a.TauDenylist[tauE] {
		return errors.New("EA: epoch migration tau_e rejected by quorum revocation denylist (M2)")
	}
	if a.RenewSet[tauE] {
		return errors.New("EA: duplicate epoch migration index tau_e (R2-M1)")
	}
	rkNew := randFr()
	rhoNew := randFr()
	cmNew := forest.Commit(v.ID, v.HID, v.LCI1, v.LCI2, rkNew, v.Ent, rhoNew)
	epCT, rEp := a.Escrow.EncryptEpochRK(rkNew, newEpoch)

	if a.SysRereg != nil {
		rr := circuits.NewReregCircuit(a.P.Depth, a.P.FrzDepth)
		rr.OldRoot = a.Forest.Root()
		rr.FreezeRoot = a.Freeze.Root()
		rr.Epoch = newEpoch
		rr.CmNew = cmNew
		rr.TauEpoch = tauE
		rr.EpUX, rr.EpUY = epCT.U.X, epCT.U.Y
		rr.EpC0 = epCT.C0
		rr.PKX, rr.PKY = a.Escrow.PK.X, a.Escrow.PK.Y
		rr.PkDev, rr.SNf, rr.LCI1, rr.LCI2 = v.PkDev, v.SNf, v.LCI1, v.LCI2
		rr.RKOld, rr.RKNew, rr.Ent = v.RK0, rkNew, v.Ent
		rr.RhoOld, rr.RhoNew = v.Rho, rhoNew
		rr.REp = rEp
		rr.LLow, rr.LHigh = lLow, lHigh
		for i := range sib {
			rr.Sib[i], rr.Bits[i] = sib[i], bits[i]
		}
		for i := range frzSib {
			rr.FrzSib[i], rr.FrzBits[i] = frzSib[i], frzBits[i]
		}
		prf, pub, err := circuits.Prove(a.SysRereg, rr)
		if err != nil {
			return err
		}
		if err := circuits.Verify(a.SysRereg, prf, pub); err != nil {
			return errors.New("EA: pi_rereg verification failed")
		}
	}
	if beforeCommit != nil {
		beforeCommit()
	}

	// Atomic commit critical section (R3-M5): re-verify freezeRoot == Freeze.RootBytes() and unique tau_e
	// inside the exact lock serialized with revocation Freeze(h_id)!
	a.eaMu.Lock()
	defer a.eaMu.Unlock()
	if freezeRoot != a.Freeze.RootBytes() {
		return errors.New("EA: R_freeze advanced concurrently prior to commit; migration aborted (R3-M5)")
	}
	if a.TauDenylist[tauE] {
		return errors.New("EA: epoch migration tau_e rejected by quorum revocation denylist at commit (M2)")
	}
	if a.RenewSet[tauE] {
		return errors.New("EA: duplicate epoch migration index tau_e (R2-M1)")
	}
	a.RenewSet[tauE] = true
	if a.EpochEscrows[newEpoch] == nil {
		a.EpochEscrows[newEpoch] = make(map[fr.Element]xcrypto.EpochEscrowCiphertext)
	}
	a.EpochEscrows[newEpoch][tauE] = epCT
	if _, err := a.Forest.Insert(cmNew); err != nil {
		return err
	}
	v.RK0, v.Rho, v.CM, v.Epoch = rkNew, rhoNew, cmNew, newEpoch
	return nil
}

type SlotRequest struct {
	Week       uint32
	Slot       uint32
	Delta      fr.Element
	SignedRoot fr.Element
	BPub       xcrypto.Point
	HB         fr.Element
	Tag        fr.Element
	TagBytes   [32]byte
	CEsc       xcrypto.EscrowCiphertext
	Beta1      fr.Element
	Beta2      fr.Element
	Gamma1     fr.Element
	Gamma2     fr.Element
	Lambda     fr.Element
	LambdaHat1 fr.Element
	LambdaHat2 fr.Element
	SlotPubs   [12]fr.Element
	CPProof    *circuits.CPSlotProof
}

// GenerateWeeklyBatchCP executes OBU Stage B batch proving using Linkable CP-Groth16
// splitting across `workers` CPU threads (1, 2, 4, 8, or 16 threads).
func (a *Authorities) GenerateWeeklyBatchCP(v *Vehicle, week uint32, workers int) ([]*SlotRequest, error) {
	sib, bits, err := a.Forest.Path(v.CM)
	if err != nil {
		return nil, err
	}
	lLow, lHigh, frzSib, frzBits, err := a.Freeze.NonMemPath(v.HID)
	if err != nil {
		return nil, err
	}
	root := a.Forest.Root()
	frzRoot := a.Freeze.Root()
	delta := week % uint32(circuits.EpochWeeks)
	deltaFr := xcrypto.FrFromUint64(uint64(delta))
	rkWeek := WeeklyRK(v.RK0, delta)
	attrs := [6]fr.Element{v.ID, v.HID, v.LCI1, v.LCI2, rkWeek, v.Ent}

	// All 24 Groth16 proofs (1x pi_RA, 2x pi_LA, 1x pi_mem, 20x pi^slot_PCA) have zero
	// circuit-witness dependencies on each other and dispatch through one worker pool.
	type slotWork struct {
		req   *SlotRequest
		pubs  [12]fr.Element
		blind fr.Element
		rawP  *circuits.RawSlotProof
	}
	rawSlots := make([]slotWork, a.P.Quota)
	var baseMem *circuits.BaseMemProof

	totalJobs := 4 + a.P.Quota
	jobCh := make(chan int, totalJobs)
	for id := 0; id < totalJobs; id++ {
		jobCh <- id
	}
	close(jobCh)

	outerWorkers := workers
	if outerWorkers < 1 {
		outerWorkers = 1
	}
	if outerWorkers > 12 {
		outerWorkers = 12
	}

	var wg sync.WaitGroup
	errCh := make(chan error, totalJobs)
	for w := 0; w < outerWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for jobID := range jobCh {
				switch {
				case jobID == 0:
					sess := circuits.NewSessionCircuit(a.P.Depth, a.P.FrzDepth)
					sess.Root, sess.FreezeRoot, sess.Nonce = root, frzRoot, randFr()
					sess.ID, sess.HID, sess.LCI1, sess.LCI2, sess.RK0, sess.Ent, sess.Rho = v.ID, v.HID, v.LCI1, v.LCI2, v.RK0, v.Ent, v.Rho
					sess.LLow, sess.LHigh = lLow, lHigh
					for i := range sib {
						sess.Sib[i], sess.Bits[i] = sib[i], bits[i]
					}
					for i := range frzSib {
						sess.FrzSib[i], sess.FrzBits[i] = frzSib[i], frzBits[i]
					}
					if _, _, e := circuits.Prove(a.SysSess, sess); e != nil {
						errCh <- e
						return
					}
				case jobID == 1 || jobID == 2:
					xx := jobID - 1
					lc := circuits.NewLCICircuit(a.P.Depth)
					lci := v.LCI1
					if xx == 1 {
						lci = v.LCI2
					}
					lc.Root, lc.Week, lc.BatchDigest, lc.Disclosed, lc.Which = root, week, randFr(), lci, xx
					lc.ID, lc.HID, lc.LCI1, lc.LCI2, lc.RK, lc.Ent, lc.Rho = v.ID, v.HID, v.LCI1, v.LCI2, v.RK0, v.Ent, v.Rho
					for i := range sib {
						lc.Sib[i], lc.Bits[i] = sib[i], bits[i]
					}
					if _, _, e := circuits.Prove(a.SysLCI, lc); e != nil {
						errCh <- e
						return
					}
				case jobID == 3:
					bm, e := a.CPSys.ProveBaseMembership(root, frzRoot, deltaFr, v.RK0, attrs, v.Rho, sib, bits, lLow, lHigh, frzSib, frzBits)
					if e != nil {
						errCh <- e
						return
					}
					baseMem = bm
				default:
					j := jobID - 4
					iota := uint64(week)<<32 | uint64(j)
					bPub := v.CatSign.CocoonPub(iota)
					hB := hashPointB(bPub, week)
					tag := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DTag), rkWeek, xcrypto.FrFromUint64(iota))
					rnd1, rnd2 := randFr(), randFr()
					beta1 := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DBeta), v.LCI1, rnd1)
					beta2 := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DBeta), v.LCI2, rnd2)
					lam := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DLambda), beta1, beta2, hB)
					gamma1, gamma2 := randFr(), randFr()
					lamHat1 := xcrypto.BlindAnchor(lam, gamma1)
					lamHat2 := xcrypto.BlindAnchor(lam, gamma2)
					cesc, rEsc := a.Escrow.EncryptEscrow(v.ID, rkWeek, v.HID)

					sc := circuits.NewPCASlotCircuit(a.P.Quota)
					sc.Week = week
					sc.ReqPerm = 1
					sc.HB = hB
					sc.Tag = tag
					sc.UX, sc.UY = cesc.U.X, cesc.U.Y
					sc.C0, sc.C1, sc.C2 = cesc.C0, cesc.C1, cesc.C2
					sc.PKX, sc.PKY = a.Escrow.PK.X, a.Escrow.PK.Y
					sc.Lambda = lam
					sc.J = j
					sc.Rnd1, sc.Rnd2 = rnd1, rnd2
					sc.REsc = rEsc

					pubs := [12]fr.Element{
						xcrypto.FrFromUint64(uint64(week)),
						xcrypto.FrFromUint64(1),
						hB, tag,
						cesc.U.X, cesc.U.Y, cesc.C0, cesc.C1, cesc.C2,
						a.Escrow.PK.X, a.Escrow.PK.Y,
						lam,
					}
					gSlot, blindSlot, e := a.CPSys.ProveSlotRaw(attrs, sc)
					if e != nil {
						errCh <- e
						return
					}
					tb := tag.Bytes()
					rawSlots[j] = slotWork{
						req: &SlotRequest{
							Week: uint32(week), Slot: uint32(j),
							Delta: deltaFr, SignedRoot: root,
							BPub: bPub, HB: hB, Tag: tag, TagBytes: tb,
							CEsc: cesc, Beta1: beta1, Beta2: beta2,
							Gamma1: gamma1, Gamma2: gamma2,
							Lambda: lam, LambdaHat1: lamHat1, LambdaHat2: lamHat2,
							SlotPubs: pubs,
						},
						pubs:  pubs,
						blind: blindSlot,
						rawP:  gSlot,
					}
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		if e != nil {
			return nil, e
		}
	}

	reqs := make([]*SlotRequest, a.P.Quota)
	for j := 0; j < a.P.Quota; j++ {
		cpPrf, e := a.CPSys.LinkSlotProof(baseMem, rawSlots[j].rawP, rawSlots[j].blind, rawSlots[j].pubs)
		if e != nil {
			return nil, e
		}
		rawSlots[j].req.CPProof = cpPrf
		reqs[j] = rawSlots[j].req
	}
	return reqs, nil
}

// checkWeekAndDelta enforces R3-M1 at both PCA and Log: verifies public input delta == (week % W_ep),
// verifies SlotPubs[0] == week, and checks that SignedRoot_i is the active EA root signed for week i's epoch.
func (a *Authorities) checkWeekAndDelta(week uint32, claimedDelta, claimedRoot, pubWeek fr.Element) error {
	ep := week / uint32(circuits.EpochWeeks)
	if a.RetiredEpoch[ep] {
		return errors.New("statement check: epoch forest F_e is retired for target week (R3-M1)")
	}
	expDelta := xcrypto.FrFromUint64(uint64(week % uint32(circuits.EpochWeeks)))
	if !claimedDelta.Equal(&expDelta) {
		return errors.New("statement check: public input delta != i mod W_ep rejected (R3-M1)")
	}
	expWeek := xcrypto.FrFromUint64(uint64(week))
	if !pubWeek.Equal(&expWeek) {
		return errors.New("statement check: public input week mismatch (R3-M1)")
	}
	curRoot := a.Forest.Root()
	if !claimedRoot.Equal(&curRoot) {
		return errors.New("statement check: SignedRoot_i is not the audited EA root for week i (R3-M1)")
	}
	return nil
}

// checkAndRecordLASlot enforces R3-M2 at LA_x: per-week 2N ceiling per LCI_x ([0,N) base batch, [N,2N) shadow replacement).
func (a *Authorities) checkAndRecordLASlot(laIdx int, week uint32, lci fr.Element, slot uint32, isReplacement bool) error {
	q := uint32(a.P.Quota)
	if !isReplacement && slot >= q {
		return errors.New("LA: base batch slot index out of [0, N) range (R3-M2)")
	}
	if isReplacement && (slot < q || slot >= 2*q) {
		return errors.New("LA: replacement shadow slot index out of [N, 2N) range (R3-M2)")
	}
	if a.LAWeeklyUsed[laIdx][week] == nil {
		a.LAWeeklyUsed[laIdx][week] = make(map[fr.Element]map[uint32]bool)
	}
	if a.LAWeeklyUsed[laIdx][week][lci] == nil {
		a.LAWeeklyUsed[laIdx][week][lci] = make(map[uint32]bool)
	}
	if a.LAWeeklyUsed[laIdx][week][lci][slot] {
		return errors.New("LA: duplicate per-week logical slot index rejected (R3-M2)")
	}
	a.LAWeeklyUsed[laIdx][week][lci][slot] = true
	return nil
}

// verifyAndAdvancePCASTHLocked enforces Opinion 01 & Opinion 04 under a.pcaMu:
// 1) Archive-local (i, Tag) deduplication before finalizing Cert_log and releasing r_PCA (ensuring H3 statement freshness even when R = Log).
// 2) Prefix consistency verification from PCA's latest witnessed STH_w to sth over both CertLog and RevEvent trees (no timeout release).
func (a *Authorities) verifyAndAdvancePCASTHLocked(sth logsrv.STH, tag [32]byte) error {
	if _, dup := a.PCATagIndex[tag]; dup {
		return errors.New("PCA: duplicate tag in finalized archive rejected prior to r_PCA release")
	}
	prev := a.PCALatestSTH
	if prev.TreeSize > 0 || prev.RevSeq > 0 || prev.Sealed {
		if sth.Week != prev.Week || sth.TreeSize < prev.TreeSize || sth.RevSeq < prev.RevSeq || (prev.Sealed && !sth.Sealed) {
			return errors.New("PCA: STH_w regresses PCA's witnessed tree head; withholding r_PCA")
		}
		if !logsrv.VerifyPrefixConsistency(a.Shard.CertLeaves(), prev.TreeSize, prev.CertLogRoot, sth.TreeSize, sth.CertLogRoot) {
			return errors.New("PCA: missing or invalid CertLog consistency proof from witnessed STH_w; withholding r_PCA")
		}
		if (prev.RevSeq > 0 || sth.RevSeq > 0) &&
			!logsrv.VerifyPrefixConsistency(a.Shard.RevLeaves(), prev.RevSeq, prev.RevEventRoot, sth.RevSeq, sth.RevEventRoot) {
			return errors.New("PCA: missing or invalid RevEvent consistency proof from witnessed STH_w; withholding r_PCA")
		}
	}
	a.PCALatestSTH = sth
	return nil
}

// verifyLogShare enforces R3-m11 at PCA: checks r_log * G == H_cert(Cert_p)*P_log + Q_log before forwarding r_joint.
func (a *Authorities) verifyLogShare(rLog, e *big.Int, pLog xcrypto.Point) bool {
	lhs := xcrypto.BaseMult(rLog)
	rhs := xcrypto.Add(xcrypto.Mult(pLog, e), a.Shard.Issuer.Q)
	return lhs.Equal(rhs)
}

// IssueBatchBackend executes Backend Steps B3 + C1--C4 (LA pre-linkage signing,
// PCA & Log dual-equation batch verification, ordered ECQV co-issuance, and Log commit).
func (a *Authorities) IssueBatchBackend(v *Vehicle, reqs []*SlotRequest, deliverMask []bool) ([]*IssuedCert, error) {
	out, _, err := a.issueBatchBackend(v, reqs, deliverMask, nil, false)
	return out, err
}

// IssueBatchBackendFlushAtDeadline enforces the per-batch flush deadline T_flush (Section V-C):
// sessions still awaiting consistency proofs (stallMask[idx]) or cut off at t_freeze(w) remain
// unreturned (nil, undelivered) without blocking the batch, while PCA flushes all finalized
// packages together (returning flushedCount for L_leak) and stalled slots recover via shadow-slot j+N replacement.
func (a *Authorities) IssueBatchBackendFlushAtDeadline(v *Vehicle, reqs []*SlotRequest, deliverMask []bool, stallMask []bool) ([]*IssuedCert, int, error) {
	return a.issueBatchBackend(v, reqs, deliverMask, stallMask, true)
}

func (a *Authorities) issueBatchBackend(v *Vehicle, reqs []*SlotRequest, deliverMask []bool, stallMask []bool, flushAtDeadline bool) ([]*IssuedCert, int, error) {
	n := len(reqs)
	if n == 0 {
		return nil, 0, errors.New("empty batch")
	}
	frzRoot := a.Freeze.Root()
	roots := make([]fr.Element, n)
	frzRoots := make([]fr.Element, n)
	deltas := make([]fr.Element, n)
	pubsList := make([][12]fr.Element, n)
	cpProofs := make([]*circuits.CPSlotProof, n)
	for i, r := range reqs {
		// R3-M1: Both PCA and Log verify delta == (i mod W_ep) and week-bound SignedRoot_i!
		if err := a.checkWeekAndDelta(r.Week, r.Delta, r.SignedRoot, r.SlotPubs[0]); err != nil {
			return nil, 0, err
		}
		roots[i] = r.SignedRoot
		frzRoots[i] = frzRoot
		deltas[i] = r.Delta
		pubsList[i] = r.SlotPubs
		cpProofs[i] = r.CPProof
	}

	// Independent CP-Groth16 batch verification by PCA and by Transparency Log!
	if err := a.CPSys.VerifyCPSlotBatch(roots, frzRoots, deltas, pubsList, cpProofs); err != nil {
		return nil, 0, errors.New("PCA: CP batch proof verification failed")
	}
	if err := a.CPSys.VerifyCPSlotBatch(roots, frzRoots, deltas, pubsList, cpProofs); err != nil {
		return nil, 0, errors.New("Log: CP batch proof verification failed")
	}

	seed1 := xcrypto.SeedAt(1, a.LASeeds[0][v.LCI1], 0, reqs[0].Week)
	seed2 := xcrypto.SeedAt(2, a.LASeeds[1][v.LCI2], 0, reqs[0].Week)

	// Step C0 (R5-M6): Log pre-commits batch of (sid, h_log = H(d_nc || sid || P_log)) BEFORE PCA reveals P_PCA,
	// fixing both co-issuer nonces symmetrically and preventing reverse-corruption ROS linear-combination attacks!
	sids, hLogs := a.Shard.PrecommitBatch(n)

	out := make([]*IssuedCert, n)
	for idx, r := range reqs {
		if a.PCATagBlacklist[r.TagBytes] {
			return nil, 0, errors.New("PCA: tag is on quorum revocation blacklist (R4-M5)")
		}
		if err := a.checkAndRecordLASlot(0, r.Week, v.LCI1, r.Slot, false); err != nil {
			return nil, 0, err
		}
		if err := a.checkAndRecordLASlot(1, r.Week, v.LCI2, r.Slot, false); err != nil {
			return nil, 0, err
		}
		plv1 := xcrypto.PLV(1, seed1, r.Slot)
		plv2 := xcrypto.PLV(2, seed2, r.Slot)
		// M2 & R4-M1: LA_x signs blinded anchor LambdaHat_{x,iota} and derivation slot j (encrypted to PCA)!
		bun1, err := xcrypto.SignLABundle(a.LASigPriv[0], plv1, r.Beta1, r.LambdaHat1, r.Slot, r.Week)
		if err != nil {
			return nil, 0, err
		}
		bun2, err := xcrypto.SignLABundle(a.LASigPriv[1], plv2, r.Beta2, r.LambdaHat2, r.Slot, r.Week)
		if err != nil {
			return nil, 0, err
		}

		// PCA verifies dual-LA blinded-anchor + slot-alignment j_1 == j_2 & constructs 368 B C_aud
		if !xcrypto.VerifyLABundle(&a.LASigPriv[0].PublicKey, bun1) || !xcrypto.VerifyLABundle(&a.LASigPriv[1].PublicKey, bun2) {
			return nil, 0, errors.New("PCA: LA bundle signature invalid")
		}
		if bun1.Slot != bun2.Slot {
			return nil, 0, errors.New("PCA: cross-LA derivation slot mismatch j_1 != j_2 (R4-M1)")
		}
		expHat1 := xcrypto.BlindAnchor(r.Lambda, r.Gamma1)
		expHat2 := xcrypto.BlindAnchor(r.Lambda, r.Gamma2)
		if !bun1.LambdaHat.Equal(&expHat1) || !bun2.LambdaHat.Equal(&expHat2) {
			return nil, 0, errors.New("PCA: blinded LA anchor mismatch")
		}
		chkLam := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DLambda), bun1.Beta, bun2.Beta, r.HB)
		if !chkLam.Equal(&r.Lambda) {
			return nil, 0, errors.New("PCA: dual-LA ownership anchor mismatch")
		}
		lv := xcrypto.LinkageValueWire(plv1, plv2)
		caud, rAud := a.Escrow.EncryptAudit(bun1, bun2, r.Gamma1, r.Gamma2, r.Lambda, r.HB)

		// Step C1-C2: PCA samples k_PCA AFTER receiving hLogs[idx], Log opens P_log, and PCA checks H(P_log) == h_log & canonical Cert_p (R5-M6)!
		sid := sids[idx]
		pcaEph := xcrypto.NewEphemeralShare()
		proofDL := xcrypto.ProvePPCA(pcaEph.K, pcaEph.P, r.BPub, r.TagBytes)
		rctBase := xcrypto.Add(r.BPub, pcaEph.P)
		frzRootBytes := a.Freeze.RootBytes()
		covClass := xcrypto.CoverageBase
		if a.PCACutoffClosed[r.Week] {
			covClass = xcrypto.CoverageOverlay
		}
		pLog, certBytes, err := a.Shard.OpenSession(sid, r.BPub, pcaEph.P, proofDL, frzRootBytes, r.HB.Bytes(), r.Week, a.IssuerDigest, a.IssuerDigest, lv, r.Week*604800, 168, covClass, 1, r.TagBytes)
		if err != nil {
			return nil, 0, err
		}
		if logsrv.NonceCommit(sid, pLog) != hLogs[idx] {
			return nil, 0, errors.New("PCA: Log P_log opening does not match precommitted h_log (R5-M6)")
		}
		certObj := &xcrypto.CertP{
			IssuerDigest: a.IssuerDigest,
			RCT:          xcrypto.Add(rctBase, pLog),
			LV:           lv,
			Week:         uint16(r.Week),
			StartTime32:  r.Week * 604800,
			DurationHrs:  168,
			Coverage:     covClass,
			BsmPsid:      0x20,
		}
		if string(certObj.Encode()) != string(certBytes) {
			return nil, 0, errors.New("PCA: Log Cert_p does not match PCA-determined template (R5-M6)")
		}

		// Step C3: PCA attaches 64 B pi_aud on U_aud, signs 1,603 B Cert_log, Log persists BEFORE releasing r_log, and PCA verifies r_log + STH_w + CertLog inclusion!
		proofAud := xcrypto.ProveAuditKEM(rAud, caud.U, certBytes, r.TagBytes)
		entry := &logsrv.Entry{
			CertBytes:  certBytes,
			BPub33:     r.BPub.Bytes33(),
			PPCA33:     pcaEph.P.Bytes33(),
			FreezeRoot: frzRootBytes,
			HB:         r.HB.Bytes(),
			Tag:        r.TagBytes,
			CEsc:       r.CEsc.Bytes128(),
			CAud:       caud.Bytes368(),
			ProofAud:   proofAud,
			Lambda:     r.Lambda.Bytes(),
			ProofCP:    r.CPProof.Compressed640(),
			ProofDL:    proofDL,
			LV:         lv,
			Class:      covClass,
		}
		digPCA := sha256.Sum256(entry.Serialize1507()[:1539])
		sr, ss, _ := ecdsa.Sign(rand.Reader, a.PCASigKey, digPCA[:])
		sr.FillBytes(entry.SigPCA[0:32])
		ss.FillBytes(entry.SigPCA[32:64])

		rLog, sth, err := a.Shard.CommitWrite(sid, entry, nil)
		if err != nil {
			return nil, 0, err
		}

		if stallMask != nil && idx < len(stallMask) && stallMask[idx] {
			if flushAtDeadline {
				// Consistency proof delayed past T_flush: PCA withholds r_PCA and leaves slot unreturned for j+N replacement!
				continue
			}
			return nil, 0, errors.New("PCA: consistency proof delayed past session check; withholding r_PCA")
		}

		e := xcrypto.HashCert(certBytes)
		if !a.verifyLogShare(rLog, e, pLog) || !a.Shard.VerifySTH(sth) ||
			!logsrv.VerifyCertInclusion(sth.CertLogRoot, entry.LeafIdx, sth.TreeSize, entry.Serialize1507(), entry.InclSiblings) {
			if flushAtDeadline {
				continue
			}
			return nil, 0, errors.New("PCA: Log r_log, STH_w, or CertLog inclusion proof failed verification (R5-M2)")
		}
		if a.pcaBeforeFinalHook != nil {
			a.pcaBeforeFinalHook()
		}
		a.pcaMu.Lock()
		if covClass == xcrypto.CoverageBase && a.PCACutoffClosed[r.Week] {
			a.pcaMu.Unlock()
			if flushAtDeadline {
				continue
			}
			return nil, 0, errors.New("PCA: base session straddled pre-epoch cutoff t_freeze(w); abort and recover via overlay replacement (M7)")
		}
		if a.PCATagBlacklist[r.TagBytes] {
			a.pcaMu.Unlock()
			if flushAtDeadline {
				continue
			}
			return nil, 0, errors.New("PCA: tag blacklisted at atomic final-release lock prior to r_PCA release (RevocFinalReleaseGate)")
		}
		if err := a.verifyAndAdvancePCASTHLocked(sth, entry.Tag); err != nil {
			a.pcaMu.Unlock()
			if flushAtDeadline {
				continue
			}
			return nil, 0, err
		}
		entry.Finalized = true
		a.PCAArchive[lv] = entry
		a.PCATagIndex[entry.Tag] = entry
		rPCA := a.PCAIssuer.ReconstructionShare(e, pcaEph.K)
		a.pcaMu.Unlock()
		rJoint := xcrypto.CombineShares(rPCA, rLog)
		iota := uint64(r.Week)<<32 | uint64(r.Slot)
		sk, pk, err := xcrypto.VehicleKey(certObj, e, v.CatSign.CocoonSec(iota), rJoint, a.QJoint)
		if err != nil {
			return nil, 0, err
		}

		ic := &IssuedCert{
			Slot: r.Slot, CertP: certObj, CertBytes: certBytes,
			pendingSK: sk, PK: pk, Tag: r.TagBytes, TagFr: r.Tag, STH: sth,
		}
		out[idx] = ic
	}

	// Advance signed PCA archive head ArchHead_w BEFORE flushing key shares (M2),
	// then flush all finalized encrypted responses at batch completion or T_flush.
	var archDigs [][32]byte
	for _, ic := range out {
		if ic != nil {
			archDigs = append(archDigs, sha256.Sum256(ic.CertBytes))
		}
	}
	if len(archDigs) > 0 {
		a.pcaMu.Lock()
		a.appendAndSignArchHead(reqs[0].Week, archDigs...)
		a.pcaMu.Unlock()
	}
	for idx, ic := range out {
		if ic == nil {
			continue
		}
		delivered := deliverMask == nil || deliverMask[idx]
		if delivered {
			if err := v.ActivateDeliveredCert(a.Shard, a.QJoint, ic); err != nil {
				return nil, 0, err
			}
		}
	}
	return out, len(archDigs), nil
}

// ActivateDeliveredCert enforces HSM receipt-gated activation and refuses any slot
// previously tombed by a non-activation replacement attestation (M6).
func (v *Vehicle) ActivateDeliveredCert(shard *logsrv.Shard, qJoint xcrypto.Point, ic *IssuedCert) error {
	iota := uint64(ic.CertP.Week)<<32 | uint64(ic.Slot)
	if v.TombSlots[iota] {
		return errors.New("HSM: slot permanently tombed after non-activation attestation (M6)")
	}
	rcpt, err := xcrypto.SignReceipt(ic.pendingSK, ic.PK, ic.Tag)
	if err != nil {
		return err
	}
	encRcpt, err := xcrypto.EncryptLOPReceipt(shard.EncPubKey(), ic.Tag, ic.CertP.RCT, rcpt)
	if err != nil {
		return err
	}
	if err := shard.SubmitEncryptedReceipt(encRcpt, qJoint); err != nil {
		return err
	}
	ic.SK = ic.pendingSK
	ic.Receipt = rcpt
	ic.Unlocked = true
	v.UnlockedSlots[iota] = true
	return nil
}

// SelfMonitorBucketViaLOP executes optional vehicle self-monitoring over LOP using fixed-length
// PK_Log-encrypted bucket queries and padded ephemeral-key-encrypted replies.
func (v *Vehicle) SelfMonitorBucketViaLOP(shard *logsrv.Shard, sth logsrv.STH, tag [32]byte) (bool, error) {
	b := shard.BucketForTag(tag)
	encReq, replyKey, err := xcrypto.EncryptLOPBucketQuery(shard.EncPubKey(), b)
	if err != nil {
		return false, err
	}
	encResp, err := shard.QueryBucketEncrypted(encReq)
	if err != nil {
		return false, err
	}
	sub, path, err := xcrypto.DecryptLOPBucketReply(replyKey, encResp)
	if err != nil {
		return false, err
	}
	if !logsrv.VerifyBucketProof(sth.TagIdxRoot, b, sub, path) {
		return false, errors.New("self-monitor: TagIndex bucket Merkle proof failed")
	}
	for _, t := range sub {
		if t == tag {
			return true, nil
		}
	}
	return false, nil
}

// ReplaceUndelivered executes Stage D: HSM non-activation tombing (M6), shadow-slot j' = j + N
// proof pi_rep, and atomic revoke-and-replace commit at the Transparency Log.
func (a *Authorities) ReplaceUndelivered(v *Vehicle, week uint32, origSlot uint32) (*IssuedCert, error) {
	iotaOrig := uint64(week)<<32 | uint64(origSlot)
	if v.UnlockedSlots[iotaOrig] {
		return nil, errors.New("HSM: refuses non-activation attestation for already-unlocked slot (M6)")
	}
	v.TombSlots[iotaOrig] = true

	sib, bits, err := a.Forest.Path(v.CM)
	if err != nil {
		return nil, err
	}
	lLow, lHigh, frzSib, frzBits, err := a.Freeze.NonMemPath(v.HID)
	if err != nil {
		return nil, err
	}
	root := a.Forest.Root()
	frzRoot := a.Freeze.Root()
	delta := week % uint32(circuits.EpochWeeks)
	rkWeek := WeeklyRK(v.RK0, delta)
	newSlot := origSlot + uint32(a.P.Quota)
	iotaNew := uint64(week)<<32 | uint64(newSlot)

	tagOrig := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DTag), rkWeek, xcrypto.FrFromUint64(iotaOrig))
	tagNew := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DTag), rkWeek, xcrypto.FrFromUint64(iotaNew))
	bPub := v.CatSign.CocoonPub(iotaNew)
	hB := hashPointB(bPub, week)
	rnd1, rnd2 := randFr(), randFr()
	beta1 := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DBeta), v.LCI1, rnd1)
	beta2 := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DBeta), v.LCI2, rnd2)
	lam := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DLambda), beta1, beta2, hB)
	gamma1, gamma2 := randFr(), randFr()
	lamHat1 := xcrypto.BlindAnchor(lam, gamma1)
	lamHat2 := xcrypto.BlindAnchor(lam, gamma2)
	cesc, rEsc := a.Escrow.EncryptEscrow(v.ID, rkWeek, v.HID)

	if a.SysRep != nil {
		rc := circuits.NewReplaceCircuit(a.P.Depth, a.P.FrzDepth, a.P.Quota)
		rc.PCA.Root = root
		rc.PCA.FreezeRoot = frzRoot
		rc.PCA.Delta = delta
		rc.PCA.Week = week
		rc.PCA.ReqPerm = 1
		rc.PCA.HB = hB
		rc.PCA.Tag = tagNew
		rc.PCA.UX, rc.PCA.UY = cesc.U.X, cesc.U.Y
		rc.PCA.C0, rc.PCA.C1, rc.PCA.C2 = cesc.C0, cesc.C1, cesc.C2
		rc.PCA.PKX, rc.PCA.PKY = a.Escrow.PK.X, a.Escrow.PK.Y
		rc.PCA.Lambda = lam
		rc.PCA.ID, rc.PCA.HID, rc.PCA.LCI1, rc.PCA.LCI2, rc.PCA.RK0, rc.PCA.Ent, rc.PCA.Rho = v.ID, v.HID, v.LCI1, v.LCI2, v.RK0, v.Ent, v.Rho
		rc.PCA.LLow, rc.PCA.LHigh = lLow, lHigh
		for i := range sib {
			rc.PCA.Sib[i], rc.PCA.Bits[i] = sib[i], bits[i]
		}
		for i := range frzSib {
			rc.PCA.FrzSib[i], rc.PCA.FrzBits[i] = frzSib[i], frzBits[i]
		}
		rc.PCA.J = newSlot
		rc.PCA.Rnd1, rc.PCA.Rnd2 = rnd1, rnd2
		rc.PCA.REsc = rEsc
		rc.TagOrig = tagOrig
		rc.JOrig = origSlot

		prf, pub, err := circuits.Prove(a.SysRep, rc)
		if err != nil {
			return nil, err
		}
		if err := circuits.Verify(a.SysRep, prf, pub); err != nil {
			return nil, errors.New("Log: pi_rep verification failed")
		}
	}

	if err := a.checkWeekAndDelta(week, xcrypto.FrFromUint64(uint64(delta)), root, xcrypto.FrFromUint64(uint64(week))); err != nil {
		return nil, err
	}
	if err := a.checkAndRecordLASlot(0, week, v.LCI1, newSlot, true); err != nil {
		return nil, err
	}
	if err := a.checkAndRecordLASlot(1, week, v.LCI2, newSlot, true); err != nil {
		return nil, err
	}
	seed1 := xcrypto.SeedAt(1, a.LASeeds[0][v.LCI1], 0, week)
	seed2 := xcrypto.SeedAt(2, a.LASeeds[1][v.LCI2], 0, week)
	plv1 := xcrypto.PLV(1, seed1, newSlot)
	plv2 := xcrypto.PLV(2, seed2, newSlot)
	bun1, _ := xcrypto.SignLABundle(a.LASigPriv[0], plv1, beta1, lamHat1, newSlot, week)
	bun2, _ := xcrypto.SignLABundle(a.LASigPriv[1], plv2, beta2, lamHat2, newSlot, week)
	lv := xcrypto.LinkageValueWire(plv1, plv2)
	caud, rAud := a.Escrow.EncryptAudit(bun1, bun2, gamma1, gamma2, lam, hB)

	sid, hLog := a.Shard.PrecommitSession()
	pcaEph := xcrypto.NewEphemeralShare()
	tagNewBytes := tagNew.Bytes()
	tagOrigBytes := tagOrig.Bytes()
	if a.PCATagBlacklist[tagNewBytes] {
		return nil, errors.New("PCA: shadow tag is on quorum revocation blacklist (R4-M5)")
	}
	proofDL := xcrypto.ProvePPCA(pcaEph.K, pcaEph.P, bPub, tagNewBytes)
	rctBase := xcrypto.Add(bPub, pcaEph.P)

	frzRootBytes := a.Freeze.RootBytes()
	pLog, certBytes, err := a.Shard.OpenSession(sid, bPub, pcaEph.P, proofDL, frzRootBytes, hB.Bytes(), week, a.IssuerDigest, a.IssuerDigest, lv, week*604800, 168, xcrypto.CoverageOverlay, 1, tagNewBytes)
	if err != nil {
		return nil, err
	}
	if logsrv.NonceCommit(sid, pLog) != hLog {
		return nil, errors.New("PCA: Log replacement P_log opening does not match h_log (R5-M6)")
	}
	certObj := &xcrypto.CertP{
		IssuerDigest: a.IssuerDigest, RCT: xcrypto.Add(rctBase, pLog),
		LV: lv, Week: uint16(week), StartTime32: week * 604800, DurationHrs: 168,
		Coverage: xcrypto.CoverageOverlay, BsmPsid: 0x20,
	}
	if string(certObj.Encode()) != string(certBytes) {
		return nil, errors.New("PCA: Log replacement Cert_p does not match PCA template (R5-M6)")
	}
	var repMeta [640]byte
	copy(repMeta[0:32], tagOrigBytes[:])
	binary.BigEndian.PutUint32(repMeta[32:36], origSlot)
	proofAud := xcrypto.ProveAuditKEM(rAud, caud.U, certBytes, tagNewBytes)
	entry := &logsrv.Entry{
		CertBytes: certBytes, BPub33: bPub.Bytes33(), PPCA33: pcaEph.P.Bytes33(), FreezeRoot: frzRootBytes,
		HB: hB.Bytes(), Tag: tagNewBytes,
		CEsc: cesc.Bytes128(), CAud: caud.Bytes368(), ProofAud: proofAud, Lambda: lam.Bytes(),
		ProofCP: repMeta, ProofDL: proofDL, LV: lv, Class: xcrypto.CoverageOverlay,
	}
	digPCA := sha256.Sum256(entry.Serialize1507()[:1539])
	sr, ss, _ := ecdsa.Sign(rand.Reader, a.PCASigKey, digPCA[:])
	sr.FillBytes(entry.SigPCA[0:32])
	ss.FillBytes(entry.SigPCA[32:64])
	rLog, sth, err := a.Shard.CommitWrite(sid, entry, &tagOrigBytes)
	if err != nil {
		return nil, err
	}
	e := xcrypto.HashCert(certBytes)
	if !a.verifyLogShare(rLog, e, pLog) || !a.Shard.VerifySTH(sth) ||
		!logsrv.VerifyCertInclusion(sth.CertLogRoot, entry.LeafIdx, sth.TreeSize, entry.Serialize1507(), entry.InclSiblings) {
		return nil, errors.New("PCA: Log replacement r_log, STH_w, or CertLog inclusion failed verification (R5-M2)")
	}
	if a.pcaBeforeFinalHook != nil {
		a.pcaBeforeFinalHook()
	}
	a.pcaMu.Lock()
	if a.PCATagBlacklist[tagNewBytes] {
		a.pcaMu.Unlock()
		return nil, errors.New("PCA: replacement shadow tag blacklisted at atomic final-release lock prior to r_PCA release (RevocFinalReleaseGate)")
	}
	if err := a.verifyAndAdvancePCASTHLocked(sth, entry.Tag); err != nil {
		a.pcaMu.Unlock()
		return nil, err
	}
	entry.Finalized = true
	a.PCAArchive[lv] = entry
	a.PCATagIndex[entry.Tag] = entry
	a.appendAndSignArchHead(week, sha256.Sum256(certBytes))
	rPCA := a.PCAIssuer.ReconstructionShare(e, pcaEph.K)
	a.pcaMu.Unlock()
	rJoint := xcrypto.CombineShares(rPCA, rLog)
	sk, pk, err := xcrypto.VehicleKey(certObj, e, v.CatSign.CocoonSec(iotaNew), rJoint, a.QJoint)
	if err != nil {
		return nil, err
	}
	rcpt, _ := xcrypto.SignReceipt(sk, pk, tagNewBytes)
	if encRcpt, errEnc := xcrypto.EncryptLOPReceipt(a.Shard.EncPubKey(), tagNewBytes, certObj.RCT, rcpt); errEnc == nil {
		_ = a.Shard.SubmitEncryptedReceipt(encRcpt, a.QJoint)
	}
	v.UnlockedSlots[iotaNew] = true
	return &IssuedCert{
		Slot: newSlot, CertP: certObj, CertBytes: certBytes,
		SK: sk, pendingSK: sk, PK: pk, Tag: tagNewBytes, TagFr: tagNew, STH: sth, Receipt: rcpt, Unlocked: true,
	}, nil
}

// PublicAuditEntry executes keyless third-party public auditing over a 1,603 B Cert_log entry:
// verifies canonical COER meta, verifies logged 32 B R_freeze digest against archived historical roots, checks H_z(B_iota, i) == h_B,
// verifies Schnorr PoK pi_{dl,iota} on (P_PCA, B_iota, Tag), verifies P_log = RCT - B_iota - P_PCA on P-256,
// and verifies PCA signature sigma_PCA.
func (a *Authorities) PublicAuditEntry(e *logsrv.Entry) error {
	raw := e.Serialize1507()
	if len(raw) != 1603 {
		return errors.New("auditor: invalid 1,603 B Cert_log length")
	}
	prof, ok := oer.DecodeCert(e.CertBytes)
	if !ok {
		return errors.New("auditor: non-canonical 77 B COER Cert_p")
	}
	isOverlay, ok := oer.CoverageClassForCrlSeries(prof.CrlSeries)
	if !ok {
		return errors.New("auditor: invalid crlSeries")
	}
	cls := xcrypto.CoverageBase
	if isOverlay {
		cls = xcrypto.CoverageOverlay
	}
	reqPerm := uint32(0)
	if prof.BsmPsid == 0x20 {
		reqPerm = 1
	}
	if err := logsrv.ValidateMeta(uint32(prof.ICert), a.IssuerDigest, prof.IssuerDigest, prof.StartTime32, prof.DurationHrs, cls, reqPerm); err != nil {
		return err
	}
	if !a.Freeze.HasArchivedRootBytes(e.FreezeRoot) {
		return errors.New("auditor: unknown or unarchived R_freeze digest in Cert_log")
	}
	bPub, err := xcrypto.PointFromBytes(e.BPub33[:])
	if err != nil {
		return err
	}
	pPCA, err := xcrypto.PointFromBytes(e.PPCA33[:])
	if err != nil {
		return err
	}
	rct, err := xcrypto.PointFromBytes(prof.RCT[:])
	if err != nil {
		return err
	}
	// Check H_z(B_iota, i) == h_B and Schnorr DL PoK pi_{dl,iota}
	hBExp := xcrypto.HashPointB(bPub, uint32(prof.ICert))
	if hBExp.Bytes() != e.HB {
		return errors.New("auditor: B_iota does not match logged h_B")
	}
	if !xcrypto.VerifyPPCA(pPCA, bPub, e.Tag, e.ProofDL) {
		return errors.New("auditor: Schnorr PoK pi_dl verification failed")
	}
	// Derive P_log = RCT - (B_iota + P_PCA) and check valid non-infinity P-256 curve point
	rctBase := xcrypto.Add(bPub, pPCA)
	negBase := xcrypto.Point{X: rctBase.X, Y: new(big.Int).Sub(xcrypto.P256.Params().P, rctBase.Y)}
	pLog := xcrypto.Add(rct, negBase)
	if pLog.X == nil || !xcrypto.P256.IsOnCurve(pLog.X, pLog.Y) {
		return errors.New("auditor: derived P_log is not a valid curve point")
	}
	var caudAud xcrypto.AuditCiphertext
	if _, err := caudAud.U.SetBytes(e.CAud[0:32]); err != nil || !xcrypto.VerifyAuditKEM(caudAud.U, e.CertBytes, e.Tag, e.ProofAud) {
		return errors.New("auditor: C_aud Schnorr PoK pi_aud verification failed")
	}
	// Verify PCA signature over unsigned prefix raw[:1539]
	dig := sha256.Sum256(raw[:1539])
	sigR := new(big.Int).SetBytes(e.SigPCA[0:32])
	sigS := new(big.Int).SetBytes(e.SigPCA[32:64])
	if !ecdsa.Verify(&a.PCASigKey.PublicKey, dig[:], sigR, sigS) {
		return errors.New("auditor: PCA signature sigma_PCA invalid")
	}
	return nil
}

// DiagnoseEntryAudit decrypts an entry's 368 B C_aud via 2-of-3 quorum shares ONLY AFTER verifying:
// 1) valid sigma_PCA on Cert_log,
// 2) final commit status (finalized in PCAArchive or carrying a verified CertLog inclusion proof under STH_w), and
// 3) valid 64 B Schnorr PoK pi_{aud,iota} on U_aud (preventing cross-purpose mauling and uncommitted draft probing in H3!).
func (a *Authorities) DiagnoseEntryAudit(e *logsrv.Entry) (*xcrypto.LABundle, *xcrypto.LABundle, error) {
	if !a.verifyEntryPCASig(e) {
		return nil, nil, errors.New("quorum: disputed entry lacks valid sigma_PCA — refusing partial decryption")
	}
	committedInLog := a.Shard.VerifySTH(e.WitnessSTH) &&
		logsrv.VerifyCertInclusion(e.WitnessSTH.CertLogRoot, e.LeafIdx, e.WitnessSTH.TreeSize, e.Serialize1507(), e.InclSiblings)
	if !e.Finalized && !committedInLog {
		return nil, nil, errors.New("quorum: disputed entry is neither finalized in PCAArchive nor inclusion-proven in CertLog")
	}
	var caud xcrypto.AuditCiphertext
	if _, err := caud.U.SetBytes(e.CAud[0:32]); err != nil {
		return nil, nil, err
	}
	if !xcrypto.VerifyAuditKEM(caud.U, e.CertBytes, e.Tag, e.ProofAud) {
		return nil, nil, errors.New("quorum: invalid C_aud Schnorr PoK pi_aud — refusing partial decryption")
	}
	copy(caud.CT[:], e.CAud[32:336])
	copy(caud.MAC[:], e.CAud[336:368])
	da1 := a.Quorum[0].PartialDecrypt(a.Escrow, caud.U)
	da2 := a.Quorum[1].PartialDecrypt(a.Escrow, caud.U)
	var lamFr, hbFr fr.Element
	lamFr.SetBytes(e.Lambda[:])
	hbFr.SetBytes(e.HB[:])
	laPubs := [2]*ecdsa.PublicKey{&a.LASigPriv[0].PublicKey, &a.LASigPriv[1].PublicKey}
	b1, b2, _, _, err := a.Escrow.DecryptAudit(caud, lamFr, hbFr, da1, da2, laPubs)
	if err != nil {
		return nil, nil, err
	}
	chkLam := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DLambda), b1.Beta, b2.Beta, hbFr)
	if b1.Slot != b2.Slot || !chkLam.Equal(&lamFr) || xcrypto.LinkageValueWire(b1.PLV, b2.PLV) != e.LV {
		return nil, nil, errors.New("C_aud slot/anchor/LV mismatch (blame PCA)")
	}
	return b1, b2, nil
}

// LegacySeedRevokeLVs implements the optional legacy IEEE 1609.2 dual-LA seed-CRL compatibility path
// (Section IV-E & Section V-E), strictly outside Theorem 4's authoritative tag-revocation path.
func (a *Authorities) LegacySeedRevokeLVs(target *logsrv.Entry, week uint32) ([]xcrypto.WireLV, error) {
	b1, b2, err := a.DiagnoseEntryAudit(target)
	if err != nil {
		return nil, err
	}
	var seed0_1, seed0_2 []byte
	for _, s0 := range a.LASeeds[0] {
		sw := xcrypto.SeedAt(1, s0, 0, week)
		if xcrypto.PLV(1, sw, b1.Slot) == b1.PLV {
			seed0_1 = s0
			break
		}
	}
	for _, s0 := range a.LASeeds[1] {
		sw := xcrypto.SeedAt(2, s0, 0, week)
		if xcrypto.PLV(2, sw, b2.Slot) == b2.PLV {
			seed0_2 = s0
			break
		}
	}
	if seed0_1 == nil || seed0_2 == nil {
		return nil, errors.New("legacy seed lookup failed")
	}
	sw1 := xcrypto.SeedAt(1, seed0_1, 0, week)
	sw2 := xcrypto.SeedAt(2, seed0_2, 0, week)
	out := make([]xcrypto.WireLV, 2*a.P.Quota)
	for j := uint32(0); j < uint32(2*a.P.Quota); j++ {
		out[j] = xcrypto.LinkageValueWire(xcrypto.PLV(1, sw1, j), xcrypto.PLV(2, sw2, j))
	}
	return out, nil
}

// AdjudicateAndRevoke executes Stage E under an honest Log (delegating to AdjudicateAndRevokeMode).
func (a *Authorities) AdjudicateAndRevoke(target *logsrv.Entry, week uint32) (fr.Element, fr.Element, *revoke.Cascade, error) {
	return a.AdjudicateAndRevokeMode(target.LV, week, false)
}

// AdjudicateAndRevokeMode executes Stage E archive-backed single-fault-tolerant tag revocation (R4 Part I & Theorem 4):
//   - Honest Log (with fresh, consistent STH_w >= PCALatestSTH and valid TagIndex bucket proofs): scans T^rev_w over Log.
//   - Corrupt/offline/stale Log (R = Log, so PCA is honest under A1): scans T^rev_w directly over finalized entries in PCAArchive,
//     and installs T^rev_w into PCATagBlacklist so PCA directly blocks post-revocation issuance without needing h_id (R4-M5).
func (a *Authorities) AdjudicateAndRevokeMode(targetLV xcrypto.WireLV, week uint32, corruptLog bool) (fr.Element, fr.Element, *revoke.Cascade, error) {
	var target *logsrv.Entry
	if !corruptLog {
		for _, e := range a.Shard.Entries() {
			if e.LV == targetLV {
				target = e
				break
			}
		}
	}
	if target == nil {
		if cand, ok := a.PCAArchive[targetLV]; ok && cand.Finalized {
			target = cand
		}
	}
	if target == nil {
		return fr.Element{}, fr.Element{}, nil, errors.New("adjudicate: finalized target Cert_log not found")
	}

	var cesc xcrypto.EscrowCiphertext
	if _, err := cesc.U.SetBytes(target.CEsc[0:32]); err != nil {
		return fr.Element{}, fr.Element{}, nil, err
	}
	cesc.C0.SetBytes(target.CEsc[32:64])
	cesc.C1.SetBytes(target.CEsc[64:96])
	cesc.C2.SetBytes(target.CEsc[96:128])

	// MA (Quorum[0]) and PCA (Quorum[1]) release partial decryptions + Chaum-Pedersen proofs
	d1 := a.Quorum[0].PartialDecrypt(a.Escrow, cesc.U)
	d2 := a.Quorum[1].PartialDecrypt(a.Escrow, cesc.U)
	if !a.Escrow.VerifyPartial(a.Quorum[0].Pub, cesc.U, d1) || !a.Escrow.VerifyPartial(a.Quorum[1].Pub, cesc.U, d2) {
		return fr.Element{}, fr.Element{}, nil, errors.New("quorum: Chaum-Pedersen DLEQ check failed")
	}

	id, rkRec, hID, sPt, err := a.Escrow.RecoverEscrow(cesc, d1, d2)
	if err != nil {
		return fr.Element{}, fr.Element{}, nil, err
	}

	revTagSet := make(map[[32]byte]bool)
	tags := make([][32]byte, 2*a.P.Quota)
	tagFrs := make([]fr.Element, 2*a.P.Quota)
	for j := 0; j < 2*a.P.Quota; j++ {
		iota := uint64(week)<<32 | uint64(j)
		tf := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DTag), rkRec, xcrypto.FrFromUint64(iota))
		tagFrs[j] = tf
		tags[j] = tf.Bytes()
		revTagSet[tags[j]] = true
	}
	// Also pre-register remaining weeks w' > week within the same epoch e_0 into revTagSet
	origEpoch := week / uint32(circuits.EpochWeeks)
	curRK := rkRec
	for wNext := week + 1; wNext < (origEpoch+1)*uint32(circuits.EpochWeeks); wNext++ {
		curRK = xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DRKStep), curRK)
		for j := 0; j < 2*a.P.Quota; j++ {
			iota := uint64(wNext)<<32 | uint64(j)
			tf := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DTag), curRK, xcrypto.FrFromUint64(iota))
			tb := tf.Bytes()
			revTagSet[tb] = true
		}
	}
	a.pcaMu.Lock()
	for tb := range revTagSet {
		a.PCATagBlacklist[tb] = true // Honest PCA atomic final-release tag gate (RevocFinalReleaseGate)
	}
	a.pcaMu.Unlock()

	recHash := sha256.Sum256(target.Serialize1507())
	var rhFr fr.Element
	rhFr.SetBytes(recHash[:])

	if a.SysBL != nil {
		bl := circuits.NewBlocklistCircuit(a.P.Quota)
		bl.RecordHash = rhFr
		bl.Mode = 0
		bl.Epoch = 0
		bl.TauEpoch = 0
		bl.UX, bl.UY = cesc.U.X, cesc.U.Y
		bl.C0, bl.C1, bl.C2 = cesc.C0, cesc.C1, cesc.C2
		bl.HID = hID
		bl.BlockWeek = week
		bl.Steps = 0
		for j := range tagFrs {
			bl.Tags[j] = tagFrs[j]
		}
		bl.SX, bl.SY = sPt.X, sPt.Y
		bl.ID = id

		prf, pub, err := circuits.Prove(a.SysBL, bl)
		if err != nil {
			return fr.Element{}, fr.Element{}, nil, err
		}
		if err := circuits.Verify(a.SysBL, prf, pub); err != nil {
			return fr.Element{}, fr.Element{}, nil, errors.New("Log: pi_bl (Mode=0) verification failed")
		}
	}

	// Step 1: Precompute future-epoch tau_{e'} denylist across remaining hardware lifetime & insert h_id into R_freeze (M2)!
	a.eaMu.Lock()
	_ = a.Freeze.Freeze(hID)
	for ep := origEpoch + 1; ep <= origEpoch+32; ep++ {
		tauEp := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DEpIdx), hID, xcrypto.FrFromUint64(uint64(ep)))
		a.TauDenylist[tauEp] = true
	}
	committedEp := make(map[uint32]xcrypto.EpochEscrowCiphertext)
	for ep, epMap := range a.EpochEscrows {
		if ep <= origEpoch {
			continue
		}
		tauEp := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DEpIdx), hID, xcrypto.FrFromUint64(uint64(ep)))
		if epCT, ok := epMap[tauEp]; ok {
			committedEp[ep] = epCT
		}
	}
	a.eaMu.Unlock()

	// Verifiable TagIndex availability & STH freshness check (R3-M3, R4-M3):
	// Log STH_w must be valid AND at least as fresh as PCA's latest witnessed STH_w; otherwise scan finalized PCAArchive!
	tagPathValid := !corruptLog
	var witnessedSTH logsrv.STH
	if tagPathValid {
		witnessedSTH = a.Shard.LatestSTH()
		if !a.Shard.VerifySTH(witnessedSTH) || witnessedSTH.TreeSize < a.PCALatestSTH.TreeSize {
			tagPathValid = false
		}
		for _, t := range tags {
			if !tagPathValid {
				break
			}
			b := a.Shard.BucketForTag(t)
			sub, path := a.Shard.QueryBucket(b)
			if !logsrv.VerifyBucketProof(witnessedSTH.TagIdxRoot, b, sub, path) {
				tagPathValid = false
			}
		}
	}

	hIDBytes := hID.Bytes()
	if _, err := a.signAndVerifyBlacklistQuorum(recHash, 0, 0, [32]byte{}, hIDBytes, week, tags, [2]int{0, 1}); err != nil {
		return fr.Element{}, fr.Element{}, nil, err
	}
	a.pcaMu.Lock()
	a.appendPCARevAndSignArchHead(week, hIDBytes, tags)
	a.pcaMu.Unlock()
	var revEntries []*logsrv.Entry
	if tagPathValid {
		revEntries = a.Shard.InstallBlacklist(hIDBytes, tags)
	}

	// Step 2 of Linearization (R3-M5): enumerate previously committed migrated epochs ep > e_0:
	for ep, epCT := range committedEp {
		tauEp := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DEpIdx), hID, xcrypto.FrFromUint64(uint64(ep)))
		de1 := a.Quorum[0].PartialDecrypt(a.Escrow, epCT.U)
		de2 := a.Quorum[1].PartialDecrypt(a.Escrow, epCT.U)
		if !a.Escrow.VerifyPartial(a.Quorum[0].Pub, epCT.U, de1) || !a.Escrow.VerifyPartial(a.Quorum[1].Pub, epCT.U, de2) {
			return fr.Element{}, fr.Element{}, nil, errors.New("quorum: epoch DLEQ check failed")
		}
		rkEp0, sEp, err := a.Escrow.RecoverEpochRK(epCT, ep, de1, de2)
		if err != nil {
			return fr.Element{}, fr.Element{}, nil, err
		}
		epWeek := ep * uint32(circuits.EpochWeeks)
		epTags := make([][32]byte, 2*a.P.Quota)
		epTagFrs := make([]fr.Element, 2*a.P.Quota)
		for j := 0; j < 2*a.P.Quota; j++ {
			iota := uint64(epWeek)<<32 | uint64(j)
			tf := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DTag), rkEp0, xcrypto.FrFromUint64(iota))
			epTagFrs[j] = tf
			epTags[j] = tf.Bytes()
			revTagSet[epTags[j]] = true
		}
		a.pcaMu.Lock()
		for _, tb := range epTags {
			a.PCATagBlacklist[tb] = true
		}
		epCurRK := rkEp0
		for wNext := epWeek + 1; wNext < (ep+1)*uint32(circuits.EpochWeeks); wNext++ {
			epCurRK = xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DRKStep), epCurRK)
			for j := 0; j < 2*a.P.Quota; j++ {
				iota := uint64(wNext)<<32 | uint64(j)
				tf := xcrypto.MiMCHash(xcrypto.FrFromUint64(circuits.DTag), epCurRK, xcrypto.FrFromUint64(iota))
				tb := tf.Bytes()
				revTagSet[tb] = true
				a.PCATagBlacklist[tb] = true
			}
		}
		a.pcaMu.Unlock()
		if a.SysBL != nil {
			blEp := circuits.NewBlocklistCircuit(a.P.Quota)
			blEp.RecordHash = rhFr
			blEp.Mode = 1
			blEp.Epoch = ep
			blEp.TauEpoch = tauEp
			blEp.UX, blEp.UY = epCT.U.X, epCT.U.Y
			blEp.C0, blEp.C1, blEp.C2 = epCT.C0, 0, 0
			blEp.HID = hID
			blEp.BlockWeek = epWeek
			blEp.Steps = 0
			for j := range epTagFrs {
				blEp.Tags[j] = epTagFrs[j]
			}
			blEp.SX, blEp.SY = sEp.X, sEp.Y
			blEp.ID = 0
			prfEp, pubEp, err := circuits.Prove(a.SysBL, blEp)
			if err != nil {
				return fr.Element{}, fr.Element{}, nil, err
			}
			if err := circuits.Verify(a.SysBL, prfEp, pubEp); err != nil {
				return fr.Element{}, fr.Element{}, nil, errors.New("Log: pi_bl (Mode=1) verification failed")
			}
		}
		if tagPathValid {
			for _, t := range epTags {
				b := a.Shard.BucketForTag(t)
				sub, path := a.Shard.QueryBucket(b)
				if !logsrv.VerifyBucketProof(witnessedSTH.TagIdxRoot, b, sub, path) {
					tagPathValid = false
					break
				}
			}
		}
		if _, err := a.signAndVerifyBlacklistQuorum(recHash, 1, ep, tauEp.Bytes(), hIDBytes, epWeek, epTags, [2]int{0, 1}); err != nil {
			return fr.Element{}, fr.Element{}, nil, err
		}
		a.pcaMu.Lock()
		a.appendPCARevAndSignArchHead(week, hIDBytes, epTags)
		a.pcaMu.Unlock()
		if tagPathValid {
			revEntries = append(revEntries, a.Shard.InstallBlacklist(hIDBytes, epTags)...)
		}
	}

	// Step 3: Unconditional Union Scan C^rev_Tag = C^idx_Tag U C^arch_Tag (R5-M2)!
	// Never branches on unknown corrupt role: merges verified TagIndex scan with PCAArchive Tag scan,
	// requiring every archive match to carry a valid CertLog Merkle inclusion proof under its witnessed STH!
	revEntryMap := make(map[xcrypto.WireLV]*logsrv.Entry)
	if tagPathValid {
		for _, e := range revEntries {
			revEntryMap[e.LV] = e
		}
	}
	for t := range revTagSet {
		cand, exists := a.PCATagIndex[t]
		if !exists || !cand.Finalized {
			continue
		}
		if a.Shard.VerifySTH(cand.WitnessSTH) &&
			logsrv.VerifyCertInclusion(cand.WitnessSTH.CertLogRoot, cand.LeafIdx, cand.WitnessSTH.TreeSize, cand.Serialize1507(), cand.InclSiblings) {
			revEntryMap[cand.LV] = cand
		}
	}

	revMap := make(map[xcrypto.WireLV]bool, len(revEntryMap))
	var revLVs []xcrypto.WireLV
	for lv := range revEntryMap {
		revMap[lv] = true
		revLVs = append(revLVs, lv)
	}

	universeByLV := make(map[xcrypto.WireLV]*logsrv.Entry)
	chkSTH := a.PCALatestSTH
	if tagPathValid {
		chkSTH = witnessedSTH
		for _, e := range a.Shard.Entries() {
			// M1: Only CertLog leaves carrying valid sigma_PCA enter U_w (blocking unauthenticated Log pollution)
			if a.verifyEntryPCASig(e) {
				universeByLV[e.LV] = e
			}
		}
	}
	for lv, e := range a.PCAArchive {
		if e.Finalized && a.verifyEntryPCASig(e) && a.Shard.VerifySTH(e.WitnessSTH) &&
			logsrv.VerifyCertInclusion(e.WitnessSTH.CertLogRoot, e.LeafIdx, e.WitnessSTH.TreeSize, e.Serialize1507(), e.InclSiblings) {
			universeByLV[lv] = e
		}
	}

	var validLVs []xcrypto.WireLV
	posOverlay := make(map[[32]byte]bool)
	denyLV, denyDig := a.Shard.DeltaSets()
	uHash := sha256.New()
	ovHash := sha256.New()
	delHash := sha256.New()
	for _, e := range revEntryMap {
		if e.Class == xcrypto.CoverageOverlay {
			cDig := sha256.Sum256(e.CertBytes)
			denyDig[cDig] = true
			denyLV[e.LV] = true
			delHash.Write(cDig[:])
		}
	}
	for d := range denyDig {
		delHash.Write(d[:])
	}
	for _, e := range universeByLV {
		uHash.Write(e.LV[:])
		if e.Class == xcrypto.CoverageBase && !revMap[e.LV] && !denyLV[e.LV] {
			validLVs = append(validLVs, e.LV)
		} else if e.Class == xcrypto.CoverageOverlay && !revMap[e.LV] && !denyDig[sha256.Sum256(e.CertBytes)] {
			cDig := sha256.Sum256(e.CertBytes)
			posOverlay[cDig] = true
			ovHash.Write(cDig[:])
		}
	}
	cbf := revoke.Build(revLVs, validLVs)
	bfDigest := cbf.Digest()
	var uRoot, ovRoot, delRoot, prevHash [32]byte
	copy(uRoot[:], uHash.Sum(nil))
	copy(ovRoot[:], ovHash.Sum(nil))
	copy(delRoot[:], delHash.Sum(nil))
	if a.LastSnapshot != nil {
		prevHash = a.LastSnapshot.Digest()
	}

	revEventsCopy := MergeRevocationSets(a.QuorumRevEvents, nil)
	revCnt, revSetRoot := ComputeRevSetRoot(revEventsCopy)
	a.SnapshotVer++
	vs := &VerifierSnapshot{
		Week: week, Version: a.SnapshotVer,
		PrevHash:      prevHash,
		RevEventCount: revCnt,
		RevSetRoot:    revSetRoot,
		RevEvents:     revEventsCopy,
		ChkTreeSize:   chkSTH.TreeSize,
		ChkRevSeq:     a.Shard.RevSeq(),
		ChkCertRoot:   chkSTH.CertLogRoot,
		ChkRevRoot:    a.Shard.RevEventRoot(),
		ChkArchSeq:    a.PCAArchSeq,
		ChkPCARevSeq:  a.PCARevSeq,
		ChkArchRoot:   a.PCAArchRoot,
		ChkPCARevRoot: a.PCARevRoot,
		ChkArchSig:    a.PCAArchSig,
		ChkSealed:     true,
		URoot:         uRoot, BFRoot: bfDigest, OverlayRoot: ovRoot, DeltaRoot: delRoot,
		ExpTime:    (week + 1) * 604800,
		CBF:        cbf,
		RevokedSet: revMap,
		PosOverlay: posOverlay,
		DenyLV:     denyLV,
		DenyDig:    denyDig,
		Sigs:       make(map[int][64]byte),
	}
	// PCA independently verifies CascadeBF before MA+PCA quorum co-signing (R3-M7, R4-M4)
	pcaCBF := revoke.Build(revLVs, validLVs)
	if pcaCBF.Digest() != vs.BFRoot {
		return fr.Element{}, fr.Element{}, nil, errors.New("PCA: independent CascadeBF recomputation mismatch")
	}
	if err := a.SignSnapshotQuorum(vs, [2]int{0, 1}); err != nil {
		return fr.Element{}, fr.Element{}, nil, err
	}
	a.LastSnapshot = vs
	return id, rkRec, cbf, nil
}

// IssueBatchSCMSBaseline runs standard SCMS 20-certificate backend issuance (dual-LA PLV
// signing + single-PCA ECQV issuance without ZK verification or CT log persistence) for comparison.
func (a *Authorities) IssueBatchSCMSBaseline(v *Vehicle, week uint32) error {
	seed1 := xcrypto.SeedAt(1, a.LASeeds[0][v.LCI1], 0, week)
	seed2 := xcrypto.SeedAt(2, a.LASeeds[1][v.LCI2], 0, week)
	var dummyBeta, dummyLam fr.Element
	for j := uint32(0); j < uint32(a.P.Quota); j++ {
		iota := uint64(week)<<32 | uint64(j)
		bPub := v.CatSign.CocoonPub(iota)
		plv1 := xcrypto.PLV(1, seed1, j)
		plv2 := xcrypto.PLV(2, seed2, j)
		b1, _ := xcrypto.SignLABundle(a.LASigPriv[0], plv1, dummyBeta, dummyLam, j, week)
		b2, _ := xcrypto.SignLABundle(a.LASigPriv[1], plv2, dummyBeta, dummyLam, j, week)
		if !xcrypto.VerifyLABundle(&a.LASigPriv[0].PublicKey, b1) || !xcrypto.VerifyLABundle(&a.LASigPriv[1].PublicKey, b2) {
			return errors.New("SCMS LA verify failed")
		}
		lv := xcrypto.LinkageValueWire(plv1, plv2)
		eph := xcrypto.NewEphemeralShare()
		cert := &xcrypto.CertP{
			IssuerDigest: a.IssuerDigest,
			RCT:          xcrypto.Add(bPub, eph.P),
			LV:           lv,
			Week:         uint16(week),
			StartTime32:  week * 604800,
			DurationHrs:  168,
		}
		cb := cert.Encode()
		var tmp [4]byte
		binary.BigEndian.PutUint32(tmp[:], j)
		e := xcrypto.HashCert(cb)
		_ = a.PCAIssuer.ReconstructionShare(e, eph.K)
	}
	return nil
}
