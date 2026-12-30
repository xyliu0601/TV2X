// Package logsrv implements the weekly Sharded Transparency Log of TV2X:
//   - Primary append-only CertLog Merkle tree (RFC 6962 SHA-256 domain separation)
//   - 2^16-bucket TagIndex Merkle tree supporting K-anonymous owner self-auditing
//   - Ordered co-issuance sessions (fixing Cert_p before P_log; persisting Cert_log before r_log)
//   - Receipt-gated undelivered tracking, one-for-one atomic replacement, and tag blacklisting
package logsrv

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"os"
	"sync"

	"tv2x/xcrypto"
)

const NumBuckets = 1 << 16 // 65,536 top-level buckets in TagIndex

type Entry struct {
	CertBytes []byte                       // 77 B
	BPub33    [33]byte                     // 33 B compressed B_iota (R2-M3 public auditability)
	PPCA33    [33]byte                     // 33 B compressed P_{PCA,iota} (R2-M3 public auditability)
	RootVer    uint32                       // 4 B SignedRoot_{i,v_root} version index (3.4 deterministic stmt reconstruction)
	FreezeRoot [32]byte                     // 32 B R_freeze digest (unique across concurrent unions & handle pruning)
	HB         [32]byte                     // 32 B
	Tag        [32]byte                     // 32 B
	CEsc       [xcrypto.EscrowByteSize]byte // 128 B
	CAud       [xcrypto.AuditByteSize]byte  // 368 B
	ProofAud   [64]byte                     // 64 B Baby Jubjub Schnorr PoK pi_{aud,iota} on U_aud = r_aud*G_bjj
	Lambda     [32]byte                     // 32 B
	ProofCP    [640]byte                    // 640 B full CP proof (128B pi_mem + 32B D_mem + 128B pi_slot + 32B D_slot + 320B pi_eq, R4-F4)
	ProofDL    [64]byte                     // 64 B Schnorr NIZK on P_PCA = k_PCA*G (M1)
	SigPCA     [64]byte                     // 64 B (total = 1,603 B!)
	LV           xcrypto.WireLV
	Class        xcrypto.CoverageClass
	Finalized    bool       // PCA archive finality flag: true iff r_log & STH inclusion verified (R4-M3)
	WitnessSTH   STH        // Witnessed STH_w at CommitWrite (R5-M2)
	LeafIdx      uint64     // Leaf index in CertLog under WitnessSTH (R5-M2)
	InclSiblings [][32]byte // CertLog Merkle inclusion proof under WitnessSTH.CertLogRoot (R5-M2)
}

// Serialize1507 returns the exact serialized byte representation of Cert_log (1,603 bytes, incl. 32 B R_freeze digest & 64 B pi_aud).
func (e *Entry) Serialize1507() []byte {
	out := make([]byte, 0, 1603)
	out = append(out, e.CertBytes...)
	out = append(out, e.BPub33[:]...)
	out = append(out, e.PPCA33[:]...)
	var rv [4]byte
	binary.BigEndian.PutUint32(rv[:], e.RootVer)
	out = append(out, rv[:]...)
	out = append(out, e.FreezeRoot[:]...)
	out = append(out, e.HB[:]...)
	out = append(out, e.Tag[:]...)
	out = append(out, e.CEsc[:]...)
	out = append(out, e.CAud[:]...)
	out = append(out, e.ProofAud[:]...)
	out = append(out, e.Lambda[:]...)
	out = append(out, e.ProofCP[:]...)
	out = append(out, e.ProofDL[:]...)
	out = append(out, e.SigPCA[:]...)
	return out
}

type STH struct {
	Week         uint32
	TreeSize     uint64
	RevSeq       uint64
	Sealed       bool
	CertLogRoot  [32]byte
	TagIdxRoot   [32]byte
	RevEventRoot [32]byte
	SigR, SigS   [32]byte
}

type pendingSession struct {
	kLog      *big.Int
	pLog      xcrypto.Point
	hLog      [32]byte
	opened    bool
	certBytes []byte
	bPub33     [33]byte
	pPCA33     [33]byte
	freezeRoot [32]byte
	tag        [32]byte
	lv        xcrypto.WireLV
	proofDL   [64]byte
	class     xcrypto.CoverageClass
	spent     bool
}

// NonceCommit computes h_{log,s} = H(d_nc || s || P_{log,s}) committing P_{log,s} BEFORE P_PCA is revealed (R5-M6).
func NonceCommit(sid uint64, pLog xcrypto.Point) [32]byte {
	h := sha256.New()
	h.Write([]byte("TV2X-NonceCommit-v1"))
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], sid)
	h.Write(sb[:])
	p33 := pLog.Bytes33()
	h.Write(p33[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

type Shard struct {
	mu          sync.Mutex
	Week        uint32
	RoutingSalt [32]byte
	Issuer      *xcrypto.Issuer
	sthKey      *ecdsa.PrivateKey
	encKey      *ecdsa.PrivateKey // PK_Log destination encryption key for LOP-relayed receipts & bucket queries

	entries      []*Entry
	leafHashes   [][32]byte
	tagToIdx     map[[32]byte]int
	lvToIdx      map[xcrypto.WireLV]int
	reservedTags map[[32]byte]bool
	reservedLVs  map[xcrypto.WireLV]bool
	acked        map[[32]byte]bool
	orphanSpent  map[[32]byte]bool
	blacklist    map[[32]byte]bool
	frozenNRK    map[[32]byte]bool

	buckets     [NumBuckets][][32]byte
	bucketRoots [NumBuckets][32]byte
	topTree     [][32]byte // size 2*NumBuckets segment tree for O(log B) TagIndex updates!

	posOverlay   map[[32]byte]struct{}
	denyLV       map[xcrypto.WireLV]struct{}
	denyDig      map[[32]byte]struct{}
	overlaySeq   uint64
	revSeq       uint64
	revLeaves    [][32]byte
	revEventRoot [32]byte // append-only Merkle root of installed T^rev_w revocation events
	sealed       bool     // post-t_freeze(w) base-universe sealing flag

	nextSessID uint64
	sessions   map[uint64]*pendingSession
	walFile    *os.File
}

func leafHash(raw []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(raw)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func nodeHash(l, r [32]byte) [32]byte {
	var buf [65]byte
	buf[0] = 0x01
	copy(buf[1:33], l[:])
	copy(buf[33:65], r[:])
	return sha256.Sum256(buf[:])
}

func NewShard(week uint32, walPath string) (*Shard, error) {
	sthPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	encPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	s := &Shard{
		Week:         week,
		Issuer:       xcrypto.NewIssuer(),
		sthKey:       sthPriv,
		encKey:       encPriv,
		revEventRoot: merkleRoot(nil),
		tagToIdx:     make(map[[32]byte]int),
		lvToIdx:      make(map[xcrypto.WireLV]int),
		reservedTags: make(map[[32]byte]bool),
		reservedLVs:  make(map[xcrypto.WireLV]bool),
		acked:        make(map[[32]byte]bool),
		orphanSpent:  make(map[[32]byte]bool),
		blacklist:    make(map[[32]byte]bool),
		frozenNRK:    make(map[[32]byte]bool),
		topTree:      make([][32]byte, 2*NumBuckets),
		posOverlay:   make(map[[32]byte]struct{}),
		denyLV:       make(map[xcrypto.WireLV]struct{}),
		denyDig:      make(map[[32]byte]struct{}),
		sessions:     make(map[uint64]*pendingSession),
	}
	rand.Read(s.RoutingSalt[:])
	for b := 0; b < NumBuckets; b++ {
		var hdr [10]byte
		binary.BigEndian.PutUint16(hdr[0:2], uint16(b))
		s.bucketRoots[b] = sha256.Sum256(hdr[:])
		s.topTree[NumBuckets+b] = s.bucketRoots[b]
	}
	for idx := NumBuckets - 1; idx >= 1; idx-- {
		s.topTree[idx] = nodeHash(s.topTree[2*idx], s.topTree[2*idx+1])
	}
	if walPath != "" {
		f, err := os.OpenFile(walPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
		if err != nil {
			return nil, err
		}
		s.walFile = f
	}
	return s, nil
}

func (s *Shard) Close() error {
	if s.walFile != nil {
		return s.walFile.Close()
	}
	return nil
}

func (s *Shard) BucketForTag(tag [32]byte) uint16 {
	var buf [11 + 32 + 32]byte
	copy(buf[0:11], []byte("TV2X-bucket"))
	copy(buf[11:43], s.RoutingSalt[:])
	copy(buf[43:75], tag[:])
	d := sha256.Sum256(buf[:])
	return binary.BigEndian.Uint16(d[0:2])
}

func (s *Shard) updateBucket(b uint16, tag [32]byte) {
	s.buckets[b] = append(s.buckets[b], tag)
	h := sha256.New()
	var hdr [6]byte
	binary.BigEndian.PutUint16(hdr[0:2], b)
	binary.BigEndian.PutUint32(hdr[2:6], uint32(len(s.buckets[b])))
	h.Write(hdr[:])
	for _, t := range s.buckets[b] {
		h.Write(t[:])
	}
	var root [32]byte
	copy(root[:], h.Sum(nil))
	s.bucketRoots[b] = root

	pos := NumBuckets + int(b)
	s.topTree[pos] = root
	for pos >>= 1; pos >= 1; pos >>= 1 {
		s.topTree[pos] = nodeHash(s.topTree[2*pos], s.topTree[2*pos+1])
	}
}

// LeafHash computes the domain-separated RFC 6962 leaf digest 0x00 || raw.
func LeafHash(raw []byte) [32]byte {
	return leafHash(raw)
}

// MerkleRoot computes the append-only Merkle tree root over leaf digests.
func MerkleRoot(leaves [][32]byte) [32]byte {
	return merkleRoot(leaves)
}

// VerifyPrefixConsistency checks append-only Merkle consistency between (szA, rootA) and (szB, rootB)
// against witnessed leaves: two signed heads failing consistency prove co-issuer equivocation (M3).
func VerifyPrefixConsistency(leaves [][32]byte, szA uint64, rootA [32]byte, szB uint64, rootB [32]byte) bool {
	if szA == szB {
		return rootA == rootB
	}
	maxSz := szA
	if szB > maxSz {
		maxSz = szB
	}
	if uint64(len(leaves)) < maxSz {
		return false
	}
	return merkleRoot(leaves[:szA]) == rootA && merkleRoot(leaves[:szB]) == rootB
}

func merkleRoot(leaves [][32]byte) [32]byte {
	if len(leaves) == 0 {
		return sha256.Sum256([]byte("TV2X-empty-certlog"))
	}
	cur := append([][32]byte(nil), leaves...)
	for len(cur) > 1 {
		next := make([][32]byte, (len(cur)+1)/2)
		for i := 0; i < len(cur); i += 2 {
			if i+1 < len(cur) {
				next[i/2] = nodeHash(cur[i], cur[i+1])
			} else {
				next[i/2] = cur[i]
			}
		}
		cur = next
	}
	return cur[0]
}

// proveInclusionLocked builds the CertLog Merkle inclusion proof for leafIdx in leaves[0:treeSize] (R5-M2).
func proveInclusionLocked(leaves [][32]byte, leafIdx, treeSize int) [][32]byte {
	cur := append([][32]byte(nil), leaves[:treeSize]...)
	idx := leafIdx
	var sibs [][32]byte
	for len(cur) > 1 {
		if idx%2 == 0 {
			if idx+1 < len(cur) {
				sibs = append(sibs, cur[idx+1])
			}
		} else {
			sibs = append(sibs, cur[idx-1])
		}
		next := make([][32]byte, (len(cur)+1)/2)
		for i := 0; i < len(cur); i += 2 {
			if i+1 < len(cur) {
				next[i/2] = nodeHash(cur[i], cur[i+1])
			} else {
				next[i/2] = cur[i]
			}
		}
		cur = next
		idx /= 2
	}
	return sibs
}

// VerifyCertInclusion verifies that raw 1,603 B Cert_log at leafIdx in a tree of size treeSize
// hashes to certLogRoot in a witnessed STH_w (R5-M2).
func VerifyCertInclusion(certLogRoot [32]byte, leafIdx, treeSize uint64, raw []byte, sibs [][32]byte) bool {
	if treeSize == 0 || leafIdx >= treeSize {
		return false
	}
	cur := leafHash(raw)
	idx := leafIdx
	sz := treeSize
	sibPos := 0
	for sz > 1 {
		if idx%2 == 0 {
			if idx+1 < sz {
				if sibPos >= len(sibs) {
					return false
				}
				cur = nodeHash(cur, sibs[sibPos])
				sibPos++
			}
		} else {
			if sibPos >= len(sibs) {
				return false
			}
			cur = nodeHash(sibs[sibPos], cur)
			sibPos++
		}
		idx /= 2
		sz = (sz + 1) / 2
	}
	return sibPos == len(sibs) && cur == certLogRoot
}

func sthDigest(sth STH) [32]byte {
	var msg [4 + 8 + 8 + 1 + 32 + 32 + 32]byte
	binary.BigEndian.PutUint32(msg[0:4], sth.Week)
	binary.BigEndian.PutUint64(msg[4:12], sth.TreeSize)
	binary.BigEndian.PutUint64(msg[12:20], sth.RevSeq)
	if sth.Sealed {
		msg[20] = 1
	}
	copy(msg[21:53], sth.CertLogRoot[:])
	copy(msg[53:85], sth.TagIdxRoot[:])
	copy(msg[85:117], sth.RevEventRoot[:])
	return sha256.Sum256(msg[:])
}

func (s *Shard) signSTHLocked() STH {
	sth := STH{
		Week:         s.Week,
		TreeSize:     uint64(len(s.entries)),
		RevSeq:       s.revSeq,
		Sealed:       s.sealed,
		CertLogRoot:  merkleRoot(s.leafHashes),
		TagIdxRoot:   s.topTree[1],
		RevEventRoot: s.revEventRoot,
	}
	dig := sthDigest(sth)
	r, sigS, _ := ecdsa.Sign(rand.Reader, s.sthKey, dig[:])
	r.FillBytes(sth.SigR[:])
	sigS.FillBytes(sth.SigS[:])
	return sth
}

// ValidateMeta enforces canonical profile metadata before fixing Cert_p (preventing covert metadata tagging, R2-M6).
func ValidateMeta(week uint32, expectedIssuer, issuerDigest [8]byte, startTime32 uint32, durationHrs uint16, class xcrypto.CoverageClass, reqPerm uint32) error {
	if issuerDigest != expectedIssuer {
		return errors.New("log: non-canonical issuer digest in meta")
	}
	if startTime32 != week*604800 || durationHrs != 168 {
		return errors.New("log: non-canonical validityPeriod in meta")
	}
	if class != xcrypto.CoverageBase && class != xcrypto.CoverageOverlay {
		return errors.New("log: non-canonical crlSeries class in meta")
	}
	if reqPerm != 1 {
		return errors.New("log: appPermissions mismatch with proven ent_p")
	}
	return nil
}

// PrecommitSession allocates a session s and returns h_{log,s} = H(d_nc || s || P_{log,s}) BEFORE PCA reveals P_PCA,
// fixing both co-issuer nonces symmetrically and preventing reverse-corruption ROS attacks (R5-M6).
func (s *Shard) PrecommitSession() (uint64, [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	esh := xcrypto.NewEphemeralShare()
	s.nextSessID++
	sid := s.nextSessID
	hLog := NonceCommit(sid, esh.P)
	s.sessions[sid] = &pendingSession{
		kLog: esh.K,
		pLog: esh.P,
		hLog: hLog,
	}
	return sid, hLog
}

// PrecommitBatch pre-allocates n session handles and nonce commitments in one batched round-trip (zero extra RTT, R5-M6).
func (s *Shard) PrecommitBatch(n int) ([]uint64, [][32]byte) {
	sids := make([]uint64, n)
	commits := make([][32]byte, n)
	for i := 0; i < n; i++ {
		sids[i], commits[i] = s.PrecommitSession()
	}
	return sids, commits
}

// OpenSession opens a precommitted session sid after PCA submits (B_iota, P_PCA, pi_dl, meta):
// verifies ValidateMeta, H_z(B_iota, i) == h_{B,iota}, & pi_dl, reserves unique Tag & LV,
// fixes canonical 77 B Cert_p using the precommitted P_{log,sid}, and opens P_{log,sid} (R5-M6).
func (s *Shard) OpenSession(sid uint64, bPub, pPCA xcrypto.Point, proofDL [64]byte, freezeRoot [32]byte, hB [32]byte, week uint32, expectedIssuer, issuerDigest [8]byte, lv xcrypto.WireLV, startTime32 uint32, durationHrs uint16, class xcrypto.CoverageClass, reqPerm uint32, tag [32]byte) (xcrypto.Point, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ps, ok := s.sessions[sid]
	if !ok || ps.opened || ps.spent {
		return xcrypto.Point{}, nil, errors.New("log: unknown or already-opened precommitted session")
	}
	if err := ValidateMeta(week, expectedIssuer, issuerDigest, startTime32, durationHrs, class, reqPerm); err != nil {
		return xcrypto.Point{}, nil, err
	}
	if class == xcrypto.CoverageBase && s.sealed {
		return xcrypto.Point{}, nil, errors.New("log: base cutoff t_freeze(w) already sealed; re-encode as overlay")
	}
	if bPub.X == nil || !xcrypto.P256.IsOnCurve(bPub.X, bPub.Y) {
		return xcrypto.Point{}, nil, errors.New("log: invalid cocoon point B_iota")
	}
	hBExp := xcrypto.HashPointB(bPub, week)
	if hBExp.Bytes() != hB {
		return xcrypto.Point{}, nil, errors.New("log: B_iota does not match verified h_B (M1)")
	}
	if !xcrypto.VerifyPPCA(pPCA, bPub, tag, proofDL) {
		return xcrypto.Point{}, nil, errors.New("log: invalid Schnorr DL proof on P_PCA (M1)")
	}
	if s.blacklist[tag] {
		return xcrypto.Point{}, nil, errors.New("log: tag is on revocation blacklist")
	}
	if _, exists := s.tagToIdx[tag]; exists || s.reservedTags[tag] {
		return xcrypto.Point{}, nil, errors.New("log: duplicate or in-flight quota tag rejected (M4)")
	}
	if _, exists := s.lvToIdx[lv]; exists || s.reservedLVs[lv] {
		return xcrypto.Point{}, nil, errors.New("log: duplicate or in-flight linkage value LV rejected (M3)")
	}

	rctBase := xcrypto.Add(bPub, pPCA)
	rct := xcrypto.Add(rctBase, ps.pLog)
	cert := &xcrypto.CertP{
		IssuerDigest: issuerDigest,
		RCT:          rct,
		LV:           lv,
		Week:         uint16(week),
		StartTime32:  startTime32,
		DurationHrs:  durationHrs,
		Coverage:     class,
		BsmPsid:      0x20,
	}
	certBytes := cert.Encode()

	s.reservedTags[tag] = true
	s.reservedLVs[lv] = true
	ps.opened = true
	ps.certBytes = certBytes
	ps.bPub33 = bPub.Bytes33()
	ps.pPCA33 = pPCA.Bytes33()
	ps.freezeRoot = freezeRoot
	ps.tag = tag
	ps.lv = lv
	ps.proofDL = proofDL
	ps.class = class
	return ps.pLog, certBytes, nil
}

// PrepareSession wraps PrecommitSession + OpenSession for single-call unit test convenience.
func (s *Shard) PrepareSession(bPub, pPCA xcrypto.Point, proofDL [64]byte, freezeRoot [32]byte, hB [32]byte, week uint32, expectedIssuer, issuerDigest [8]byte, lv xcrypto.WireLV, startTime32 uint32, durationHrs uint16, class xcrypto.CoverageClass, reqPerm uint32, tag [32]byte) (uint64, xcrypto.Point, []byte, error) {
	sid, _ := s.PrecommitSession()
	pLog, certBytes, err := s.OpenSession(sid, bPub, pPCA, proofDL, freezeRoot, hB, week, expectedIssuer, issuerDigest, lv, startTime32, durationHrs, class, reqPerm, tag)
	if err != nil {
		return 0, xcrypto.Point{}, nil, err
	}
	return sid, pLog, certBytes, nil
}

// CommitWrite implements Step C3: atomically verifies unspent session, blacklist, and
// shard-wide Tag + LV uniqueness at the commit linearization point, persists 1,603 B
// Cert_log with WAL fsync, updates STH, and ONLY THEN releases r_log.
func (s *Shard) CommitWrite(sid uint64, entry *Entry, replaceOrigTag *[32]byte) (*big.Int, STH, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ps, ok := s.sessions[sid]
	if !ok || !ps.opened || ps.spent {
		return nil, STH{}, errors.New("log: unknown or already-spent session")
	}
	abortSession := func() {
		ps.spent = true
		delete(s.reservedTags, ps.tag)
		delete(s.reservedLVs, ps.lv)
	}
	if ps.class == xcrypto.CoverageBase && s.sealed {
		abortSession()
		return nil, STH{}, errors.New("log: base session straddled cutoff t_freeze(w); abort and re-encode as overlay")
	}
	if s.blacklist[entry.Tag] {
		abortSession()
		return nil, STH{}, errors.New("log: tag blacklisted prior to final release gate")
	}
	if _, exists := s.tagToIdx[entry.Tag]; exists {
		abortSession()
		return nil, STH{}, errors.New("log: duplicate tag at atomic commit")
	}
	if _, exists := s.lvToIdx[entry.LV]; exists {
		abortSession()
		return nil, STH{}, errors.New("log: duplicate LV at atomic commit")
	}
	if string(entry.CertBytes) != string(ps.certBytes) || entry.BPub33 != ps.bPub33 || entry.PPCA33 != ps.pPCA33 ||
		entry.FreezeRoot != ps.freezeRoot || entry.Tag != ps.tag || entry.LV != ps.lv || entry.ProofDL != ps.proofDL {
		return nil, STH{}, errors.New("log: entry does not match fixed session template")
	}
	var caud xcrypto.AuditCiphertext
	if _, err := caud.U.SetBytes(entry.CAud[0:32]); err != nil || !xcrypto.VerifyAuditKEM(caud.U, entry.CertBytes, entry.Tag, entry.ProofAud) {
		abortSession()
		return nil, STH{}, errors.New("log: invalid C_aud KEM Schnorr PoK pi_aud")
	}

	if replaceOrigTag != nil {
		origIdx, exists := s.tagToIdx[*replaceOrigTag]
		if !exists {
			abortSession()
			return nil, STH{}, errors.New("log: replacement references non-existent original tag")
		}
		if s.acked[*replaceOrigTag] {
			abortSession()
			return nil, STH{}, errors.New("log: cannot replace receipt-acknowledged certificate")
		}
		if s.orphanSpent[*replaceOrigTag] {
			abortSession()
			return nil, STH{}, errors.New("log: undelivered replacement eligibility already spent")
		}
		s.orphanSpent[*replaceOrigTag] = true
		origEntry := s.entries[origIdx]
		s.denyLV[origEntry.LV] = struct{}{}
		s.denyDig[sha256.Sum256(origEntry.CertBytes)] = struct{}{}
	}

	raw := entry.Serialize1507()
	if s.walFile != nil {
		if _, err := s.walFile.Write(raw); err != nil {
			return nil, STH{}, err
		}
		if err := s.walFile.Sync(); err != nil {
			return nil, STH{}, err
		}
	}

	idx := len(s.entries)
	s.entries = append(s.entries, entry)
	s.leafHashes = append(s.leafHashes, leafHash(raw))
	s.tagToIdx[entry.Tag] = idx
	s.lvToIdx[entry.LV] = idx
	delete(s.reservedTags, ps.tag)
	delete(s.reservedLVs, ps.lv)
	s.updateBucket(s.BucketForTag(entry.Tag), entry.Tag)

	if entry.Class == xcrypto.CoverageOverlay {
		s.posOverlay[sha256.Sum256(entry.CertBytes)] = struct{}{}
	}
	s.overlaySeq++
	ps.spent = true

	e := xcrypto.HashCert(entry.CertBytes)
	rLog := s.Issuer.ReconstructionShare(e, ps.kLog)
	sth := s.signSTHLocked()
	entry.WitnessSTH = sth
	entry.LeafIdx = uint64(idx)
	entry.InclSiblings = proveInclusionLocked(s.leafHashes, idx, len(s.leafHashes))
	return rLog, sth, nil
}

// EncPubKey returns PK_Log used by vehicles to end-to-end encrypt LOP-relayed receipts and bucket queries.
func (s *Shard) EncPubKey() *ecdsa.PublicKey {
	return &s.encKey.PublicKey
}

// SubmitEncryptedReceipt decrypts a fixed-length padded LOP-relayed receipt under sk_Log and records it (Step C4).
func (s *Shard) SubmitEncryptedReceipt(encRcpt []byte, qJoint xcrypto.Point) error {
	tag, rct, sig, err := xcrypto.DecryptLOPReceipt(s.encKey, encRcpt)
	if err != nil {
		return err
	}
	return s.SubmitReceipt(tag, rct, qJoint, sig)
}

// SubmitReceipt records a verified HSM delivery receipt sigma_rcpt (Step C4).
func (s *Shard) SubmitReceipt(tag [32]byte, rct xcrypto.Point, qJoint xcrypto.Point, sig [64]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx, ok := s.tagToIdx[tag]
	if !ok {
		return errors.New("log: unknown tag for receipt")
	}
	if s.orphanSpent[tag] {
		return errors.New("log: entry already replaced")
	}
	entry := s.entries[idx]
	if !xcrypto.VerifyReceipt(entry.CertBytes, rct, qJoint, tag, sig) {
		return errors.New("log: invalid receipt signature")
	}
	s.acked[tag] = true
	return nil
}

// InstallBlacklist atomically installs the 2N-slot tag blacklist T^rev_w, appends to the Merkle revocation log, and freezes n_rk.
func (s *Shard) InstallBlacklist(nrk [32]byte, tags [][32]byte) []*Entry {
	s.mu.Lock()
	defer s.mu.Unlock()

	hEv := sha256.New()
	hEv.Write(nrk[:])
	s.frozenNRK[nrk] = true
	var matched []*Entry
	for _, t := range tags {
		hEv.Write(t[:])
		s.blacklist[t] = true
		if idx, ok := s.tagToIdx[t]; ok {
			matched = append(matched, s.entries[idx])
		}
	}
	s.revLeaves = append(s.revLeaves, leafHash(hEv.Sum(nil)))
	s.revSeq++
	s.revEventRoot = merkleRoot(s.revLeaves)
	return matched
}

// SealBaseCutoff closes pre-epoch base issuance at t_freeze(w) and returns a signed sealed STH_w.
func (s *Shard) SealBaseCutoff() STH {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sealed = true
	return s.signSTHLocked()
}

// IsSealed reports whether shard w has passed base cutoff t_freeze(w).
func (s *Shard) IsSealed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sealed
}

// CertLeaves returns a copy of the append-only CertLog Merkle leaf digests for consistency verification.
func (s *Shard) CertLeaves() [][32]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][32]byte(nil), s.leafHashes...)
}

// RevLeaves returns a copy of the append-only revocation-event Merkle leaves for consistency verification.
func (s *Shard) RevLeaves() [][32]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][32]byte(nil), s.revLeaves...)
}

// RevSeq returns the monotonic count of installed revocation events in shard w.
func (s *Shard) RevSeq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revSeq
}

// DeltaSets returns copies of the shard's replaced-precursor deny sets (LVs and certificate digests).
func (s *Shard) DeltaSets() (map[xcrypto.WireLV]bool, map[[32]byte]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dlv := make(map[xcrypto.WireLV]bool, len(s.denyLV))
	for k := range s.denyLV {
		dlv[k] = true
	}
	ddig := make(map[[32]byte]bool, len(s.denyDig))
	for k := range s.denyDig {
		ddig[k] = true
	}
	return dlv, ddig
}

// RevEventRoot returns the cumulative cryptographic root of installed T^rev_w revocation events (R5-M3).
func (s *Shard) RevEventRoot() [32]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revEventRoot
}

// QueryBucketEncrypted decrypts a fixed-length LOP-relayed bucket query under sk_Log and returns a padded AES-GCM reply.
func (s *Shard) QueryBucketEncrypted(encReq []byte) ([]byte, error) {
	b, replyKey, err := xcrypto.DecryptLOPBucketQuery(s.encKey, encReq)
	if err != nil {
		return nil, err
	}
	sub, path := s.QueryBucket(b)
	return xcrypto.EncryptLOPBucketReply(replyKey, sub, path)
}

// QueryBucket fetches a bucket sub-log and its 16-level Merkle path in TagIndex (Self-Monitoring & Quorum Tag Audit).
func (s *Shard) QueryBucket(b uint16) ([][32]byte, [16][32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sub := append([][32]byte(nil), s.buckets[b]...)
	var path [16][32]byte
	pos := NumBuckets + int(b)
	for lvl := 0; lvl < 16; lvl++ {
		path[lvl] = s.topTree[pos^1]
		pos >>= 1
	}
	return sub, path
}

// LatestSTH returns the current signed tree head STH_w of the shard.
func (s *Shard) LatestSTH() STH {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.signSTHLocked()
}

// VerifySTH verifies the shard's ECDSA signature over STH_w.
func (s *Shard) VerifySTH(sth STH) bool {
	dig := sthDigest(sth)
	r := new(big.Int).SetBytes(sth.SigR[:])
	sigS := new(big.Int).SetBytes(sth.SigS[:])
	return ecdsa.Verify(&s.sthKey.PublicKey, dig[:], r, sigS)
}

// VerifyBucketProof cryptographically verifies a TagIndex bucket sub-log and 16-level Merkle path
// against a witnessed TagIdxRoot in STH_w (R3-M3 verifiable tag-path availability).
func VerifyBucketProof(tagIdxRoot [32]byte, b uint16, sub [][32]byte, path [16][32]byte) bool {
	var root [32]byte
	if len(sub) == 0 {
		var hdr [10]byte
		binary.BigEndian.PutUint16(hdr[0:2], b)
		root = sha256.Sum256(hdr[:])
	} else {
		h := sha256.New()
		var hdr [6]byte
		binary.BigEndian.PutUint16(hdr[0:2], b)
		binary.BigEndian.PutUint32(hdr[2:6], uint32(len(sub)))
		h.Write(hdr[:])
		for _, t := range sub {
			h.Write(t[:])
		}
		copy(root[:], h.Sum(nil))
	}
	cur := root
	idx := int(b)
	for lvl := 0; lvl < 16; lvl++ {
		if idx&1 == 0 {
			cur = nodeHash(cur, path[lvl])
		} else {
			cur = nodeHash(path[lvl], cur)
		}
		idx >>= 1
	}
	return cur == tagIdxRoot
}

// CorruptBucketForTest tampers with a bucket sub-log without updating topTree (simulating a rogue Log
// omitting a tag from TagIndex against a previously witnessed STH_w, R3-M3).
func (s *Shard) CorruptBucketForTest(b uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buckets[b]) > 0 {
		s.buckets[b] = s.buckets[b][:len(s.buckets[b])-1]
	} else {
		var fake [32]byte
		fake[0] = 0xaa
		s.buckets[b] = append(s.buckets[b], fake)
	}
}

// OmitTagIndexKeepValidSTHForTest simulates the exact R5-M2 attack: a rogue Log keeps E* in CertLog
// (with valid CertLog inclusion proof!) while omitting E*.Tag from TagIndex AND recomputing a valid TagIdxRoot
// so VerifyBucketProof still passes against LatestSTH()!
func (s *Shard) OmitTagIndexKeepValidSTHForTest(b uint16, omitTag [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tagToIdx, omitTag)
	filtered := s.buckets[b][:0]
	for _, t := range s.buckets[b] {
		if t != omitTag {
			filtered = append(filtered, t)
		}
	}
	s.buckets[b] = filtered
	if len(s.buckets[b]) == 0 {
		var hdr [10]byte
		binary.BigEndian.PutUint16(hdr[0:2], b)
		s.bucketRoots[b] = sha256.Sum256(hdr[:])
	} else {
		h := sha256.New()
		var hdr [6]byte
		binary.BigEndian.PutUint16(hdr[0:2], b)
		binary.BigEndian.PutUint32(hdr[2:6], uint32(len(s.buckets[b])))
		h.Write(hdr[:])
		for _, t := range s.buckets[b] {
			h.Write(t[:])
		}
		copy(s.bucketRoots[b][:], h.Sum(nil))
	}
	pos := NumBuckets + int(b)
	s.topTree[pos] = s.bucketRoots[b]
	for pos >>= 1; pos >= 1; pos >>= 1 {
		s.topTree[pos] = nodeHash(s.topTree[2*pos], s.topTree[2*pos+1])
	}
}

func (s *Shard) Entries() []*Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*Entry(nil), s.entries...)
}
