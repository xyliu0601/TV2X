// Package forest implements the EA's two-level sparse MiMC Merkle Credential Forest.
package forest

import (
	"errors"
	"math/big"
	"sort"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
)

func Hash2(l, r fr.Element) fr.Element {
	h := mimc.NewMiMC()
	lb := l.Bytes()
	rb := r.Bytes()
	h.Write(lb[:])
	h.Write(rb[:])
	var out fr.Element
	out.SetBytes(h.Sum(nil))
	return out
}

// Commit computes C_m = MiMC(ID, h_id, LCI_1, LCI_2, rk_{e,0}, ent, rho).
func Commit(id, hID, lci1, lci2, rk, ent, rho fr.Element) fr.Element {
	h := mimc.NewMiMC()
	for _, e := range []fr.Element{id, hID, lci1, lci2, rk, ent, rho} {
		b := e.Bytes()
		h.Write(b[:])
	}
	var out fr.Element
	out.SetBytes(h.Sum(nil))
	return out
}

type tree struct {
	height int
	zero   []fr.Element
	nodes  []map[int]fr.Element
}

func newTree(height int) *tree {
	t := &tree{height: height}
	t.zero = make([]fr.Element, height+1)
	for lvl := 1; lvl <= height; lvl++ {
		t.zero[lvl] = Hash2(t.zero[lvl-1], t.zero[lvl-1])
	}
	t.nodes = make([]map[int]fr.Element, height+1)
	for lvl := 0; lvl <= height; lvl++ {
		t.nodes[lvl] = make(map[int]fr.Element)
	}
	return t
}

func (t *tree) get(lvl, idx int) fr.Element {
	if v, ok := t.nodes[lvl][idx]; ok {
		return v
	}
	return t.zero[lvl]
}

func (t *tree) set(idx int, v fr.Element) {
	t.nodes[0][idx] = v
	for lvl := 1; lvl <= t.height; lvl++ {
		idx >>= 1
		t.nodes[lvl][idx] = Hash2(t.get(lvl-1, 2*idx), t.get(lvl-1, 2*idx+1))
	}
}

func (t *tree) root() fr.Element { return t.get(t.height, 0) }

func (t *tree) path(idx int) ([]fr.Element, []int) {
	sib := make([]fr.Element, t.height)
	bits := make([]int, t.height)
	for lvl := 0; lvl < t.height; lvl++ {
		bits[lvl] = idx & 1
		sib[lvl] = t.get(lvl, idx^1)
		idx >>= 1
	}
	return sib, bits
}

type Forest struct {
	SubHeight int
	TopHeight int
	subs      []*tree
	top       *tree
	nextID    int
	index     map[fr.Element]int
}

func New(subHeight, topHeight int) *Forest {
	return &Forest{
		SubHeight: subHeight,
		TopHeight: topHeight,
		top:       newTree(topHeight),
		index:     make(map[fr.Element]int),
	}
}

func (f *Forest) Capacity() int { return 1 << (f.SubHeight + f.TopHeight) }

func (f *Forest) Insert(cm fr.Element) (int, error) {
	if f.nextID >= f.Capacity() {
		return 0, errors.New("forest full")
	}
	k := f.nextID >> f.SubHeight
	for len(f.subs) <= k {
		f.subs = append(f.subs, newTree(f.SubHeight))
		f.top.set(len(f.subs)-1, f.subs[len(f.subs)-1].root())
	}
	leaf := f.nextID & ((1 << f.SubHeight) - 1)
	f.subs[k].set(leaf, cm)
	f.top.set(k, f.subs[k].root())
	f.index[cm] = f.nextID
	f.nextID++
	return f.nextID - 1, nil
}

func (f *Forest) Remove(cm fr.Element) error {
	idx, ok := f.index[cm]
	if !ok {
		return errors.New("commitment not found")
	}
	k := idx >> f.SubHeight
	leaf := idx & ((1 << f.SubHeight) - 1)
	var zero fr.Element
	f.subs[k].set(leaf, zero)
	f.top.set(k, f.subs[k].root())
	delete(f.index, cm)
	return nil
}

func (f *Forest) Root() fr.Element { return f.top.root() }

func (f *Forest) Path(cm fr.Element) ([]fr.Element, []int, error) {
	idx, ok := f.index[cm]
	if !ok {
		return nil, nil, errors.New("commitment not found")
	}
	k := idx >> f.SubHeight
	leaf := idx & ((1 << f.SubHeight) - 1)
	sib1, bits1 := f.subs[k].path(leaf)
	sib2, bits2 := f.top.path(k)
	return append(sib1, sib2...), append(bits1, bits2...), nil
}

func VerifyPath(leaf fr.Element, sib []fr.Element, bits []int, root fr.Element) bool {
	cur := leaf
	for i := range sib {
		if bits[i] == 1 {
			cur = Hash2(sib[i], cur)
		} else {
			cur = Hash2(cur, sib[i])
		}
	}
	return cur.Equal(&root)
}

// FreezeTree maintains a sorted interval MiMC Merkle tree over frozen identity handles h_id
// to support O(log |R_frz|) zero-knowledge non-membership proofs (l_low < h_id < l_high).
type FreezeTree struct {
	Height   int
	tr       *tree
	cuts     []fr.Element // strictly ascending boundary points starting at 0 and ending at p_r - 1
	version  uint32
	roots    map[uint32]fr.Element
	archived map[[32]byte]bool // append-only archive of all historical R_freeze root digests (never deleted across pruning)
}

func frCmp(a, b fr.Element) int {
	var ab, bb big.Int
	a.BigInt(&ab)
	b.BigInt(&bb)
	return ab.Cmp(&bb)
}

func NewFreezeTree(height int) *FreezeTree {
	var zero, maxVal fr.Element
	maxBig := new(big.Int).Sub(fr.Modulus(), big.NewInt(1))
	maxVal.SetBigInt(maxBig)

	ft := &FreezeTree{
		Height:   height,
		tr:       newTree(height),
		cuts:     []fr.Element{zero, maxVal},
		roots:    make(map[uint32]fr.Element),
		archived: make(map[[32]byte]bool),
	}
	ft.tr.set(0, Hash2(zero, maxVal))
	r0 := ft.tr.root()
	ft.roots[0] = r0
	ft.archived[r0.Bytes()] = true
	return ft
}

func (ft *FreezeTree) Root() fr.Element { return ft.tr.root() }

func (ft *FreezeTree) RootBytes() [32]byte {
	r := ft.tr.root()
	return r.Bytes()
}

func (ft *FreezeTree) Version() uint32 { return ft.version }

func (ft *FreezeTree) RootAt(ver uint32) (fr.Element, bool) {
	r, ok := ft.roots[ver]
	return r, ok
}

// HasArchivedRootBytes checks whether a 32 B freeze-root digest belongs to the append-only historical root archive.
func (ft *FreezeTree) HasArchivedRootBytes(rb [32]byte) bool {
	return ft.archived[rb]
}

// Freeze inserts h_id into the sorted cutpoint list and updates the two adjacent interval leaves.
func (ft *FreezeTree) Freeze(hID fr.Element) error {
	idx := sort.Search(len(ft.cuts), func(i int) bool {
		return frCmp(ft.cuts[i], hID) >= 0
	})
	if idx < len(ft.cuts) && ft.cuts[idx].Equal(&hID) {
		return nil // already frozen
	}
	if idx == 0 || idx >= len(ft.cuts) {
		return errors.New("freeze_tree: handle out of open field range (0, p_r-1)")
	}
	if len(ft.cuts) >= (1 << ft.Height) {
		return errors.New("freeze_tree: capacity exceeded")
	}

	// Split interval [cuts[idx-1], cuts[idx]] -> [cuts[idx-1], hID] and [hID, cuts[idx]]
	ft.cuts = append(ft.cuts, fr.Element{})
	copy(ft.cuts[idx+1:], ft.cuts[idx:])
	ft.cuts[idx] = hID

	// Rebuild affected suffix of interval leaves (small in revocation sets)
	for k := idx - 1; k < len(ft.cuts)-1; k++ {
		ft.tr.set(k, Hash2(ft.cuts[k], ft.cuts[k+1]))
	}
	ft.version++
	r := ft.tr.root()
	ft.roots[ft.version] = r
	ft.archived[r.Bytes()] = true
	return nil
}

// NonMemPath returns the unique adjacent interval (l_low < h_id < l_high) and its Merkle path.
func (ft *FreezeTree) NonMemPath(hID fr.Element) (lLow, lHigh fr.Element, sib []fr.Element, bits []int, err error) {
	idx := sort.Search(len(ft.cuts), func(i int) bool {
		return frCmp(ft.cuts[i], hID) >= 0
	})
	if idx < len(ft.cuts) && ft.cuts[idx].Equal(&hID) {
		return lLow, lHigh, nil, nil, errors.New("freeze_tree: identity handle is frozen")
	}
	if idx == 0 || idx >= len(ft.cuts) {
		return lLow, lHigh, nil, nil, errors.New("freeze_tree: handle out of range")
	}
	leafIdx := idx - 1
	lLow = ft.cuts[leafIdx]
	lHigh = ft.cuts[leafIdx+1]
	sib, bits = ft.tr.path(leafIdx)
	return lLow, lHigh, sib, bits, nil
}
