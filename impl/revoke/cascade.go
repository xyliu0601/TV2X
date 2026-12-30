// Package revoke implements TV2X's closed-universe Cascading Bloom Filter
// (CRLite-style) over 9-byte IEEE 1609.2 public linkage values (WireLV).
// Uses contiguous [9]byte slices and stack-allocated SHA-256 hashing so
// regional-scale universes (|U_w| = 2*10^8) compile cleanly within laptop RAM
// with zero heap allocations per lookup.
package revoke

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"runtime"
	"sync"

	"tv2x/xcrypto"
)

type bloomFilter struct {
	bits []uint64
	m    uint64
	k    uint32
}

func newBloom(n int, p float64) *bloomFilter {
	if n < 1 {
		n = 1
	}
	m := uint64(math.Ceil(-float64(n) * math.Log(p) / (math.Ln2 * math.Ln2)))
	if m < 64 {
		m = 64
	}
	k := uint32(math.Round(float64(m) / float64(n) * math.Ln2))
	if k < 1 {
		k = 1
	}
	return &bloomFilter{bits: make([]uint64, (m+63)/64), m: m, k: k}
}

// indices9 computes double-hashing seeds for a 9-byte WireLV with zero heap allocation.
func indices9(item xcrypto.WireLV, level uint32) (uint64, uint64) {
	var buf [13]byte
	binary.BigEndian.PutUint32(buf[0:4], level)
	copy(buf[4:13], item[:])
	d := sha256.Sum256(buf[:])
	return binary.BigEndian.Uint64(d[0:8]), binary.BigEndian.Uint64(d[8:16]) | 1
}

func (b *bloomFilter) add(item xcrypto.WireLV, level uint32) {
	h1, h2 := indices9(item, level)
	for i := uint32(0); i < b.k; i++ {
		pos := (h1 + uint64(i)*h2) % b.m
		b.bits[pos/64] |= 1 << (pos % 64)
	}
}

func (b *bloomFilter) test(item xcrypto.WireLV, level uint32) bool {
	h1, h2 := indices9(item, level)
	for i := uint32(0); i < b.k; i++ {
		pos := (h1 + uint64(i)*h2) % b.m
		if b.bits[pos/64]&(1<<(pos%64)) == 0 {
			return false
		}
	}
	return true
}

func (b *bloomFilter) sizeBytes() int { return len(b.bits) * 8 }

const MaxCascadeLayers = 32

type Cascade struct {
	layers          []*bloomFilter
	terminal        map[xcrypto.WireLV]struct{}
	terminalRevoked bool
}

// Build constructs a false-positive-free, false-negative-free Cascading Bloom Filter
// partitioning the closed weekly universe U_w = R U S (where S = U_w \ R).
func Build(revoked, valid []xcrypto.WireLV) *Cascade {
	c := &Cascade{}
	include, exclude := revoked, valid
	level := uint32(0)
	for len(include) > 0 {
		if int(level) >= MaxCascadeLayers {
			c.terminal = make(map[xcrypto.WireLV]struct{}, len(include))
			for _, x := range include {
				c.terminal[x] = struct{}{}
			}
			c.terminalRevoked = level%2 == 0
			break
		}
		var p float64
		if level == 0 {
			p = float64(len(include)) / (math.Sqrt2 * float64(len(exclude)+1))
			if p > 0.5 {
				p = 0.5
			}
			if p < 1e-6 {
				p = 1e-6
			}
		} else {
			p = 0.5
		}
		bf := newBloom(len(include), p)
		for _, x := range include {
			bf.add(x, level)
		}
		var fps []xcrypto.WireLV
		if len(exclude) >= 2_000_000 {
			nw := runtime.GOMAXPROCS(0)
			chunks := make([][]xcrypto.WireLV, nw)
			var wg sync.WaitGroup
			step := (len(exclude) + nw - 1) / nw
			for w := 0; w < nw; w++ {
				start := w * step
				if start >= len(exclude) {
					break
				}
				end := start + step
				if end > len(exclude) {
					end = len(exclude)
				}
				wg.Add(1)
				ww, s0, e0 := w, start, end
				go func() {
					defer wg.Done()
					var local []xcrypto.WireLV
					for idx := s0; idx < e0; idx++ {
						if bf.test(exclude[idx], level) {
							local = append(local, exclude[idx])
						}
					}
					chunks[ww] = local
				}()
			}
			wg.Wait()
			totalFP := 0
			for _, ch := range chunks {
				totalFP += len(ch)
			}
			fps = make([]xcrypto.WireLV, 0, totalFP)
			for _, ch := range chunks {
				fps = append(fps, ch...)
			}
		} else {
			for _, x := range exclude {
				if bf.test(x, level) {
					fps = append(fps, x)
				}
			}
		}
		c.layers = append(c.layers, bf)
		include, exclude = fps, include
		level++
	}
	return c
}

// Revoked performs bounded-depth O(d_max + log|D_res|) onboard membership query over U_w.
func (c *Cascade) Revoked(item xcrypto.WireLV) bool {
	for level, bf := range c.layers {
		if !bf.test(item, uint32(level)) {
			return level%2 == 1
		}
	}
	if len(c.terminal) != 0 {
		if _, ok := c.terminal[item]; ok {
			return c.terminalRevoked
		}
		return len(c.layers)%2 == 1
	}
	return len(c.layers)%2 == 1
}

func (c *Cascade) Layers() int      { return len(c.layers) }
func (c *Cascade) ResidualLen() int { return len(c.terminal) }

func (c *Cascade) SizeBytes() int {
	total := 0
	for _, bf := range c.layers {
		total += bf.sizeBytes()
	}
	total += len(c.terminal) * 9
	return total
}

// Digest computes a deterministic SHA-256 commitment BF_root over all CascadeBF bit-arrays.
func (c *Cascade) Digest() [32]byte {
	h := sha256.New()
	var hdr [12]byte
	for _, bf := range c.layers {
		binary.BigEndian.PutUint64(hdr[0:8], bf.m)
		binary.BigEndian.PutUint32(hdr[8:12], bf.k)
		h.Write(hdr[:])
		var w [8]byte
		for _, word := range bf.bits {
			binary.BigEndian.PutUint64(w[:], word)
			h.Write(w[:])
		}
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SnapshotVerifier combines CascadeBF with signed mid-week positive and delta overlays.
type SnapshotVerifier struct {
	Seq     uint64
	Base    *Cascade
	PosSet  map[[32]byte]struct{}
	DenyLV  map[xcrypto.WireLV]struct{}
	DenyDig map[[32]byte]struct{}
}

func (sv *SnapshotVerifier) IsCertificateUsable(certDigest [32]byte, lv xcrypto.WireLV, class xcrypto.CoverageClass) bool {
	if _, denied := sv.DenyDig[certDigest]; denied {
		return false
	}
	if _, denied := sv.DenyLV[lv]; denied {
		return false
	}
	if class == xcrypto.CoverageOverlay {
		_, ok := sv.PosSet[certDigest]
		return ok
	}
	return !sv.Base.Revoked(lv)
}
