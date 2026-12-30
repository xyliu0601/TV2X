package xcrypto

import (
	"crypto/aes"
	"crypto/sha256"
	"encoding/binary"
)

const SeedLen = 16

type WireLV [9]byte

func NextSeed(laID uint8, seed []byte) []byte {
	h := sha256.New()
	h.Write([]byte{laID})
	h.Write(seed)
	out := h.Sum(nil)
	return out[:SeedLen]
}

func SeedAt(laID uint8, seed0 []byte, i0, i uint32) []byte {
	s := append([]byte(nil), seed0...)
	for w := i0; w < i; w++ {
		s = NextSeed(laID, s)
	}
	return s
}

// PLV derives pre-linkage value plv^x_{i,j} directly under weekly seed seedI via Davies-Meyer AES-128
// on (laID || j), matching standard SCMS [4] so legacy IEEE 1609.2 seed CRLs expand identically.
func PLV(laID uint8, seedI []byte, j uint32) [SeedLen]byte {
	blk, err := aes.NewCipher(seedI)
	if err != nil {
		panic(err)
	}
	var x [16]byte
	x[0] = laID
	binary.BigEndian.PutUint32(x[1:5], j)
	var c [16]byte
	blk.Encrypt(c[:], x[:])
	var plv [SeedLen]byte
	for k := 0; k < SeedLen; k++ {
		plv[k] = c[k] ^ x[k]
	}
	return plv
}

func LinkageValueWire(plv1, plv2 [SeedLen]byte) WireLV {
	var out WireLV
	for k := 0; k < 9; k++ {
		out[k] = plv1[k] ^ plv2[k]
	}
	return out
}
