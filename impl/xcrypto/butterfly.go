package xcrypto

import (
	"crypto/aes"
	"crypto/rand"
	"encoding/binary"
	"math/big"
)

type Caterpillar struct {
	Sec    *big.Int
	Pub    Point
	Expand [16]byte
}

func NewCaterpillar() *Caterpillar {
	sec := RandScalar()
	c := &Caterpillar{Sec: sec, Pub: BaseMult(sec)}
	if _, err := rand.Read(c.Expand[:]); err != nil {
		panic(err)
	}
	return c
}

func butterflyBlockInput(iota uint64, block uint8) [16]byte {
	var in [16]byte
	binary.BigEndian.PutUint64(in[:8], iota)
	in[15] = block
	return in
}

func (c *Caterpillar) f(iota uint64) *big.Int {
	blk, err := aes.NewCipher(c.Expand[:])
	if err != nil {
		panic(err)
	}
	var out [32]byte
	in0 := butterflyBlockInput(iota, 0)
	in1 := butterflyBlockInput(iota, 1)
	blk.Encrypt(out[:16], in0[:])
	blk.Encrypt(out[16:], in1[:])
	v := new(big.Int).SetBytes(out[:])
	return v.Mod(v, p256N)
}

func (c *Caterpillar) CocoonPub(iota uint64) Point {
	return Add(c.Pub, BaseMult(c.f(iota)))
}

func (c *Caterpillar) CocoonSec(iota uint64) *big.Int {
	s := new(big.Int).Add(c.Sec, c.f(iota))
	return s.Mod(s, p256N)
}
