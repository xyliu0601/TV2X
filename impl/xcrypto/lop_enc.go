package xcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const (
	lopReceiptPlainLen       = 160 // 32 B tag + 33 B RCT + 64 B sig + 31 B zero pad
	EncryptedLOPReceiptLen   = 33 + 12 + lopReceiptPlainLen + 16
	lopBucketReqPlainLen     = 64 // 2 B bucketID + 32 B ephemeral replyKey + 30 B zero pad
	EncryptedLOPBucketReqLen = 33 + 12 + lopBucketReqPlainLen + 16
	// FixedLOPBucketCapEntries pads every bucket reply to a constant per-shard ceiling (mu_B + 6*sigma_B;
	// 3,384 records = 135.9 KB at 2e8 entries; 128 records in small prototype shards) so all replies have identical length.
	FixedLOPBucketCapEntries  = 128
	fixedLOPBucketReplyPlain  = 4 + 16*32 + FixedLOPBucketCapEntries*32
	EncryptedLOPBucketRespLen = 12 + fixedLOPBucketReplyPlain + 16
)

func deriveLOPECIESKey(domain string, sharedXBytes []byte, ephPub33, recipPub33 [33]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(sharedXBytes)
	h.Write(ephPub33[:])
	h.Write(recipPub33[:])
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

func eciesSealFixed(domain string, recip *ecdsa.PublicKey, plain []byte) ([]byte, error) {
	if recip == nil || recip.X == nil || !P256.IsOnCurve(recip.X, recip.Y) {
		return nil, errors.New("lop_enc: invalid recipient P-256 public key")
	}
	ephK := RandScalar()
	ephPub := BaseMult(ephK)
	eph33 := ephPub.Bytes33()
	recip33 := (Point{recip.X, recip.Y}).Bytes33()
	sx, _ := P256.ScalarMult(recip.X, recip.Y, ephK.Bytes())
	var sxBytes [32]byte
	sx.FillBytes(sxBytes[:])
	key := deriveLOPECIESKey(domain, sxBytes[:], eph33, recip33)

	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 33+12+len(plain)+16)
	out = append(out, eph33[:]...)
	out = append(out, nonce[:]...)
	out = gcm.Seal(out, nonce[:], plain, eph33[:])
	return out, nil
}

func eciesOpenFixed(domain string, priv *ecdsa.PrivateKey, env []byte, expectedLen int) ([]byte, error) {
	if priv == nil || len(env) != expectedLen {
		return nil, errors.New("lop_enc: invalid envelope length or nil key")
	}
	var eph33 [33]byte
	copy(eph33[:], env[0:33])
	ephPt, err := PointFromBytes(eph33[:])
	if err != nil {
		return nil, err
	}
	recip33 := (Point{priv.PublicKey.X, priv.PublicKey.Y}).Bytes33()
	sx, _ := P256.ScalarMult(ephPt.X, ephPt.Y, priv.D.Bytes())
	var sxBytes [32]byte
	sx.FillBytes(sxBytes[:])
	key := deriveLOPECIESKey(domain, sxBytes[:], eph33, recip33)

	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, env[33:45], env[45:], eph33[:])
}

// EncryptLOPReceipt encrypts (Tag_iota, RCT, sigma_rcpt) to PK_Log in a fixed 221-byte padded IND-CCA envelope
// so a corrupt LOP sees only constant-size ciphertexts and cannot read or link Tag_iota.
func EncryptLOPReceipt(logPub *ecdsa.PublicKey, tag [32]byte, rct Point, sig [64]byte) ([]byte, error) {
	var plain [lopReceiptPlainLen]byte
	rct33 := rct.Bytes33()
	copy(plain[0:32], tag[:])
	copy(plain[32:65], rct33[:])
	copy(plain[65:129], sig[:])
	return eciesSealFixed("TV2X-LOP-Rcpt-v1", logPub, plain[:])
}

// DecryptLOPReceipt verifies and decrypts a fixed 221-byte LOP receipt envelope at the Log.
func DecryptLOPReceipt(logPriv *ecdsa.PrivateKey, env []byte) ([32]byte, Point, [64]byte, error) {
	var zeroTag [32]byte
	var zeroSig [64]byte
	plain, err := eciesOpenFixed("TV2X-LOP-Rcpt-v1", logPriv, env, EncryptedLOPReceiptLen)
	if err != nil {
		return zeroTag, Point{}, zeroSig, err
	}
	for i := 129; i < lopReceiptPlainLen; i++ {
		if plain[i] != 0 {
			return zeroTag, Point{}, zeroSig, errors.New("lop_enc: non-zero receipt padding")
		}
	}
	var tag [32]byte
	var rct33 [33]byte
	var sig [64]byte
	copy(tag[:], plain[0:32])
	copy(rct33[:], plain[32:65])
	copy(sig[:], plain[65:129])
	rct, err := PointFromBytes(rct33[:])
	if err != nil {
		return zeroTag, Point{}, zeroSig, err
	}
	return tag, rct, sig, nil
}

// EncryptLOPBucketQuery encrypts bucket ID b and a fresh ephemeral 32 B reply key to PK_Log in a fixed 125-byte envelope.
func EncryptLOPBucketQuery(logPub *ecdsa.PublicKey, bucketID uint16) ([]byte, [32]byte, error) {
	var replyKey [32]byte
	if _, err := rand.Read(replyKey[:]); err != nil {
		return nil, replyKey, err
	}
	var plain [lopBucketReqPlainLen]byte
	binary.BigEndian.PutUint16(plain[0:2], bucketID)
	copy(plain[2:34], replyKey[:])
	env, err := eciesSealFixed("TV2X-LOP-BucketReq-v1", logPub, plain[:])
	return env, replyKey, err
}

// DecryptLOPBucketQuery decrypts a fixed 125-byte bucket query envelope at the Log.
func DecryptLOPBucketQuery(logPriv *ecdsa.PrivateKey, env []byte) (uint16, [32]byte, error) {
	var zeroKey [32]byte
	plain, err := eciesOpenFixed("TV2X-LOP-BucketReq-v1", logPriv, env, EncryptedLOPBucketReqLen)
	if err != nil {
		return 0, zeroKey, err
	}
	for i := 34; i < lopBucketReqPlainLen; i++ {
		if plain[i] != 0 {
			return 0, zeroKey, errors.New("lop_enc: non-zero bucket query padding")
		}
	}
	b := binary.BigEndian.Uint16(plain[0:2])
	var replyKey [32]byte
	copy(replyKey[:], plain[2:34])
	return b, replyKey, nil
}

// EncryptLOPBucketReply pads (sub, path) to a constant per-shard ceiling so every bucket reply has identical byte length.
func EncryptLOPBucketReply(replyKey [32]byte, sub [][32]byte, path [16][32]byte) ([]byte, error) {
	if len(sub) > FixedLOPBucketCapEntries {
		return nil, errors.New("lop_enc: bucket occupancy exceeds configured fixed reply cap")
	}
	plain := make([]byte, fixedLOPBucketReplyPlain)
	binary.BigEndian.PutUint32(plain[0:4], uint32(len(sub)))
	off := 4
	for i := 0; i < 16; i++ {
		copy(plain[off:off+32], path[i][:])
		off += 32
	}
	for _, t := range sub {
		copy(plain[off:off+32], t[:])
		off += 32
	}
	blk, err := aes.NewCipher(replyKey[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 12+len(plain)+16)
	out = append(out, nonce[:]...)
	out = gcm.Seal(out, nonce[:], plain, []byte("TV2X-LOP-BucketResp-v1"))
	return out, nil
}

// DecryptLOPBucketReply opens a constant-length encrypted bucket reply under replyKey.
func DecryptLOPBucketReply(replyKey [32]byte, encResp []byte) ([][32]byte, [16][32]byte, error) {
	var path [16][32]byte
	if len(encResp) != EncryptedLOPBucketRespLen {
		return nil, path, errors.New("lop_enc: non-constant bucket reply ciphertext length")
	}
	blk, err := aes.NewCipher(replyKey[:])
	if err != nil {
		return nil, path, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, path, err
	}
	plain, err := gcm.Open(nil, encResp[0:12], encResp[12:], []byte("TV2X-LOP-BucketResp-v1"))
	if err != nil {
		return nil, path, err
	}
	cnt := int(binary.BigEndian.Uint32(plain[0:4]))
	if 4+16*32+cnt*32 > len(plain) {
		return nil, path, errors.New("lop_enc: malformed bucket reply count")
	}
	off := 4
	for i := 0; i < 16; i++ {
		copy(path[i][:], plain[off:off+32])
		off += 32
	}
	sub := make([][32]byte, cnt)
	for i := 0; i < cnt; i++ {
		copy(sub[i][:], plain[off:off+32])
		off += 32
	}
	return sub, path, nil
}
