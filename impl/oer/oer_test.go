package oer

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestCOER77ByteOffsetsAndSPDU(t *testing.T) {
	var rct [33]byte
	rct[0] = 0x02
	for i := 1; i < 33; i++ {
		rct[i] = byte(i)
	}
	p := &CertProfile{
		IssuerDigest: [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88},
		ICert:        42,
		LinkageValue: [9]byte{0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9},
		CracaID:      [3]byte{0x01, 0x02, 0x03},
		CrlSeries:    CrlSeriesBase,
		StartTime32:  0x28000000,
		DurationHrs:  168,
		RCT:          rct,
		BsmPsid:      0x20,
	}
	b := EncodeCert(p)
	if len(b) != 77 {
		t.Fatalf("expected 77 B CertificateBase, got %d B", len(b))
	}
	// Exact byte-for-byte test vector cross-validated against rasn-its v0.30.0 COER decode/encode
	expectedHex := "000301801122334455667788" + // [0..11]  12 B outer CertificateBase header
		"10" + // [12]     1 B ToBeSignedCertificate preamble (ext=0, appPermissions=1)
		"8000002aa1a2a3a4a5a6a7a8a9" + // [13..25] 13 B CertificateId (0x80 linkageData + 0x00 bitmap + 2B iCert + 9B LV)
		"010203" + // [26..28] 3 B cracaId
		"0001" + // [29..30] 2 B crlSeries
		"280000008400a8" + // [31..37] 7 B validityPeriod (Time32 + 0x84 hours + Uint16)
		"0101000120" + // [38..42] 5 B appPermissions (count=1 + PsidSsp 0x00 + psid=0x20)
		"81820102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20" // [43..76] 34 B verifyKeyIndicator
	exp, err := hex.DecodeString(expectedHex)
	if err != nil || !bytes.Equal(b, exp) {
		t.Fatalf("77 B COER byte layout mismatch:\ngot:  %x\nwant: %s", b, expectedHex)
	}
	dec, ok := DecodeCert(b)
	if !ok || *dec != *p {
		t.Fatalf("DecodeCert round-trip failed")
	}

	bsm40 := bytes.Repeat([]byte{0x55}, 40)
	var dig [8]byte
	var sigR, sigS [32]byte
	spdu133 := EncodeSignedBSM(bsm40, nil, dig, sigR, sigS, 0x20, 1000)
	spdu204 := EncodeSignedBSM(bsm40, b, dig, sigR, sigS, 0x20, 1000)
	if len(spdu133) != 133 || len(spdu204) != 204 {
		t.Fatalf("expected 133 B / 204 B SPDUs on 40 B BSM, got %d B / %d B", len(spdu133), len(spdu204))
	}
}
