// Package oer implements the canonical ASN.1 OER (COER, ISO/IEC 8825-7) encoder
// for the IEEE Std 1609.2-2022 implicit pseudonym-certificate profile of TV2X:
//   - 77-byte CertificateBase (12 B outer header [0..11] + 65 B ToBeSignedCertificate [12..76])
//   - 133-byte digest-referenced SignedData SPDU (40 B BSM payload)
//   - 204-byte certificate-carrying SignedData SPDU (40 B BSM payload)
package oer

import (
	"bytes"
	"encoding/binary"
)

const (
	CrlSeriesBase    uint16 = 1
	CrlSeriesOverlay uint16 = 2
)

func CoverageClassForCrlSeries(series uint16) (overlay bool, ok bool) {
	switch series {
	case CrlSeriesBase:
		return false, true
	case CrlSeriesOverlay:
		return true, true
	default:
		return false, false
	}
}

type enc struct{ b []byte }

func (e *enc) u8(v byte)    { e.b = append(e.b, v) }
func (e *enc) raw(v []byte) { e.b = append(e.b, v...) }
func (e *enc) u16(v uint16) { var t [2]byte; binary.BigEndian.PutUint16(t[:], v); e.raw(t[:]) }
func (e *enc) u32(v uint32) { var t [4]byte; binary.BigEndian.PutUint32(t[:], v); e.raw(t[:]) }
func (e *enc) u64(v uint64) { var t [8]byte; binary.BigEndian.PutUint64(t[:], v); e.raw(t[:]) }
func (e *enc) tag(idx byte) { e.u8(0x80 | idx) }

func (e *enc) lenDet(n int) {
	if n < 128 {
		e.u8(byte(n))
		return
	}
	e.u8(0x82)
	e.u16(uint16(n))
}

func (e *enc) varOctets(v []byte) { e.lenDet(len(v)); e.raw(v) }

func (e *enc) uintVar(v uint64) {
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], v)
	i := 0
	for i < 7 && t[i] == 0 {
		i++
	}
	e.varOctets(t[i:])
}

func (e *enc) quantity(n int) { e.uintVar(uint64(n)) }

// CertProfile holds the variable fields of an IEEE 1609.2 implicit pseudonym certificate.
type CertProfile struct {
	IssuerDigest [8]byte  // HashedId8 of Virtual Joint PCA Certificate Q_joint = Q_PCA + Q_log
	ICert        uint16   // weekly validity period index i
	LinkageValue [9]byte  // 9-byte public linkage value Trunc_9(plv1 xor plv2)
	CracaID      [3]byte  // HashedId3
	CrlSeries    uint16   // CrlSeriesBase (1) or CrlSeriesOverlay (2)
	StartTime32  uint32   // Time32 validity start
	DurationHrs  uint16   // Duration CHOICE hours
	RCT          [33]byte // Compressed NIST P-256 reconstruction point
	BsmPsid      uint64   // 0x20 for BSM
}

func psidSsp(psid uint64) []byte {
	var e enc
	e.u8(0x00) // ssp OPTIONAL absent
	e.uintVar(psid)
	return e.b
}

func tbs(p *CertProfile) []byte {
	var e enc
	e.u8(0x10) // preamble: appPermissions present, no extensions
	e.tag(0)   // id CHOICE linkageData
	e.u8(0x00) // groupLinkageValue absent
	e.u16(p.ICert)
	e.raw(p.LinkageValue[:])
	e.raw(p.CracaID[:])
	e.u16(p.CrlSeries)
	e.u32(p.StartTime32)
	e.tag(4) // Duration CHOICE hours
	e.u16(p.DurationHrs)
	e.quantity(1)
	e.raw(psidSsp(p.BsmPsid))
	e.tag(1) // verifyKeyIndicator CHOICE reconstructionValue
	if p.RCT[0] == 0x03 {
		e.tag(3) // compressed-y-1
	} else {
		e.tag(2) // compressed-y-0
	}
	e.raw(p.RCT[1:33])
	return e.b
}

// EncodeCert encodes a 77-byte IEEE 1609.2 COER CertificateBase.
func EncodeCert(p *CertProfile) []byte {
	var e enc
	e.u8(0x00) // implicit certificate (signature absent)
	e.u8(3)    // version = 3
	e.u8(1)    // type = implicit (1)
	e.tag(0)   // issuer CHOICE sha256AndDigest
	e.raw(p.IssuerDigest[:])
	e.raw(tbs(p))
	return e.b
}

// DecodeRCT parses the 33-byte compressed P-256 reconstruction point RCT from a 77-byte COER CertificateBase.
func DecodeRCT(certBytes []byte) ([33]byte, bool) {
	var out [33]byte
	if len(certBytes) != 77 || certBytes[0] != 0x00 || certBytes[1] != 3 || certBytes[2] != 1 || certBytes[43] != 0x81 {
		return out, false
	}
	switch certBytes[44] {
	case 0x82:
		out[0] = 0x02
	case 0x83:
		out[0] = 0x03
	default:
		return out, false
	}
	copy(out[1:33], certBytes[45:77])
	return out, true
}

// DecodeCert parses and canonically validates a 77-byte COER CertificateBase.
func DecodeCert(certBytes []byte) (*CertProfile, bool) {
	rct, ok := DecodeRCT(certBytes)
	if !ok || certBytes[3] != 0x80 || certBytes[12] != 0x10 || certBytes[13] != 0x80 || certBytes[14] != 0x00 || certBytes[35] != 0x84 {
		return nil, false
	}
	if certBytes[38] != 0x01 || certBytes[39] != 0x01 || certBytes[40] != 0x00 || certBytes[41] != 0x01 {
		return nil, false
	}
	p := &CertProfile{
		ICert:       binary.BigEndian.Uint16(certBytes[15:17]),
		CrlSeries:   binary.BigEndian.Uint16(certBytes[29:31]),
		StartTime32: binary.BigEndian.Uint32(certBytes[31:35]),
		DurationHrs: binary.BigEndian.Uint16(certBytes[36:38]),
		RCT:         rct,
		BsmPsid:     uint64(certBytes[42]),
	}
	copy(p.IssuerDigest[:], certBytes[4:12])
	copy(p.LinkageValue[:], certBytes[17:26])
	copy(p.CracaID[:], certBytes[26:29])
	if !bytes.Equal(EncodeCert(p), certBytes) {
		return nil, false
	}
	return p, true
}

// EncodeSignedBSM encodes an IEEE 1609.2 SignedData SPDU over a BSM payload.
func EncodeSignedBSM(payload []byte, cert []byte, certDigest [8]byte, sigR [32]byte, sigS [32]byte, psid uint64, genTime uint64) []byte {
	var e enc
	e.u8(3)    // protocolVersion = 3
	e.tag(1)   // content CHOICE signedData
	e.u8(0)    // hashId = sha256
	e.u8(0x40) // tbsData.payload: data present
	e.u8(3)
	e.tag(0) // unsecuredData
	e.varOctets(payload)
	e.u8(0x40) // headerInfo: ext=0 + 6 optional root fields, generationTime present (1 B per ITU-T X.696 §16.2)
	e.uintVar(psid)
	e.u64(genTime)
	if cert != nil {
		e.tag(1) // signer CHOICE certificate
		e.quantity(1)
		e.raw(cert)
	} else {
		e.tag(0) // signer CHOICE digest (HashedId8)
		e.raw(certDigest[:])
	}
	e.tag(0) // ecdsaNistP256Signature
	e.tag(0) // x-only rSig
	e.raw(sigR[:])
	e.raw(sigS[:])
	return e.b
}
