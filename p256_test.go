package gocalibur

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"testing"
)

func TestSignP256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i)
	}

	r, s, err := SignP256(key, digest)
	if err != nil {
		t.Fatalf("failed to sign: %v", err)
	}

	if r == nil || s == nil {
		t.Fatal("r or s is nil")
	}

	// Verify S is normalized (in lower half of curve order)
	halfN := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	if s.Cmp(halfN) > 0 {
		t.Error("s should be normalized to lower half")
	}
}

func TestSignP256NilKey(t *testing.T) {
	digest := make([]byte, 32)
	_, _, err := SignP256(nil, digest)
	if err == nil {
		t.Error("expected error for nil key")
	}
}

func TestSignP256WrongCurve(t *testing.T) {
	// Generate a key on a different curve
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	digest := make([]byte, 32)
	_, _, err = SignP256(key, digest)
	if err == nil {
		t.Error("expected error for wrong curve")
	}
}

func TestSignP256SNormalization(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	halfN := new(big.Int).Rsh(elliptic.P256().Params().N, 1)

	// Sign multiple times to test S normalization
	for i := 0; i < 100; i++ {
		digest := make([]byte, 32)
		rand.Read(digest)

		_, s, err := SignP256(key, digest)
		if err != nil {
			t.Fatalf("failed to sign: %v", err)
		}

		// S should always be in lower half
		if s.Cmp(halfN) > 0 {
			t.Errorf("s value not normalized: %s > %s", s.String(), halfN.String())
		}
	}
}

func TestEncodeDecodeP256Signature(t *testing.T) {
	r, _ := new(big.Int).SetString("12345678901234567890", 10)
	s, _ := new(big.Int).SetString("98765432109876543210", 10)

	encoded := EncodeP256Signature(r, s)
	if len(encoded) != 64 {
		t.Errorf("expected 64 bytes, got %d", len(encoded))
	}

	decodedR, decodedS, err := DecodeP256Signature(encoded)
	if err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	if decodedR.Cmp(r) != 0 {
		t.Errorf("r mismatch: expected %s, got %s", r.String(), decodedR.String())
	}
	if decodedS.Cmp(s) != 0 {
		t.Errorf("s mismatch: expected %s, got %s", s.String(), decodedS.String())
	}
}

func TestEncodeDecodeP256SignatureLargeValues(t *testing.T) {
	// Test with values close to curve order
	r := new(big.Int)
	r.SetString("115792089210356248762697446949407573530086143415290314195533631308867097853951", 10)
	s := new(big.Int)
	s.SetString("115792089210356248762697446949407573530086143415290314195533631308867097853950", 10)

	encoded := EncodeP256Signature(r, s)
	if len(encoded) != 64 {
		t.Errorf("expected 64 bytes, got %d", len(encoded))
	}

	decodedR, decodedS, err := DecodeP256Signature(encoded)
	if err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	if decodedR.Cmp(r) != 0 {
		t.Errorf("r mismatch")
	}
	if decodedS.Cmp(s) != 0 {
		t.Errorf("s mismatch")
	}
}

func TestDecodeP256SignatureError(t *testing.T) {
	// Wrong length
	_, _, err := DecodeP256Signature(make([]byte, 63))
	if err == nil {
		t.Error("expected error for wrong length")
	}

	_, _, err = DecodeP256Signature(make([]byte, 65))
	if err == nil {
		t.Error("expected error for wrong length")
	}
}

func TestNormalizeS(t *testing.T) {
	n := elliptic.P256().Params().N
	halfN := new(big.Int).Rsh(n, 1)

	tests := []struct {
		name     string
		s        *big.Int
		expected bool // true if s should change
	}{
		{
			name:     "s in lower half",
			s:        big.NewInt(100),
			expected: false,
		},
		{
			name:     "s at half",
			s:        halfN,
			expected: false,
		},
		{
			name:     "s just above half",
			s:        new(big.Int).Add(halfN, big.NewInt(1)),
			expected: true,
		},
		{
			name:     "s near n",
			s:        new(big.Int).Sub(n, big.NewInt(1)),
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := NormalizeS(tt.s, n)
			changed := result.Cmp(tt.s) != 0

			if changed != tt.expected {
				t.Errorf("expected change=%v, got change=%v", tt.expected, changed)
			}

			// Result should always be <= halfN
			if result.Cmp(halfN) > 0 {
				t.Errorf("normalized s should be <= halfN")
			}
		})
	}
}

func TestSignP256RoundTrip(t *testing.T) {
	// Generate key
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	// Create digest
	digest := make([]byte, 32)
	rand.Read(digest)

	// Sign
	r, s, err := SignP256(key, digest)
	if err != nil {
		t.Fatalf("failed to sign: %v", err)
	}

	// Encode
	encoded := EncodeP256Signature(r, s)

	// Decode
	decodedR, decodedS, err := DecodeP256Signature(encoded)
	if err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	// Values should match
	if r.Cmp(decodedR) != 0 {
		t.Error("r mismatch after round trip")
	}
	if s.Cmp(decodedS) != 0 {
		t.Error("s mismatch after round trip")
	}
}

func TestSignP256Deterministic(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i)
	}

	// Sign twice - should produce different signatures due to random k
	r1, s1, err := SignP256(key, digest)
	if err != nil {
		t.Fatalf("failed to sign: %v", err)
	}

	r2, s2, err := SignP256(key, digest)
	if err != nil {
		t.Fatalf("failed to sign: %v", err)
	}

	// ECDSA uses random k, so signatures should generally be different
	// (though they could theoretically be the same by chance)
	if r1.Cmp(r2) == 0 && s1.Cmp(s2) == 0 {
		t.Log("warning: two signatures are identical, which is extremely unlikely")
	}
}
