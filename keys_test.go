package gocalibur

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestNewSecp256k1Key(t *testing.T) {
	addr := common.HexToAddress("0x0102030405060708090a0b0c0d0e0f1011121314")
	key := NewSecp256k1Key(addr)

	if key.KeyType != KeyTypeSecp256k1 {
		t.Errorf("expected KeyTypeSecp256k1, got %v", key.KeyType)
	}

	if len(key.PublicKey) != 32 {
		t.Errorf("expected 32-byte public key, got %d bytes", len(key.PublicKey))
	}

	// Verify the address is in the last 20 bytes (left-padded)
	var extracted common.Address
	copy(extracted[:], key.PublicKey[12:32])
	if extracted != addr {
		t.Errorf("expected address %x, got %x", addr, extracted)
	}
}

func TestNewP256Key(t *testing.T) {
	x := big.NewInt(12345)
	y := big.NewInt(67890)

	key := NewP256Key(x, y)

	if key.KeyType != KeyTypeP256 {
		t.Errorf("expected KeyTypeP256, got %v", key.KeyType)
	}

	if len(key.PublicKey) != 64 {
		t.Errorf("expected 64-byte public key, got %d bytes", len(key.PublicKey))
	}

	// Extract coordinates back
	extractedX := new(big.Int).SetBytes(key.PublicKey[0:32])
	extractedY := new(big.Int).SetBytes(key.PublicKey[32:64])

	if extractedX.Cmp(x) != 0 {
		t.Errorf("x mismatch: expected %s, got %s", x.String(), extractedX.String())
	}
	if extractedY.Cmp(y) != 0 {
		t.Errorf("y mismatch: expected %s, got %s", y.String(), extractedY.String())
	}
}

func TestNewWebAuthnP256Key(t *testing.T) {
	x := big.NewInt(12345)
	y := big.NewInt(67890)

	key := NewWebAuthnP256Key(x, y)

	if key.KeyType != KeyTypeWebAuthnP256 {
		t.Errorf("expected KeyTypeWebAuthnP256, got %v", key.KeyType)
	}

	if len(key.PublicKey) != 64 {
		t.Errorf("expected 64-byte public key, got %d bytes", len(key.PublicKey))
	}
}

func TestKeyHash(t *testing.T) {
	// Test that key hash is deterministic
	x := big.NewInt(12345)
	y := big.NewInt(67890)

	key1 := NewWebAuthnP256Key(x, y)
	key2 := NewWebAuthnP256Key(x, y)

	hash1 := key1.KeyHash()
	hash2 := key2.KeyHash()

	if hash1 != hash2 {
		t.Errorf("key hashes should be equal for same key")
	}

	// Different key type should give different hash
	key3 := NewP256Key(x, y)
	hash3 := key3.KeyHash()

	if hash1 == hash3 {
		t.Errorf("key hashes should be different for different key types")
	}

	// Verify hash is non-zero
	if hash1 == [32]byte{} {
		t.Error("key hash should not be zero")
	}
}

func TestKeyTypeString(t *testing.T) {
	tests := []struct {
		kt       KeyType
		expected string
	}{
		{KeyTypeP256, "P256"},
		{KeyTypeWebAuthnP256, "WebAuthnP256"},
		{KeyTypeSecp256k1, "Secp256k1"},
		{KeyType(255), "Unknown"},
	}

	for _, tt := range tests {
		if got := tt.kt.String(); got != tt.expected {
			t.Errorf("KeyType(%d).String() = %q, want %q", tt.kt, got, tt.expected)
		}
	}
}

func TestKeyHash_DifferentAddresses(t *testing.T) {
	addr1 := common.HexToAddress("0x1111111111111111111111111111111111111111")
	addr2 := common.HexToAddress("0x2222222222222222222222222222222222222222")

	key1 := NewSecp256k1Key(addr1)
	key2 := NewSecp256k1Key(addr2)

	if key1.KeyHash() == key2.KeyHash() {
		t.Error("different addresses should produce different key hashes")
	}
}

func TestKeyHash_LargeCoordinates(t *testing.T) {
	// Test with coordinates close to P-256 curve order
	x := new(big.Int)
	x.SetString("115792089210356248762697446949407573530086143415290314195533631308867097853951", 10)
	y := new(big.Int)
	y.SetString("115792089210356248762697446949407573530086143415290314195533631308867097853950", 10)

	key := NewP256Key(x, y)
	hash := key.KeyHash()

	// Should produce valid non-zero hash
	if hash == [32]byte{} {
		t.Error("key hash should not be zero for large coordinates")
	}

	// Should be deterministic
	if key.KeyHash() != hash {
		t.Error("key hash should be deterministic")
	}
}
