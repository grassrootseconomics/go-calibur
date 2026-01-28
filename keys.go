package gocalibur

import (
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// KeyType represents the type of key used for signing in Calibur.
type KeyType uint8

// Key types matching Calibur's KeyLib.sol
const (
	// KeyTypeP256 is for raw P-256/secp256r1 signatures.
	KeyTypeP256 KeyType = iota

	// KeyTypeWebAuthnP256 is for WebAuthn-wrapped P-256 signatures.
	KeyTypeWebAuthnP256

	// KeyTypeSecp256k1 is for standard Ethereum ECDSA signatures.
	KeyTypeSecp256k1
)

// Key represents a signing key in the Calibur system.
type Key struct {
	KeyType   KeyType
	PublicKey []byte // ABI-encoded public key based on key type
}

// NewSecp256k1Key creates a Key from an Ethereum address.
// The public key is encoded as abi.encode(address) (32 bytes, left-padded).
func NewSecp256k1Key(addr common.Address) Key {
	return Key{
		KeyType:   KeyTypeSecp256k1,
		PublicKey: common.LeftPadBytes(addr.Bytes(), 32),
	}
}

// NewP256Key creates a Key from P-256 public key coordinates.
// The public key is encoded as abi.encode(uint256 x, uint256 y) (64 bytes).
func NewP256Key(x, y *big.Int) Key {
	pubKey := make([]byte, 64)
	copy(pubKey[0:32], common.LeftPadBytes(x.Bytes(), 32))
	copy(pubKey[32:64], common.LeftPadBytes(y.Bytes(), 32))
	return Key{
		KeyType:   KeyTypeP256,
		PublicKey: pubKey,
	}
}

// NewWebAuthnP256Key creates a WebAuthn Key from P-256 public key coordinates.
// The public key is encoded as abi.encode(uint256 x, uint256 y) (64 bytes).
func NewWebAuthnP256Key(x, y *big.Int) Key {
	pubKey := make([]byte, 64)
	copy(pubKey[0:32], common.LeftPadBytes(x.Bytes(), 32))
	copy(pubKey[32:64], common.LeftPadBytes(y.Bytes(), 32))
	return Key{
		KeyType:   KeyTypeWebAuthnP256,
		PublicKey: pubKey,
	}
}

// KeyHash computes the key hash for a Key.
// This matches Calibur's KeyLib.hash(): keccak256(abi.encode(keyType, keccak256(publicKey)))
func (k Key) KeyHash() [32]byte {
	// First, hash the publicKey: keccak256(publicKey)
	pubKeyHash := crypto.Keccak256(k.PublicKey)

	// Then encode: abi.encode(uint8 keyType, bytes32 pubKeyHash)
	// keyType is padded to 32 bytes
	// pubKeyHash is 32 bytes (fixed size)

	keyTypePadded := make([]byte, 32)
	keyTypePadded[31] = byte(k.KeyType)

	// Concatenate and hash
	data := append(keyTypePadded, pubKeyHash...)
	hash := crypto.Keccak256(data)

	var result [32]byte
	copy(result[:], hash)
	return result
}

// String returns a human-readable representation of the KeyType.
func (kt KeyType) String() string {
	switch kt {
	case KeyTypeP256:
		return "P256"
	case KeyTypeWebAuthnP256:
		return "WebAuthnP256"
	case KeyTypeSecp256k1:
		return "Secp256k1"
	default:
		return "Unknown"
	}
}
