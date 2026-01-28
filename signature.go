package gocalibur

import (
	"math/big"

	"github.com/ethereum/go-ethereum/common"
)

// WrapSignature wraps a raw signature with optional hook data for Calibur.
// Format: abi.encode(bytes signature, bytes hookData)
//
// This is the signature format expected by Calibur's execute() for the root key.
func WrapSignature(signature []byte, hookData []byte) []byte {
	if hookData == nil {
		hookData = []byte{}
	}

	// ABI encode: two dynamic bytes arrays
	// Offset to signature data (64 bytes - two 32-byte offsets)
	// Offset to hookData
	// Signature length + data (padded)
	// HookData length + data (padded)

	sigOffset := big.NewInt(64)
	sigLen := big.NewInt(int64(len(signature)))
	hookLen := big.NewInt(int64(len(hookData)))

	sigPaddedLen := ((len(signature) + 31) / 32) * 32
	hookOffset := big.NewInt(int64(64 + 32 + sigPaddedLen))

	result := make([]byte, 0, 64+32+sigPaddedLen+32+((len(hookData)+31)/32)*32)

	// Offset to signature
	result = append(result, common.LeftPadBytes(sigOffset.Bytes(), 32)...)
	// Offset to hookData
	result = append(result, common.LeftPadBytes(hookOffset.Bytes(), 32)...)
	// Signature length
	result = append(result, common.LeftPadBytes(sigLen.Bytes(), 32)...)
	// Signature data (padded)
	sigPadded := make([]byte, sigPaddedLen)
	copy(sigPadded, signature)
	result = append(result, sigPadded...)
	// HookData length
	result = append(result, common.LeftPadBytes(hookLen.Bytes(), 32)...)
	// HookData (padded)
	if len(hookData) > 0 {
		hookPadded := make([]byte, ((len(hookData)+31)/32)*32)
		copy(hookPadded, hookData)
		result = append(result, hookPadded...)
	}

	return result
}

// WrapSignatureWithKeyHash wraps a signature with a key hash for non-root keys.
// Format: abi.encode(bytes32 keyHash, bytes signature, bytes hookData)
//
// This is required when using isValidSignature with a non-root key.
func WrapSignatureWithKeyHash(keyHash [32]byte, signature []byte, hookData []byte) []byte {
	if hookData == nil {
		hookData = []byte{}
	}

	// ABI encode: keyHash + two dynamic bytes arrays
	sigOffset := big.NewInt(96) // offset after keyHash + two offsets
	sigLen := big.NewInt(int64(len(signature)))
	hookLen := big.NewInt(int64(len(hookData)))

	sigPaddedLen := ((len(signature) + 31) / 32) * 32
	hookOffset := big.NewInt(int64(96 + 32 + sigPaddedLen))

	result := make([]byte, 0, 96+32+sigPaddedLen+32+((len(hookData)+31)/32)*32)

	// Key hash
	result = append(result, keyHash[:]...)
	// Offset to signature
	result = append(result, common.LeftPadBytes(sigOffset.Bytes(), 32)...)
	// Offset to hookData
	result = append(result, common.LeftPadBytes(hookOffset.Bytes(), 32)...)
	// Signature length
	result = append(result, common.LeftPadBytes(sigLen.Bytes(), 32)...)
	// Signature data (padded)
	sigPadded := make([]byte, sigPaddedLen)
	copy(sigPadded, signature)
	result = append(result, sigPadded...)
	// HookData length
	result = append(result, common.LeftPadBytes(hookLen.Bytes(), 32)...)
	// HookData (padded)
	if len(hookData) > 0 {
		hookPadded := make([]byte, ((len(hookData)+31)/32)*32)
		copy(hookPadded, hookData)
		result = append(result, hookPadded...)
	}

	return result
}
