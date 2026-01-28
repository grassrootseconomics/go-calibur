package gocalibur

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

func TestCaliburDomain_DomainSeparator(t *testing.T) {
	chainID := big.NewInt(1)
	userAddr := common.HexToAddress("0x1234567890123456789012345678901234567890")
	caliburAddr := common.HexToAddress("0x000000009B1D0aF20D8C6d0A44e162d11F9b8f00")

	domain := CaliburDomain(chainID, userAddr, caliburAddr)
	separator := domain.DomainSeparator()

	// Verify non-zero
	if separator == [32]byte{} {
		t.Error("domain separator should not be zero")
	}

	// Verify deterministic
	separator2 := domain.DomainSeparator()
	if separator != separator2 {
		t.Error("domain separator should be deterministic")
	}

	// Verify different chain IDs produce different separators
	domain2 := CaliburDomain(big.NewInt(42220), userAddr, caliburAddr)
	if separator == domain2.DomainSeparator() {
		t.Error("different chain IDs should produce different domain separators")
	}

	// Verify different user addresses produce different separators
	otherUser := common.HexToAddress("0xabcdefabcdefabcdefabcdefabcdefabcdefabcd")
	domain3 := CaliburDomain(chainID, otherUser, caliburAddr)
	if separator == domain3.DomainSeparator() {
		t.Error("different user addresses should produce different domain separators")
	}
}

func TestHashCall(t *testing.T) {
	call := Call{
		To:    common.HexToAddress("0x1234567890123456789012345678901234567890"),
		Value: big.NewInt(1000),
		Data:  []byte{0x01, 0x02, 0x03},
	}

	hash := HashCall(call)

	// Verify non-zero
	if hash == [32]byte{} {
		t.Error("call hash should not be zero")
	}

	// Verify deterministic
	hash2 := HashCall(call)
	if hash != hash2 {
		t.Error("call hash should be deterministic")
	}

	// Verify nil value defaults to 0
	callNilValue := Call{
		To:    call.To,
		Value: nil,
		Data:  call.Data,
	}
	callZeroValue := Call{
		To:    call.To,
		Value: big.NewInt(0),
		Data:  call.Data,
	}
	if HashCall(callNilValue) != HashCall(callZeroValue) {
		t.Error("nil value should be treated as zero")
	}
}

func TestHashBatchedCall(t *testing.T) {
	batch := BatchedCall{
		Calls: []Call{
			{
				To:    common.HexToAddress("0x1234567890123456789012345678901234567890"),
				Value: big.NewInt(0),
				Data:  []byte{0x01, 0x02},
			},
			{
				To:    common.HexToAddress("0xabcdefabcdefabcdefabcdefabcdefabcdefabcd"),
				Value: big.NewInt(100),
				Data:  []byte{0x03, 0x04},
			},
		},
		RevertOnFailure: true,
	}

	hash := HashBatchedCall(batch)

	// Verify non-zero
	if hash == [32]byte{} {
		t.Error("batched call hash should not be zero")
	}

	// Verify deterministic
	hash2 := HashBatchedCall(batch)
	if hash != hash2 {
		t.Error("batched call hash should be deterministic")
	}

	// Verify revertOnFailure affects hash
	batchNoRevert := BatchedCall{
		Calls:           batch.Calls,
		RevertOnFailure: false,
	}
	if hash == HashBatchedCall(batchNoRevert) {
		t.Error("revertOnFailure should affect hash")
	}
}

func TestHashSignedBatchedCall(t *testing.T) {
	signed := SignedBatchedCall{
		BatchedCall: BatchedCall{
			Calls: []Call{
				{
					To:    common.HexToAddress("0x1234567890123456789012345678901234567890"),
					Value: big.NewInt(0),
					Data:  []byte{0x01, 0x02},
				},
			},
			RevertOnFailure: true,
		},
		Nonce:    big.NewInt(5),
		KeyHash:  [32]byte{},
		Executor: common.HexToAddress("0xabcdefabcdefabcdefabcdefabcdefabcdefabcd"),
		Deadline: big.NewInt(1000000),
	}

	hash := HashSignedBatchedCall(signed)

	// Verify non-zero
	if hash == [32]byte{} {
		t.Error("signed batched call hash should not be zero")
	}

	// Verify deterministic
	hash2 := HashSignedBatchedCall(signed)
	if hash != hash2 {
		t.Error("signed batched call hash should be deterministic")
	}

	// Verify nonce affects hash
	signed2 := signed
	signed2.Nonce = big.NewInt(6)
	if hash == HashSignedBatchedCall(signed2) {
		t.Error("different nonces should produce different hashes")
	}

	// Verify nil nonce treated as 0
	signedNilNonce := SignedBatchedCall{
		BatchedCall: signed.BatchedCall,
		Nonce:       nil,
		KeyHash:     signed.KeyHash,
		Executor:    signed.Executor,
		Deadline:    signed.Deadline,
	}
	signedZeroNonce := SignedBatchedCall{
		BatchedCall: signed.BatchedCall,
		Nonce:       big.NewInt(0),
		KeyHash:     signed.KeyHash,
		Executor:    signed.Executor,
		Deadline:    signed.Deadline,
	}
	if HashSignedBatchedCall(signedNilNonce) != HashSignedBatchedCall(signedZeroNonce) {
		t.Error("nil nonce should be treated as zero for hashing")
	}
}

func TestComputeDigest(t *testing.T) {
	privateKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	chainID := big.NewInt(1)
	userAddr := crypto.PubkeyToAddress(privateKey.PublicKey)
	caliburAddr := common.HexToAddress("0x000000009B1D0aF20D8C6d0A44e162d11F9b8f00")

	domain := CaliburDomain(chainID, userAddr, caliburAddr)

	signed := SignedBatchedCall{
		BatchedCall: BatchedCall{
			Calls: []Call{
				{
					To:    common.HexToAddress("0x1234567890123456789012345678901234567890"),
					Value: big.NewInt(0),
					Data:  []byte{0x01, 0x02},
				},
			},
			RevertOnFailure: true,
		},
		Nonce:    big.NewInt(0),
		KeyHash:  [32]byte{},
		Executor: common.Address{},
		Deadline: big.NewInt(0),
	}

	digest := ComputeDigest(domain, signed)

	// Verify non-zero
	if digest == [32]byte{} {
		t.Error("digest should not be zero")
	}

	// Verify deterministic
	digest2 := ComputeDigest(domain, signed)
	if digest != digest2 {
		t.Error("digest should be deterministic")
	}

	// Sign the digest and verify it produces valid signature
	sig, err := crypto.Sign(digest[:], privateKey)
	if err != nil {
		t.Fatalf("failed to sign digest: %v", err)
	}

	if len(sig) != 65 {
		t.Errorf("expected 65-byte signature, got %d", len(sig))
	}
}

func TestWrapSignature(t *testing.T) {
	sig := make([]byte, 65)
	for i := range sig {
		sig[i] = byte(i)
	}

	wrapped := WrapSignature(sig, nil)

	// Should have: offset_sig(32) + offset_hook(32) + len_sig(32) + sig_padded(96) + len_hook(32) = 224 bytes
	expectedLen := 32 + 32 + 32 + 96 + 32 // 224
	if len(wrapped) != expectedLen {
		t.Errorf("wrapped signature length = %d, want %d", len(wrapped), expectedLen)
	}

	// Verify signature offset is 64 (starts after the two offset words)
	sigOffset := new(big.Int).SetBytes(wrapped[:32])
	if sigOffset.Cmp(big.NewInt(64)) != 0 {
		t.Errorf("signature offset = %s, want 64", sigOffset.String())
	}

	// Test with hook data
	hookData := []byte{0xaa, 0xbb, 0xcc}
	wrappedWithHook := WrapSignature(sig, hookData)

	// Should be longer when hook data is included
	if len(wrappedWithHook) <= len(wrapped) {
		t.Error("wrapped signature with hook data should be longer")
	}
}

func TestCaliburDomain_Salt(t *testing.T) {
	chainID := big.NewInt(1)
	userAddr := common.HexToAddress("0x1234567890123456789012345678901234567890")
	caliburAddr := common.HexToAddress("0x000000009B1D0aF20D8C6d0A44e162d11F9b8f00")

	domain := CaliburDomain(chainID, userAddr, caliburAddr)

	// Salt should have calibur address in the last 20 bytes
	var expectedSalt [32]byte
	copy(expectedSalt[12:], caliburAddr.Bytes())

	if domain.Salt != expectedSalt {
		t.Errorf("salt = %s, want %s", hex.EncodeToString(domain.Salt[:]), hex.EncodeToString(expectedSalt[:]))
	}
}
