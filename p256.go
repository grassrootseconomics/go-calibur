package gocalibur

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
)

// SignP256 signs a digest using a P-256 private key.
// Per Calibur's KeyLib.sol, P256 signatures are computed over sha256(digest).
// Returns normalized r and s values (s is guaranteed to be in lower half of curve order).
func SignP256(privateKey *ecdsa.PrivateKey, digest []byte) (r, s *big.Int, err error) {
	if privateKey == nil {
		return nil, nil, errors.New("private key is nil")
	}
	if privateKey.Curve != elliptic.P256() {
		return nil, nil, errors.New("key must be on P-256 curve")
	}

	// P256 signatures in Calibur are over sha256(digest)
	hash := sha256.Sum256(digest)

	r, s, err = ecdsa.Sign(rand.Reader, privateKey, hash[:])
	if err != nil {
		return nil, nil, err
	}

	// Normalize S to lower half of curve order to prevent malleability
	s = NormalizeS(s, elliptic.P256().Params().N)

	return r, s, nil
}

// EncodeP256Signature encodes P-256 r and s values as abi.encode(uint256, uint256).
func EncodeP256Signature(r, s *big.Int) []byte {
	sig := make([]byte, 64)
	copy(sig[0:32], common.LeftPadBytes(r.Bytes(), 32))
	copy(sig[32:64], common.LeftPadBytes(s.Bytes(), 32))
	return sig
}

// DecodeP256Signature decodes ABI-encoded P-256 signature into r and s values.
func DecodeP256Signature(sig []byte) (r, s *big.Int, err error) {
	if len(sig) != 64 {
		return nil, nil, errors.New("invalid P-256 signature length: expected 64 bytes")
	}
	r = new(big.Int).SetBytes(sig[0:32])
	s = new(big.Int).SetBytes(sig[32:64])
	return r, s, nil
}

// NormalizeS ensures s is in the lower half of the curve order.
// This prevents signature malleability attacks.
func NormalizeS(s *big.Int, n *big.Int) *big.Int {
	halfN := new(big.Int).Rsh(n, 1)
	if s.Cmp(halfN) > 0 {
		return new(big.Int).Sub(n, s)
	}
	return s
}
