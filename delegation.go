package gocalibur

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

// DelegationMagicPrefix is the EIP-7702 delegation prefix as a hex string.
const DelegationMagicPrefix = "0xef0100"

// DelegationMagicPrefixBytes is the raw bytes of the EIP-7702 delegation magic prefix.
// This prefix identifies code as a delegation pointer rather than actual bytecode.
var DelegationMagicPrefixBytes = []byte{0xef, 0x01, 0x00}

// DelegationCodeLength is the expected length of EIP-7702 delegation code.
// Format: 3 bytes magic prefix + 20 bytes address = 23 bytes.
const DelegationCodeLength = 23

// Delegation parsing errors.
var (
	// ErrInvalidDelegationLength is returned when code length is not 23 bytes.
	ErrInvalidDelegationLength = errors.New("invalid delegation length: expected 23 bytes")

	// ErrInvalidDelegationPrefix is returned when code doesn't start with 0xef0100.
	ErrInvalidDelegationPrefix = errors.New("invalid delegation magic prefix: expected 0xef0100")

	// ErrNoDelegation is returned when an address has no delegation (empty code).
	ErrNoDelegation = errors.New("address has no delegation")
)

// ParseDelegationFromCode extracts the delegated address from EIP-7702 delegation code.
//
// The EIP-7702 delegation code format is:
//
//	0xef0100 + 20-byte address (total 23 bytes)
//
// Returns the delegated contract address, or an error if the code is not valid delegation code.
func ParseDelegationFromCode(code []byte) (common.Address, error) {
	if err := ValidateDelegationCode(code); err != nil {
		return common.Address{}, err
	}

	// Extract address (last 20 bytes)
	var addr common.Address
	copy(addr[:], code[3:DelegationCodeLength])
	return addr, nil
}

// ValidateDelegationCode validates that code is valid EIP-7702 delegation code.
// Returns nil if valid, or an appropriate error otherwise.
func ValidateDelegationCode(code []byte) error {
	if len(code) == 0 {
		return ErrNoDelegation
	}
	if len(code) != DelegationCodeLength {
		return ErrInvalidDelegationLength
	}
	if !bytes.Equal(code[:3], DelegationMagicPrefixBytes) {
		return ErrInvalidDelegationPrefix
	}
	return nil
}

// IsDelegationCode returns true if the code appears to be EIP-7702 delegation code.
// This is a quick check that doesn't validate the full structure.
func IsDelegationCode(code []byte) bool {
	return len(code) == DelegationCodeLength &&
		bytes.Equal(code[:3], DelegationMagicPrefixBytes)
}

// IsDelegatedTo checks if code delegates to a specific address.
func IsDelegatedTo(code []byte, target common.Address) bool {
	addr, err := ParseDelegationFromCode(code)
	if err != nil {
		return false
	}
	return addr == target
}

// IsDelegatedToCalibur checks if code delegates to any known Calibur address.
// This includes both the official Uniswap deployment and the self-deployed instance.
func IsDelegatedToCalibur(code []byte) bool {
	addr, err := ParseDelegationFromCode(code)
	if err != nil {
		return false
	}
	return addr == common.HexToAddress(OfficialCaliburAddress) ||
		addr == common.HexToAddress(SelfDeployedCaliburAddress)
}

// EncodeDelegationCode creates EIP-7702 delegation code pointing to the given address.
// This is the inverse of ParseDelegationFromCode.
func EncodeDelegationCode(target common.Address) []byte {
	code := make([]byte, DelegationCodeLength)
	copy(code[:3], DelegationMagicPrefixBytes)
	copy(code[3:], target[:])
	return code
}

type (
	// RecoveredAuthorization represents an EIP-7702 authorization with its recovered signer.
	RecoveredAuthorization struct {
		Signer        common.Address             // Address that signed the authorization
		Authorization types.SetCodeAuthorization // Original signed authorization
	}
)

// ParseAuthorizationList recovers signers from a list of EIP-7702 authorizations.
// Each authorization in the list is signed, and this function recovers the signer address.
func ParseAuthorizationList(authList []types.SetCodeAuthorization) ([]RecoveredAuthorization, error) {
	if len(authList) == 0 {
		return nil, nil
	}

	results := make([]RecoveredAuthorization, 0, len(authList))

	for i, auth := range authList {
		signer, err := auth.Authority()
		if err != nil {
			return nil, fmt.Errorf("recovering authorization signer at index %d: %w", i, err)
		}
		results = append(results, RecoveredAuthorization{
			Signer:        signer,
			Authorization: auth,
		})
	}

	return results, nil
}

// ParseAuthorizationListAsMap returns recovered authorizations as a map keyed by signer address.
// If multiple authorizations are signed by the same address, later ones overwrite earlier ones.
func ParseAuthorizationListAsMap(authList []types.SetCodeAuthorization) (map[common.Address]types.SetCodeAuthorization, error) {
	recovered, err := ParseAuthorizationList(authList)
	if err != nil {
		return nil, err
	}

	result := make(map[common.Address]types.SetCodeAuthorization, len(recovered))
	for _, r := range recovered {
		result[r.Signer] = r.Authorization
	}
	return result, nil
}

// GetAuthorizationForSigner returns the authorization signed by the given address, if present.
func GetAuthorizationForSigner(authList []types.SetCodeAuthorization, signer common.Address) (*types.SetCodeAuthorization, error) {
	for _, auth := range authList {
		recovered, err := auth.Authority()
		if err != nil {
			continue
		}
		if recovered == signer {
			return &auth, nil
		}
	}
	return nil, fmt.Errorf("no authorization found for signer %s", signer.Hex())
}
