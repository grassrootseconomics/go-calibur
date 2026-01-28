package gocalibur

import (
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi"
)

// WebAuthn constants for clientDataJSON field positions.
const (
	DefaultTypeIndex      = 1  // Index of "type" in clientDataJSON
	DefaultChallengeIndex = 23 // Index of "challenge" in clientDataJSON
)

// WebAuthnAuth represents a WebAuthn authentication response for Calibur.
// This struct matches the WebAuthn.WebAuthnAuth struct in Calibur's contracts.
type WebAuthnAuth struct {
	AuthenticatorData []byte   // From credential.response.authenticatorData
	ClientDataJSON    string   // From credential.response.clientDataJSON
	TypeIndex         uint64   // Index of "type" field in clientDataJSON
	ChallengeIndex    uint64   // Index of "challenge" field in clientDataJSON
	R                 *big.Int // ECDSA signature r value
	S                 *big.Int // ECDSA signature s value
}

// ParseWebAuthnAuthFromBrowser parses a WebAuthn assertion response from a browser.
// The r and s values should be extracted from the DER-encoded signature and normalized.
//
// Example usage:
//
//	r, s := parseDERSignature(browserSignature)
//	s = gocalibur.NormalizeS(s, elliptic.P256().Params().N)
//	auth, err := gocalibur.ParseWebAuthnAuthFromBrowser(authData, clientDataJSON, r, s)
func ParseWebAuthnAuthFromBrowser(
	authenticatorData []byte,
	clientDataJSON string,
	signatureR, signatureS *big.Int,
) (*WebAuthnAuth, error) {
	if len(authenticatorData) < 37 {
		return nil, errors.New("authenticatorData too short (minimum 37 bytes)")
	}
	if clientDataJSON == "" {
		return nil, errors.New("clientDataJSON is empty")
	}
	if signatureR == nil || signatureS == nil {
		return nil, errors.New("signature r and s values are required")
	}

	typeIndex, challengeIndex := findClientDataIndices(clientDataJSON)

	return &WebAuthnAuth{
		AuthenticatorData: authenticatorData,
		ClientDataJSON:    clientDataJSON,
		TypeIndex:         typeIndex,
		ChallengeIndex:    challengeIndex,
		R:                 signatureR,
		S:                 signatureS,
	}, nil
}

// EncodeWebAuthnAuth ABI-encodes a WebAuthnAuth struct for use with Calibur.
// This produces the signature bytes expected by KeyLib.verify() for WebAuthnP256 keys.
func EncodeWebAuthnAuth(auth *WebAuthnAuth) ([]byte, error) {
	if auth == nil {
		return nil, errors.New("auth is nil")
	}

	// Use go-ethereum's ABI encoder to properly encode the struct
	// The WebAuthn.WebAuthnAuth struct in Solidity:
	// struct WebAuthnAuth {
	//     bytes authenticatorData;  // dynamic
	//     string clientDataJSON;    // dynamic
	//     uint256 challengeIndex;
	//     uint256 typeIndex;
	//     uint256 r;
	//     uint256 s;
	// }
	authType, err := abi.NewType("tuple", "", []abi.ArgumentMarshaling{
		{Name: "authenticatorData", Type: "bytes"},
		{Name: "clientDataJSON", Type: "string"},
		{Name: "challengeIndex", Type: "uint256"},
		{Name: "typeIndex", Type: "uint256"},
		{Name: "r", Type: "uint256"},
		{Name: "s", Type: "uint256"},
	})
	if err != nil {
		return nil, fmt.Errorf("creating ABI type: %w", err)
	}

	args := abi.Arguments{{Type: authType}}

	// Create the struct value
	authStruct := struct {
		AuthenticatorData []byte
		ClientDataJSON    string
		ChallengeIndex    *big.Int
		TypeIndex         *big.Int
		R                 *big.Int
		S                 *big.Int
	}{
		AuthenticatorData: auth.AuthenticatorData,
		ClientDataJSON:    auth.ClientDataJSON,
		ChallengeIndex:    big.NewInt(int64(auth.ChallengeIndex)),
		TypeIndex:         big.NewInt(int64(auth.TypeIndex)),
		R:                 auth.R,
		S:                 auth.S,
	}

	return args.Pack(authStruct)
}

// DecodeWebAuthnAuth decodes ABI-encoded WebAuthnAuth bytes.
func DecodeWebAuthnAuth(data []byte) (*WebAuthnAuth, error) {
	// Use go-ethereum's ABI decoder
	authType, err := abi.NewType("tuple", "", []abi.ArgumentMarshaling{
		{Name: "authenticatorData", Type: "bytes"},
		{Name: "clientDataJSON", Type: "string"},
		{Name: "challengeIndex", Type: "uint256"},
		{Name: "typeIndex", Type: "uint256"},
		{Name: "r", Type: "uint256"},
		{Name: "s", Type: "uint256"},
	})
	if err != nil {
		return nil, fmt.Errorf("creating ABI type: %w", err)
	}

	args := abi.Arguments{{Type: authType}}

	// Unpack into a map
	unpacked, err := args.Unpack(data)
	if err != nil {
		return nil, fmt.Errorf("unpacking data: %w", err)
	}

	// Extract the struct from the unpacked result
	if len(unpacked) == 0 {
		return nil, errors.New("no data unpacked")
	}

	// The unpacked result is a struct with named fields
	authStruct := unpacked[0].(struct {
		AuthenticatorData []uint8  `json:"authenticatorData"`
		ClientDataJSON    string   `json:"clientDataJSON"`
		ChallengeIndex    *big.Int `json:"challengeIndex"`
		TypeIndex         *big.Int `json:"typeIndex"`
		R                 *big.Int `json:"r"`
		S                 *big.Int `json:"s"`
	})

	return &WebAuthnAuth{
		AuthenticatorData: authStruct.AuthenticatorData,
		ClientDataJSON:    authStruct.ClientDataJSON,
		TypeIndex:         authStruct.TypeIndex.Uint64(),
		ChallengeIndex:    authStruct.ChallengeIndex.Uint64(),
		R:                 authStruct.R,
		S:                 authStruct.S,
	}, nil
}

// findClientDataIndices finds the positions of "type" and "challenge" in clientDataJSON.
// The contract expects indices pointing to the opening quote of each field.
func findClientDataIndices(clientData string) (typeIndex, challengeIndex uint64) {
	typeIdx := strings.Index(clientData, `"type"`)
	if typeIdx >= 0 {
		typeIndex = uint64(typeIdx) // Position of opening quote in "type"
	} else {
		typeIndex = DefaultTypeIndex
	}

	challengeIdx := strings.Index(clientData, `"challenge"`)
	if challengeIdx >= 0 {
		challengeIndex = uint64(challengeIdx) // Position of opening quote in "challenge"
	} else {
		challengeIndex = DefaultChallengeIndex
	}

	return typeIndex, challengeIndex
}
