package gocalibur

import (
	"bytes"
	"math/big"
	"strings"
	"testing"
)

func TestParseWebAuthnAuthFromBrowser(t *testing.T) {
	authenticatorData := make([]byte, 37)
	clientDataJSON := `{"type":"webauthn.get","challenge":"test","origin":"https://example.com"}`
	r := big.NewInt(12345)
	s := big.NewInt(67890)

	auth, err := ParseWebAuthnAuthFromBrowser(authenticatorData, clientDataJSON, r, s)
	if err != nil {
		t.Fatalf("failed to parse: %v", err)
	}

	if !bytes.Equal(auth.AuthenticatorData, authenticatorData) {
		t.Error("authenticatorData mismatch")
	}

	if auth.ClientDataJSON != clientDataJSON {
		t.Error("clientDataJSON mismatch")
	}

	if auth.R.Cmp(r) != 0 || auth.S.Cmp(s) != 0 {
		t.Error("signature mismatch")
	}

	// Verify indices were found
	if auth.TypeIndex == 0 {
		t.Error("typeIndex should be non-zero")
	}
	if auth.ChallengeIndex == 0 {
		t.Error("challengeIndex should be non-zero")
	}
}

func TestParseWebAuthnAuthFromBrowserErrors(t *testing.T) {
	// Short authenticatorData
	_, err := ParseWebAuthnAuthFromBrowser(make([]byte, 36), "test", big.NewInt(1), big.NewInt(1))
	if err == nil {
		t.Error("expected error for short authenticatorData")
	}

	// Empty clientDataJSON
	_, err = ParseWebAuthnAuthFromBrowser(make([]byte, 37), "", big.NewInt(1), big.NewInt(1))
	if err == nil {
		t.Error("expected error for empty clientDataJSON")
	}

	// Nil r
	_, err = ParseWebAuthnAuthFromBrowser(make([]byte, 37), "test", nil, big.NewInt(1))
	if err == nil {
		t.Error("expected error for nil r")
	}

	// Nil s
	_, err = ParseWebAuthnAuthFromBrowser(make([]byte, 37), "test", big.NewInt(1), nil)
	if err == nil {
		t.Error("expected error for nil s")
	}
}

func TestEncodeDecodeWebAuthnAuth(t *testing.T) {
	auth := &WebAuthnAuth{
		AuthenticatorData: make([]byte, 37),
		ClientDataJSON:    `{"type":"webauthn.get","challenge":"test","origin":"https://example.com"}`,
		TypeIndex:         1,
		ChallengeIndex:    23,
		R:                 big.NewInt(12345),
		S:                 big.NewInt(67890),
	}

	encoded, err := EncodeWebAuthnAuth(auth)
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}

	decoded, err := DecodeWebAuthnAuth(encoded)
	if err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	if !bytes.Equal(decoded.AuthenticatorData, auth.AuthenticatorData) {
		t.Error("authenticatorData mismatch")
	}

	if decoded.ClientDataJSON != auth.ClientDataJSON {
		t.Errorf("clientDataJSON mismatch: expected %q, got %q", auth.ClientDataJSON, decoded.ClientDataJSON)
	}

	if decoded.TypeIndex != auth.TypeIndex {
		t.Errorf("typeIndex mismatch: expected %d, got %d", auth.TypeIndex, decoded.TypeIndex)
	}

	if decoded.ChallengeIndex != auth.ChallengeIndex {
		t.Errorf("challengeIndex mismatch: expected %d, got %d", auth.ChallengeIndex, decoded.ChallengeIndex)
	}

	if decoded.R.Cmp(auth.R) != 0 {
		t.Errorf("r mismatch: expected %s, got %s", auth.R.String(), decoded.R.String())
	}

	if decoded.S.Cmp(auth.S) != 0 {
		t.Errorf("s mismatch: expected %s, got %s", auth.S.String(), decoded.S.String())
	}
}

func TestEncodeDecodeWebAuthnAuthLargeData(t *testing.T) {
	// Test with larger authenticatorData (with extensions)
	authData := make([]byte, 100)
	for i := range authData {
		authData[i] = byte(i)
	}

	// Large r and s values
	r := new(big.Int)
	r.SetString("115792089210356248762697446949407573530086143415290314195533631308867097853951", 10)
	s := new(big.Int)
	s.SetString("57896044605178124381348723474703786765043071707645157097766815654433548926975", 10)

	auth := &WebAuthnAuth{
		AuthenticatorData: authData,
		ClientDataJSON:    `{"type":"webauthn.get","challenge":"dGVzdC1jaGFsbGVuZ2U","origin":"https://example.com","crossOrigin":false}`,
		TypeIndex:         1,
		ChallengeIndex:    23,
		R:                 r,
		S:                 s,
	}

	encoded, err := EncodeWebAuthnAuth(auth)
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}

	decoded, err := DecodeWebAuthnAuth(encoded)
	if err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	if !bytes.Equal(decoded.AuthenticatorData, auth.AuthenticatorData) {
		t.Error("authenticatorData mismatch")
	}

	if decoded.R.Cmp(auth.R) != 0 {
		t.Error("r mismatch")
	}

	if decoded.S.Cmp(auth.S) != 0 {
		t.Error("s mismatch")
	}
}

func TestEncodeWebAuthnAuthNil(t *testing.T) {
	_, err := EncodeWebAuthnAuth(nil)
	if err == nil {
		t.Error("expected error for nil auth")
	}
}

func TestDecodeWebAuthnAuthErrors(t *testing.T) {
	// Too short
	_, err := DecodeWebAuthnAuth(make([]byte, 100))
	if err == nil {
		t.Error("expected error for short data")
	}
}

func TestFindClientDataIndices(t *testing.T) {
	tests := []struct {
		name                   string
		clientData             string
		expectedTypeIndex      uint64
		expectedChallengeIndex uint64
	}{
		{
			name:                   "standard format",
			clientData:             `{"type":"webauthn.get","challenge":"test"}`,
			expectedTypeIndex:      uint64(strings.Index(`{"type":"webauthn.get","challenge":"test"}`, `"type"`)),
			expectedChallengeIndex: uint64(strings.Index(`{"type":"webauthn.get","challenge":"test"}`, `"challenge"`)),
		},
		{
			name:                   "with origin",
			clientData:             `{"type":"webauthn.get","challenge":"dGVzdA","origin":"https://example.com"}`,
			expectedTypeIndex:      uint64(strings.Index(`{"type":"webauthn.get","challenge":"dGVzdA","origin":"https://example.com"}`, `"type"`)),
			expectedChallengeIndex: uint64(strings.Index(`{"type":"webauthn.get","challenge":"dGVzdA","origin":"https://example.com"}`, `"challenge"`)),
		},
		{
			name:                   "missing type uses default",
			clientData:             `{"challenge":"test"}`,
			expectedTypeIndex:      DefaultTypeIndex,
			expectedChallengeIndex: uint64(strings.Index(`{"challenge":"test"}`, `"challenge"`)),
		},
		{
			name:                   "missing challenge uses default",
			clientData:             `{"type":"webauthn.get"}`,
			expectedTypeIndex:      uint64(strings.Index(`{"type":"webauthn.get"}`, `"type"`)),
			expectedChallengeIndex: DefaultChallengeIndex,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			typeIndex, challengeIndex := findClientDataIndices(tt.clientData)

			if typeIndex != tt.expectedTypeIndex {
				t.Errorf("typeIndex: expected %d, got %d", tt.expectedTypeIndex, typeIndex)
			}
			if challengeIndex != tt.expectedChallengeIndex {
				t.Errorf("challengeIndex: expected %d, got %d", tt.expectedChallengeIndex, challengeIndex)
			}
		})
	}
}

func TestWebAuthnAuthRoundTrip(t *testing.T) {
	// Simulate parsing from browser and encoding for contract
	authenticatorData := make([]byte, 37)
	for i := range authenticatorData {
		authenticatorData[i] = byte(i)
	}
	clientDataJSON := `{"type":"webauthn.get","challenge":"dGVzdC1jaGFsbGVuZ2U","origin":"https://example.com"}`
	r := big.NewInt(123456789)
	s := big.NewInt(987654321)

	// Parse from browser
	auth, err := ParseWebAuthnAuthFromBrowser(authenticatorData, clientDataJSON, r, s)
	if err != nil {
		t.Fatalf("failed to parse: %v", err)
	}

	// Encode for contract
	encoded, err := EncodeWebAuthnAuth(auth)
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}

	// Decode back
	decoded, err := DecodeWebAuthnAuth(encoded)
	if err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	// Verify all fields match
	if !bytes.Equal(decoded.AuthenticatorData, authenticatorData) {
		t.Error("authenticatorData mismatch after round trip")
	}
	if decoded.ClientDataJSON != clientDataJSON {
		t.Error("clientDataJSON mismatch after round trip")
	}
	if decoded.R.Cmp(r) != 0 {
		t.Error("r mismatch after round trip")
	}
	if decoded.S.Cmp(s) != 0 {
		t.Error("s mismatch after round trip")
	}
}

func TestDefaultIndices(t *testing.T) {
	// Verify default indices match expected values
	if DefaultTypeIndex != 1 {
		t.Errorf("DefaultTypeIndex should be 1, got %d", DefaultTypeIndex)
	}
	if DefaultChallengeIndex != 23 {
		t.Errorf("DefaultChallengeIndex should be 23, got %d", DefaultChallengeIndex)
	}
}
