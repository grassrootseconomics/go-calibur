package e2e

import (
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	gocalibur "github.com/grassrootseconomics/go-calibur"
	"github.com/lmittmann/w3"
)

const (
	WebauthnDisplayName = "Calibur Test"
	WebauthnDomain      = "example.com"
	WebauthnOrigin      = "https://example.com"
	UserID              = "test-user-123"
	UserName            = "test@example.com"
	UserDisplayName     = "Test User"
)

// testUser implements webauthn.User interface
type testUser struct {
	id          []byte
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (u *testUser) WebAuthnID() []byte                         { return u.id }
func (u *testUser) WebAuthnName() string                       { return u.name }
func (u *testUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *testUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func TestWebAuthn_VirtualAuthenticator_Integration(t *testing.T) {
	// Setup WebAuthn relying party
	rpConfig := &webauthn.Config{
		RPDisplayName: WebauthnDisplayName,
		RPID:          WebauthnDomain,
		RPOrigins:     []string{WebauthnOrigin},
	}
	webAuthn, err := webauthn.New(rpConfig)
	if err != nil {
		t.Fatalf("Failed to create WebAuthn: %v", err)
	}

	// Create virtual authenticator and credential (EC2 = P-256)
	rp := virtualwebauthn.RelyingParty{
		Name:   WebauthnDisplayName,
		ID:     WebauthnDomain,
		Origin: WebauthnOrigin,
	}
	authenticator := virtualwebauthn.NewAuthenticator()
	virtualCred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)

	// Create test user
	user := &testUser{
		id:          []byte(UserID),
		name:        UserName,
		displayName: UserDisplayName,
	}

	// ============================================
	// STEP 1: Registration (create passkey)
	// ============================================
	t.Log("Step 1: Registering passkey...")

	credentialCreation, sessionData, err := webAuthn.BeginRegistration(user)
	if err != nil {
		t.Fatalf("BeginRegistration failed: %v", err)
	}

	// Convert to JSON for virtualwebauthn parsing
	attestationOptionsJSON, err := json.Marshal(credentialCreation)
	if err != nil {
		t.Fatalf("Failed to marshal attestation options: %v", err)
	}

	// Parse and create attestation response
	parsedAttestationOptions, err := virtualwebauthn.ParseAttestationOptions(string(attestationOptionsJSON))
	if err != nil {
		t.Fatalf("ParseAttestationOptions failed: %v", err)
	}

	attestationResponse := virtualwebauthn.CreateAttestationResponse(
		rp,
		authenticator,
		virtualCred,
		*parsedAttestationOptions,
	)

	parsedAttestation, err := protocol.ParseCredentialCreationResponseBody(
		strings.NewReader(attestationResponse),
	)
	if err != nil {
		t.Fatalf("ParseCredentialCreationResponseBody failed: %v", err)
	}

	credential, err := webAuthn.CreateCredential(user, *sessionData, parsedAttestation)
	if err != nil {
		t.Fatalf("CreateCredential failed: %v", err)
	}
	user.credentials = append(user.credentials, *credential)

	// Add credential to virtual authenticator for future assertions
	authenticator.Options.UserHandle = []byte(UserID)
	authenticator.AddCredential(virtualCred)

	t.Logf("Credential ID: %s", base64.RawURLEncoding.EncodeToString(credential.ID))

	// ============================================
	// STEP 2: Extract P-256 key for Calibur
	// ============================================
	t.Log("Step 2: Extracting P-256 key for Calibur...")

	x, y, err := parseCOSEKeyP256(credential.PublicKey)
	if err != nil {
		t.Fatalf("Failed to parse COSE key: %v", err)
	}

	caliburKey := gocalibur.NewWebAuthnP256Key(x, y)
	keyHash := caliburKey.KeyHash()
	t.Logf("Calibur Key Hash: %x", keyHash)

	// ============================================
	// STEP 3: Build Calibur transaction
	// ============================================
	t.Log("Step 3: Building Calibur transaction...")

	userAddr := common.HexToAddress("0x1234567890123456789012345678901234567890")
	relayerAddr := common.HexToAddress("0xabcdefabcdefabcdefabcdefabcdefabcdefabcd")
	caliburAddr := common.HexToAddress("0x1289fE793392fb1a905f78Ea23f632EDD3d15b85")
	tokenAddr := common.HexToAddress("0xe5AB24eb42ba3eB0C0B00e1dB391C0387cE00CB3")
	chainID := big.NewInt(42220)

	funcTransfer := w3.MustNewFunc("transfer(address,uint256)", "bool")
	transferData, _ := funcTransfer.EncodeArgs(relayerAddr, big.NewInt(1000000))

	batch := gocalibur.NewBatchedCall([]gocalibur.Call{
		{To: tokenAddr, Data: transferData},
	}, true)

	signedCall := gocalibur.SignedBatchedCall{
		BatchedCall: batch,
		Nonce:       big.NewInt(0),
		KeyHash:     keyHash,
		Executor:    relayerAddr,
		Deadline:    big.NewInt(0),
	}

	// ============================================
	// STEP 4: Compute EIP-712 digest as challenge
	// ============================================
	t.Log("Step 4: Computing EIP-712 digest...")

	domain := gocalibur.CaliburDomain(chainID, userAddr, caliburAddr)
	digest := computeEIP712Digest(domain, signedCall)
	t.Logf("EIP-712 Digest: %x", digest)

	// ============================================
	// STEP 5: WebAuthn authentication with digest
	// ============================================
	t.Log("Step 5: Signing with WebAuthn...")

	// Begin login - we need to inject our custom challenge
	assertion, loginSession, err := webAuthn.BeginLogin(user)
	if err != nil {
		t.Fatalf("BeginLogin failed: %v", err)
	}

	// Override the challenge with our EIP-712 digest
	assertion.Response.Challenge = protocol.URLEncodedBase64(digest[:])
	loginSession.Challenge = base64.RawURLEncoding.EncodeToString(digest[:])

	// Convert to JSON for virtualwebauthn
	assertionOptionsJSON, err := json.Marshal(assertion)
	if err != nil {
		t.Fatalf("Failed to marshal assertion options: %v", err)
	}

	// Parse and create assertion response
	parsedAssertionOptions, err := virtualwebauthn.ParseAssertionOptions(string(assertionOptionsJSON))
	if err != nil {
		t.Fatalf("ParseAssertionOptions failed: %v", err)
	}

	// Find the credential in the authenticator
	foundCred := authenticator.FindAllowedCredential(*parsedAssertionOptions)
	if foundCred == nil {
		t.Fatal("No allowed credential found in authenticator")
	}

	assertionResponse := virtualwebauthn.CreateAssertionResponse(
		rp,
		authenticator,
		*foundCred,
		*parsedAssertionOptions,
	)

	parsedAssertion, err := protocol.ParseCredentialRequestResponseBody(
		strings.NewReader(assertionResponse),
	)
	if err != nil {
		t.Fatalf("ParseCredentialRequestResponseBody failed: %v", err)
	}

	// Verify assertion (ensures signature is valid)
	_, err = webAuthn.ValidateLogin(user, *loginSession, parsedAssertion)
	if err != nil {
		t.Fatalf("ValidateLogin failed: %v", err)
	}

	t.Log("WebAuthn signature verified by go-webauthn")

	// ============================================
	// STEP 6: Convert to Calibur signature format
	// ============================================
	t.Log("Step 6: Converting to Calibur format...")

	// Parse raw response to get authenticatorData and clientDataJSON as bytes
	rawAuthData, rawClientDataJSON, err := parseRawAssertionResponse(assertionResponse)
	if err != nil {
		t.Fatalf("Failed to parse raw assertion response: %v", err)
	}

	caliburSig, err := convertToCaliburSignature(parsedAssertion, rawAuthData, rawClientDataJSON)
	if err != nil {
		t.Fatalf("Failed to convert signature: %v", err)
	}

	// Wrap with key hash for Calibur
	wrappedSig := gocalibur.WrapSignatureWithKeyHash(keyHash, caliburSig, nil)

	t.Logf("Calibur signature length: %d bytes", len(wrappedSig))

	// ============================================
	// STEP 7: Verify signature can be decoded
	// ============================================
	t.Log("Step 7: Verifying signature encoding...")

	// Decode to verify structure
	auth, err := gocalibur.DecodeWebAuthnAuth(caliburSig)
	if err != nil {
		t.Fatalf("Failed to decode WebAuthnAuth: %v", err)
	}

	t.Logf("AuthenticatorData length: %d", len(auth.AuthenticatorData))
	t.Logf("ClientDataJSON length: %d", len(auth.ClientDataJSON))
	t.Logf("TypeIndex: %d, ChallengeIndex: %d", auth.TypeIndex, auth.ChallengeIndex)
	t.Logf("R: %x", auth.R.Bytes())
	t.Logf("S: %x", auth.S.Bytes())

	// Verify challenge in clientDataJSON matches our digest
	if !strings.Contains(auth.ClientDataJSON, base64.RawURLEncoding.EncodeToString(digest[:])) {
		t.Error("Challenge in clientDataJSON doesn't match expected digest")
	}

	t.Log("SUCCESS: WebAuthn integration test passed!")
}

// coseKeyEC2 represents a COSE EC2 key structure for CBOR unmarshaling.
type coseKeyEC2 struct {
	KeyType   int    `cbor:"1,keyasint"`
	Algorithm int    `cbor:"3,keyasint"`
	Curve     int    `cbor:"-1,keyasint"`
	X         []byte `cbor:"-2,keyasint"`
	Y         []byte `cbor:"-3,keyasint"`
}

// parseCOSEKeyP256 extracts x, y coordinates from COSE-encoded P-256 public key.
func parseCOSEKeyP256(coseKey []byte) (*big.Int, *big.Int, error) {
	var key coseKeyEC2
	if err := cbor.Unmarshal(coseKey, &key); err != nil {
		return nil, nil, fmt.Errorf("CBOR unmarshal failed: %w", err)
	}

	// Verify it's an EC2 key (KeyType == 2) on P-256 curve (Curve == 1)
	if key.KeyType != 2 {
		return nil, nil, fmt.Errorf("not an EC2 key, type: %d", key.KeyType)
	}
	if key.Curve != 1 {
		return nil, nil, fmt.Errorf("not a P-256 curve, curve: %d", key.Curve)
	}

	if len(key.X) == 0 || len(key.Y) == 0 {
		return nil, nil, fmt.Errorf("missing X or Y coordinates")
	}

	x := new(big.Int).SetBytes(key.X)
	y := new(big.Int).SetBytes(key.Y)

	return x, y, nil
}

// computeEIP712Digest computes the EIP-712 typed data hash.
func computeEIP712Digest(domain gocalibur.EIP712Domain, signed gocalibur.SignedBatchedCall) [32]byte {
	domainSeparator := domain.DomainSeparator()
	structHash := gocalibur.HashSignedBatchedCall(signed)

	// EIP-712: keccak256("\x19\x01" || domainSeparator || structHash)
	data := make([]byte, 66)
	data[0] = 0x19
	data[1] = 0x01
	copy(data[2:34], domainSeparator[:])
	copy(data[34:66], structHash[:])

	hash := crypto.Keccak256(data)
	var result [32]byte
	copy(result[:], hash)
	return result
}

// convertToCaliburSignature converts WebAuthn assertion to Calibur signature format.
func convertToCaliburSignature(parsedAssertion *protocol.ParsedCredentialAssertionData, authData []byte, clientDataJSON string) ([]byte, error) {
	sig := parsedAssertion.Response.Signature

	// Parse DER signature to r, s
	r, s, err := parseDERSignature(sig)
	if err != nil {
		return nil, fmt.Errorf("parsing DER signature: %w", err)
	}

	// Normalize s
	s = normalizeS(s)

	// Create and encode WebAuthnAuth
	auth, err := gocalibur.ParseWebAuthnAuthFromBrowser(authData, clientDataJSON, r, s)
	if err != nil {
		return nil, fmt.Errorf("creating WebAuthnAuth: %w", err)
	}

	return gocalibur.EncodeWebAuthnAuth(auth)
}

// parseRawAssertionResponse extracts raw authenticatorData and clientDataJSON from the assertion JSON response.
func parseRawAssertionResponse(jsonResponse string) ([]byte, string, error) {
	var resp struct {
		Response struct {
			AuthenticatorData string `json:"authenticatorData"`
			ClientDataJSON    string `json:"clientDataJSON"`
		} `json:"response"`
	}
	if err := json.Unmarshal([]byte(jsonResponse), &resp); err != nil {
		return nil, "", fmt.Errorf("parsing assertion response: %w", err)
	}

	authData, err := base64.RawURLEncoding.DecodeString(resp.Response.AuthenticatorData)
	if err != nil {
		return nil, "", fmt.Errorf("decoding authenticatorData: %w", err)
	}

	clientDataJSON, err := base64.RawURLEncoding.DecodeString(resp.Response.ClientDataJSON)
	if err != nil {
		return nil, "", fmt.Errorf("decoding clientDataJSON: %w", err)
	}

	return authData, string(clientDataJSON), nil
}

// parseDERSignature parses DER-encoded ECDSA signature.
func parseDERSignature(sig []byte) (*big.Int, *big.Int, error) {
	if len(sig) < 8 || sig[0] != 0x30 {
		return nil, nil, fmt.Errorf("invalid DER signature")
	}

	pos := 2

	if sig[pos] != 0x02 {
		return nil, nil, fmt.Errorf("expected integer tag for r")
	}
	pos++
	rLen := int(sig[pos])
	pos++
	rBytes := sig[pos : pos+rLen]
	pos += rLen

	if sig[pos] != 0x02 {
		return nil, nil, fmt.Errorf("expected integer tag for s")
	}
	pos++
	sLen := int(sig[pos])
	pos++
	sBytes := sig[pos : pos+sLen]

	r := new(big.Int).SetBytes(rBytes)
	s := new(big.Int).SetBytes(sBytes)

	return r, s, nil
}

// normalizeS ensures s is in lower half of P-256 curve order.
func normalizeS(s *big.Int) *big.Int {
	n := elliptic.P256().Params().N
	halfN := new(big.Int).Rsh(n, 1)
	if s.Cmp(halfN) > 0 {
		return new(big.Int).Sub(n, s)
	}
	return s
}
