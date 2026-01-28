package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	gocalibur "github.com/grassrootseconomics/go-calibur"
	"github.com/holiman/uint256"
	"github.com/lmittmann/w3"
	"github.com/lmittmann/w3/module/eth"
)

func uint256FromBig(b *big.Int) *uint256.Int {
	u, _ := uint256.FromBig(b)
	return u
}

func TestE2E_WebAuthn_RelayedExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping e2e test in short mode")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	// Connect to Celo
	client, err := w3.Dial(celoRPC)
	if err != nil {
		t.Fatalf("Failed to connect to RPC: %v", err)
	}
	defer client.Close()

	// Load relayer key
	relayerKey, err := crypto.HexToECDSA(relayerPrivKey)
	if err != nil {
		t.Fatalf("Failed to parse relayer key: %v", err)
	}
	relayerAddr := crypto.PubkeyToAddress(relayerKey.PublicKey)
	t.Logf("Relayer address: %s", relayerAddr.Hex())

	token := common.HexToAddress(tokenAddr)
	caliburAddr := common.HexToAddress(caliburAddrStr)
	chainIDBig := big.NewInt(celoChainID)

	// ============================================
	// STEP 1: Create temporary secp256k1 wallet
	// ============================================
	t.Log("Step 1: Creating temporary secp256k1 wallet...")

	tempKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("Failed to generate temp key: %v", err)
	}
	userAddr := crypto.PubkeyToAddress(tempKey.PublicKey)
	t.Logf("User wallet address: %s", userAddr.Hex())

	// ============================================
	// STEP 2: Setup WebAuthn virtual authenticator
	// ============================================
	t.Log("Step 2: Setting up WebAuthn virtual authenticator...")

	rpConfig := &webauthn.Config{
		RPDisplayName: WebauthnDisplayName,
		RPID:          WebauthnDomain,
		RPOrigins:     []string{WebauthnOrigin},
	}
	webAuthn, err := webauthn.New(rpConfig)
	if err != nil {
		t.Fatalf("Failed to create WebAuthn: %v", err)
	}

	rp := virtualwebauthn.RelyingParty{
		Name:   WebauthnDisplayName,
		ID:     WebauthnDomain,
		Origin: WebauthnOrigin,
	}
	authenticator := virtualwebauthn.NewAuthenticator()
	virtualCred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)

	user := &testUser{
		id:          []byte(UserID),
		name:        UserName,
		displayName: UserDisplayName,
	}

	// Register credential with WebAuthn
	credentialCreation, sessionData, err := webAuthn.BeginRegistration(user)
	if err != nil {
		t.Fatalf("BeginRegistration failed: %v", err)
	}

	attestationOptionsJSON, _ := json.Marshal(credentialCreation)
	parsedAttestationOptions, _ := virtualwebauthn.ParseAttestationOptions(string(attestationOptionsJSON))

	attestationResponse := virtualwebauthn.CreateAttestationResponse(
		rp, authenticator, virtualCred, *parsedAttestationOptions,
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
	authenticator.Options.UserHandle = []byte(UserID)
	authenticator.AddCredential(virtualCred)

	// Extract P-256 coordinates
	x, y, err := parseCOSEKeyP256(credential.PublicKey)
	if err != nil {
		t.Fatalf("Failed to parse COSE key: %v", err)
	}

	webauthnKey := gocalibur.NewWebAuthnP256Key(x, y)
	webauthnKeyHash := webauthnKey.KeyHash()
	t.Logf("WebAuthn Key Hash: %x", webauthnKeyHash)

	// ============================================
	// STEP 3: Transfer tokens to user wallet
	// ============================================
	t.Log("Step 3: Transferring tokens to user wallet...")

	transferAmount := big.NewInt(10_000_000) // 10 tokens (6 decimals)

	var relayerNonce uint64
	if err := client.CallCtx(ctx, eth.Nonce(relayerAddr, nil).Returns(&relayerNonce)); err != nil {
		t.Fatalf("Failed to get relayer nonce: %v", err)
	}

	transferData, _ := funcTransfer.EncodeArgs(userAddr, transferAmount)
	signer := types.LatestSignerForChainID(chainIDBig)

	transferTx, err := signDynamicFeeTx(relayerKey, signer, chainIDBig, token, transferData, relayerNonce, big.NewInt(30e9))
	if err != nil {
		t.Fatalf("Failed to sign transfer tx: %v", err)
	}

	var transferHash common.Hash
	if err := client.CallCtx(ctx, eth.SendTx(transferTx).Returns(&transferHash)); err != nil {
		t.Fatalf("Failed to send transfer tx: %v", err)
	}
	t.Logf("Transfer tx hash: %s", transferHash.Hex())

	if err := waitForReceipt(ctx, client, transferHash, t); err != nil {
		t.Fatalf("Transfer failed: %v", err)
	}

	// ============================================
	// STEP 4: Register WebAuthn key via batched execute (relayer sends)
	// ============================================
	t.Log("Step 4: Registering WebAuthn key with Calibur wallet...")

	// Encode the key for registration: register((uint8,bytes))
	// KeyType 1 = WebAuthnP256
	// publicKey = abi.encode(uint256 x, uint256 y)
	registerData, err := encodeRegisterCall(1, webauthnKey.PublicKey)
	if err != nil {
		t.Fatalf("Failed to encode register call: %v", err)
	}

	// Get user's account nonce for EIP-7702 auth
	var userNonce uint64
	if err := client.CallCtx(ctx, eth.Nonce(userAddr, nil).Returns(&userNonce)); err != nil {
		t.Fatalf("Failed to get user nonce: %v", err)
	}
	t.Logf("User nonce for authorization: %d", userNonce)

	userAuth, err := gocalibur.CreateAndSignAuthorization(tempKey, chainIDBig, caliburAddr, userNonce)
	if err != nil {
		t.Fatalf("Failed to create authorization: %v", err)
	}

	// Create EIP-712 domain
	domain := gocalibur.CaliburDomain(chainIDBig, userAddr, caliburAddr)

	// Create batch to register the key (self-call via Calibur's execute)
	registerBatch := gocalibur.NewBatchedCall([]gocalibur.Call{
		{To: userAddr, Data: registerData}, // Self-call to register key
	}, true)

	registerSignedCall := gocalibur.SignedBatchedCall{
		BatchedCall: registerBatch,
		Nonce:       big.NewInt(0), // First Calibur nonce
		KeyHash:     [32]byte{},    // Using root key (secp256k1)
		Executor:    relayerAddr,
		Deadline:    big.NewInt(0),
	}

	// Sign with temp secp256k1 key
	registerSig, err := gocalibur.SignSecp256k1(tempKey, domain, registerSignedCall, nil)
	if err != nil {
		t.Fatalf("Failed to sign register call: %v", err)
	}

	// Build and send register transaction via relayer
	relayerNonce++
	p, err := gocalibur.NewProvider(
		celoRPC,
		celoChainID,
		gocalibur.WithClient(client),
		gocalibur.WithCaliburAddress(caliburAddr),
	)
	if err != nil {
		t.Fatalf("Failed to create provider: %v", err)
	}

	registerTx, err := p.BuildRelayedTx(
		relayerKey,
		userAddr,
		userAuth,
		registerSignedCall,
		registerSig,
		gocalibur.RelayedTxOpts{
			Nonce:     relayerNonce,
			GasLimit:  500000,
			GasFeeCap: big.NewInt(60e9),
			GasTipCap: big.NewInt(30e9),
		},
	)
	if err != nil {
		t.Fatalf("Failed to build register tx: %v", err)
	}

	var registerHash common.Hash
	if err := client.CallCtx(ctx, eth.SendTx(registerTx).Returns(&registerHash)); err != nil {
		t.Fatalf("Failed to send register tx: %v", err)
	}
	t.Logf("Register tx hash: %s", registerHash.Hex())

	if err := waitForReceipt(ctx, client, registerHash, t); err != nil {
		t.Fatalf("Register tx failed: %v", err)
	}

	// Check if delegation persisted
	var codeAfterRegister []byte
	if err := client.CallCtx(ctx, eth.Code(userAddr, nil).Returns(&codeAfterRegister)); err != nil {
		t.Fatalf("Failed to get user code after register: %v", err)
	}
	t.Logf("User code after register (len=%d): %x", len(codeAfterRegister), codeAfterRegister)
	if gocalibur.IsDelegatedToCalibur(codeAfterRegister) {
		t.Log("User is delegated to Calibur after register")
	} else {
		t.Log("WARNING: User is NOT delegated to Calibur after register!")
	}

	// ============================================
	// STEP 5: Discard secp256k1 key - WebAuthn only from here
	// ============================================
	t.Log("Step 5: Discarding secp256k1 key - WebAuthn only mode!")
	tempKey = nil // Discard the key

	// ============================================
	// STEP 6: Create batched call (approve + approve + transfer) with WebAuthn
	// ============================================
	t.Log("Step 6: Creating WebAuthn-signed batch...")

	approveAmount := big.NewInt(5_000_000)      // 5 tokens
	transferBackAmount := big.NewInt(3_000_000) // 3 tokens

	approveZeroData, _ := funcApprove.EncodeArgs(relayerAddr, big.NewInt(0))
	approveData, _ := funcApprove.EncodeArgs(relayerAddr, approveAmount)
	transferBackData, _ := funcTransfer.EncodeArgs(relayerAddr, transferBackAmount)

	batch := gocalibur.NewBatchedCall([]gocalibur.Call{
		{To: token, Data: approveZeroData},
		{To: token, Data: approveData},
		{To: token, Data: transferBackData},
	}, true)

	// Note: Nonce is 1 because nonce 0 was used during key registration in Step 4
	// The nonce is global per-account (not per-key), using upper 192 bits as sequence key
	// and lower 64 bits as the sequence number
	signedCall := gocalibur.SignedBatchedCall{
		BatchedCall: batch,
		Nonce:       big.NewInt(1), // Second Calibur nonce (0 was used for key registration)
		KeyHash:     webauthnKeyHash,
		Executor:    relayerAddr,
		Deadline:    big.NewInt(0),
	}

	// ============================================
	// STEP 7: Sign with WebAuthn
	// ============================================
	t.Log("Step 7: Signing with WebAuthn...")

	// Compute EIP-712 digest as WebAuthn challenge
	digest := computeEIP712Digest(domain, signedCall)
	t.Logf("EIP-712 Digest: %x", digest)

	// Begin WebAuthn login with our custom challenge
	assertion, loginSession, err := webAuthn.BeginLogin(user)
	if err != nil {
		t.Fatalf("BeginLogin failed: %v", err)
	}

	// Override challenge with EIP-712 digest
	assertion.Response.Challenge = protocol.URLEncodedBase64(digest[:])
	loginSession.Challenge = base64.RawURLEncoding.EncodeToString(digest[:])

	assertionOptionsJSON, _ := json.Marshal(assertion)
	t.Logf("Assertion options JSON: %s", string(assertionOptionsJSON))
	parsedAssertionOptions, err := virtualwebauthn.ParseAssertionOptions(string(assertionOptionsJSON))
	if err != nil {
		t.Fatalf("ParseAssertionOptions failed: %v", err)
	}

	foundCred := authenticator.FindAllowedCredential(*parsedAssertionOptions)
	if foundCred == nil {
		t.Fatal("No allowed credential found")
	}

	assertionResponse := virtualwebauthn.CreateAssertionResponse(
		rp, authenticator, *foundCred, *parsedAssertionOptions,
	)

	parsedAssertion, err := protocol.ParseCredentialRequestResponseBody(
		strings.NewReader(assertionResponse),
	)
	if err != nil {
		t.Fatalf("ParseCredentialRequestResponseBody failed: %v", err)
	}

	// Validate assertion
	_, err = webAuthn.ValidateLogin(user, *loginSession, parsedAssertion)
	if err != nil {
		t.Fatalf("ValidateLogin failed: %v", err)
	}

	// Convert to Calibur signature format
	rawAuthData, rawClientDataJSON, err := parseRawAssertionResponse(assertionResponse)
	if err != nil {
		t.Fatalf("Failed to parse raw assertion: %v", err)
	}

	t.Logf("Raw clientDataJSON: %s", rawClientDataJSON)

	caliburSig, err := convertToCaliburSignature(parsedAssertion, rawAuthData, rawClientDataJSON)
	if err != nil {
		t.Fatalf("Failed to convert signature: %v", err)
	}

	// Debug: decode and verify the signature
	auth, err := gocalibur.DecodeWebAuthnAuth(caliburSig)
	if err != nil {
		t.Fatalf("Failed to decode WebAuthnAuth: %v", err)
	}
	t.Logf("WebAuthnAuth - TypeIndex: %d, ChallengeIndex: %d", auth.TypeIndex, auth.ChallengeIndex)
	t.Logf("WebAuthnAuth - R: %x", auth.R.Bytes())
	t.Logf("WebAuthnAuth - S: %x", auth.S.Bytes())
	t.Logf("WebAuthnAuth - ClientDataJSON: %s", auth.ClientDataJSON)

	// Wrap signature WITHOUT key hash - keyHash is already in SignedBatchedCall struct
	// The contract expects: abi.encode(bytes signature, bytes hookData)
	wrappedSig := gocalibur.WrapSignature(caliburSig, nil)
	t.Logf("WebAuthn signature length: %d bytes", len(wrappedSig))

	// ============================================
	// STEP 8: Send WebAuthn-signed transaction
	// ============================================
	t.Log("Step 8: Sending WebAuthn-signed transaction...")

	// Get fresh user nonce for new authorization
	if err := client.CallCtx(ctx, eth.Nonce(userAddr, nil).Returns(&userNonce)); err != nil {
		t.Fatalf("Failed to get user nonce: %v", err)
	}

	// We need a new authorization, but we don't have the secp256k1 key anymore!
	// However, the user is already delegated to Calibur from step 4, so we can
	// reuse that delegation. We just need to create a tx without a new auth.
	// Actually, we need to check if the delegation persists...

	// Check if user is still delegated
	var code []byte
	if err := client.CallCtx(ctx, eth.Code(userAddr, nil).Returns(&code)); err != nil {
		t.Fatalf("Failed to get user code: %v", err)
	}
	if !gocalibur.IsDelegatedToCalibur(code) {
		t.Fatal("User is no longer delegated to Calibur!")
	}
	t.Log("User is still delegated to Calibur")

	// Since user is already delegated, we can call execute directly without EIP-7702 auth
	// Build a regular transaction to the user address
	relayerNonce++

	txData, err := gocalibur.EncodeRelayedCalldata(signedCall, wrappedSig)
	if err != nil {
		t.Fatalf("Failed to encode calldata: %v", err)
	}

	// Create a regular dynamic fee transaction (not SetCodeTx)
	tx := types.NewTx(&types.DynamicFeeTx{
		ChainID:   chainIDBig,
		Nonce:     relayerNonce,
		GasTipCap: big.NewInt(30e9),
		GasFeeCap: big.NewInt(60e9),
		Gas:       500000,
		To:        &userAddr,
		Data:      txData,
	})

	signedTx, err := types.SignTx(tx, signer, relayerKey)
	if err != nil {
		t.Fatalf("Failed to sign tx: %v", err)
	}

	var webauthnTxHash common.Hash
	if err := client.CallCtx(ctx, eth.SendTx(signedTx).Returns(&webauthnTxHash)); err != nil {
		t.Fatalf("Failed to send WebAuthn tx: %v", err)
	}
	t.Logf("WebAuthn tx hash: %s", webauthnTxHash.Hex())

	if err := waitForReceipt(ctx, client, webauthnTxHash, t); err != nil {
		t.Fatalf("WebAuthn tx failed: %v", err)
	}

	// ============================================
	// STEP 9: Verify final balances
	// ============================================
	t.Log("Step 9: Verifying final balances...")

	var finalUserBalance, finalRelayerBalance, finalAllowance *big.Int
	if err := client.CallCtx(ctx,
		eth.CallFunc(token, funcBalanceOf, userAddr).Returns(&finalUserBalance),
		eth.CallFunc(token, funcBalanceOf, relayerAddr).Returns(&finalRelayerBalance),
		eth.CallFunc(token, funcAllowance, userAddr, relayerAddr).Returns(&finalAllowance),
	); err != nil {
		t.Fatalf("Failed to get final balances: %v", err)
	}

	t.Logf("=== FINAL RESULTS ===")
	t.Logf("User final token balance: %s", finalUserBalance.String())
	t.Logf("Relayer final token balance: %s", finalRelayerBalance.String())
	t.Logf("Allowance remaining: %s (should be %s)", finalAllowance.String(), approveAmount.String())

	// Verify: user should have transferAmount - transferBackAmount = 7 tokens
	expectedUserBalance := new(big.Int).Sub(transferAmount, transferBackAmount)
	if finalUserBalance.Cmp(expectedUserBalance) != 0 {
		t.Errorf("User balance mismatch: got %s, want %s", finalUserBalance.String(), expectedUserBalance.String())
	}

	// Verify: allowance should be set to approveAmount
	if finalAllowance.Cmp(approveAmount) != 0 {
		t.Errorf("Allowance mismatch: got %s, want %s", finalAllowance.String(), approveAmount.String())
	}

	// ============================================
	// STEP 10: Verify delegation still persists
	// ============================================
	t.Log("Step 10: Verifying delegation persistence...")

	var finalCode []byte
	if err := client.CallCtx(ctx, eth.Code(userAddr, nil).Returns(&finalCode)); err != nil {
		t.Fatalf("Failed to get final user code: %v", err)
	}
	t.Logf("Final user code (len=%d): %x", len(finalCode), finalCode)

	if !gocalibur.IsDelegatedToCalibur(finalCode) {
		t.Fatal("FAIL: User is no longer delegated to Calibur at the end of test!")
	}
	t.Log("SUCCESS: User is still delegated to Calibur")

	t.Logf("=== WEBAUTHN E2E TEST PASSED ===")
	t.Logf("Successfully demonstrated pure WebAuthn gasless approve + transfer with persistent delegation!")
}

// Helper functions are defined in webauthn_test.go:
// - parseCOSEKeyP256
// - computeEIP712Digest
// - convertToCaliburSignature
// - parseRawAssertionResponse
// - parseDERSignature
// - normalizeS
// - coseKeyEC2

// KeyTuple represents the (uint8,bytes) tuple for Calibur's register function.
// Field names must match what the ABI expects (arg0, arg1 for unnamed tuple components).
type KeyTuple struct {
	Arg0 uint8  `abi:"arg0"`
	Arg1 []byte `abi:"arg1"`
}

// encodeRegisterCall encodes the register((uint8,bytes)) function call for Calibur.
func encodeRegisterCall(keyType uint8, publicKey []byte) ([]byte, error) {
	return gocalibur.FuncRegister.EncodeArgs(KeyTuple{
		Arg0: keyType,
		Arg1: publicKey,
	})
}
