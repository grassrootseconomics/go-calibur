package e2e

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	gocalibur "github.com/grassrootseconomics/go-calibur"
	"github.com/lmittmann/w3"
	"github.com/lmittmann/w3/module/eth"
)

const (
	celoRPC        = "https://r4-celo.grassecon.org"
	celoChainID    = 42220
	relayerPrivKey = "f300f0b13978220045a21cce577c0746d22c441c962fef3c1701f59238cdc4f6"
	tokenAddr      = "0xe5AB24eb42ba3eB0C0B00e1dB391C0387cE00CB3"
	caliburAddrStr = "0x1289fE793392fb1a905f78Ea23f632EDD3d15b85"
)

var (
	funcBalanceOf    = w3.MustNewFunc("balanceOf(address)", "uint256")
	funcTransfer     = w3.MustNewFunc("transfer(address,uint256)", "bool")
	funcApprove      = w3.MustNewFunc("approve(address,uint256)", "bool")
	funcTransferFrom = w3.MustNewFunc("transferFrom(address,address,uint256)", "bool")
	funcAllowance    = w3.MustNewFunc("allowance(address,address)", "uint256")
)

func TestE2E_RelayedExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping e2e test in short mode")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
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

	// Generate new EIP-7702 wallet (no gas)
	userKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("Failed to generate user key: %v", err)
	}
	userAddr := crypto.PubkeyToAddress(userKey.PublicKey)
	t.Logf("New EIP-7702 wallet address: %s", userAddr.Hex())

	token := common.HexToAddress(tokenAddr)
	caliburAddr := common.HexToAddress(caliburAddrStr)

	// Check initial balances
	var relayerBalance, userBalance *big.Int
	if err := client.CallCtx(ctx,
		eth.CallFunc(token, funcBalanceOf, relayerAddr).Returns(&relayerBalance),
		eth.CallFunc(token, funcBalanceOf, userAddr).Returns(&userBalance),
	); err != nil {
		t.Fatalf("Failed to get initial balances: %v", err)
	}
	t.Logf("Initial relayer token balance: %s", relayerBalance.String())
	t.Logf("Initial user token balance: %s", userBalance.String())

	// Check user has no gas
	var userGasBalance *big.Int
	if err := client.CallCtx(ctx, eth.Balance(userAddr, nil).Returns(&userGasBalance)); err != nil {
		t.Fatalf("Failed to get user gas balance: %v", err)
	}
	t.Logf("User gas balance: %s (should be 0)", userGasBalance.String())
	if userGasBalance.Cmp(big.NewInt(0)) != 0 {
		t.Logf("Warning: User has some gas balance")
	}

	// Step 1: Transfer tokens from relayer to new wallet
	transferAmount := big.NewInt(10_000_000) // 10 tokens (6 decimals)
	t.Logf("Transferring %s tokens to new wallet...", transferAmount.String())

	var relayerNonce uint64
	if err := client.CallCtx(ctx, eth.Nonce(relayerAddr, nil).Returns(&relayerNonce)); err != nil {
		t.Fatalf("Failed to get relayer nonce: %v", err)
	}

	transferData, err := funcTransfer.EncodeArgs(userAddr, transferAmount)
	if err != nil {
		t.Fatalf("Failed to encode transfer: %v", err)
	}

	chainIDBig := big.NewInt(celoChainID)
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

	// Wait for transfer confirmation
	if err := waitForReceipt(ctx, client, transferHash, t); err != nil {
		t.Fatalf("Transfer failed: %v", err)
	}

	// Verify user received tokens
	if err := client.CallCtx(ctx, eth.CallFunc(token, funcBalanceOf, userAddr).Returns(&userBalance)); err != nil {
		t.Fatalf("Failed to get user balance: %v", err)
	}
	t.Logf("User token balance after transfer: %s", userBalance.String())
	if userBalance.Cmp(transferAmount) != 0 {
		t.Fatalf("User balance mismatch: got %s, want %s", userBalance.String(), transferAmount.String())
	}

	// Step 2: Create batched call for approve + transfer
	// Demonstrate: user can approve a spender AND transfer in one gasless batch
	approveAmount := big.NewInt(5_000_000)      // 5 tokens
	transferBackAmount := big.NewInt(3_000_000) // 3 tokens
	t.Logf("Creating batch: approve(0) + approve(%s) + transfer(%s) back to relayer", approveAmount.String(), transferBackAmount.String())

	// Encode call data
	approveZeroData, _ := funcApprove.EncodeArgs(relayerAddr, big.NewInt(0))
	approveData, _ := funcApprove.EncodeArgs(relayerAddr, approveAmount)
	transferBackData, _ := funcTransfer.EncodeArgs(relayerAddr, transferBackAmount)

	batch := gocalibur.NewBatchedCall([]gocalibur.Call{
		{To: token, Data: approveZeroData},  // Reset approval first (token requirement)
		{To: token, Data: approveData},      // Set approval for relayer
		{To: token, Data: transferBackData}, // Transfer some tokens back
	}, true) // revertOnFailure

	// Step 3: Get Calibur nonce for user (new account = 0)
	caliburNonce := big.NewInt(0)
	t.Logf("Calibur nonce for new account: %s", caliburNonce.String())

	// Step 4: Create SignedBatchedCall
	signedCall := gocalibur.SignedBatchedCall{
		BatchedCall: batch,
		Nonce:       caliburNonce,
		KeyHash:     common.Hash{}, // Default key
		Executor:    relayerAddr,   // Only relayer can execute
		Deadline:    big.NewInt(0), // No deadline
	}

	// Step 5: Sign the SignedBatchedCall (EIP-712)
	// For EIP-7702, the verifyingContract is the user's address, salt is from Calibur
	domain := gocalibur.CaliburDomain(chainIDBig, userAddr, caliburAddr)
	eip712Sig, err := gocalibur.SignSecp256k1(userKey, domain, signedCall, nil)
	if err != nil {
		t.Fatalf("Failed to sign SignedBatchedCall: %v", err)
	}
	t.Logf("EIP-712 signature length: %d bytes", len(eip712Sig))

	// Step 6: User signs EIP-7702 authorization
	var userAuthNonce uint64
	if err := client.CallCtx(ctx, eth.Nonce(userAddr, nil).Returns(&userAuthNonce)); err != nil {
		t.Fatalf("Failed to get user nonce: %v", err)
	}
	t.Logf("User account nonce (for EIP-7702 auth): %d", userAuthNonce)

	userAuth, err := gocalibur.CreateAndSignAuthorization(userKey, chainIDBig, caliburAddr, userAuthNonce)
	if err != nil {
		t.Fatalf("Failed to create user authorization: %v", err)
	}
	t.Logf("EIP-7702 authorization created and signed")

	// Step 7: Relayer builds and sends the relayed transaction
	relayerNonce++
	t.Logf("Building relayed tx with relayer nonce: %d", relayerNonce)

	p, err := gocalibur.NewProvider(
		celoRPC,
		celoChainID,
		gocalibur.WithClient(client),
		gocalibur.WithCaliburAddress(caliburAddr),
	)
	if err != nil {
		t.Fatalf("Failed to create provider: %v", err)
	}

	relayedTx, err := p.BuildRelayedTx(
		relayerKey,
		userAddr,
		userAuth,
		signedCall,
		eip712Sig,
		gocalibur.RelayedTxOpts{
			Nonce:     relayerNonce,
			GasLimit:  500000,
			GasFeeCap: big.NewInt(60e9),
			GasTipCap: big.NewInt(30e9),
		},
	)
	if err != nil {
		t.Fatalf("Failed to sign relayed tx: %v", err)
	}
	t.Logf("Relayed tx type: %d (should be 4 for SetCodeTx)", relayedTx.Type())

	var relayedHash common.Hash
	if err := client.CallCtx(ctx, eth.SendTx(relayedTx).Returns(&relayedHash)); err != nil {
		t.Fatalf("Failed to send relayed tx: %v", err)
	}
	t.Logf("Relayed tx hash: %s", relayedHash.Hex())

	// Wait for relayed tx confirmation
	if err := waitForReceipt(ctx, client, relayedHash, t); err != nil {
		t.Fatalf("Relayed tx failed: %v", err)
	}

	// Step 8: Verify final balances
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

	t.Logf("=== E2E TEST PASSED ===")
	t.Logf("Successfully demonstrated gasless approve + transfer via EIP-7702 relay!")
}

func signDynamicFeeTx(key *ecdsa.PrivateKey, signer types.Signer, chainID *big.Int, to common.Address, data []byte, nonce uint64, gasPrice *big.Int) (*types.Transaction, error) {
	tx := types.NewTx(&types.DynamicFeeTx{
		ChainID:   chainID,
		Nonce:     nonce,
		GasTipCap: gasPrice,
		GasFeeCap: new(big.Int).Mul(gasPrice, big.NewInt(2)),
		Gas:       100000,
		To:        &to,
		Data:      data,
	})

	return types.SignTx(tx, signer, key)
}

func waitForReceipt(ctx context.Context, client *w3.Client, hash common.Hash, t *testing.T) error {
	t.Logf("Waiting for tx %s...", hash.Hex())

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			var receipt *types.Receipt
			err := client.CallCtx(ctx, eth.TxReceipt(hash).Returns(&receipt))
			if err != nil {
				t.Logf("  Receipt not yet available: %v", err)
				continue
			}

			t.Logf("  Receipt received! Status: %d, Gas used: %d", receipt.Status, receipt.GasUsed)
			if receipt.Status == 0 {
				return fmt.Errorf("transaction reverted")
			}
			return nil
		}
	}
}
