# Examples

Practical examples for common use cases with go-calibur.

## Token Transfer (Relayed)

User with tokens but no gas transfers ERC20 via a relayer.

```go
package main

import (
    "context"
    "fmt"
    "log"
    "math/big"

    "github.com/ethereum/go-ethereum/common"
    "github.com/ethereum/go-ethereum/crypto"
    gocalibur "github.com/grassrootseconomics/go-calibur"
    "github.com/lmittmann/w3"
)

func main() {
    userKey, _ := crypto.HexToECDSA("USER_KEY")
    userAddr := crypto.PubkeyToAddress(userKey.PublicKey)

    relayerAddr := common.HexToAddress("0xRELAYER")
    caliburAddr := gocalibur.CaliburAddress
    chainID := big.NewInt(gocalibur.ChainCeloMainnet)

    tokenAddr := common.HexToAddress("0xTOKEN")
    recipient := common.HexToAddress("0xRECIPIENT")
    amount := big.NewInt(1000000)

    // Encode transfer calldata
    funcTransfer := w3.MustNewFunc("transfer(address,uint256)", "bool")
    calldata, _ := funcTransfer.EncodeArgs(recipient, amount)

    // Build batch
    batch := gocalibur.BatchedCall{
        Calls: []gocalibur.Call{
            {To: tokenAddr, Data: calldata},
        },
        RevertOnFailure: true,
    }

    // Create signed call
    signedCall := gocalibur.SignedBatchedCall{
        BatchedCall: batch,
        Nonce:       big.NewInt(0),
        Executor:    relayerAddr,
        Deadline:    big.NewInt(0),
    }

    // Sign with EIP-712
    domain := gocalibur.CaliburDomain(chainID, userAddr, caliburAddr)
    digest := gocalibur.ComputeDigest(domain, signedCall)
    sig, _ := crypto.Sign(digest[:], userKey)
    wrapped := gocalibur.WrapSignature(sig, nil)

    // Encode for relayed execution
    txData, _ := gocalibur.EncodeRelayedCalldata(signedCall, wrapped)

    fmt.Printf("Calldata ready: %x\n", txData)
}
```

## DEX Swap (Approve + Swap)

Atomic approve and swap in one transaction.

```go
func dexSwap() {
    tokenIn := common.HexToAddress("0xTOKEN_IN")
    dex := common.HexToAddress("0xDEX")
    amount := big.NewInt(100000)

    funcApprove := w3.MustNewFunc("approve(address,uint256)", "bool")
    funcSwap := w3.MustNewFunc("swap(address,uint256)", "uint256")

    approveData, _ := funcApprove.EncodeArgs(dex, amount)
    swapData, _ := funcSwap.EncodeArgs(tokenIn, amount)

    // Atomic: approve + swap
    batch := gocalibur.BatchedCall{
        Calls: []gocalibur.Call{
            {To: tokenIn, Data: approveData},
            {To: dex, Data: swapData},
        },
        RevertOnFailure: true, // All or nothing
    }

    // Sign and encode as in previous example...
}
```

## Multi-Transfer

Send tokens to multiple recipients.

```go
func multiTransfer() {
    tokenAddr := common.HexToAddress("0xTOKEN")
    funcTransfer := w3.MustNewFunc("transfer(address,uint256)", "bool")

    recipients := []struct {
        Addr   common.Address
        Amount *big.Int
    }{
        {common.HexToAddress("0xA"), big.NewInt(1000)},
        {common.HexToAddress("0xB"), big.NewInt(2000)},
        {common.HexToAddress("0xC"), big.NewInt(3000)},
    }

    calls := make([]gocalibur.Call, len(recipients))
    for i, r := range recipients {
        data, _ := funcTransfer.EncodeArgs(r.Addr, r.Amount)
        calls[i] = gocalibur.Call{To: tokenAddr, Data: data}
    }

    // Non-atomic: continue even if some fail
    batch := gocalibur.BatchedCall{
        Calls:           calls,
        RevertOnFailure: false,
    }

    // Sign and encode...
}
```

## Direct Execution (User Pays Gas)

When user has gas and wants to execute without a relayer.

```go
func directExecution() {
    batch := gocalibur.BatchedCall{
        Calls:           calls,
        RevertOnFailure: true,
    }

    // Encode for direct execution
    txData, _ := gocalibur.EncodeBatchCalldata(batch)

    // Use go-ethereum to create SetCodeTx with:
    // - To: userAddr (self-call)
    // - Data: txData
    // - AuthorizationList: user's EIP-7702 auth
}
```

## With Deadline

Prevent old signatures from being replayed.

```go
import "time"

func withDeadline() {
    deadline := big.NewInt(time.Now().Add(10 * time.Minute).Unix())

    signedCall := gocalibur.SignedBatchedCall{
        BatchedCall: batch,
        Nonce:       big.NewInt(0),
        Executor:    relayerAddr,
        Deadline:    deadline, // Expires in 10 minutes
    }
}
```

## WebAuthn Signing (Browser Integration)

Process WebAuthn signature from browser for blockchain transaction.

```go
func webauthnFromBrowser(
    authenticatorData []byte,  // From credential.response.authenticatorData
    clientDataJSON string,      // From credential.response.clientDataJSON
    derSignature []byte,        // From credential.response.signature (DER-encoded)
    pubKeyX, pubKeyY *big.Int,  // User's P-256 public key coordinates
) ([]byte, error) {
    // 1. Parse DER signature (you need to implement or use a library)
    r, s := parseDERSignature(derSignature)

    // 2. Normalize S to prevent malleability
    s = gocalibur.NormalizeS(s, elliptic.P256().Params().N)

    // 3. Parse WebAuthn auth
    auth, err := gocalibur.ParseWebAuthnAuthFromBrowser(
        authenticatorData,
        clientDataJSON,
        r, s,
    )
    if err != nil {
        return nil, err
    }

    // 4. Encode for Calibur
    encodedAuth, err := gocalibur.EncodeWebAuthnAuth(auth)
    if err != nil {
        return nil, err
    }

    // 5. Create key and get key hash
    key := gocalibur.NewWebAuthnP256Key(pubKeyX, pubKeyY)

    // 6. Wrap with key hash for non-root key
    return gocalibur.WrapSignatureWithKeyHash(key.KeyHash(), encodedAuth, nil), nil
}
```

## P-256 Signing (Server-Side)

Sign with a P-256 key stored on the server.

```go
import (
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/rand"
)

func p256Signing() {
    // Generate P-256 key (or load from secure storage)
    p256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

    // Create Calibur key for key hash
    caliburKey := gocalibur.NewP256Key(p256Key.PublicKey.X, p256Key.PublicKey.Y)

    signedCall := gocalibur.SignedBatchedCall{
        BatchedCall: batch,
        Nonce:       big.NewInt(0),
        KeyHash:     caliburKey.KeyHash(),
        Executor:    common.Address{},
        Deadline:    big.NewInt(0),
    }

    // Compute digest and sign
    domain := gocalibur.CaliburDomain(chainID, userAddr, caliburAddr)
    digest := gocalibur.ComputeDigest(domain, signedCall)

    r, s, _ := gocalibur.SignP256(p256Key, digest[:])
    sig := gocalibur.EncodeP256Signature(r, s)

    // Wrap with key hash
    wrapped := gocalibur.WrapSignatureWithKeyHash(caliburKey.KeyHash(), sig, nil)

    // Encode for relayed execution
    txData, _ := gocalibur.EncodeRelayedCalldata(signedCall, wrapped)
}
```

## Check Delegation

Check if an address is already delegated to Calibur.

```go
func checkDelegation(ctx context.Context, client *w3.Client, addr common.Address) bool {
    var code []byte
    err := client.CallCtx(ctx, eth.Code(addr, nil).Returns(&code))
    if err != nil {
        return false
    }

    return gocalibur.IsDelegatedToCalibur(code)
}
```

## Get Calibur Nonce

Get the replay protection nonce for a user's key.

```go
func getCaliburNonce(ctx context.Context, client *w3.Client, userAddr common.Address, keyHash *big.Int) *big.Int {
    var nonce *big.Int

    // keyHash 0 = root key
    if keyHash == nil {
        keyHash = big.NewInt(0)
    }

    err := client.CallCtx(ctx,
        eth.CallFunc(userAddr, gocalibur.FuncGetSeq, keyHash).Returns(&nonce),
    )
    if err != nil {
        // First time user, nonce is 0
        return big.NewInt(0)
    }
    return nonce
}
```

## ERC-7821 Mode Execution

Use ERC-7821 standard execution interface.

```go
func erc7821Execution() {
    calls := []gocalibur.Call{
        {To: tokenAddr, Data: transferData},
        {To: dexAddr, Data: swapData},
    }

    // Atomic mode
    txData, _ := gocalibur.EncodeERC7821Calldata(calls, gocalibur.ModeBatchedCall)

    // Or non-atomic mode
    txData, _ = gocalibur.EncodeERC7821Calldata(calls, gocalibur.ModeBatchedCallCanFail)
}
```

## Complete Relayed Transaction Flow

Full example showing all steps for a relayed transaction.

```go
func completeRelayedFlow(
    ctx context.Context,
    client *w3.Client,
    userKey *ecdsa.PrivateKey,
    relayerKey *ecdsa.PrivateKey,
    calls []gocalibur.Call,
) (common.Hash, error) {
    userAddr := crypto.PubkeyToAddress(userKey.PublicKey)
    relayerAddr := crypto.PubkeyToAddress(relayerKey.PublicKey)
    caliburAddr := gocalibur.CaliburAddress
    chainID := big.NewInt(gocalibur.ChainCeloMainnet)

    // 1. Get user's Calibur nonce
    caliburNonce := getCaliburNonce(ctx, client, userAddr, nil)

    // 2. Build signed batched call
    signedCall := gocalibur.SignedBatchedCall{
        BatchedCall: gocalibur.BatchedCall{
            Calls:           calls,
            RevertOnFailure: true,
        },
        Nonce:    caliburNonce,
        KeyHash:  [32]byte{}, // root key
        Executor: relayerAddr,
        Deadline: big.NewInt(time.Now().Add(10 * time.Minute).Unix()),
    }

    // 3. Sign with EIP-712
    domain := gocalibur.CaliburDomain(chainID, userAddr, caliburAddr)
    digest := gocalibur.ComputeDigest(domain, signedCall)
    sig, _ := crypto.Sign(digest[:], userKey)
    wrapped := gocalibur.WrapSignature(sig, nil)

    // 4. Encode calldata
    txData, _ := gocalibur.EncodeRelayedCalldata(signedCall, wrapped)

    // 5. Create EIP-7702 authorization
    var userNonce uint64
    client.CallCtx(ctx, eth.Nonce(userAddr, nil).Returns(&userNonce))

    userAuth := types.SetCodeAuthorization{
        ChainID: *uint256.NewInt(uint64(chainID.Int64())),
        Address: caliburAddr,
        Nonce:   userNonce,
    }
    signedAuth, _ := types.SignSetCode(userKey, userAuth)

    // 6. Relayer creates and sends transaction
    var relayerNonce uint64
    client.CallCtx(ctx, eth.Nonce(relayerAddr, nil).Returns(&relayerNonce))

    tx := types.NewTx(&types.SetCodeTx{
        ChainID:   uint256.NewInt(uint64(chainID.Int64())),
        Nonce:     relayerNonce,
        GasTipCap: uint256.NewInt(2e9),
        GasFeeCap: uint256.NewInt(50e9),
        Gas:       200000,
        To:        userAddr,
        Data:      txData,
        AuthList:  []types.SetCodeAuthorization{signedAuth},
    })

    signedTx, _ := types.SignTx(tx, types.LatestSignerForChainID(chainID), relayerKey)

    var txHash common.Hash
    err := client.CallCtx(ctx, eth.SendTx(signedTx).Returns(&txHash))

    return txHash, err
}
```
