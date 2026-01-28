# Getting Started

This guide covers installation and your first gasless transaction with go-calibur.

## Installation

```bash
go get github.com/grassrootseconomics/go-calibur
```

## Prerequisites

1. **EIP-7702 Network**: Celo Mainnet (42220), Ethereum post-Pectra, or compatible testnet
2. **Calibur Address**: `0x000000009B1D0aF20D8C6d0A44e162d11F9b8f00` (official) or self-deployed
3. **Relayer Account**: An account with native tokens to pay gas
4. **User Keys**: For signing authorizations and intents

## Basic Concepts

go-calibur is a minimal library that provides:
- **Types**: `Call`, `BatchedCall`, `SignedBatchedCall`, `Key`
- **EIP-712**: Domain setup and digest computation for signing
- **Encoding**: ABI encoding for Calibur contract calls
- **Signature wrapping**: Format signatures for Calibur verification

It does NOT provide:
- RPC client (use go-ethereum or w3)
- Transaction sending (use go-ethereum)
- Key generation (use Go's crypto/ecdsa)
- Authorization signing (use go-ethereum's types package)

## Token Transfer Example

A user with tokens but no gas transfers ERC20 tokens via a relayer.

```go
package main

import (
    "context"
    "crypto/ecdsa"
    "fmt"
    "log"
    "math/big"

    "github.com/ethereum/go-ethereum/common"
    "github.com/ethereum/go-ethereum/core/types"
    "github.com/ethereum/go-ethereum/crypto"
    gocalibur "github.com/grassrootseconomics/go-calibur"
    "github.com/holiman/uint256"
    "github.com/lmittmann/w3"
    "github.com/lmittmann/w3/module/eth"
)

func main() {
    ctx := context.Background()

    // Connect to RPC
    client, err := w3.Dial("https://forno.celo.org")
    if err != nil {
        log.Fatal(err)
    }
    defer client.Close()

    // Keys (use secure key management in production)
    userKey, _ := crypto.HexToECDSA("USER_PRIVATE_KEY")
    userAddr := crypto.PubkeyToAddress(userKey.PublicKey)

    relayerKey, _ := crypto.HexToECDSA("RELAYER_PRIVATE_KEY")

    caliburAddr := gocalibur.CaliburAddress
    chainID := big.NewInt(gocalibur.ChainCeloMainnet)

    // Token transfer parameters
    tokenAddr := common.HexToAddress("0xTOKEN")
    recipient := common.HexToAddress("0xRECIPIENT")
    amount := big.NewInt(1000000)

    // Encode transfer calldata
    funcTransfer := w3.MustNewFunc("transfer(address,uint256)", "bool")
    calldata, _ := funcTransfer.EncodeArgs(recipient, amount)

    // 1. Build the batch
    batch := gocalibur.BatchedCall{
        Calls: []gocalibur.Call{
            {To: tokenAddr, Data: calldata},
        },
        RevertOnFailure: true, // atomic execution
    }

    // 2. Create signed batched call
    signedCall := gocalibur.SignedBatchedCall{
        BatchedCall: batch,
        Nonce:       big.NewInt(0), // First Calibur tx for this user
        KeyHash:     [32]byte{},    // Root key (secp256k1)
        Executor:    common.Address{}, // Anyone can submit
        Deadline:    big.NewInt(0), // No expiry
    }

    // 3. Compute EIP-712 digest and sign
    domain := gocalibur.CaliburDomain(chainID, userAddr, caliburAddr)
    digest := gocalibur.ComputeDigest(domain, signedCall)

    sig, err := crypto.Sign(digest[:], userKey)
    if err != nil {
        log.Fatal(err)
    }

    // Wrap signature for Calibur
    wrappedSig := gocalibur.WrapSignature(sig, nil)

    // 4. Encode calldata for relayed execution
    txData, err := gocalibur.EncodeRelayedCalldata(signedCall, wrappedSig)
    if err != nil {
        log.Fatal(err)
    }

    // 5. Create EIP-7702 authorization (user delegates to Calibur)
    var userNonce uint64
    client.CallCtx(ctx, eth.Nonce(userAddr, nil).Returns(&userNonce))

    userAuth := types.SetCodeAuthorization{
        ChainID: *uint256.NewInt(uint64(chainID.Int64())),
        Address: caliburAddr,
        Nonce:   userNonce,
    }
    signedAuth, _ := types.SignSetCode(userKey, userAuth)

    // 6. Relayer builds and sends the transaction
    // ... (use go-ethereum to create and send SetCodeTx)

    fmt.Printf("Batch ready for relayed execution to user: %s\n", userAddr.Hex())
}
```

## Key Concepts

**Call**: A single contract call.

```go
call := gocalibur.Call{
    To:    contractAddr,
    Value: big.NewInt(0), // nil defaults to 0
    Data:  calldata,
}
```

**BatchedCall**: A group of calls executed together.

```go
batch := gocalibur.BatchedCall{
    Calls:           calls,
    RevertOnFailure: true, // atomic (all or nothing)
}
```

**SignedBatchedCall**: A batch with replay protection for relayed execution.

```go
signedCall := gocalibur.SignedBatchedCall{
    BatchedCall: batch,
    Nonce:       nonce,      // Replay protection
    KeyHash:     [32]byte{}, // Key identifier (zero = root key)
    Executor:    relayer,    // Who can submit (zero = anyone)
    Deadline:    deadline,   // Expiration (zero = never)
}
```

**EIP-712 Signing**: User signs the intent, authorizing the operations.

```go
domain := gocalibur.CaliburDomain(chainID, userAddr, caliburAddr)
digest := gocalibur.ComputeDigest(domain, signedCall)
sig, _ := crypto.Sign(digest[:], privateKey)
wrapped := gocalibur.WrapSignature(sig, nil)
```

## Next Steps

- See [Examples](./examples.md) for DEX swaps, multi-transfers, and WebAuthn
- See [API Reference](./api-reference.md) for complete function documentation
