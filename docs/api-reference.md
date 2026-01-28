# API Reference

Complete reference for go-calibur types and functions.

## Core Types

### Call

A single contract call.

```go
type Call struct {
    To    common.Address  // Target contract
    Value *big.Int        // Native token value (nil = 0)
    Data  []byte          // ABI-encoded calldata
}
```

### BatchedCall

A group of calls executed together.

```go
type BatchedCall struct {
    Calls           []Call  // Calls executed in order
    RevertOnFailure bool    // true = atomic (all or nothing)
}
```

### SignedBatchedCall

A batch with authorization metadata for relayed execution.

```go
type SignedBatchedCall struct {
    BatchedCall BatchedCall
    Nonce       *big.Int       // Replay protection
    KeyHash     [32]byte       // Key identifier (zero = root key)
    Executor    common.Address // Authorized submitter (zero = anyone)
    Deadline    *big.Int       // Expiration timestamp (zero = never)
}
```

### EIP712Domain

EIP-712 domain for signing.

```go
type EIP712Domain struct {
    Name              string
    Version           string
    ChainID           *big.Int
    VerifyingContract common.Address
    Salt              [32]byte
}
```

## EIP-712 Functions

### CaliburDomain

Create the EIP-712 domain for a Calibur-delegated account.

```go
func CaliburDomain(chainID *big.Int, userAddr, caliburAddr common.Address) EIP712Domain
```

### ComputeDigest

Compute the EIP-712 digest for signing a SignedBatchedCall.

```go
func ComputeDigest(domain EIP712Domain, signed SignedBatchedCall) [32]byte
```

Usage:
```go
domain := gocalibur.CaliburDomain(chainID, userAddr, caliburAddr)
digest := gocalibur.ComputeDigest(domain, signedCall)

// For secp256k1:
sig, _ := crypto.Sign(digest[:], privateKey)

// For P-256:
r, s, _ := gocalibur.SignP256(p256Key, digest[:])
```

### Hash Functions

```go
func HashCall(call Call) [32]byte
func HashBatchedCall(batch BatchedCall) [32]byte
func HashSignedBatchedCall(signed SignedBatchedCall) [32]byte
func (d EIP712Domain) DomainSeparator() [32]byte
```

## Signature Wrapping

### WrapSignature

Wrap a raw signature for Calibur's root key verification.

```go
func WrapSignature(signature []byte, hookData []byte) []byte
```

Format: `abi.encode(bytes signature, bytes hookData)`

### WrapSignatureWithKeyHash

Wrap a signature with a key hash for non-root key verification.

```go
func WrapSignatureWithKeyHash(keyHash [32]byte, signature []byte, hookData []byte) []byte
```

Format: `abi.encode(bytes32 keyHash, bytes signature, bytes hookData)`

## Encoding Functions

### EncodeBatchCalldata

Encode a BatchedCall for direct execution via `execute(BatchedCall)`.

```go
func EncodeBatchCalldata(batch BatchedCall) ([]byte, error)
```

### EncodeRelayedCalldata

Encode a SignedBatchedCall and signature for relayed execution via `execute(SignedBatchedCall, bytes)`.

```go
func EncodeRelayedCalldata(signed SignedBatchedCall, signature []byte) ([]byte, error)
```

Returns `ErrNonceRequired` if `signed.Nonce` is nil.

### EncodeERC7821Calldata

Encode calls for ERC-7821 mode-based execution via `execute(bytes32 mode, bytes executionData)`.

```go
func EncodeERC7821Calldata(calls []Call, mode [32]byte) ([]byte, error)
```

## Key Types

### KeyType

```go
type KeyType uint8

const (
    KeyTypeP256         KeyType = 0  // Raw P-256 signatures (RIP-7212)
    KeyTypeWebAuthnP256 KeyType = 1  // WebAuthn-wrapped P-256
    KeyTypeSecp256k1    KeyType = 2  // Standard Ethereum ECDSA
)
```

### Key

```go
type Key struct {
    KeyType   KeyType
    PublicKey []byte  // 32 bytes for secp256k1, 64 bytes for P-256
}
```

### Creating Keys

```go
// secp256k1 from address
key := gocalibur.NewSecp256k1Key(addr)

// P-256 from coordinates
key := gocalibur.NewP256Key(x, y)

// WebAuthn P-256 from coordinates
key := gocalibur.NewWebAuthnP256Key(x, y)
```

### Key Methods

```go
func (k Key) KeyHash() [32]byte  // Compute Calibur key hash
func (kt KeyType) String() string
```

## P-256 Functions

### SignP256

Sign a digest using a P-256 private key. Per Calibur's KeyLib.sol, P256 signatures are computed over sha256(digest).

```go
func SignP256(privateKey *ecdsa.PrivateKey, digest []byte) (r, s *big.Int, err error)
```

Returns normalized r and s values (s is guaranteed to be in lower half of curve order).

### EncodeP256Signature

Encode P-256 r and s values as `abi.encode(uint256, uint256)`.

```go
func EncodeP256Signature(r, s *big.Int) []byte
```

### DecodeP256Signature

Decode ABI-encoded P-256 signature into r and s values.

```go
func DecodeP256Signature(sig []byte) (r, s *big.Int, err error)
```

### NormalizeS

Ensure s is in the lower half of the curve order (prevents signature malleability).

```go
func NormalizeS(s *big.Int, n *big.Int) *big.Int
```

## WebAuthn

### WebAuthnAuth

WebAuthn authentication response for Calibur.

```go
type WebAuthnAuth struct {
    AuthenticatorData []byte   // From credential.response.authenticatorData
    ClientDataJSON    string   // From credential.response.clientDataJSON
    TypeIndex         uint64   // Index of "type" field in clientDataJSON
    ChallengeIndex    uint64   // Index of "challenge" field in clientDataJSON
    R                 *big.Int // ECDSA signature r value
    S                 *big.Int // ECDSA signature s value
}
```

### ParseWebAuthnAuthFromBrowser

Parse a WebAuthn assertion response from a browser.

```go
func ParseWebAuthnAuthFromBrowser(
    authenticatorData []byte,
    clientDataJSON string,
    signatureR, signatureS *big.Int,
) (*WebAuthnAuth, error)
```

Usage:
```go
// Parse DER signature from browser and normalize S
r, s := parseDERSignature(browserSignature)
s = gocalibur.NormalizeS(s, elliptic.P256().Params().N)

// Create WebAuthnAuth
auth, err := gocalibur.ParseWebAuthnAuthFromBrowser(authData, clientDataJSON, r, s)

// Encode for Calibur
sig, err := gocalibur.EncodeWebAuthnAuth(auth)
```

### EncodeWebAuthnAuth

ABI-encode a WebAuthnAuth struct for use with Calibur.

```go
func EncodeWebAuthnAuth(auth *WebAuthnAuth) ([]byte, error)
```

### DecodeWebAuthnAuth

Decode ABI-encoded WebAuthnAuth bytes.

```go
func DecodeWebAuthnAuth(data []byte) (*WebAuthnAuth, error)
```

## Delegation

### ParseDelegationFromCode

Parse the delegated address from EIP-7702 delegation code.

```go
func ParseDelegationFromCode(code []byte) (common.Address, error)
```

### IsDelegationCode

Check if code is a valid EIP-7702 delegation.

```go
func IsDelegationCode(code []byte) bool
```

### IsDelegatedTo

Check if code delegates to a specific address.

```go
func IsDelegatedTo(code []byte, target common.Address) bool
```

### IsDelegatedToCalibur

Check if code delegates to a known Calibur address.

```go
func IsDelegatedToCalibur(code []byte) bool
```

### EncodeDelegationCode

Create EIP-7702 delegation code for an address.

```go
func EncodeDelegationCode(target common.Address) []byte
```

## ERC-7821 Modes

```go
// Atomic execution - reverts if any call fails
var ModeBatchedCall = [32]byte{0x01, 0x00, ...}

// Non-atomic execution - continues on failure
var ModeBatchedCallCanFail = [32]byte{0x01, 0x01, ...}
```

### ModeForBatch

Get the appropriate mode for a BatchedCall.

```go
func ModeForBatch(batch BatchedCall) [32]byte
```

## ABI Functions

Pre-defined function selectors for Calibur contract.

```go
var FuncExecute        w3.Func  // execute(BatchedCall)
var FuncExecuteRelayed w3.Func  // execute(SignedBatchedCall, bytes)
var FuncExecuteERC7821 w3.Func  // execute(bytes32, bytes)
var FuncGetSeq         w3.Func  // getSeq(uint256) returns (uint256)
```

## Constants

### Chain IDs

```go
const (
    ChainEthereum        int64 = 1
    ChainCeloMainnet     int64 = 42220
    ChainCeloAlfajores   int64 = 44787
    ChainArbitrumOne     int64 = 42161
    ChainArbitrumSepolia int64 = 421614
    ChainOptimism        int64 = 10
    ChainOptimismSepolia int64 = 11155420
    ChainBase            int64 = 8453
    ChainBaseSepolia     int64 = 84532
    ChainPolygon         int64 = 137
    ChainPolygonAmoy     int64 = 80002
)
```

### Calibur Address

```go
var CaliburAddress = common.HexToAddress("0x000000009B1D0aF20D8C6d0A44e162d11F9b8f00")
```

### Delegation

```go
const DelegationMagicPrefix = "0xef0100"
const DelegationCodeLength = 23
var DelegationMagicPrefixBytes = []byte{0xef, 0x01, 0x00}
```

## Errors

```go
var ErrNonceRequired = errors.New("nonce is required for relayed execution")
var ErrInvalidDelegationLength = errors.New("invalid delegation length: expected 23 bytes")
var ErrInvalidDelegationPrefix = errors.New("invalid delegation magic prefix: expected 0xef0100")
var ErrNoDelegation = errors.New("address has no delegation")
```
