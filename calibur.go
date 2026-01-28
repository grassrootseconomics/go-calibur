// Package gocalibur provides a minimal Go client for Calibur smart wallets
// using EIP-7702 account abstraction. It enables gasless transactions where
// a relayer pays gas on behalf of users.
//
// Core functionality:
//   - EIP-712 digest computation for Calibur transactions
//   - Key hash computation for Calibur key management
//   - WebAuthn response parsing and encoding
//   - EIP-7702 delegation code parsing
//   - Transaction calldata encoding
//
// This library focuses on Calibur-specific logic. For Ethereum operations,
// use go-ethereum directly. For WebAuthn server implementation, use go-webauthn.
package gocalibur

import (
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/lmittmann/w3"
)

// Supported chain IDs for networks with EIP-7702 support.
const (
	ChainEthereum        int64 = 1
	ChainEthereumSepolia int64 = 11155111
	ChainCeloMainnet     int64 = 42220
	ChainCeloAlfajores   int64 = 44787
)

// Calibur contract addresses (hex strings for convenience).
const (
	OfficialCaliburAddress      = "0x000000009B1D0aF20D8C6d0A44e162d11F9b8f00"
	SelfDeployedCaliburAddress  = "0x1289fE793392fb1a905f78Ea23f632EDD3d15b85"
)

// Calibur contract addresses as common.Address.
var (
	// OfficialCaliburAddr is the official Uniswap Calibur deployment.
	OfficialCaliburAddr = w3.A(OfficialCaliburAddress)

	// SelfDeployedCaliburAddr is a self-deployed Calibur instance for chains
	// without the official deployment (e.g., Celo).
	SelfDeployedCaliburAddr = w3.A(SelfDeployedCaliburAddress)

	// CaliburAddress is an alias for OfficialCaliburAddr for convenience.
	CaliburAddress = OfficialCaliburAddr
)

// ERC-7821 execution modes for Calibur smart wallet.
// Mode layout (32 bytes): CALL_TYPE (1) | EXEC_TYPE (1) | UNUSED (4) | MODE_SELECTOR (4) | MODE_PAYLOAD (22)
var (
	// ModeBatchedCall is atomic execution - all calls succeed or all revert.
	ModeBatchedCall = [32]byte{0x01, 0x00}

	// ModeBatchedCallSupportsOpData is atomic execution with operation data support.
	ModeBatchedCallSupportsOpData = [32]byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x78, 0x21, 0x00, 0x01}

	// ModeBatchedCallCanFail is non-atomic execution - continues on failure.
	ModeBatchedCallCanFail = [32]byte{0x01, 0x01}
)

// Call represents a single contract call in a batched transaction.
type Call struct {
	To    common.Address
	Value *big.Int
	Data  []byte
}

// BatchedCall represents a batch of calls to be executed atomically.
type BatchedCall struct {
	Calls           []Call
	RevertOnFailure bool
}

// SignedBatchedCall represents a batch of calls with replay protection for relayed execution.
// The user signs this struct (EIP-712), and a relayer submits it on their behalf.
type SignedBatchedCall struct {
	BatchedCall BatchedCall
	Nonce       *big.Int       // Replay protection nonce
	KeyHash     [32]byte       // Key hash for key management (zero = root key)
	Executor    common.Address // Restricts who can submit (zero = anyone)
	Deadline    *big.Int       // Expiration timestamp (zero = no deadline)
}

// NewBatchedCall creates a BatchedCall from a slice of Call structs.
func NewBatchedCall(calls []Call, revertOnFailure bool) BatchedCall {
	return BatchedCall{
		Calls:           calls,
		RevertOnFailure: revertOnFailure,
	}
}

// CaliburAddressForChain returns the appropriate Calibur contract address for a given chain ID.
func CaliburAddressForChain(chainID int64) common.Address {
	switch chainID {
	case ChainCeloMainnet, ChainCeloAlfajores:
		return SelfDeployedCaliburAddr
	default:
		return OfficialCaliburAddr
	}
}

// ModeForBatch returns the appropriate ERC-7821 mode for a BatchedCall.
func ModeForBatch(batch BatchedCall) [32]byte {
	if batch.RevertOnFailure {
		return ModeBatchedCall
	}
	return ModeBatchedCallCanFail
}
