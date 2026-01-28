package gocalibur

import (
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
)

// ErrNonceRequired is returned when a nonce is required but not provided.
var ErrNonceRequired = fmt.Errorf("nonce is required for relayed execution: fetch via getSeq(key) or use your own nonce store")

// abiCall is the ABI-compatible representation of Call.
type abiCall struct {
	To    common.Address `abi:"to"`
	Value *big.Int       `abi:"value"`
	Data  []byte         `abi:"data"`
}

// abiBatchedCall is the ABI-compatible representation of BatchedCall.
type abiBatchedCall struct {
	Calls           []abiCall `abi:"calls"`
	RevertOnFailure bool      `abi:"revertOnFailure"`
}

// abiSignedBatchedCall is the ABI-compatible representation of SignedBatchedCall.
type abiSignedBatchedCall struct {
	BatchedCall abiBatchedCall `abi:"batchedCall"`
	Nonce       *big.Int       `abi:"nonce"`
	KeyHash     [32]byte       `abi:"keyHash"`
	Executor    common.Address `abi:"executor"`
	Deadline    *big.Int       `abi:"deadline"`
}

func toABIBatchedCall(batch BatchedCall) abiBatchedCall {
	abiCalls := make([]abiCall, len(batch.Calls))
	for i, c := range batch.Calls {
		value := c.Value
		if value == nil {
			value = big.NewInt(0)
		}
		abiCalls[i] = abiCall{
			To:    c.To,
			Value: value,
			Data:  c.Data,
		}
	}
	return abiBatchedCall{
		Calls:           abiCalls,
		RevertOnFailure: batch.RevertOnFailure,
	}
}

func toABISignedBatchedCall(signed SignedBatchedCall) (abiSignedBatchedCall, error) {
	if signed.Nonce == nil {
		return abiSignedBatchedCall{}, ErrNonceRequired
	}
	deadline := signed.Deadline
	if deadline == nil {
		deadline = big.NewInt(0)
	}
	return abiSignedBatchedCall{
		BatchedCall: toABIBatchedCall(signed.BatchedCall),
		Nonce:       signed.Nonce,
		KeyHash:     signed.KeyHash,
		Executor:    signed.Executor,
		Deadline:    deadline,
	}, nil
}

// EncodeBatchCalldata encodes a BatchedCall into calldata for direct execution.
// Use this with Calibur's execute(BatchedCall) function.
func EncodeBatchCalldata(batch BatchedCall) ([]byte, error) {
	return FuncExecute.EncodeArgs(toABIBatchedCall(batch))
}

// EncodeRelayedCalldata encodes a SignedBatchedCall and signature into calldata for relayed execution.
// Use this with Calibur's execute(SignedBatchedCall, bytes) function.
// Returns ErrNonceRequired if signed.Nonce is nil.
func EncodeRelayedCalldata(signed SignedBatchedCall, signature []byte) ([]byte, error) {
	abiSigned, err := toABISignedBatchedCall(signed)
	if err != nil {
		return nil, err
	}
	return FuncExecuteRelayed.EncodeArgs(abiSigned, signature)
}

// EncodeERC7821Calldata encodes calls for ERC-7821 mode-based execution.
// The mode determines execution behavior:
//   - ModeBatchedCall: atomic execution, reverts if any call fails
//   - ModeBatchedCallCanFail: non-atomic execution, continues on failure
//
// Use this with Calibur's execute(bytes32 mode, bytes executionData) function.
func EncodeERC7821Calldata(calls []Call, mode [32]byte) ([]byte, error) {
	abiCalls := make([]abiCall, len(calls))
	for i, c := range calls {
		value := c.Value
		if value == nil {
			value = big.NewInt(0)
		}
		abiCalls[i] = abiCall{
			To:    c.To,
			Value: value,
			Data:  c.Data,
		}
	}

	executionData, err := encodeCallsArray(abiCalls)
	if err != nil {
		return nil, fmt.Errorf("encoding calls array: %w", err)
	}

	return FuncExecuteERC7821.EncodeArgs(mode, executionData)
}

// encodeCallsArray encodes a Call[] array for ERC-7821 executionData.
func encodeCallsArray(calls []abiCall) ([]byte, error) {
	callType, err := abi.NewType("tuple[]", "", []abi.ArgumentMarshaling{
		{Name: "to", Type: "address"},
		{Name: "value", Type: "uint256"},
		{Name: "data", Type: "bytes"},
	})
	if err != nil {
		return nil, fmt.Errorf("creating ABI type: %w", err)
	}

	callsForABI := make([]struct {
		To    common.Address
		Value *big.Int
		Data  []byte
	}, len(calls))

	for i, c := range calls {
		callsForABI[i] = struct {
			To    common.Address
			Value *big.Int
			Data  []byte
		}{
			To:    c.To,
			Value: c.Value,
			Data:  c.Data,
		}
	}

	args := abi.Arguments{{Type: callType}}
	return args.Pack(callsForABI)
}
