package gocalibur

import "github.com/lmittmann/w3"

// Calibur contract function ABIs.
var (
	// FuncExecute is the execute function for direct/trusted batched calls.
	// BatchedCall = (Call[] calls, bool revertOnFailure)
	// Call = (address to, uint256 value, bytes data)
	FuncExecute = w3.MustNewFunc("execute(((address to,uint256 value,bytes data)[] calls,bool revertOnFailure))", "")

	// FuncExecuteRelayed is the execute function for relayed batched calls.
	// SignedBatchedCall = (BatchedCall batchedCall, uint256 nonce, bytes32 keyHash, address executor, uint256 deadline)
	FuncExecuteRelayed = w3.MustNewFunc("execute((((address to,uint256 value,bytes data)[] calls,bool revertOnFailure) batchedCall,uint256 nonce,bytes32 keyHash,address executor,uint256 deadline),bytes)", "")

	// FuncExecuteERC7821 is the ERC-7821 execute function with mode parameter.
	// execute(bytes32 mode, bytes executionData)
	// The executionData is abi.encode(Call[]) where Call = (address to, uint256 value, bytes data)
	FuncExecuteERC7821 = w3.MustNewFunc("execute(bytes32,bytes)", "")

	// FuncGetSeq returns the current sequence number for a given key.
	// Used for Calibur's replay protection nonce.
	FuncGetSeq = w3.MustNewFunc("getSeq(uint256)", "uint256")

	// FuncRegister is the register function for adding new keys to Calibur.
	// Key = (uint8 keyType, bytes publicKey)
	FuncRegister = w3.MustNewFunc("register((uint8,bytes))", "")
)
