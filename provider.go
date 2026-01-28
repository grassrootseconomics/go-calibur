package gocalibur

import (
	"context"
	"crypto/ecdsa"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"
	"github.com/lmittmann/w3"
	"github.com/lmittmann/w3/module/eth"
)

// Provider wraps a w3 client with Calibur-specific functionality.
type Provider struct {
	Client        *w3.Client
	Signer        types.Signer
	ChainID       *big.Int
	CaliburAddr   common.Address
}

// Option configures a Provider.
type Option func(*Provider)

// WithClient sets a custom w3 client.
func WithClient(client *w3.Client) Option {
	return func(p *Provider) {
		p.Client = client
	}
}

// WithSigner sets a custom transaction signer.
func WithSigner(signer types.Signer) Option {
	return func(p *Provider) {
		p.Signer = signer
	}
}

// WithCaliburAddress sets a custom Calibur contract address.
func WithCaliburAddress(addr common.Address) Option {
	return func(p *Provider) {
		p.CaliburAddr = addr
	}
}

// NewProvider creates a Provider for the given RPC URL and chain ID.
func NewProvider(rpcURL string, chainID int64, opts ...Option) (*Provider, error) {
	client, err := w3.Dial(rpcURL)
	if err != nil {
		return nil, err
	}

	p := &Provider{
		Client:      client,
		ChainID:     big.NewInt(chainID),
		Signer:      types.LatestSignerForChainID(big.NewInt(chainID)),
		CaliburAddr: CaliburAddressForChain(chainID),
	}

	for _, opt := range opts {
		opt(p)
	}

	return p, nil
}

// MustNewProvider creates a Provider or panics on error.
func MustNewProvider(rpcURL string, chainID int64, opts ...Option) *Provider {
	p, err := NewProvider(rpcURL, chainID, opts...)
	if err != nil {
		panic(err)
	}
	return p
}

// Close closes the underlying client connection.
func (p *Provider) Close() error {
	return p.Client.Close()
}

// GetSeq returns the Calibur sequence number (nonce) for a key.
// Use keyHash 0 for the root key (secp256k1).
func (p *Provider) GetSeq(ctx context.Context, userAddr common.Address, keyHash *big.Int) (*big.Int, error) {
	if keyHash == nil {
		keyHash = big.NewInt(0)
	}
	var seq *big.Int
	if err := p.Client.CallCtx(ctx,
		eth.CallFunc(userAddr, FuncGetSeq, keyHash).Returns(&seq),
	); err != nil {
		return big.NewInt(0), nil // First use, nonce is 0
	}
	return seq, nil
}

// GetCode returns the code at an address.
func (p *Provider) GetCode(ctx context.Context, addr common.Address) ([]byte, error) {
	var code []byte
	if err := p.Client.CallCtx(ctx, eth.Code(addr, nil).Returns(&code)); err != nil {
		return nil, err
	}
	return code, nil
}

// IsDelegatedToCalibur checks if an address is delegated to Calibur.
func (p *Provider) IsDelegatedToCalibur(ctx context.Context, addr common.Address) (bool, error) {
	code, err := p.GetCode(ctx, addr)
	if err != nil {
		return false, err
	}
	return IsDelegatedToCalibur(code), nil
}

// RelayedTxOpts contains options for building a relayed transaction.
type RelayedTxOpts struct {
	Nonce     uint64   // Relayer's account nonce
	GasLimit  uint64   // Gas limit
	GasFeeCap *big.Int // Max fee per gas (EIP-1559)
	GasTipCap *big.Int // Max priority fee per gas (EIP-1559)
}

// BuildRelayedTx builds a SetCodeTx for relayed execution.
// The relayer pays gas, and the user's authorization delegates their account to Calibur.
func (p *Provider) BuildRelayedTx(
	relayerKey *ecdsa.PrivateKey,
	userAddr common.Address,
	userAuth types.SetCodeAuthorization,
	signedCall SignedBatchedCall,
	signature []byte,
	opts RelayedTxOpts,
) (*types.Transaction, error) {
	txData, err := EncodeRelayedCalldata(signedCall, signature)
	if err != nil {
		return nil, err
	}

	chainID256, _ := uint256.FromBig(p.ChainID)
	gasFeeCap256, _ := uint256.FromBig(opts.GasFeeCap)
	gasTipCap256, _ := uint256.FromBig(opts.GasTipCap)

	tx := types.NewTx(&types.SetCodeTx{
		ChainID:   chainID256,
		Nonce:     opts.Nonce,
		GasTipCap: gasTipCap256,
		GasFeeCap: gasFeeCap256,
		Gas:       opts.GasLimit,
		To:        userAddr,
		Data:      txData,
		AuthList:  []types.SetCodeAuthorization{userAuth},
	})

	return types.SignTx(tx, p.Signer, relayerKey)
}

// DirectTxOpts contains options for building a direct execution transaction.
type DirectTxOpts struct {
	Nonce     uint64   // User's account nonce
	GasLimit  uint64   // Gas limit
	GasFeeCap *big.Int // Max fee per gas (EIP-1559)
	GasTipCap *big.Int // Max priority fee per gas (EIP-1559)
}

// BuildDirectTx builds a SetCodeTx for direct execution.
// The user pays gas and executes their own batch.
func (p *Provider) BuildDirectTx(
	userKey *ecdsa.PrivateKey,
	userAuth types.SetCodeAuthorization,
	batch BatchedCall,
	opts DirectTxOpts,
) (*types.Transaction, error) {
	txData, err := EncodeBatchCalldata(batch)
	if err != nil {
		return nil, err
	}

	userAddr, err := userAuth.Authority()
	if err != nil {
		return nil, err
	}

	chainID256, _ := uint256.FromBig(p.ChainID)
	gasFeeCap256, _ := uint256.FromBig(opts.GasFeeCap)
	gasTipCap256, _ := uint256.FromBig(opts.GasTipCap)

	tx := types.NewTx(&types.SetCodeTx{
		ChainID:   chainID256,
		Nonce:     opts.Nonce,
		GasTipCap: gasTipCap256,
		GasFeeCap: gasFeeCap256,
		Gas:       opts.GasLimit,
		To:        userAddr,
		Data:      txData,
		AuthList:  []types.SetCodeAuthorization{userAuth},
	})

	return types.SignTx(tx, p.Signer, userKey)
}

// SendTx sends a signed transaction and returns the hash.
func (p *Provider) SendTx(ctx context.Context, tx *types.Transaction) (common.Hash, error) {
	var hash common.Hash
	if err := p.Client.CallCtx(ctx, eth.SendTx(tx).Returns(&hash)); err != nil {
		return common.Hash{}, err
	}
	return hash, nil
}

// GetNonce returns the account nonce for an address.
func (p *Provider) GetNonce(ctx context.Context, addr common.Address) (uint64, error) {
	var nonce uint64
	if err := p.Client.CallCtx(ctx, eth.Nonce(addr, nil).Returns(&nonce)); err != nil {
		return 0, err
	}
	return nonce, nil
}
