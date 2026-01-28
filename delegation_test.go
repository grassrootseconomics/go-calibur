package gocalibur

import (
	"bytes"
	"crypto/ecdsa"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
)

func TestParseDelegationFromCode(t *testing.T) {
	// Use the official Calibur address for testing
	caliburAddr := common.HexToAddress(OfficialCaliburAddress)

	tests := []struct {
		name    string
		code    []byte
		want    common.Address
		wantErr error
	}{
		{
			name:    "valid delegation code",
			code:    EncodeDelegationCode(caliburAddr),
			want:    caliburAddr,
			wantErr: nil,
		},
		{
			name:    "empty code",
			code:    []byte{},
			want:    common.Address{},
			wantErr: ErrNoDelegation,
		},
		{
			name:    "nil code",
			code:    nil,
			want:    common.Address{},
			wantErr: ErrNoDelegation,
		},
		{
			name:    "too short",
			code:    []byte{0xef, 0x01, 0x00, 0x01, 0x02},
			want:    common.Address{},
			wantErr: ErrInvalidDelegationLength,
		},
		{
			name:    "too long",
			code:    make([]byte, 24),
			want:    common.Address{},
			wantErr: ErrInvalidDelegationLength,
		},
		{
			name:    "wrong prefix - not ef",
			code:    append([]byte{0xfe, 0x01, 0x00}, make([]byte, 20)...),
			want:    common.Address{},
			wantErr: ErrInvalidDelegationPrefix,
		},
		{
			name:    "wrong prefix - not 01",
			code:    append([]byte{0xef, 0x02, 0x00}, make([]byte, 20)...),
			want:    common.Address{},
			wantErr: ErrInvalidDelegationPrefix,
		},
		{
			name:    "wrong prefix - not 00",
			code:    append([]byte{0xef, 0x01, 0x01}, make([]byte, 20)...),
			want:    common.Address{},
			wantErr: ErrInvalidDelegationPrefix,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseDelegationFromCode(tt.code)
			if err != tt.wantErr {
				t.Errorf("ParseDelegationFromCode() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("ParseDelegationFromCode() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestValidateDelegationCode(t *testing.T) {
	tests := []struct {
		name    string
		code    []byte
		wantErr error
	}{
		{
			name:    "valid code",
			code:    EncodeDelegationCode(common.HexToAddress(OfficialCaliburAddress)),
			wantErr: nil,
		},
		{
			name:    "empty code",
			code:    []byte{},
			wantErr: ErrNoDelegation,
		},
		{
			name:    "wrong length",
			code:    []byte{0xef, 0x01, 0x00},
			wantErr: ErrInvalidDelegationLength,
		},
		{
			name:    "wrong prefix",
			code:    append([]byte{0x00, 0x00, 0x00}, make([]byte, 20)...),
			wantErr: ErrInvalidDelegationPrefix,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateDelegationCode(tt.code); err != tt.wantErr {
				t.Errorf("ValidateDelegationCode() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestIsDelegationCode(t *testing.T) {
	tests := []struct {
		name string
		code []byte
		want bool
	}{
		{
			name: "valid delegation code",
			code: EncodeDelegationCode(common.HexToAddress(OfficialCaliburAddress)),
			want: true,
		},
		{
			name: "empty code",
			code: []byte{},
			want: false,
		},
		{
			name: "wrong length",
			code: []byte{0xef, 0x01, 0x00, 0x01},
			want: false,
		},
		{
			name: "wrong prefix",
			code: append([]byte{0x00, 0x00, 0x00}, make([]byte, 20)...),
			want: false,
		},
		{
			name: "contract code (not delegation)",
			code: []byte{0x60, 0x80, 0x60, 0x40, 0x52}, // typical contract bytecode start
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsDelegationCode(tt.code); got != tt.want {
				t.Errorf("IsDelegationCode() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsDelegatedTo(t *testing.T) {
	targetAddr := common.HexToAddress("0x1234567890123456789012345678901234567890")
	otherAddr := common.HexToAddress("0x0987654321098765432109876543210987654321")

	tests := []struct {
		name   string
		code   []byte
		target common.Address
		want   bool
	}{
		{
			name:   "delegated to target",
			code:   EncodeDelegationCode(targetAddr),
			target: targetAddr,
			want:   true,
		},
		{
			name:   "delegated to different address",
			code:   EncodeDelegationCode(otherAddr),
			target: targetAddr,
			want:   false,
		},
		{
			name:   "invalid code",
			code:   []byte{0x00},
			target: targetAddr,
			want:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsDelegatedTo(tt.code, tt.target); got != tt.want {
				t.Errorf("IsDelegatedTo() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsDelegatedToCalibur(t *testing.T) {
	tests := []struct {
		name string
		code []byte
		want bool
	}{
		{
			name: "delegated to official Calibur",
			code: EncodeDelegationCode(common.HexToAddress(OfficialCaliburAddress)),
			want: true,
		},
		{
			name: "delegated to self-deployed Calibur",
			code: EncodeDelegationCode(common.HexToAddress(SelfDeployedCaliburAddress)),
			want: true,
		},
		{
			name: "delegated to other address",
			code: EncodeDelegationCode(common.HexToAddress("0x1234567890123456789012345678901234567890")),
			want: false,
		},
		{
			name: "invalid code",
			code: []byte{0x00},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsDelegatedToCalibur(tt.code); got != tt.want {
				t.Errorf("IsDelegatedToCalibur() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestEncodeDelegationCode(t *testing.T) {
	addr := common.HexToAddress("0x1234567890123456789012345678901234567890")
	code := EncodeDelegationCode(addr)

	// Check length
	if len(code) != DelegationCodeLength {
		t.Errorf("EncodeDelegationCode() length = %d, want %d", len(code), DelegationCodeLength)
	}

	// Check prefix
	if !bytes.Equal(code[:3], DelegationMagicPrefixBytes) {
		t.Errorf("EncodeDelegationCode() prefix = %x, want %x", code[:3], DelegationMagicPrefixBytes)
	}

	// Check address
	if !bytes.Equal(code[3:], addr[:]) {
		t.Errorf("EncodeDelegationCode() address = %x, want %x", code[3:], addr[:])
	}

	// Roundtrip test
	decoded, err := ParseDelegationFromCode(code)
	if err != nil {
		t.Errorf("ParseDelegationFromCode() error = %v", err)
	}
	if decoded != addr {
		t.Errorf("Roundtrip failed: got %v, want %v", decoded, addr)
	}
}

func TestParseAuthorizationList(t *testing.T) {
	// Generate test keys
	key1, _ := crypto.GenerateKey()
	key2, _ := crypto.GenerateKey()
	addr1 := crypto.PubkeyToAddress(key1.PublicKey)
	addr2 := crypto.PubkeyToAddress(key2.PublicKey)

	caliburAddr := common.HexToAddress(OfficialCaliburAddress)
	chainID := big.NewInt(1)

	// Create signed authorizations
	auth1 := createSignedAuth(t, key1, chainID, caliburAddr, 0)
	auth2 := createSignedAuth(t, key2, chainID, caliburAddr, 0)

	t.Run("single authorization", func(t *testing.T) {
		result, err := ParseAuthorizationList([]types.SetCodeAuthorization{auth1})
		if err != nil {
			t.Fatalf("ParseAuthorizationList() error = %v", err)
		}
		if len(result) != 1 {
			t.Fatalf("ParseAuthorizationList() length = %d, want 1", len(result))
		}
		if result[0].Signer != addr1 {
			t.Errorf("Signer = %v, want %v", result[0].Signer, addr1)
		}
	})

	t.Run("multiple authorizations", func(t *testing.T) {
		result, err := ParseAuthorizationList([]types.SetCodeAuthorization{auth1, auth2})
		if err != nil {
			t.Fatalf("ParseAuthorizationList() error = %v", err)
		}
		if len(result) != 2 {
			t.Fatalf("ParseAuthorizationList() length = %d, want 2", len(result))
		}
		if result[0].Signer != addr1 {
			t.Errorf("Signer[0] = %v, want %v", result[0].Signer, addr1)
		}
		if result[1].Signer != addr2 {
			t.Errorf("Signer[1] = %v, want %v", result[1].Signer, addr2)
		}
	})

	t.Run("empty list", func(t *testing.T) {
		result, err := ParseAuthorizationList([]types.SetCodeAuthorization{})
		if err != nil {
			t.Fatalf("ParseAuthorizationList() error = %v", err)
		}
		if result != nil {
			t.Errorf("ParseAuthorizationList() = %v, want nil", result)
		}
	})

	t.Run("nil list", func(t *testing.T) {
		result, err := ParseAuthorizationList(nil)
		if err != nil {
			t.Fatalf("ParseAuthorizationList() error = %v", err)
		}
		if result != nil {
			t.Errorf("ParseAuthorizationList() = %v, want nil", result)
		}
	})
}

func TestParseAuthorizationListAsMap(t *testing.T) {
	key1, _ := crypto.GenerateKey()
	key2, _ := crypto.GenerateKey()
	addr1 := crypto.PubkeyToAddress(key1.PublicKey)
	addr2 := crypto.PubkeyToAddress(key2.PublicKey)

	caliburAddr := common.HexToAddress(OfficialCaliburAddress)
	chainID := big.NewInt(1)

	auth1 := createSignedAuth(t, key1, chainID, caliburAddr, 0)
	auth2 := createSignedAuth(t, key2, chainID, caliburAddr, 0)

	result, err := ParseAuthorizationListAsMap([]types.SetCodeAuthorization{auth1, auth2})
	if err != nil {
		t.Fatalf("ParseAuthorizationListAsMap() error = %v", err)
	}

	if len(result) != 2 {
		t.Fatalf("ParseAuthorizationListAsMap() length = %d, want 2", len(result))
	}

	if _, ok := result[addr1]; !ok {
		t.Errorf("Missing authorization for addr1")
	}
	if _, ok := result[addr2]; !ok {
		t.Errorf("Missing authorization for addr2")
	}
}

func TestGetAuthorizationForSigner(t *testing.T) {
	key1, _ := crypto.GenerateKey()
	key2, _ := crypto.GenerateKey()
	addr1 := crypto.PubkeyToAddress(key1.PublicKey)
	addr2 := crypto.PubkeyToAddress(key2.PublicKey)
	addr3 := common.HexToAddress("0x3333333333333333333333333333333333333333")

	caliburAddr := common.HexToAddress(OfficialCaliburAddress)
	chainID := big.NewInt(1)

	auth1 := createSignedAuth(t, key1, chainID, caliburAddr, 0)
	auth2 := createSignedAuth(t, key2, chainID, caliburAddr, 0)

	authList := []types.SetCodeAuthorization{auth1, auth2}

	t.Run("find existing signer", func(t *testing.T) {
		result, err := GetAuthorizationForSigner(authList, addr1)
		if err != nil {
			t.Fatalf("GetAuthorizationForSigner() error = %v", err)
		}
		if result == nil {
			t.Fatal("GetAuthorizationForSigner() returned nil")
		}
	})

	t.Run("find second signer", func(t *testing.T) {
		result, err := GetAuthorizationForSigner(authList, addr2)
		if err != nil {
			t.Fatalf("GetAuthorizationForSigner() error = %v", err)
		}
		if result == nil {
			t.Fatal("GetAuthorizationForSigner() returned nil")
		}
	})

	t.Run("signer not found", func(t *testing.T) {
		_, err := GetAuthorizationForSigner(authList, addr3)
		if err == nil {
			t.Fatal("GetAuthorizationForSigner() expected error for missing signer")
		}
	})
}

// Helper function to create signed authorizations for testing
func createSignedAuth(t *testing.T, key *ecdsa.PrivateKey, chainID *big.Int, target common.Address, nonce uint64) types.SetCodeAuthorization {
	t.Helper()

	auth := types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(chainID),
		Address: target,
		Nonce:   nonce,
	}

	signed, err := types.SignSetCode(key, auth)
	if err != nil {
		t.Fatalf("SignSetCode() error = %v", err)
	}

	return signed
}
