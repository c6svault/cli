package teamcrypto

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type fixture struct {
	OrganizationID            string `json:"organizationId"`
	VaultID                   string `json:"vaultId"`
	ItemID                    string `json:"itemId"`
	Epoch                     uint64 `json:"epoch"`
	KeyRevision               uint64 `json:"keyRevision"`
	EpochKeyHex               string `json:"epochKeyHex"`
	ItemKeyHex                string `json:"itemKeyHex"`
	NonceHex                  string `json:"nonceHex"`
	ExpectedAADHex            string `json:"expectedAADHex"`
	ExpectedWrappedItemKeyHex string `json:"expectedWrappedItemKeyHex"`
	ExpectedMetadataKeyHex    string `json:"expectedMetadataKeyHex"`
	ExpectedSecretKeyHex      string `json:"expectedSecretKeyHex"`
}

func TestTeamVaultCryptoFixture(t *testing.T) {
	data, err := os.ReadFile("testdata/team-vault-crypto-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector fixture
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	epochKey, _ := hex.DecodeString(vector.EpochKeyHex)
	itemKey, _ := hex.DecodeString(vector.ItemKeyHex)
	nonce, _ := hex.DecodeString(vector.NonceHex)
	binding := ItemKeyBinding{vector.OrganizationID, vector.VaultID, vector.ItemID, vector.Epoch, vector.KeyRevision}
	aad, err := binding.AssociatedData()
	if err != nil || hex.EncodeToString(aad) != vector.ExpectedAADHex {
		t.Fatalf("associated data mismatch: %v", err)
	}
	wrapped, err := WrapItemKey(epochKey, itemKey, nonce, binding)
	if err != nil || hex.EncodeToString(wrapped) != vector.ExpectedWrappedItemKeyHex {
		t.Fatalf("wrapped item key mismatch: %v", err)
	}
	opened, err := OpenItemKey(epochKey, wrapped, nonce, binding)
	if err != nil || hex.EncodeToString(opened) != vector.ItemKeyHex {
		t.Fatalf("opened item key mismatch: %v", err)
	}
	metadataKey, secretKey, err := DeriveItemKeys(itemKey)
	if err != nil || hex.EncodeToString(metadataKey) != vector.ExpectedMetadataKeyHex ||
		hex.EncodeToString(secretKey) != vector.ExpectedSecretKeyHex {
		t.Fatalf("derived item keys mismatch: %v", err)
	}
	mutated := binding
	mutated.Epoch++
	if _, err := OpenItemKey(epochKey, wrapped, nonce, mutated); err == nil {
		t.Fatal("mutated epoch opened a wrapped item key")
	}
}
