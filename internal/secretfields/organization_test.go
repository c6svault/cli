package secretfields

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestOrganizationKeyMatchesSharedFixture(t *testing.T) {
	var v struct {
		PersonalOrganizationID, PersonalVaultID, OrganizationID, VaultID, CLIDeviceID, CLIPersonalChannelKeyHex string
		Epochs                                                                                                  []struct {
			Epoch                                                             uint64
			MetadataKeyHex, VaultPublicKeyHex, CLIChannelKeyHex, CLIBundleHex string
		}
		Item struct {
			ItemID string
			Epoch  uint64
			Fields []struct{ ID, WriterDeviceID, RecordHex string }
		}
	}
	data, err := os.ReadFile("testdata/organization-secret-fields-v1.json")
	if err != nil || json.Unmarshal(data, &v) != nil || len(v.Epochs) != 2 {
		t.Fatal("read fixture", err)
	}
	personal, vault := Vault{v.PersonalOrganizationID, v.PersonalVaultID}, Vault{v.OrganizationID, v.VaultID}
	channelKey := unhex(t, v.CLIPersonalChannelKeyHex)
	proved := 0
	for _, epoch := range v.Epochs {
		bundle := unhex(t, epoch.CLIBundleHex)
		key, err := OpenOrganizationKey(channelKey, bundle, personal, vault, v.CLIDeviceID, epoch.Epoch)
		if err != nil || hex.EncodeToString(key.MetadataKey) != epoch.MetadataKeyHex || hex.EncodeToString(key.Writer.vault.Bytes()) != epoch.VaultPublicKeyHex {
			t.Fatalf("epoch %d differs: %v", epoch.Epoch, err)
		}
		// The writer's layer is this CLI's own, so the record of the fixture proves the channel key.
		for _, field := range v.Item.Fields {
			if field.WriterDeviceID != v.CLIDeviceID || epoch.Epoch != v.Item.Epoch {
				continue
			}
			header := append([]byte(fieldDomain), byte(KEMXWing>>8), byte(KEMXWing&0xff))
			rest, _ := bytes.CutPrefix(unhex(t, field.RecordHex), appendText(bytes.Clone(header), v.CLIDeviceID))
			aead, err := newAEAD(key.Writer.key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := aead.Open(nil, rest[:nonceBytes], rest[nonceBytes:], appendText(header, v.OrganizationID, v.VaultID, v.Item.ItemID, field.ID, v.CLIDeviceID)); err != nil {
				t.Fatal("writer key differs")
			}
			proved++
		}
		for name, open := range map[string]func() (OrganizationKey, error){
			"epoch": func() (OrganizationKey, error) {
				return OpenOrganizationKey(channelKey, bundle, personal, vault, v.CLIDeviceID, epoch.Epoch+1)
			},
			"device": func() (OrganizationKey, error) {
				return OpenOrganizationKey(channelKey, bundle, personal, vault, "dev_other", epoch.Epoch)
			},
			"vault": func() (OrganizationKey, error) {
				return OpenOrganizationKey(channelKey, bundle, personal, personal, v.CLIDeviceID, epoch.Epoch)
			},
			"personal": func() (OrganizationKey, error) {
				return OpenOrganizationKey(channelKey, bundle, vault, vault, v.CLIDeviceID, epoch.Epoch)
			},
			"key": func() (OrganizationKey, error) {
				return OpenOrganizationKey(key.MetadataKey, bundle, personal, vault, v.CLIDeviceID, epoch.Epoch)
			},
			"truncation": func() (OrganizationKey, error) {
				return OpenOrganizationKey(channelKey, bundle[:len(bundle)-1], personal, vault, v.CLIDeviceID, epoch.Epoch)
			},
		} {
			if _, err := open(); err == nil {
				t.Errorf("opened with another %s", name)
			}
		}
	}
	if proved == 0 {
		t.Fatal("no record of the CLI in the fixture")
	}
}

func TestOrganizationFileRecordOfTheCLI(t *testing.T) {
	var keys struct {
		PersonalOrganizationID, PersonalVaultID, CLIDeviceID, CLIPersonalChannelKeyHex string
		Epochs                                                                         []struct {
			Epoch        uint64
			CLIBundleHex string
		}
	}
	var fixture struct {
		OrganizationID, VaultID, ItemID string
		Files                           []struct {
			AttachmentID, WriterDeviceID, RecordHex string
			Epoch                                   uint64
		}
	}
	for name, target := range map[string]any{"organization-secret-fields-v1.json": &keys, "organization-files-v1.json": &fixture} {
		if data, err := os.ReadFile("testdata/" + name); err != nil || json.Unmarshal(data, target) != nil {
			t.Fatal("read fixture", err)
		}
	}
	checked := 0
	for _, epoch := range keys.Epochs {
		key, err := OpenOrganizationKey(unhex(t, keys.CLIPersonalChannelKeyHex), unhex(t, epoch.CLIBundleHex), Vault{keys.PersonalOrganizationID, keys.PersonalVaultID}, Vault{fixture.OrganizationID, fixture.VaultID}, keys.CLIDeviceID, epoch.Epoch)
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range fixture.Files {
			want := file.WriterDeviceID == keys.CLIDeviceID && file.Epoch == epoch.Epoch
			if key.Writer.WroteFile(fixture.ItemID, file.AttachmentID, unhex(t, file.RecordHex)) != want {
				t.Errorf("file %s under epoch %d", file.AttachmentID, epoch.Epoch)
			}
			if want {
				checked++
			}
		}
	}
	if checked != 1 {
		t.Fatal("no file of the CLI in the fixture")
	}
}
