package actionintent

import "strings"

// SecretReferences lists the fields a request for values reads, an OTP session's too.
func (i Intent) SecretReferences() []SecretReference {
	if s := i.OTPSession; s != nil {
		return []SecretReference{{Vault: s.Vault, ItemID: s.ItemID, FieldID: s.FieldID, Revision: s.Revision, Environment: s.FieldID, Use: "totp"}}
	}
	return i.Process.Secrets
}

// itemReference is the part of a reference that names the item. Revision is the item's, or
// 0 for a file, which has its own.
type itemReference struct {
	vault    *VaultReference
	itemID   string
	revision uint64
}

func (i Intent) itemReferences() (out []itemReference) {
	for _, secret := range i.SecretReferences() {
		out = append(out, itemReference{secret.Vault, secret.ItemID, secret.Revision})
	}
	for _, file := range i.Process.Attachments {
		out = append(out, itemReference{file.Vault, file.ItemID, 0})
	}
	return out
}

// validOrganizationReferences checks the vaults that references name (RFC 0031). One item
// is in one vault at one revision, so every reference to it agrees. A file in an
// organization's vault never changes (RFC 0033).
func (i Intent) validOrganizationReferences() bool {
	for _, file := range i.Process.Attachments {
		if file.Vault != nil && file.Revision != 1 {
			return false
		}
	}
	references := i.itemReferences()
	for _, reference := range references {
		if reference.vault == nil {
			continue
		}
		if !reference.vault.Valid() || !changeItemID.MatchString(reference.itemID) || reference.itemID == reference.vault.NameItemID() {
			return false
		}
		for _, other := range references {
			if other.itemID == reference.itemID && (other.vault == nil || *other.vault != *reference.vault ||
				(other.revision != reference.revision && other.revision != 0 && reference.revision != 0)) {
				return false
			}
		}
	}
	return true
}

// AllowsPersonalOrganization checks what the intent alone can't show: a reference never
// names the Personal organization.
func (i Intent) AllowsPersonalOrganization(personalOrganization string) bool {
	for _, reference := range i.itemReferences() {
		if reference.vault != nil && reference.vault.OrganizationID == personalOrganization {
			return false
		}
	}
	return true
}

// ItemPath is how the CLI writes an item: its ID, after its vault unless that is Personal.
func ItemPath(vault *VaultReference, itemID string) string {
	if vault == nil {
		return itemID
	}
	return vault.String() + "/" + itemID
}

// ParseItemPath reads <item-id> or <organization-id>/<vault-id>/<item-id>.
func ParseItemPath(path string) (*VaultReference, string, bool) {
	parts := strings.Split(path, "/")
	if len(parts) == 1 {
		return nil, path, true
	}
	if len(parts) != 3 {
		return nil, "", false
	}
	vault := &VaultReference{OrganizationID: parts[0], VaultID: parts[1]}
	return vault, parts[2], vault.Valid() && changeItemID.MatchString(parts[2])
}
