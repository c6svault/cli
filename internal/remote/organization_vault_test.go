package remote

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/sealedresult"
	"github.com/c6svault/cli/internal/typedvault"
)

var sharedVault = actionintent.VaultReference{OrganizationID: "org_01ARZ3NDEKTSV4RRFFQ69G5FB0", VaultID: "vlt_01ARZ3NDEKTSV4RRFFQ69G5FB0"}

const sharedItem, newItem = "itm_01ARZ3NDEKTSV4RRFFQ69G5FC1", "itm_01ARZ3NDEKTSV4RRFFQ69G5FC2"

// organizationHTTP is a server with one vault of an organization, beside the Personal one.
type organizationHTTP struct {
	*hybridHTTP
	state   organizationVaultWire
	bundles map[uint64]string
	shared  map[string]organizationItemWire
	files   map[string]organizationFileWire // all of sharedItem
	bodies  map[string][]byte
	refuse  string // code of a 409 to every change
	sent    int
}

// publish is what the owner's phone does for the CLI when it opens the vault.
func (h *organizationHTTP) publish(personalRoot []byte, epoch uint64) {
	h.t.Helper()
	personal, e1 := sealedresult.BundleFromRoot(personalRoot, h.organization, archiveVault, directDevice)
	keys, e2 := sealedresult.BundleFromRoot(bytes.Repeat([]byte{byte(epoch)}, 32), sharedVault.OrganizationID, sharedVault.VaultID, directDevice)
	vault, e3 := hpke.MLKEM768X25519().GenerateKey()
	key, e4 := hkdf.Key(sha256.New, personal.ChannelKey, nil, "c6s.vault.organization-key-envelope.v1\x00", 32)
	if err := errors.Join(e1, e2, e3, e4); err != nil {
		h.t.Fatal(err)
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	domain, nonce := []byte("c6s.vault.organization-key.v1\x00"), make([]byte, 12)
	aad := framed(bytes.Clone(domain), []byte(h.organization), []byte(archiveVault), []byte(directDevice), []byte(sharedVault.OrganizationID), []byte(sharedVault.VaultID))
	envelope := aead.Seal(append(bytes.Clone(domain), nonce...), nonce, slices.Concat(keys.MetadataKey, keys.ChannelKey, vault.PublicKey().Bytes()), binary.BigEndian.AppendUint64(aad, epoch))
	h.bundles[epoch] = encode(envelope)
}

func (h *organizationHTTP) Do(r *http.Request) (*http.Response, error) {
	root := "/v1/organizations/" + sharedVault.OrganizationID + "/team-vaults"
	path, ours := strings.CutPrefix(r.URL.Path, root)
	if !ours {
		return h.hybridHTTP.Do(r)
	}
	answer := func(status int, value any) (*http.Response, error) {
		data, err := json.Marshal(value)
		if err != nil {
			h.t.Fatal(err)
		}
		if status == http.StatusNoContent {
			data = nil
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(data)), Header: http.Header{}}, nil
	}
	refuse := func(status int, code string) (*http.Response, error) {
		return answer(status, map[string]string{"code": code})
	}
	path = strings.TrimPrefix(path, "/"+sharedVault.VaultID)
	if r.Method != http.MethodGet {
		h.sent++
		switch {
		case r.Header.Get("Idempotency-Key") == "":
			h.t.Error("a change without an idempotency key")
		case h.state.Role == "view":
			return refuse(403, "organization_vault_forbidden")
		case h.refuse != "":
			return refuse(409, h.refuse)
		}
	}
	id, isItem := strings.CutPrefix(path, "/items/")
	if _, name, isFile := strings.Cut(path, "/items/"+sharedItem+"/attachments"); isFile {
		return h.file(r, strings.TrimPrefix(name, "/"), answer, refuse)
	}
	if strings.HasSuffix(path, "/attachments") {
		return answer(200, map[string]any{"items": []any{}})
	}
	switch {
	case path == "":
		if r.URL.Path == root {
			return answer(200, map[string]any{"items": []organizationVaultWire{h.state}})
		}
		return answer(200, map[string]any{"vault": h.state, "previousRoots": []any{}, "people": []OrganizationPerson{{"usr_01ARZ3NDEKTSV4RRFFQ69G5FB0", "edit", "view"}}})
	case path == "/cli-keys":
		keys := []map[string]any{}
		for epoch, envelope := range h.bundles {
			keys = append(keys, map[string]any{"epoch": epoch, "envelope": envelope})
		}
		return answer(200, map[string]any{"items": []any{map[string]any{"deviceId": directDevice, "keys": keys}}})
	case path == "/items":
		// One item a page.
		ids := []string{}
		for id := range h.shared {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		at, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
		page := map[string]any{"items": []any{}, "nextCursor": nil}
		if at < len(ids) {
			page["items"] = []any{h.shared[ids[at]]}
			if at+1 < len(ids) {
				page["nextCursor"] = strconv.Itoa(at + 1)
			}
		}
		return answer(200, page)
	case !isItem:
		h.t.Error("unexpected request", r.Method, r.URL.Path)
		return refuse(400, "invalid_organization_vault_request")
	case r.Method == http.MethodGet:
		if item, found := h.shared[id]; found {
			return answer(200, item)
		}
		return refuse(404, "not_found")
	case r.Method == http.MethodDelete:
		if len(r.URL.Query()["file"]) != len(h.files) && id == sharedItem {
			return refuse(409, "organization_item_files")
		}
		if item := h.shared[id]; r.URL.Query().Get("revision") != strconv.FormatUint(item.Revision, 10) {
			return refuse(409, "organization_item_conflict")
		}
		h.shared[id] = organizationItemWire{ID: id, Revision: h.shared[id].Revision + 1, Deleted: true}
		return answer(204, nil)
	}
	var write organizationItemWire
	if json.NewDecoder(r.Body).Decode(&write) != nil || write.Epoch == nil || *write.Epoch != h.state.Epoch || write.Revision != h.shared[id].Revision+1 {
		return refuse(409, "organization_item_conflict")
	}
	write.ID = id
	h.shared[id] = write
	return answer(200, write)
}

func pointerTo[T any](value T) *T { return &value }

func organizationVaultFixture(t *testing.T) (*VaultService, *organizationHTTP, account.Profile, string, []byte) {
	t.Helper()
	service, personal, profile, token, root := hybridFixture(t, false)
	h := &organizationHTTP{hybridHTTP: personal, state: organizationVaultWire{ID: sharedVault.VaultID, Role: "manage", Format: 2, Epoch: 1}, bundles: map[uint64]string{}, shared: map[string]organizationItemWire{}, files: map[string]organizationFileWire{}, bodies: map[string][]byte{}}
	service.http = h
	h.publish(root, 1)
	return service, h, profile, token, root
}

func TestOrganizationVaultItemsAcrossAKeyChange(t *testing.T) {
	service, h, profile, token, root := organizationVaultFixture(t)
	ctx := context.Background()
	apply := func(changes ...actionintent.ItemChange) (int, error) {
		return service.ApplyOrganizationChanges(ctx, profile, token, sharedVault, changes)
	}
	titles := func() (out []string) {
		t.Helper()
		items, err := service.OrganizationItems(ctx, profile, token, sharedVault)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range items {
			out = append(out, item.Title)
		}
		return out
	}
	if written, err := apply(createChange(sharedItem), createChange(newItem)); written != 2 || err != nil {
		t.Fatal(written, err)
	}
	h.state.Epoch = 2
	h.publish(root, 2)
	revision, title := uint64(1), "Renamed"
	edit := actionintent.ItemChange{Op: "edit", ItemID: sharedItem, Revision: &revision, Title: &title}
	if written, err := apply(edit); written != 1 || err != nil || *h.shared[sharedItem].Epoch != 2 || *h.shared[newItem].Epoch != 1 {
		t.Fatal("edit of an item under the older key", written, err)
	}
	if got := titles(); !slices.Equal(got, []string{"New login", "Renamed"}) {
		t.Fatal(got)
	}
	if _, err := apply(edit); !errors.Is(err, ErrOrganizationItemChanged) {
		t.Fatal("overwrote a newer revision", err)
	}
	for _, change := range h.shared {
		if secret, _ := decode(*change.SecretEnvelope); bytes.Contains(secret, []byte("SYNTHETIC_VALUE")) {
			t.Fatal("sent a value in the clear")
		}
	}
	if err := service.DeleteOrganizationItem(ctx, profile, token, sharedVault, newItem, 7); !errors.Is(err, ErrOrganizationItemChanged) {
		t.Fatal("deleted another revision", err)
	}
	if err := service.DeleteOrganizationItem(ctx, profile, token, sharedVault, newItem, 1); err != nil {
		t.Fatal(err)
	}
	if got := titles(); !slices.Equal(got, []string{"Renamed"}) {
		t.Fatal(got)
	}
	// The server must not get this CLI back to a key that a removed person still has.
	h.state.Epoch = 1
	sent := h.sent
	if _, err := apply(createChange(newItem)); !errors.Is(err, ErrOrganizationKeyRollback) || h.sent != sent {
		t.Fatal("wrote under an older key", err)
	}
}

func TestOrganizationVaultNameIsNoItem(t *testing.T) {
	service, h, profile, token, _ := organizationVaultFixture(t)
	ctx, name := context.Background(), sharedVault.NameItemID()
	named := func() *string {
		t.Helper()
		vaults, err := service.OrganizationVaults(ctx, profile, token, sharedVault.OrganizationID)
		if err != nil || len(vaults) != 1 || !vaults[0].Readable || len(vaults[0].People) != 1 {
			t.Fatal(vaults, err)
		}
		return vaults[0].Name
	}
	if named() != nil {
		t.Fatal("a name from nowhere")
	}
	h.state.Employee = true
	if vaults, err := service.OrganizationVaults(ctx, profile, token, sharedVault.OrganizationID); err != nil || !vaults[0].Employee {
		t.Fatal("the owner's own vault", vaults, err)
	}
	h.state.Employee = false
	// Only an iPhone writes the name, so the test seals it itself.
	access, err := service.openOrganizationVault(ctx, profile, token, sharedVault)
	if err != nil {
		t.Fatal(err)
	}
	change := createChange(name)
	change.Title = pointerTo("Servers")
	sealed, err := typedvault.ItemSealer{OrganizationID: sharedVault.OrganizationID, VaultID: sharedVault.VaultID, MetadataKey: access.keys[1].MetadataKey, Writer: access.keys[1].Writer, Random: rand.Reader}.Apply(nil, change)
	if err != nil {
		t.Fatal(err)
	}
	h.shared[name] = organizationItemWire{ID: name, Revision: 1, Epoch: pointerTo(uint64(1)), MetadataEnvelope: pointerTo(encode(sealed.MetadataEnvelope)), SecretEnvelope: pointerTo(encode(sealed.Values))}
	if got := named(); got == nil || *got != "Servers" {
		t.Fatal(got)
	}
	if items, err := service.OrganizationItems(ctx, profile, token, sharedVault); err != nil || len(items) != 0 {
		t.Fatal("listed the vault's name as an item", err)
	}
	revision, title := uint64(1), "Other"
	sent := h.sent
	if _, err := service.ApplyOrganizationChanges(ctx, profile, token, sharedVault, []actionintent.ItemChange{{Op: "edit", ItemID: name, Revision: &revision, Title: &title}}); err == nil {
		t.Fatal("changed the vault's name as an item")
	}
	if err := service.DeleteOrganizationItem(ctx, profile, token, sharedVault, name, 1); err == nil || h.sent != sent {
		t.Fatal("deleted the vault's name as an item")
	}
}

func TestOrganizationVaultRefusals(t *testing.T) {
	ctx := context.Background()
	for name, test := range map[string]struct {
		change func(*organizationHTTP)
		want   error
		read   bool
	}{
		"old format":    {func(h *organizationHTTP) { h.state.Format = 1 }, ErrNoOrganizationKey, false},
		"no bundle":     {func(h *organizationHTTP) { clear(h.bundles) }, ErrNoOrganizationKey, false},
		"older bundle":  {func(h *organizationHTTP) { h.state.Epoch = 2 }, ErrNoOrganizationKey, false},
		"moved bundle":  {func(h *organizationHTTP) { h.state.Epoch, h.bundles[2] = 2, h.bundles[1] }, ErrNoOrganizationKey, false},
		"another root":  {func(h *organizationHTTP) { h.publish(bytes.Repeat([]byte{5}, 32), 1) }, ErrNoOrganizationKey, false},
		"view role":     {func(h *organizationHTTP) { h.state.Role = "view" }, ErrOrganizationVaultRole, true},
		"another write": {func(h *organizationHTTP) { h.refuse = "organization_item_conflict" }, ErrOrganizationItemChanged, true},
		"new key":       {func(h *organizationHTTP) { h.refuse = "organization_vault_epoch" }, ErrOrganizationKeyChanged, true},
	} {
		t.Run(name, func(t *testing.T) {
			service, h, profile, token, _ := organizationVaultFixture(t)
			test.change(h)
			if written, err := service.ApplyOrganizationChanges(ctx, profile, token, sharedVault, []actionintent.ItemChange{createChange(newItem)}); written != 0 || !errors.Is(err, test.want) || len(h.shared) != 0 {
				t.Fatal(written, err)
			}
			if _, err := service.OrganizationItems(ctx, profile, token, sharedVault); (err == nil) != test.read || (!test.read && !errors.Is(err, test.want)) {
				t.Fatal("read:", err)
			}
			vaults, err := service.OrganizationVaults(ctx, profile, token, sharedVault.OrganizationID)
			if err != nil || len(vaults) != 1 || vaults[0].Readable != test.read || vaults[0].Role != h.state.Role {
				t.Fatal("list:", vaults, err)
			}
		})
	}
	service, _, profile, token, _ := organizationVaultFixture(t)
	if _, err := service.OrganizationItems(ctx, profile, token, actionintent.VaultReference{OrganizationID: profile.OrganizationID, VaultID: archiveVault}); !errors.Is(err, ErrPersonalOrganization) {
		t.Fatal(err)
	}
}

func TestOrganizationVaultFollowsThePersonalConversion(t *testing.T) {
	service, h, profile, token, root := organizationVaultFixture(t)
	if err := service.EnrolHybridKeys(context.Background(), profile, token, directDevice); err != nil {
		t.Fatal(err)
	}
	newRoot := bytes.Repeat([]byte{9}, 32)
	h.convert(newRoot, root)
	h.publish(newRoot, 1)
	if written, err := service.ApplyOrganizationChanges(context.Background(), profile, token, sharedVault, []actionintent.ItemChange{createChange(newItem)}); written != 1 || err != nil {
		t.Fatal(written, err)
	}
}

func TestOnlyAManagerSeesThePeopleOfAVault(t *testing.T) {
	service, h, profile, token, _ := organizationVaultFixture(t)
	h.state.Role = "edit"
	vaults, err := service.OrganizationVaults(context.Background(), profile, token, sharedVault.OrganizationID)
	if err != nil || len(vaults) != 1 || len(vaults[0].People) != 0 {
		t.Fatal(vaults, err)
	}
}

func TestConcurrentWritesKeepTheEpochOfEveryVault(t *testing.T) {
	service, _, profile, _, _ := organizationVaultFixture(t)
	access := func(n int, epoch uint64) organizationAccess {
		vault := sharedVault
		vault.VaultID = fmt.Sprintf("%s%02d", vault.VaultID[:len(vault.VaultID)-2], n)
		return organizationAccess{profile: profile, vault: vault, state: organizationVaultWire{Epoch: epoch}}
	}
	var group sync.WaitGroup
	for n := range 20 {
		group.Go(func() {
			if err := service.useOrganizationEpoch(access(n, 2)); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	for n := range 20 {
		if err := service.useOrganizationEpoch(access(n, 1)); !errors.Is(err, ErrOrganizationKeyRollback) {
			t.Fatal(n, err)
		}
	}
}
