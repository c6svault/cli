package remote

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/hybriddevice"
	"github.com/c6svault/cli/internal/sealedresult"
	"github.com/c6svault/cli/internal/secretfields"
	"github.com/c6svault/cli/internal/typedvault"
)

const phoneDevice = "dev_01ARZ3NDEKTSV4RRFFQ69G5FAW"

// hybridHTTP is a server with post-quantum device keys, and the owner's phone behind it.
type hybridHTTP struct {
	*archiveHTTP
	t            *testing.T
	off          bool
	format       int
	generation   int
	keys         map[string]hybridKeysWire
	wrap         map[string]any
	requests     int
	organization string
	phoneP256    *ecdsa.PrivateKey
	phoneKeys    hybriddevice.Keys
}

func framed(target []byte, values ...[]byte) []byte {
	for _, value := range values {
		target = append(binary.BigEndian.AppendUint32(target, uint32(len(value))), value...)
	}
	return target
}

func newHybridHTTP(t *testing.T, organization string) *hybridHTTP {
	t.Helper()
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := hybriddevice.NewKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := &hybridHTTP{archiveHTTP: newArchiveHTTP(), t: t, format: 1, keys: map[string]hybridKeysWire{}, organization: organization, phoneP256: signing, phoneKeys: keys}
	enrolment := hybriddevice.Enrolment{EncryptionPublicKey: keys.EncryptionPublicKey(), SigningPublicKey: keys.SigningPublicKey(), IssuedAt: 1}
	statement, err := enrolment.Statement(organization, phoneDevice, h.phonePublic())
	if err != nil {
		t.Fatal(err)
	}
	classical, postQuantum := h.phoneSign(statement, "c6s.device.hybrid-keys.v1")
	h.keys[phoneDevice] = hybridKeysWire{DeviceID: phoneDevice, Algorithm: hybriddevice.Algorithm, EncryptionPublicKey: encode(enrolment.EncryptionPublicKey),
		MLDSAPublicKey: encode(enrolment.SigningPublicKey), IssuedAt: time.Unix(1, 0).UTC(), P256Signature: encode(classical), MLDSASignature: encode(postQuantum)}
	return h
}

func (h *hybridHTTP) phonePublic() []byte {
	public, err := h.phoneP256.PublicKey.Bytes()
	if err != nil {
		h.t.Fatal(err)
	}
	return public
}

func (h *hybridHTTP) phoneSign(message []byte, name string) ([]byte, []byte) {
	digest := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, h.phoneP256, digest[:])
	if err != nil {
		h.t.Fatal(err)
	}
	private, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), h.phoneKeys.Bytes()[32:])
	if err != nil {
		h.t.Fatal(err)
	}
	postQuantum, err := private.Sign(nil, message, &mldsa.Options{Context: name})
	if err != nil {
		h.t.Fatal(err)
	}
	return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...), postQuantum
}

// deliver wraps the bundle of root for the CLI. oldRoot is what the phone had before, if any.
func (h *hybridHTTP) deliver(root, oldRoot []byte) sealedresult.Bundle {
	h.t.Helper()
	must := func(err error) {
		h.t.Helper()
		if err != nil {
			h.t.Fatal(err)
		}
	}
	bundle, err := sealedresult.BundleFromRoot(root, h.organization, archiveVault, directDevice)
	must(err)
	target, err := decode(h.keys[directDevice].EncryptionPublicKey)
	must(err)
	public, err := hpke.MLKEM768P256().NewPublicKey(target)
	must(err)
	suite := "\x00\x50\x00\x01\x00\x02"
	info := framed([]byte("c6s.vault.agent-wrap.v2\x00"+suite), []byte(h.organization), []byte(archiveVault), []byte(directDevice))
	sealed, err := hpke.Seal(public, hpke.HKDFSHA256(), hpke.AES256GCM(), info, bundle.Bytes())
	must(err)
	encapsulated, wrapped := sealed[:len(sealed)-80], sealed[len(sealed)-80:]
	transcript := func(nonce []byte) []byte {
		value := framed([]byte("c6s.device.approval.v2\x00"+suite), []byte(h.organization), []byte(archiveVault), []byte(phoneDevice), []byte(directDevice), target, encapsulated, wrapped, nonce)
		return binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(value, 100), 400)
	}
	nonce := make([]byte, 32)
	if oldRoot != nil {
		old, err := sealedresult.BundleFromRoot(oldRoot, h.organization, archiveVault, directDevice)
		must(err)
		value, err := hybriddevice.ConversionValue(old.ChannelKey)
		must(err)
		mac := hmac.New(sha256.New, value)
		mac.Write(framed([]byte("c6s.device.approval-confirmation.v1\x00"), h.phonePublic(), h.phoneKeys.SigningPublicKey(), transcript(nonce)))
		nonce = mac.Sum(nil)
	}
	classical, postQuantum := h.phoneSign(transcript(nonce), "c6s.device.approval.v2")
	h.wrap = map[string]any{"vaultId": archiveVault, "deviceId": directDevice, "approverDeviceId": phoneDevice, "algorithm": hybriddevice.Algorithm,
		"encapsulatedKey": encode(encapsulated), "wrappedVaultKey": encode(wrapped), "approvalNonce": encode(nonce),
		"issuedAt": time.Unix(100, 0).UTC(), "expiresAt": time.Unix(400, 0).UTC(), "p256Signature": encode(classical), "mldsa65Signature": encode(postQuantum)}
	return bundle
}

// convert is what the phone's conversion leaves behind for this CLI.
func (h *hybridHTTP) convert(root, oldRoot []byte) {
	h.t.Helper()
	bundle := h.deliver(root, oldRoot)
	vault, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		h.t.Fatal(err)
	}
	key, err := hkdf.Key(sha256.New, bundle.ChannelKey, nil, "c6s.vault.write-key-envelope.v1\x00", 32)
	if err != nil {
		h.t.Fatal(err)
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	header := []byte("c6s.vault.write-key.v1\x00\x64\x7a")
	nonce := make([]byte, 12)
	envelope := aead.Seal(append(bytes.Clone(header), nonce...), nonce, vault.PublicKey().Bytes(), framed(bytes.Clone(header), []byte(h.organization), []byte(archiveVault), []byte(directDevice)))
	h.format = 2
	h.writeKeys = `{"items":[{"deviceId":"` + directDevice + `","kem":25722,"envelope":"` + encode(envelope) + `"}]}`
}

func (h *hybridHTTP) Do(r *http.Request) (*http.Response, error) {
	answer := func(value any) (*http.Response, error) {
		data, err := json.Marshal(value)
		if err != nil {
			h.t.Fatal(err)
		}
		return jsonResponse(string(data)), nil
	}
	missing := func() (*http.Response, error) {
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(`{"code":"not_found"}`)), Header: http.Header{}}, nil
	}
	devices := "/v1/organizations/" + h.organization + "/devices/"
	switch path := r.URL.Path; {
	case path == "/v1/vaults/"+archiveVault+"/secret-format":
		if h.off {
			return missing()
		}
		if h.generation > 1 {
			return answer(map[string]int{"format": h.format, "generation": h.generation})
		}
		return answer(map[string]int{"format": h.format})
	case h.generation > 1 && !strings.Contains(path, "/device-key/") && (strings.HasPrefix(path, "/v1/vaults/") || path == "/v1/action-requests") &&
		r.Header.Get("C6S-Key-Generation") != strconv.Itoa(h.generation):
		return &http.Response{StatusCode: 409, Body: io.NopCloser(strings.NewReader(`{"code":"key_generation_changed"}`)), Header: http.Header{}}, nil
	case path == "/v1/action-requests":
		h.requests++
		return &http.Response{StatusCode: 500, Body: io.NopCloser(strings.NewReader(`{}`)), Header: http.Header{}}, nil
	case r.Method == http.MethodDelete:
		return &http.Response{StatusCode: 204, Body: http.NoBody, Header: http.Header{}}, nil
	case path == "/v1/vaults/"+archiveVault+"/device-key/hybrid":
		if h.off || h.wrap == nil {
			return missing()
		}
		return answer(h.wrap)
	case path == devices+phoneDevice:
		return answer(deviceResponse{ID: phoneDevice, OrganizationID: h.organization, Kind: "ios", TrustState: "trusted", SigningPublicKey: encode(h.phonePublic())})
	case strings.HasPrefix(path, devices) && strings.HasSuffix(path, "/hybrid-keys"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, devices), "/hybrid-keys")
		if h.off {
			return missing()
		}
		if r.Method == http.MethodPut {
			var keys hybridKeysWire
			if json.NewDecoder(r.Body).Decode(&keys) != nil {
				h.t.Fatal("enrolment body")
			}
			keys.DeviceID, keys.Algorithm = id, hybriddevice.Algorithm
			h.keys[id] = keys
		}
		if keys, ok := h.keys[id]; ok {
			return answer(keys)
		}
		return missing()
	case h.format == 2 && r.Method == http.MethodPut && strings.Count(path, "/") == 5:
		id := path[strings.LastIndex(path, "/")+1:]
		var write struct {
			Revision                         uint64
			MetadataEnvelope, SecretEnvelope string
		}
		if json.NewDecoder(r.Body).Decode(&write) != nil || write.Revision != h.items[id].Revision+1 {
			return &http.Response{StatusCode: 409, Body: io.NopCloser(strings.NewReader(`{"code":"conflict"}`)), Header: http.Header{}}, nil
		}
		if secret, _ := decode(write.SecretEnvelope); !secretfields.IsValues(secret) {
			h.t.Fatal("an old value format reached a converted vault")
		}
		h.writes++
		h.items[id] = encryptedItem{ID: id, VaultID: archiveVault, Revision: write.Revision, MetadataEnvelope: &write.MetadataEnvelope, SecretEnvelope: &write.SecretEnvelope}
		return answer(h.items[id])
	}
	return h.archiveHTTP.Do(r)
}

// hybridFixture is a connected CLI, with the vault root if rootful.
func hybridFixture(t *testing.T, rootful bool) (*VaultService, *hybridHTTP, account.Profile, string, []byte) {
	t.Helper()
	h := newHybridHTTP(t, "org_01ARZ3NDEKTSV4RRFFQ69G5FAV")
	service, profile, token, root, publish := directFixture(t, h.archiveHTTP)
	service.http = h
	publish()
	if rootful {
		keys := service.rootKeys.(*memoryState)
		delete(keys.values, bundleAccount(profile.ID))
		keys.values[rootAccount(profile.ID)] = bytes.Clone(root)
	}
	identity := deviceidentity.NewService(&memoryState{values: map[string][]byte{}})
	if _, err := identity.Setup(); err != nil {
		t.Fatal(err)
	}
	return service.WithIdentity(identity), h, profile, token, root
}

func storedBundle(t *testing.T, s *VaultService, p account.Profile) sealedresult.Bundle {
	t.Helper()
	bundle, err := loadBundle(s.rootKeys, p.ID, p.OrganizationID, archiveVault, directDevice)
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func createChange(id string) actionintent.ItemChange {
	text := func(value string) *string { return &value }
	return actionintent.ItemChange{Op: "create", ItemID: id, Title: text("New login"), Kind: text("login"),
		Fields: []actionintent.FieldChange{{ID: "fld_222222222222222222222222", Label: text("Password"), Kind: text("concealed"), AgentPolicy: text("reference_only"), Value: text("SYNTHETIC_VALUE")}}}
}

func TestHybridKeysStayOffWithTheServer(t *testing.T) {
	service, h, profile, token, _ := hybridFixture(t, false)
	h.off = true
	if _, err := service.MetadataItems(context.Background(), profile, token); err != nil {
		t.Fatal(err)
	}
	if len(h.keys) != 1 {
		t.Fatal("enrolled on a server that has it off")
	}
	item := archiveBackupFixture().Items[0]
	item.Revision = 1
	if saved, err := service.PutDirect(context.Background(), profile, token, []typedvault.Item{item}); saved != 1 || err != nil {
		t.Fatal("the present way of writing stopped", err)
	}
	if _, err := service.ApplyChanges(context.Background(), profile, token, []actionintent.ItemChange{createChange("itm_01ARZ3NDEKTSV4RRFFQ69G5FB1")}); !errors.Is(err, ErrNoWriteKey) || h.writes != 1 {
		t.Fatal("wrote a new format into an unconverted vault", err)
	}
}

func TestEnrolHybridKeysOnce(t *testing.T) {
	service, h, profile, token, _ := hybridFixture(t, false)
	if _, err := service.MetadataItems(context.Background(), profile, token); err != nil {
		t.Fatal(err)
	}
	first, ok := h.keys[directDevice]
	state, err := service.loadHybridState(profile.ID, directDevice)
	if !ok || err != nil || !state.Enrolled || len(state.Conversion) != 32 {
		t.Fatal("not enrolled in the background", err)
	}
	// Another state store has the same keys, so it accepts what the server has.
	delete(service.rootKeys.(*memoryState).values, hybridStateAccount(profile.ID))
	if err := service.EnrolHybridKeys(context.Background(), profile, token, directDevice); err != nil || h.keys[directDevice] != first {
		t.Fatal("enrolled again", err)
	}
	delete(service.rootKeys.(*memoryState).values, hybridStateAccount(profile.ID))
	other := h.keys[phoneDevice]
	other.DeviceID = directDevice
	h.keys[directDevice] = other
	if err := service.EnrolHybridKeys(context.Background(), profile, token, directDevice); !errors.Is(err, ErrHybridKeysLost) {
		t.Fatal("accepted keys that this CLI does not have", err)
	}
}

func TestFollowConversionOnlyWithTheOldRoot(t *testing.T) {
	newRoot := bytes.Repeat([]byte{9}, 32)
	for name, rootful := range map[string]bool{"without the root": false, "with the root": true} {
		t.Run(name, func(t *testing.T) {
			service, h, profile, token, root := hybridFixture(t, rootful)
			if err := service.EnrolHybridKeys(context.Background(), profile, token, directDevice); err != nil {
				t.Fatal(err)
			}
			before := storedBundle(t, service, profile)
			create := []actionintent.ItemChange{createChange("itm_01ARZ3NDEKTSV4RRFFQ69G5FB1")}
			for name, old := range map[string][]byte{"no old root": nil, "another old root": bytes.Repeat([]byte{7}, 32)} {
				h.convert(newRoot, old)
				if _, err := service.MetadataItems(context.Background(), profile, token); !errors.Is(err, ErrVaultKeyMismatch) || h.writes != 0 {
					t.Fatal("followed", name, err)
				}
				if after := storedBundle(t, service, profile); !bytes.Equal(after.Bytes(), before.Bytes()) {
					t.Fatal("replaced the stored key:", name)
				}
			}
			h.convert(newRoot, root)
			if _, err := service.MetadataItems(context.Background(), profile, token); err != nil {
				t.Fatal(err)
			}
			if written, err := service.ApplyChanges(context.Background(), profile, token, create); written != 1 || err != nil {
				t.Fatal(written, err)
			}
			want, _ := sealedresult.BundleFromRoot(newRoot, profile.OrganizationID, archiveVault, directDevice)
			if after := storedBundle(t, service, profile); !bytes.Equal(after.Bytes(), want.Bytes()) {
				t.Fatal("holds another key")
			}
			connection, err := service.Status(profile.ID)
			converted, err2 := service.Converted(profile.ID)
			if errors.Join(err, err2) != nil || !connection.Rootless || !converted {
				t.Fatal("a vault root is left after the conversion", err, err2)
			}
			if err := service.Forget(profile.ID); err != nil {
				t.Fatal(err)
			}
			if values := service.rootKeys.(*memoryState).values; len(values) != 0 {
				t.Fatal("left keys behind")
			}
		})
	}
}

func TestWritesInAConvertedVault(t *testing.T) {
	service, h, profile, token, root := hybridFixture(t, false)
	ctx, id := context.Background(), "itm_01ARZ3NDEKTSV4RRFFQ69G5FB1"
	if err := service.EnrolHybridKeys(ctx, profile, token, directDevice); err != nil {
		t.Fatal(err)
	}
	h.convert(bytes.Repeat([]byte{9}, 32), root)
	if written, err := service.ApplyChanges(ctx, profile, token, []actionintent.ItemChange{createChange(id)}); written != 1 || err != nil {
		t.Fatal(written, err)
	}
	revision, title := uint64(1), "Renamed"
	edit := actionintent.ItemChange{Op: "edit", ItemID: id, Revision: &revision, Title: &title}
	if written, err := service.ApplyChanges(ctx, profile, token, []actionintent.ItemChange{edit}); written != 1 || err != nil {
		t.Fatal(written, err)
	}
	items, err := service.MetadataItems(ctx, profile, token)
	if err != nil || len(items) != 1 || items[0].Title != title || items[0].Revision != 2 || len(items[0].Fields) != 1 {
		t.Fatal("the CLI cannot list the item", err)
	}
	writes := h.writes
	var unsealed *UnsealedChangeError
	if _, err := service.ApplyChanges(ctx, profile, token, []actionintent.ItemChange{createChange("itm_01ARZ3NDEKTSV4RRFFQ69G5FB2"), edit}); !errors.As(err, &unsealed) || unsealed.ItemID != id || h.writes != writes {
		t.Fatal("edited an older revision", err)
	}
	item := archiveBackupFixture().Items[0]
	item.Revision = 1
	if _, err := service.PutDirect(ctx, profile, token, []typedvault.Item{item}); !errors.Is(err, ErrNoWriteKey) || h.writes != writes {
		t.Fatal("wrote the old way", err)
	}

	data := []byte("SYNTHETIC_PRIVATE_FILE")
	upload, err := service.PlanDirectAttachmentUpload(ctx, profile, token, id, "synthetic.pem", "application/octet-stream", "never_agent", data)
	if err != nil || !bytes.HasPrefix(upload.Attachment.Metadata, []byte("c6s.vault.file.v1\x00")) {
		t.Fatal("the file details are not in the new format", err)
	}
	changed := upload
	changed.Attachment.ItemID = "itm_01ARZ3NDEKTSV4RRFFQ69G5FB0"
	if _, err := service.ApplyAttachmentUpload(ctx, profile, token, changed); !errors.Is(err, ErrAttachmentJournal) {
		t.Fatal("accepted a changed journal", err)
	}
	if result, err := service.ApplyAttachmentUpload(ctx, profile, token, upload); err != nil || result.State != "ready" {
		t.Fatal(result, err)
	}
}

// An unreadable list is how a CLI first notices a conversion.
func TestListFollowsAConversion(t *testing.T) {
	service, h, profile, token, root := hybridFixture(t, false)
	ctx := context.Background()
	if err := service.EnrolHybridKeys(ctx, profile, token, directDevice); err != nil {
		t.Fatal(err)
	}
	h.convert(bytes.Repeat([]byte{9}, 32), root)
	keys := service.rootKeys.(*memoryState)
	before := map[string][]byte{}
	for key, value := range keys.values {
		before[key] = value
	}
	if written, err := service.ApplyChanges(ctx, profile, token, []actionintent.ItemChange{createChange("itm_01ARZ3NDEKTSV4RRFFQ69G5FB1")}); written != 1 || err != nil {
		t.Fatal(written, err)
	}
	keys.values = before
	if items, err := service.MetadataItems(ctx, profile, token); err != nil || len(items) != 1 || items[0].Title != "New login" {
		t.Fatal(items, err)
	}
}

// The owner's phone changes the keys again and again (RFC 0039). Whatever this CLI does next takes them.
func TestFollowsEveryKeyChange(t *testing.T) {
	service, h, profile, token, root := hybridFixture(t, false)
	ctx, keys, id := context.Background(), service.rootKeys.(*memoryState), "itm_01ARZ3NDEKTSV4RRFFQ69G5FB1"
	if err := service.EnrolHybridKeys(ctx, profile, token, directDevice); err != nil {
		t.Fatal(err)
	}
	roots := [][]byte{root, bytes.Repeat([]byte{9}, 32), bytes.Repeat([]byte{10}, 32), bytes.Repeat([]byte{11}, 32)}
	h.convert(roots[1], root)
	if _, err := service.ApplyChanges(ctx, profile, token, []actionintent.ItemChange{createChange(id)}); err != nil {
		t.Fatal(err)
	}
	actions := NewActionServiceForTest(h, service.state, keys, rand.Reader, service.now).WithVault(service)
	calls := map[string]func() error{
		"list": func() error { _, err := service.MetadataItems(ctx, profile, token); return err },
		"files": func() error {
			_, err := service.Attachments(ctx, profile, token, id)
			return err
		},
		"upload": func() error {
			plan, err := service.PlanDirectAttachmentUpload(ctx, profile, token, id, "synthetic.pem", "application/octet-stream", "never_agent", []byte("SYNTHETIC"))
			if err == nil {
				_, err = service.ApplyAttachmentUpload(ctx, profile, token, plan)
			}
			return err
		},
		"delete": func() error { return service.Delete(ctx, profile, token, id, 1) },
		"request": func() error {
			connection, err := service.Status(profile.ID)
			if err != nil {
				return err
			}
			before := h.requests
			_, err = actions.Create(ctx, profile, token, connection, actionintent.Intent{SchemaVersion: 5, Summary: "Codes", ApprovalTTLSeconds: 300, ExecutionTTLSeconds: 1800,
				OTPSession: &actionintent.OTPSession{ItemID: id, FieldID: "fld_222222222222222222222222", Revision: 1}})
			if h.requests == before+1 {
				return nil // The server got it. What it answers doesn't matter here.
			}
			return err
		},
	}
	item := h.items
	for generation := 2; generation < len(roots); generation++ {
		before, proof := maps.Clone(keys.values), roots[generation-1]
		held := storedBundle(t, service, profile)
		h.items, h.generation = map[string]encryptedItem{}, generation

		h.convert(roots[generation], nil)
		if err := calls["list"](); !errors.Is(err, ErrVaultKeyMismatch) {
			t.Fatal("took keys without a proof", err)
		}
		h.convert(roots[generation], roots[generation-2])
		if err := calls["list"](); !errors.Is(err, ErrVaultKeyMismatch) {
			t.Fatal("took keys with an older proof", err)
		}
		if after := storedBundle(t, service, profile); !bytes.Equal(after.Bytes(), held.Bytes()) {
			t.Fatal("replaced the stored keys")
		}

		h.convert(roots[generation], proof)
		want, _ := sealedresult.BundleFromRoot(roots[generation], profile.OrganizationID, archiveVault, directDevice)
		for name, call := range calls {
			keys.values, h.items = maps.Clone(before), item
			if name == "list" {
				h.items = nil // The fixture doesn't seal the item again.
			}
			if err := call(); err != nil {
				t.Fatalf("%s in generation %d: %v", name, generation, err)
			}
			if after, status := storedBundle(t, service, profile), must(service.Status(profile.ID)); !bytes.Equal(after.Bytes(), want.Bytes()) || status.Generation != generation {
				t.Fatalf("%s left generation %d", name, status.Generation)
			}
		}

		// A run that stopped between the two stored values goes on.
		stopped := maps.Clone(before)
		stopped[bundleAccount(profile.ID)] = want.Bytes()
		keys.values, h.items = stopped, nil
		if err := calls["list"](); err != nil || must(service.Status(profile.ID)).Generation != generation {
			t.Fatal("did not go on", err)
		}
	}

	// A server can't lead it back to keys that someone may have copied.
	held := storedBundle(t, service, profile)
	h.generation = 2
	h.convert(roots[2], roots[3])
	if err := calls["list"](); !keysChanged(err) {
		t.Fatal("went back", err)
	}
	if after := storedBundle(t, service, profile); !bytes.Equal(after.Bytes(), held.Bytes()) {
		t.Fatal("took older keys")
	}
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}
