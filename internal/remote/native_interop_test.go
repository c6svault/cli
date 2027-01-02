package remote

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/deviceidentity"
)

// loopbackHTTP sends the requests of a synthetic HTTPS origin to a test server on this machine.
type loopbackHTTP struct {
	client *http.Client
	host   string
}

func (h loopbackHTTP) Do(r *http.Request) (*http.Response, error) {
	r.URL.Scheme, r.URL.Host, r.Host = "http", h.host, h.host
	return h.client.Do(r)
}

// TestNativeHybridInteropCLI lets the tests of the iPhone and Android apps drive this CLI against a real server.
// The steps are in docs/NATIVE_SERVER_INTEROP.md of c6s-ios.
func TestNativeHybridInteropCLI(t *testing.T) {
	address, guard := os.Getenv("C6S_NATIVE_INTEROP_CLI_ADDRESS"), os.Getenv("C6S_NATIVE_INTEROP_CLI_TOKEN")
	if address == "" {
		t.Skip("explicit native interop address is not set")
	}
	if host, _, err := net.SplitHostPort(address); err != nil || host != "127.0.0.1" || len(guard) < 32 {
		t.Fatal("native interop requires a loopback address and a token")
	}
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	const itemID = "itm_01ARZ3NDEKTSV4RRFFQ69G5FB1"
	var (
		devices  *Service
		vaults   *VaultService
		actions  *ActionService
		shared   ActionRequest
		profile  account.Profile
		token    string
		device   Device
		identity = deviceidentity.NewService(&memoryState{values: map[string][]byte{}})
		done     = make(chan struct{})
	)
	_, err = identity.Setup()
	public, err2 := identity.PublicIdentity()
	if err := errors.Join(err, err2); err != nil {
		t.Fatal(err)
	}
	answer := map[string]string{}
	steps := map[string]func(context.Context, map[string]string) error{
		"/join": func(ctx context.Context, in map[string]string) error {
			api, err := url.Parse(in["api_base_url"])
			if err != nil || api.Scheme != "http" || api.Hostname() != "127.0.0.1" {
				return errors.New("the API is not on loopback")
			}
			client := loopbackHTTP{&http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{}}, api.Host}
			state := &memoryState{values: map[string][]byte{}}
			devices = NewServiceForTest(client, state, rand.Reader, time.Now)
			keys := &memoryState{values: map[string][]byte{}}
			vaults = NewVaultServiceForTest(client, state, keys, rand.Reader, time.Now).WithIdentity(identity)
			actions = NewActionServiceForTest(client, state, keys, rand.Reader, time.Now)
			profile = account.Profile{ID: "interop", Server: "https://c6s.example", OrganizationID: in["organization_id"], ExpiresAt: time.Now().Add(time.Hour)}
			token = in["access_token"]
			if device, err = devices.Register(ctx, profile, token, public, "Synthetic real CLI"); err != nil {
				return err
			}
			return vaults.EnrolHybridKeys(ctx, profile, token, device.ID)
		},
		"/connect": func(ctx context.Context, _ map[string]string) error {
			current, err := devices.Status(ctx, profile, token)
			if err != nil {
				return err
			}
			connection, err := vaults.Connect(ctx, profile, token, current, identity)
			if err != nil || !connection.Rootless {
				return errors.Join(err, errors.New("no bundle"))
			}
			items, err := vaults.MetadataItems(ctx, profile, token)
			converted, err2 := vaults.Converted(profile.ID)
			if err != nil || err2 != nil || converted || len(items) == 0 {
				return errors.Join(err, err2, errors.New("unexpected vault before the conversion"))
			}
			return nil
		},
		"/share": func(ctx context.Context, in map[string]string) error {
			items, err := vaults.MetadataItems(ctx, profile, token)
			connection, err2 := vaults.Status(profile.ID)
			if err := errors.Join(err, err2); err != nil {
				return err
			}
			for _, item := range items {
				if item.ID != in["item_id"] {
					continue
				}
				views := int64(1)
				shared, err = actions.Create(ctx, profile, token, connection, actionintent.Intent{
					Summary: "Synthetic share", ApprovalTTLSeconds: 300, ExecutionTTLSeconds: 120,
					Share: &actionintent.Share{ItemID: item.ID, Revision: item.Revision, Recipients: []string{in["email"]}, MaxViews: &views, LifetimeSeconds: 86400},
				})
				answer["request_id"] = shared.ID
				return err
			}
			return errors.New("the item is missing")
		},
		"/share-link": func(ctx context.Context, _ map[string]string) error {
			requests, err := actions.List(ctx, profile, token, "approved")
			if err != nil {
				return err
			}
			for _, request := range requests {
				if request.ID != shared.ID {
					continue
				}
				intent, err := actions.Open(profile, request)
				grant, err2 := actions.Grant(ctx, profile, token, request.ID)
				if err := errors.Join(err, err2); err != nil {
					return err
				}
				if grant.Token == nil {
					return errors.New("the approval has no grant")
				}
				consumed, err := actions.Consume(ctx, profile, token, request.ID, *grant.Token)
				if err != nil {
					return err
				}
				released, err := actions.OpenDelivery(profile, request, intent, consumed)
				answer["link"] = released.Values[actionintent.ShareLinkName]
				if err == nil && !actionintent.ValidShareLink(answer["link"]) {
					err = errors.New("not a share link")
				}
				return err
			}
			return errors.New("the approved request is missing")
		},
		// Items of an organization's vault, without an approval (RFC 0032). The first call creates an item and
		// renames one of the iPhone's and changes a value in it, the last one gives the created item another value.
		"/organization": func(ctx context.Context, in map[string]string) error {
			vault := actionintent.VaultReference{OrganizationID: in["organization_id"], VaultID: in["vault_id"]}
			if connection, err := vaults.Status(profile.ID); err != nil || !connection.Connected {
				current, err := devices.Status(ctx, profile, token)
				if err != nil {
					return err
				}
				if _, err := vaults.Connect(ctx, profile, token, current, identity); err != nil {
					return errors.Join(errors.New("connect"), err)
				}
			}
			listed, err := vaults.OrganizationVaults(ctx, profile, token, vault.OrganizationID)
			if err != nil {
				return errors.Join(errors.New("list vaults"), err)
			}
			named := false
			for _, found := range listed {
				named = named || found.ID == vault.VaultID && found.Readable && found.Name != nil && *found.Name == in["vault_name"]
			}
			if !named {
				return errors.New("the vault has no readable name")
			}
			items, err := vaults.OrganizationItems(ctx, profile, token, vault)
			if err != nil {
				return errors.Join(errors.New("list items"), err)
			}
			revisions := map[string]uint64{}
			for _, item := range items {
				revisions[item.ID] = item.Revision
			}
			title, value := "Renamed by a CLI", "SYNTHETIC_SECOND_VALUE"
			changes := []actionintent.ItemChange{createChange(itemID)}
			if in["last"] == "" {
				revision := revisions[in["item_id"]]
				changes = append(changes, actionintent.ItemChange{Op: "edit", ItemID: in["item_id"], Revision: &revision, Title: &title,
					Fields: []actionintent.FieldChange{{ID: in["field_id"], Value: &value}}})
			} else {
				revision := revisions[itemID]
				changes = []actionintent.ItemChange{{Op: "edit", ItemID: itemID, Revision: &revision, Fields: []actionintent.FieldChange{{ID: "fld_222222222222222222222222", Value: &value}}}}
			}
			if count, err := vaults.ApplyOrganizationChanges(ctx, profile, token, vault, changes); err != nil || count != len(changes) {
				return errors.Join(errors.New("write"), err)
			}
			if in["last"] == "" {
				upload, err := vaults.PlanOrganizationAttachmentUpload(ctx, profile, token, vault, itemID, "cli.txt", "text/plain", "reference_only", []byte("SYNTHETIC_FILE"))
				if err != nil {
					return errors.Join(errors.New("plan upload"), err)
				}
				if _, err := vaults.ApplyAttachmentUpload(ctx, profile, token, upload); err != nil {
					return errors.Join(errors.New("upload"), err)
				}
			}
			answer["item_id"] = itemID
			if in["last"] != "" {
				close(done)
			}
			return nil
		},
		"/write": func(ctx context.Context, in map[string]string) error {
			before, err := vaults.MetadataItems(ctx, profile, token)
			converted, err2 := vaults.Converted(profile.ID)
			if err != nil || err2 != nil || !converted || len(before) == 0 {
				return errors.Join(err, err2, errors.New("did not follow the conversion"))
			}
			if _, err := vaults.ApplyChanges(ctx, profile, token, []actionintent.ItemChange{createChange(itemID)}); err != nil {
				return errors.Join(errors.New("create"), err)
			}
			// An item of the owner, whose other values this CLI only copies.
			title, revision, created := "Edited by a CLI", before[0].Revision, uint64(1)
			value := "SYNTHETIC_SECOND_VALUE"
			if _, err := vaults.ApplyChanges(ctx, profile, token, []actionintent.ItemChange{
				{Op: "edit", ItemID: before[0].ID, Revision: &revision, Title: &title},
				{Op: "edit", ItemID: itemID, Revision: &created, Fields: []actionintent.FieldChange{{ID: "fld_222222222222222222222222", Value: &value}}},
			}); err != nil {
				return errors.Join(errors.New("edit"), err)
			}
			upload, err := vaults.PlanDirectAttachmentUpload(ctx, profile, token, itemID, "synthetic.txt", "text/plain", "never_agent", []byte("SYNTHETIC_FILE"))
			if err != nil {
				return errors.Join(errors.New("plan upload"), err)
			}
			if _, err := vaults.ApplyAttachmentUpload(ctx, profile, token, upload); err != nil {
				return errors.Join(errors.New("upload"), err)
			}
			if in["more"] == "" {
				close(done)
			}
			return nil
		},
		// After a key change (RFC 0039): this CLI takes the new keys by itself and writes with them.
		"/follow": func(ctx context.Context, in map[string]string) error {
			items, err := vaults.MetadataItems(ctx, profile, token)
			if err != nil {
				return errors.Join(errors.New("follow"), err)
			}
			for _, item := range items {
				if item.ID != itemID {
					continue
				}
				value, revision := in["value"], item.Revision
				if _, err := vaults.ApplyChanges(ctx, profile, token, []actionintent.ItemChange{
					{Op: "edit", ItemID: itemID, Revision: &revision, Fields: []actionintent.FieldChange{{ID: "fld_222222222222222222222222", Value: &value}}},
				}); err != nil {
					return errors.Join(errors.New("edit"), err)
				}
				if in["last"] != "" {
					close(done)
				}
				return nil
			}
			return errors.New("the item is missing")
		},
	}
	// What the owner decides on a phone: one run with a value, a code and a file, the codes of one field
	// for a while, and a change. The item and its fields come from the phone's test.
	var asked []ActionRequest
	steps["/ask"] = func(ctx context.Context, in map[string]string) error {
		current, err := devices.Status(ctx, profile, token)
		if err != nil {
			return err
		}
		connection, err := vaults.Connect(ctx, profile, token, current, identity)
		if err != nil {
			return errors.Join(errors.New("connect"), err)
		}
		items, err := vaults.MetadataItems(ctx, profile, token)
		if err != nil {
			return errors.Join(errors.New("list items"), err)
		}
		var revision uint64
		for _, item := range items {
			if item.ID == in["item_id"] {
				revision = item.Revision
			}
		}
		upload, err := vaults.PlanDirectAttachmentUpload(ctx, profile, token, in["item_id"], "synthetic.txt", "text/plain", "reference_only", []byte("SYNTHETIC_FILE"))
		if err != nil {
			return errors.Join(errors.New("plan upload"), err)
		}
		file, err := vaults.ApplyAttachmentUpload(ctx, profile, token, upload)
		if err != nil {
			return errors.Join(errors.New("upload"), err)
		}
		for _, intent := range []actionintent.Intent{
			{Summary: "Synthetic run", Process: actionintent.Process{Executable: "/usr/bin/env", Arguments: []string{}, Secrets: []actionintent.SecretReference{
				{ItemID: in["item_id"], FieldID: in["value_field"], Revision: revision, Environment: "VALUE", Use: "value"},
				{ItemID: in["item_id"], FieldID: in["code_field"], Revision: revision, Environment: "CODE", Use: "totp"},
			}, Attachments: []actionintent.AttachmentReference{{ItemID: in["item_id"], AttachmentID: file.ID, Revision: file.Revision, Environment: "FILE"}}}},
			{Summary: "Synthetic codes", OTPSession: &actionintent.OTPSession{ItemID: in["item_id"], FieldID: in["code_field"], Revision: revision}},
			{Summary: "Synthetic change", Changes: []actionintent.ItemChange{createChange(itemID)}},
			{Summary: "Synthetic denial", OTPSession: &actionintent.OTPSession{ItemID: in["item_id"], FieldID: in["code_field"], Revision: revision}},
		} {
			intent.ApprovalTTLSeconds, intent.ExecutionTTLSeconds = 300, 120
			request, err := actions.Create(ctx, profile, token, connection, intent)
			if err != nil {
				return errors.Join(errors.New(intent.Summary), err)
			}
			asked = append(asked, request)
		}
		return nil
	}
	steps["/answers"] = func(ctx context.Context, _ map[string]string) error {
		requests, err := actions.List(ctx, profile, token, "")
		if err != nil {
			return err
		}
		collected := 0
		for _, request := range requests {
			if !slices.ContainsFunc(asked, func(own ActionRequest) bool { return own.ID == request.ID }) {
				continue
			}
			collected++
			intent, err := actions.Open(profile, request)
			if err != nil {
				return err
			}
			answer[intent.Summary] = request.State
			if request.State != "approved" || intent.Delivery == nil {
				continue
			}
			grant, err := actions.Grant(ctx, profile, token, request.ID)
			if err != nil || grant.Token == nil {
				return errors.Join(errors.New("grant"), err)
			}
			take := actions.Consume
			if intent.OTPSession != nil {
				take = actions.ReadOTP
			}
			taken, err := take(ctx, profile, token, request.ID, *grant.Token)
			if err != nil {
				return errors.Join(errors.New("take"), err)
			}
			released, err := actions.OpenDelivery(profile, request, intent, taken)
			if err != nil {
				return errors.Join(errors.New("open"), err)
			}
			for name, value := range released.Values {
				answer[name] = value
			}
			for name, code := range released.Codes {
				answer[name] = code.SlotStart.UTC().Format(time.RFC3339) + " " + code.Code
			}
			for name, file := range released.Attachments {
				answer[name] = file.PlaintextSHA256
			}
		}
		if collected != len(asked) {
			return errors.New("a request is missing")
		}
		close(done)
		return nil
	}
	server := &http.Server{ReadHeaderTimeout: 2 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		step, ok := steps[r.URL.Path]
		if !ok || r.Method != http.MethodPost || r.Host != address || r.Header.Get("Origin") != "" ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+guard)) != 1 {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		var in map[string]string
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil {
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		if err := step(r.Context(), in); err != nil {
			t.Errorf("%s: %v", r.URL.Path, err)
			http.Error(w, "step failed", http.StatusConflict)
			return
		}
		answer["device_id"] = device.ID
		_ = json.NewEncoder(w).Encode(answer)
	})}
	go func() { _ = server.Serve(listener) }()
	select {
	case <-done:
	case <-time.After(11 * time.Minute):
		t.Error("the iPhone test did not finish")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Shutdown(ctx)
	if t.Failed() {
		t.Fatal("interop failed")
	}
}
