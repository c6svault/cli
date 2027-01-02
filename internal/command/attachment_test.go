package command

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/remote"
)

type attachmentMetadataFixture struct {
	organizationFiles
	values []remote.AttachmentMetadata
}

func (fixture attachmentMetadataFixture) Attachments(context.Context, account.Profile, string, string) ([]remote.AttachmentMetadata, error) {
	return fixture.values, nil
}

func TestRunRemoteAttachmentsPrintsMetadataWithoutContents(t *testing.T) {
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	profile, err := profiles.Upsert("https://c6s.example", "google", "work", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("token")}}
	fixture := attachmentMetadataFixture{values: []remote.AttachmentMetadata{{
		ID: "att_01ARZ3NDEKTSV4RRFFQ69G5FAV", ItemID: "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		Revision: 2, Filename: "AuthKey.p8", MediaType: "application/pkcs8",
		PlaintextLength: new(241), AgentPolicy: "approved_injection", State: "ready",
	}}}
	var stdout, stderr bytes.Buffer
	code := runRemoteAttachments([]string{"list", fixture.values[0].ItemID}, &stdout, &stderr, profiles, tokens, fixture)
	if code != 0 || !strings.Contains(stdout.String(), "AuthKey.p8") || !strings.Contains(stdout.String(), "approved_injection") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String(), "PRIVATE KEY") {
		t.Fatal("attachment contents were printed")
	}
}

type interruptAttachmentMetadataFixture struct {
	organizationFiles
	calls int
	stop  context.CancelFunc
}

func (f *interruptAttachmentMetadataFixture) Attachments(ctx context.Context, _ account.Profile, _ string, _ string) ([]remote.AttachmentMetadata, error) {
	f.calls++
	f.stop()
	return []remote.AttachmentMetadata{{Filename: "synthetic-late-metadata"}}, nil
}

func TestAttachmentMetadataReadCancellation(t *testing.T) {
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	now := time.Now()
	profile, err := profiles.Upsert("https://c6s.example", "google", "work", "usr_test", "org_test", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("token")}}
	for _, machine := range []bool{false, true} {
		t.Run(fmt.Sprintf("json=%t", machine), func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			fixture := &interruptAttachmentMetadataFixture{stop: stop}
			want := "attachment metadata read canceled\n"
			if machine {
				want = `{"code":"attachment_metadata_read_canceled","message":"attachment metadata read canceled"}` + "\n"
			}
			for range 2 {
				var stdout, stderr bytes.Buffer
				code := readAttachmentMetadata(ctx, "itm_test", machine, &stdout, &stderr, profiles, tokens, fixture)
				if code != 1 || stdout.Len() != 0 || stderr.String() != want || fixture.calls != 1 {
					t.Fatal("unexpected publication, retry or cancellation diagnostic")
				}
			}
			expired, cancelExpired := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			defer cancelExpired()
			var stdout, stderr bytes.Buffer
			want = "attachment metadata read timed out\n"
			if machine {
				want = `{"code":"attachment_metadata_read_timeout","message":"attachment metadata read timed out"}` + "\n"
			}
			if code := readAttachmentMetadata(expired, "itm_test", machine, &stdout, &stderr, profiles, tokens, fixture); code != 1 || stdout.Len() != 0 || stderr.String() != want || fixture.calls != 1 {
				t.Fatal("expired request published data, retried or lost diagnostic")
			}
		})
	}
}

func TestRunRemoteAttachmentsJSONTellsAnEmptyFileFromAnUnknownSize(t *testing.T) {
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	profile, err := profiles.Upsert("https://c6s.example", "google", "work", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("token")}}
	item := "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	for _, known := range []bool{true, false} {
		file := remote.AttachmentMetadata{ID: "att_01ARZ3NDEKTSV4RRFFQ69G5FAV", ItemID: item, Revision: 1, State: "ready"}
		if known {
			file.Filename, file.PlaintextLength = "empty.txt", new(0)
		}
		var stdout, stderr bytes.Buffer
		code := runRemoteAttachments([]string{"list", item, "--json"}, &stdout, &stderr, profiles, tokens, attachmentMetadataFixture{values: []remote.AttachmentMetadata{file}})
		if code != 0 || strings.Contains(stdout.String(), "plaintextLength") != known || strings.Contains(stdout.String(), `"plaintextLength":0,`) != known {
			t.Fatalf("known=%t code=%d stdout=%q stderr=%q", known, code, stdout.String(), stderr.String())
		}
	}
}
