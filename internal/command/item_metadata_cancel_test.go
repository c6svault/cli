package command

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/typedvault"
)

type interruptItemMetadataFixture struct {
	groupFixture
	calls int
	stop  context.CancelFunc
}

func (f *interruptItemMetadataFixture) MetadataItems(context.Context, account.Profile, string) ([]typedvault.ItemMetadata, error) {
	f.calls++
	f.stop()
	return []typedvault.ItemMetadata{{Summary: typedvault.Summary{ID: "itm_test", Title: "synthetic-late-metadata"}}}, nil
}
func (f *interruptItemMetadataFixture) ItemMetadata(ctx context.Context, profile account.Profile, token string, _ []string) ([]typedvault.ItemMetadata, error) {
	return f.MetadataItems(ctx, profile, token)
}
func (f *interruptItemMetadataFixture) GroupingSummaries(context.Context, account.Profile, string) ([]typedvault.GroupSummary, error) {
	f.calls++
	f.stop()
	return f.summaries, nil
}

func TestRemoteItemMetadataReadCancellation(t *testing.T) {
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	now := time.Now()
	profile, err := profiles.Upsert("https://c6s.example.invalid", "google", "test", "usr_test", "org_test", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	tokens := &remotePolicyTokenStore{values: map[string][]byte{profile.ID: []byte("synthetic-token")}}
	for _, action := range []string{"list", "inspect", "--group-state", "--ungrouped"} {
		for _, machine := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/json=%t", action, machine), func(t *testing.T) {
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				f := &interruptItemMetadataFixture{stop: stop}
				f.summaries = []typedvault.GroupSummary{{ID: "itm_test", Title: "synthetic-late-metadata", GroupState: typedvault.GroupUngrouped}}
				run := func(parent context.Context, stdout, stderr *bytes.Buffer) int {
					if action == "list" || action == "inspect" {
						args := []string{action}
						if action == "inspect" {
							args = append(args, "itm_test")
						}
						return readRemoteItemMetadata(parent, args, machine, stdout, stderr, profiles, tokens, f)
					}
					return readRemoteGroupingMetadata(parent, action, machine, stdout, stderr, profiles, tokens, f)
				}
				want := "item metadata read canceled\n"
				if machine {
					want = `{"code":"item_metadata_read_canceled","message":"item metadata read canceled"}` + "\n"
				}
				for range 2 {
					var stdout, stderr bytes.Buffer
					if code := run(ctx, &stdout, &stderr); code != 1 || stdout.Len() != 0 || stderr.String() != want || f.calls != 1 || f.reads != 0 || f.writes != 0 {
						t.Fatal("unexpected publication, retry, full read, write, or diagnostic")
					}
				}
				expired, cancelExpired := context.WithDeadline(t.Context(), now.Add(-time.Second))
				defer cancelExpired()
				want = "item metadata read timed out\n"
				if machine {
					want = `{"code":"item_metadata_read_timeout","message":"item metadata read timed out"}` + "\n"
				}
				var stdout, stderr bytes.Buffer
				if code := run(expired, &stdout, &stderr); code != 1 || stdout.Len() != 0 || stderr.String() != want || f.calls != 1 || f.reads != 0 || f.writes != 0 {
					t.Fatal("expired request published metadata, retried, read full item, wrote, or lost diagnostic")
				}
			})
		}
	}
}
