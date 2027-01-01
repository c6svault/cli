package command

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/localvault"
)

func TestItemJSONMissingActionThroughPublicDispatch(t *testing.T) {
	// Keep public dispatch independent of any real account or vault, including on
	// macOS where UserConfigDir uses HOME rather than XDG_CONFIG_HOME.
	directory := t.TempDir()
	t.Setenv("HOME", directory)
	t.Setenv("XDG_CONFIG_HOME", directory)
	t.Setenv("AppData", directory)
	t.Setenv("C6S_PROFILE", "")
	for _, args := range [][]string{
		{"item", "--json"},
		{"item"},
		{"item", "--json", "--json"},
		{"--profile", "synthetic", "item", "--json"},
		{"item", "--json", "--profile=synthetic"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			// A nil reader also makes any unexpected stdin access fail the test.
			code := RunWithInput(args, nil, &stdout, &stderr, "test")
			assertItemUsage(t, code, &stdout, &stderr)
		})
	}
}

func TestItemInvalidArgumentsDoNotAccessDependencies(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"--json"},
		{"--json", "--json"},
		{"--unknown", "--json"},
		{"--json", "unknown"},
		{"list", "--json", "extra"},
		{"list", "--json", "--json"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			// Nil dependencies fail immediately if syntax validation tries to
			// read stdin or invoke any vault-service method.
			code := runItem(args, nil, &stdout, &stderr, nil)
			assertItemUsage(t, code, &stdout, &stderr)
		})
	}
}

func assertItemUsage(t *testing.T, code int, stdout, stderr *bytes.Buffer) {
	t.Helper()
	const usage = "usage: c6s item <list|create|inspect|set|policy|edit|group|remove-field|reveal|delete> ...\n"
	if code != 2 || stdout.Len() != 0 || stderr.String() != usage {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestItemJSONFlagPositionsPreserveValidCommands(t *testing.T) {
	for _, args := range [][]string{
		{"--json", "list"},
		{"list", "--json"},
		{"--json", "inspect", "itm_synthetic"},
		{"inspect", "--json", "itm_synthetic"},
		{"inspect", "itm_synthetic", "--json"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			item := localvault.Item{ID: "itm_synthetic", Title: "Synthetic", Kind: "login", Revision: 1}
			items := []localvault.ItemSummary{{ID: item.ID, Title: item.Title, Kind: item.Kind, Revision: item.Revision}}
			service := &fakeVault{items: items, item: item}
			var stdout, stderr bytes.Buffer
			if code := runItem(args, nil, &stdout, &stderr, service); code != 0 || stderr.Len() != 0 {
				t.Fatalf("code=%d stderr=%q", code, stderr.String())
			}
			if containsArgument(args, "list") {
				var got []localvault.ItemSummary
				if err := json.Unmarshal(stdout.Bytes(), &got); err != nil || !reflect.DeepEqual(got, items) {
					t.Fatalf("list JSON changed: output=%q error=%v", stdout.String(), err)
				}
			} else {
				var got localvault.Item
				if err := json.Unmarshal(stdout.Bytes(), &got); err != nil || !reflect.DeepEqual(got, item) {
					t.Fatalf("inspect JSON changed: output=%q error=%v", stdout.String(), err)
				}
			}
		})
	}
}

func TestItemJSONHelpPreservesPublicDispatch(t *testing.T) {
	for _, args := range [][]string{{"item", "--json", "--help"}, {"item", "--help", "--json"}} {
		var stdout, stderr bytes.Buffer
		code := RunWithInput(args, nil, &stdout, &stderr, "test")
		if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "c6s item <command>") {
			t.Fatalf("Run(%q): code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
		}
	}
}
