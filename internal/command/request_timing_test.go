package command

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/releasechannel"
	"github.com/c6svault/cli/internal/requestsettings"
)

func TestRequestTimingOptionPrecedenceAndChildArguments(t *testing.T) {
	defaults := requestsettings.Defaults{ApprovalTTL: 30 * time.Minute, ExecutionTTL: time.Hour}
	base := []string{"--summary", "Run", "--inject", "itm_test:fld_test:1:TOKEN"}
	for _, test := range []struct {
		flags               []string
		approval, execution int64
	}{
		{nil, 1800, 3600}, {[]string{"--approval-ttl", "45m"}, 2700, 3600},
		{[]string{"--execution-ttl", "5m"}, 1800, 300},
		{[]string{"--approval-ttl", "24h", "--execution-ttl", "1s"}, 86400, 1},
	} {
		args := append(append(append([]string{}, base...), test.flags...), "--", "/usr/bin/true", "--execution-ttl", "bad-child-duration")
		intent, _, err := parseActionIntentWithDefaults(args, defaults)
		if err != nil || intent.SchemaVersion != 5 || intent.ApprovalTTLSeconds != test.approval || intent.ExecutionTTLSeconds != test.execution {
			t.Fatal("timing precedence failed", intent, err)
		}
		if len(intent.Process.Arguments) != 2 || intent.Process.Arguments[1] != "bad-child-duration" {
			t.Fatal("child arguments changed")
		}
	}
	for _, flags := range [][]string{{"--approval-ttl", "0s"}, {"--execution-ttl", "1.5s"}, {"--execution-ttl", "25h"}, {"--approval-ttl", "15m", "--approval-ttl", "30m"}} {
		args := append(append(append([]string{}, base...), flags...), "--", "/usr/bin/true")
		if _, _, err := parseActionIntentWithDefaults(args, defaults); err == nil {
			t.Fatal("invalid timing options accepted")
		}
	}
	intent, _, err := parseActionIntent(append(append([]string{}, base...), "--", "/usr/bin/true"))
	if err != nil || intent.ApprovalTTLSeconds != 900 || intent.ExecutionTTLSeconds != 900 {
		t.Fatal("builtin timing is not fifteen minutes")
	}
	_, duration, _, _, err := parseRequestWaitArgumentsWithDefault([]string{approvalWaitID}, defaults.ApprovalTTL)
	if err != nil || duration != defaults.ApprovalTTL {
		t.Fatal("wait ignored configured approval duration")
	}
	_, duration, _, _, err = parseRequestWaitArgumentsWithDefault([]string{approvalWaitID, "--timeout", "24h"}, defaults.ApprovalTTL)
	if err != nil || duration != 24*time.Hour {
		t.Fatal("explicit wait override failed")
	}
}
func TestRequestConfigWorksWithoutAccountAndIsChannelLocal(t *testing.T) {
	root := t.TempDir()
	profilePath := func(channel releasechannel.Channel) (string, error) {
		return filepath.Join(root, string(channel), "accounts.json"), nil
	}
	run := func(channel releasechannel.Channel, flags ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := runWithProfilePath(append([]string{"request", "config"}, flags...), bytes.NewReader(nil), &out, &errOut, "test", channel, profilePath)
		return code, out.String(), errOut.String()
	}
	code, out, errOut := run(releasechannel.Stable, "--json")
	if code != 0 || errOut != "" || !json.Valid([]byte(out)) {
		t.Fatal("config read required an account", code, errOut)
	}
	if code, _, errOut := run(releasechannel.Stable, "--approval-ttl", "30m"); code != 0 {
		t.Fatal(errOut)
	}
	path, _ := profilePath(releasechannel.Stable)
	got, err := requestsettings.Read(requestsettings.Path(path))
	if err != nil || got != (requestsettings.Defaults{ApprovalTTL: 30 * time.Minute, ExecutionTTL: 15 * time.Minute}) {
		t.Fatal("config update failed", got, err)
	}
	path, _ = profilePath(releasechannel.Beta)
	got, err = requestsettings.Read(requestsettings.Path(path))
	if err != nil || got != requestsettings.Builtin() {
		t.Fatal("channel settings leaked")
	}
	if code, out, _ := run(releasechannel.Stable, "--execution-ttl", "25h", "--json"); code != 2 || out != "" {
		t.Fatal("invalid config was published")
	}
	if code, _, errOut := run(releasechannel.Stable, "--reset"); code != 0 {
		t.Fatal(errOut)
	}
	if _, err := os.Stat(filepath.Join(root, string(releasechannel.Stable), "accounts.json")); !os.IsNotExist(err) {
		t.Fatal("configuration created an account")
	}
}
