package requestsettings

import (
	"errors"
	"github.com/c6svault/cli/internal/privatefile"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultsPersistenceAndReset(t *testing.T) {
	path := settingsTestPath(t)
	got, err := Read(path)
	if err != nil || got != Builtin() {
		t.Fatal("missing defaults did not use fifteen minutes", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("read created a settings file")
	}
	approval := 30 * time.Minute
	if _, err := Update(path, &approval, nil, false); err != nil {
		t.Fatal(err)
	}
	execution := time.Hour
	if _, err := Update(path, nil, &execution, false); err != nil {
		t.Fatal(err)
	}
	got, err = Read(path)
	if err != nil || got != (Defaults{approval, execution}) {
		t.Fatal("partial update lost the other default", err)
	}
	if got, err = Update(path, nil, nil, true); err != nil || got != Builtin() {
		t.Fatal("reset failed", err)
	}
}
func TestInvalidSettingsFailWithoutDisclosureOrOverwrite(t *testing.T) {
	path := settingsTestPath(t)
	original := []byte(`{"schemaVersion":1,"approvalTTLSeconds":900,"executionTTLSeconds":900,"unknown":"synthetic-private-marker"}`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); !errors.Is(err, ErrSettings) {
		t.Fatal("unknown settings accepted")
	}
	for _, value := range []string{"", "0s", "-1m", "500ms", "1.5s", "24h1s", "1e9h", "NaN", "synthetic-private-marker"} {
		if _, err := Parse(value); !errors.Is(err, ErrDuration) {
			t.Fatalf("invalid duration accepted: %q", value)
		}
	}
	invalid := 25 * time.Hour
	if _, err := Update(path, &invalid, nil, false); !errors.Is(err, ErrDuration) {
		t.Fatal("invalid update accepted")
	}
	data, _ := os.ReadFile(path)
	if string(data) != string(original) {
		t.Fatal("invalid update changed settings")
	}
	if _, err := Update(path, nil, nil, true); err != nil {
		t.Fatal("reset did not repair malformed settings", err)
	}
}
func TestConcurrentProcessUpdatesPreserveBothFields(t *testing.T) {
	path := settingsTestPath(t)
	var commands []*exec.Cmd
	for _, option := range []string{"approval", "execution"} {
		command := exec.Command(os.Args[0], "-test.run=^TestSettingsProcessHelper$")
		command.Env = append(os.Environ(), "C6S_SETTINGS_TEST_PATH="+path, "C6S_SETTINGS_TEST_OPTION="+option)
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		commands = append(commands, command)
	}
	for _, command := range commands {
		if err := command.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Read(path)
	if err != nil || got != (Defaults{30 * time.Minute, time.Hour}) {
		t.Fatal("concurrent process update lost a field", got, err)
	}
}
func TestSettingsProcessHelper(t *testing.T) {
	path := os.Getenv("C6S_SETTINGS_TEST_PATH")
	if path == "" {
		t.Skip("subprocess only")
	}
	value := 30 * time.Minute
	var err error
	if os.Getenv("C6S_SETTINGS_TEST_OPTION") == "approval" {
		_, err = Update(path, &value, nil, false)
	} else {
		value = time.Hour
		_, err = Update(path, nil, &value, false)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func settingsTestPath(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := privatefile.MkdirAll(dir); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "request-settings.json")
}
