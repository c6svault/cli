// Package requestsettings stores non-secret, channel-local action timing defaults.
package requestsettings

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/c6svault/cli/internal/privatefile"
)

const DefaultTTL = 15 * time.Minute
const MaximumTTL = 24 * time.Hour

var ErrSettings = errors.New("request timing settings are unavailable or invalid")
var ErrDuration = errors.New("duration must be whole seconds between 1s and 24h")

type Defaults struct {
	ApprovalTTL  time.Duration
	ExecutionTTL time.Duration
}

func Builtin() Defaults { return Defaults{DefaultTTL, DefaultTTL} }
func Valid(value time.Duration) bool {
	return value >= time.Second && value <= MaximumTTL && value%time.Second == 0
}
func Parse(value string) (time.Duration, error) {
	duration, err := time.ParseDuration(value)
	if err != nil || !Valid(duration) {
		return 0, ErrDuration
	}
	return duration, nil
}

type document struct {
	SchemaVersion       int   `json:"schemaVersion"`
	ApprovalTTLSeconds  int64 `json:"approvalTTLSeconds"`
	ExecutionTTLSeconds int64 `json:"executionTTLSeconds"`
}

func Path(accountPath string) string {
	return filepath.Join(filepath.Dir(accountPath), "request-settings.json")
}
func Read(path string) (Defaults, error) {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return Builtin(), nil
	} else if err != nil {
		return Defaults{}, ErrSettings
	}
	data, err := privatefile.Read(path, 4096, true)
	if err != nil {
		return Defaults{}, ErrSettings
	}
	var doc document
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&doc) != nil || decoder.Decode(&struct{}{}) != io.EOF || doc.SchemaVersion != 1 ||
		doc.ApprovalTTLSeconds < 1 || doc.ApprovalTTLSeconds > 86400 || doc.ExecutionTTLSeconds < 1 || doc.ExecutionTTLSeconds > 86400 {
		return Defaults{}, ErrSettings
	}
	return Defaults{time.Duration(doc.ApprovalTTLSeconds) * time.Second, time.Duration(doc.ExecutionTTLSeconds) * time.Second}, nil
}

// Update locks the complete read/modify/atomic-publish operation across CLI processes.
func Update(path string, approval, execution *time.Duration, reset bool) (Defaults, error) {
	if (approval != nil && !Valid(*approval)) || (execution != nil && !Valid(*execution)) || (reset && (approval != nil || execution != nil)) {
		return Defaults{}, ErrDuration
	}
	if privatefile.MkdirAll(filepath.Dir(path)) != nil || !privatefile.DirectorySafe(filepath.Dir(path), true) {
		return Defaults{}, ErrSettings
	}
	parents, err := privatefile.HoldParents(path)
	if err != nil {
		return Defaults{}, ErrSettings
	}
	defer parents()
	unlock, err := lock(path + ".lock")
	if err != nil {
		return Defaults{}, ErrSettings
	}
	defer unlock()
	defaults := Builtin()
	if !reset {
		defaults, err = Read(path)
		if err != nil {
			return Defaults{}, err
		}
	}
	if approval != nil {
		defaults.ApprovalTTL = *approval
	}
	if execution != nil {
		defaults.ExecutionTTL = *execution
	}
	if _, err = os.Lstat(path); err == nil && !privatefile.IsPrivate(path) {
		return Defaults{}, ErrSettings
	} else if err != nil && !os.IsNotExist(err) {
		return Defaults{}, ErrSettings
	}
	data, err := json.Marshal(document{1, int64(defaults.ApprovalTTL / time.Second), int64(defaults.ExecutionTTL / time.Second)})
	if err != nil {
		return Defaults{}, ErrSettings
	}
	file, err := privatefile.CreateTemp(filepath.Dir(path), ".request-settings-*")
	if err != nil {
		return Defaults{}, ErrSettings
	}
	defer file.Close()
	defer os.Remove(file.Name())
	if file.Chmod(0600) != nil {
		return Defaults{}, ErrSettings
	}
	if _, err = file.Write(append(data, '\n')); err != nil {
		return Defaults{}, ErrSettings
	}
	if file.Sync() != nil || file.Close() != nil || privatefile.Replace(file.Name(), path) != nil || syncDirectory(filepath.Dir(path)) != nil {
		return Defaults{}, ErrSettings
	}
	return defaults, nil
}
