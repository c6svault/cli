// Package windowspackage verifies unsigned development packages against a
// separately trusted manifest hash. Checksums alone are not publisher identity.
package windowspackage

import (
	"bytes"
	"crypto/sha256"
	"debug/pe"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/c6svault/cli/internal/privatefile"
)

var ErrInvalid = errors.New("Windows development package verification failed")
var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var names = []string{"c6s-dev.exe", "c6s-install.exe", "LICENSE.txt", "THIRD-PARTY-NOTICES.txt", "module-list.txt", "build-info.json", "sbom.spdx.json", "README.txt"}

type File struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type Manifest struct {
	SchemaVersion int    `json:"schemaVersion"`
	Package       string `json:"package"`
	Channel       string `json:"channel"`
	Version       string `json:"version"`
	Architecture  string `json:"architecture"`
	SourceCommit  string `json:"sourceCommit"`
	SourceDirty   bool   `json:"sourceDirty"`
	Unsigned      bool   `json:"unsigned"`
	Files         []File `json:"files"`
}

type Verified struct {
	Manifest   Manifest
	Executable []byte
}

func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Verify never executes package content. Read and hash every listed byte, reject
// extra entries, and return the verified executable bytes for atomic installation.
func Verify(directory, expectedHash string) (Verified, error) {
	if !hashPattern.MatchString(expectedHash) || !filepath.IsAbs(directory) || !privatefile.DirectorySafe(directory, false) {
		return Verified{}, ErrInvalid
	}
	release, err := privatefile.HoldParents(filepath.Join(directory, "manifest.json"))
	if err != nil {
		return Verified{}, ErrInvalid
	}
	defer release()
	data, err := privatefile.Read(filepath.Join(directory, "manifest.json"), 64<<10, false)
	if err != nil || Hash(data) != expectedHash {
		return Verified{}, ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var manifest Manifest
	if decoder.Decode(&manifest) != nil || decoder.Decode(new(any)) != io.EOF ||
		manifest.SchemaVersion != 1 || manifest.Package != "c6s-windows-dev" || manifest.Channel != "dev" || !manifest.Unsigned ||
		!commitPattern.MatchString(manifest.SourceCommit) || len(manifest.Files) != len(names) {
		return Verified{}, ErrInvalid
	}
	version := "dev-" + manifest.SourceCommit[:12]
	if manifest.SourceDirty {
		version += "-dirty"
	}
	if manifest.Version != version {
		return Verified{}, ErrInvalid
	}
	machine := uint16(pe.IMAGE_FILE_MACHINE_AMD64)
	switch manifest.Architecture {
	case "amd64":
	case "arm64":
		machine = pe.IMAGE_FILE_MACHINE_ARM64
	default:
		return Verified{}, ErrInvalid
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != len(names)+1 {
		return Verified{}, ErrInvalid
	}
	allowed := map[string]bool{"manifest.json": true}
	for _, name := range names {
		allowed[name] = true
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] || entry.IsDir() {
			return Verified{}, ErrInvalid
		}
	}
	seen := make(map[string]bool)
	var executable []byte
	var total int64
	for _, file := range manifest.Files {
		if file.Name == "manifest.json" || !allowed[file.Name] || seen[strings.ToLower(file.Name)] || file.Size < 1 || file.Size > 64<<20 || !hashPattern.MatchString(file.SHA256) {
			return Verified{}, ErrInvalid
		}
		seen[strings.ToLower(file.Name)] = true
		total += file.Size
		if total > 128<<20 {
			return Verified{}, ErrInvalid
		}
		contents, err := privatefile.Read(filepath.Join(directory, file.Name), file.Size, false)
		if err != nil || int64(len(contents)) != file.Size || Hash(contents) != file.SHA256 {
			return Verified{}, ErrInvalid
		}
		if strings.HasSuffix(file.Name, ".exe") {
			image, err := pe.NewFile(bytes.NewReader(contents))
			if err != nil {
				return Verified{}, ErrInvalid
			}
			valid := image.Machine == machine && image.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE != 0 && image.Characteristics&pe.IMAGE_FILE_DLL == 0
			_ = image.Close()
			if !valid {
				return Verified{}, ErrInvalid
			}
		}
		if file.Name == "c6s-dev.exe" {
			executable = contents
		}
	}
	if len(executable) == 0 {
		return Verified{}, ErrInvalid
	}
	return Verified{Manifest: manifest, Executable: executable}, nil
}
