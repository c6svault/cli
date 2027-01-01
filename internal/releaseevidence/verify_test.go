package releaseevidence

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

const evidenceSentinel = "private-evidence-sentinel"

// The fixture uses actual Go build metadata, rather than mocking the part of the
// verification boundary that binds the archives to a source revision.
func TestVerify(t *testing.T) {
	build := buildEvidenceBinaries(t)
	t.Run("native USTAR writer excludes filesystem metadata", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("macOS release filesystem modes require a POSIX host; portable tar entry validation still runs")
		}
		tarPath, err := exec.LookPath("tar")
		if err != nil {
			t.Skip("native tar is unavailable; portable archive regressions still run")
		}
		f := newEvidenceFixture(t, build, "v0.0.0-test")
		for _, artifact := range []struct {
			name   string
			binary []byte
		}{{f.armArchive, build.arm64}, {f.universalArchive, makeEvidenceFat(t, build.arm64, build.amd64)}} {
			staging := t.TempDir()
			for _, name := range []string{f.binaryName, "LICENSE", "THIRD_PARTY_NOTICES.md"} {
				data, mode := artifact.binary, os.FileMode(0755)
				if name != f.binaryName {
					data, err = os.ReadFile(filepath.Join(build.source, name))
					mustEvidence(t, err)
					mode = 0644
				}
				path := filepath.Join(staging, name)
				mustEvidence(t, os.WriteFile(path, data, mode))
				// Fractional timestamps normally cause native tar to emit PAX data.
				stamp := time.Unix(1, 123456789)
				mustEvidence(t, os.Chtimes(path, stamp, stamp))
				if runtime.GOOS == "darwin" {
					output, err := exec.Command("/usr/bin/xattr", "-w", "com.c6s.release-fixture", "synthetic-metadata", path).CombinedOutput()
					if err != nil {
						t.Fatalf("create synthetic extended attribute: %v: %s", err, output)
					}
				}
			}
			cmd := exec.Command(tarPath, "--format=ustar", "-C", staging, "-czf", f.path(artifact.name), f.binaryName, "LICENSE", "THIRD_PARTY_NOTICES.md")
			cmd.Env = evidenceEnvironment(map[string]string{"COPYFILE_DISABLE": "1"})
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("create native USTAR archive: %v: %s", err, output)
			}
		}
		f.relinkAndSeal()
		if err := Verify(f.directory, f.expected); err != nil {
			t.Fatalf("Verify native archives: %v", err)
		}
	})
	for _, version := range []string{"v0.0.0-test", "v0.0.0-beta.1"} {
		t.Run("valid/"+version, func(t *testing.T) {
			f := newEvidenceFixture(t, build, version)
			if err := Verify(f.directory, f.expected); err != nil {
				t.Fatalf("Verify valid release: %v", err)
			}
		})
	}
	t.Run("production release requires CGO", func(t *testing.T) {
		f := newEvidenceFixture(t, build, "v1.2.3")
		if err := Verify(f.directory, f.expected); err == nil {
			t.Fatal("Verify accepted a production release built with CGO disabled")
		}
	})

	type testCase struct {
		name   string
		mutate func(*evidenceFixture)
	}
	cases := []testCase{
		{"extra stale archive", func(f *evidenceFixture) { f.write("c6s_v9.9.9_darwin_arm64.tar.gz", []byte(evidenceSentinel)) }},
		{"extra hidden file", func(f *evidenceFixture) { f.write(".DS_Store", []byte(evidenceSentinel)) }},
		{"premature signature", func(f *evidenceFixture) { f.write("provenance.intoto.json.sig", []byte(evidenceSentinel)) }},
		{"extra directory", func(f *evidenceFixture) {
			mustEvidence(f.t, os.Mkdir(filepath.Join(f.directory, evidenceSentinel), 0700))
		}},
		{"payload symlink", func(f *evidenceFixture) {
			mustEvidence(f.t, os.Remove(f.path("install.sh")))
			if err := os.Symlink(filepath.Join(f.build.source, "install.sh"), f.path("install.sh")); err != nil {
				if runtime.GOOS == "windows" {
					f.t.Skip("symlink privilege unavailable; synthetic tar symlink rejection still runs")
				}
				f.t.Fatal(err)
			}
		}},
		{"tampered archive", func(f *evidenceFixture) { f.write(f.armArchive, append(f.read(f.armArchive), 'x')) }},
		{"tampered SBOM", func(f *evidenceFixture) { f.write(f.armSBOM, append(f.read(f.armSBOM), ' ')) }},
		{"tampered installer", func(f *evidenceFixture) { f.write("install.sh", []byte(evidenceSentinel)) }},
		{"tampered checksums", func(f *evidenceFixture) { f.write("checksums.txt", append(f.read("checksums.txt"), '\n')) }},
		{"tampered provenance digest", func(f *evidenceFixture) {
			f.editJSON("provenance.intoto.json", func(doc map[string]any) {
				doc["subject"].([]any)[0].(map[string]any)["digest"].(map[string]any)["sha256"] = strings.Repeat("0", 64)
			})
		}},
		{"wrong expected version", func(f *evidenceFixture) { f.expected.Version = "v9.9.9-" + evidenceSentinel }},
		{"wrong expected commit", func(f *evidenceFixture) { f.expected.Commit = strings.Repeat("1", 40) }},
		{"invalid expected version", func(f *evidenceFixture) { f.expected.Version = "../../" + evidenceSentinel }},
		{"oversized expected version", func(f *evidenceFixture) { f.expected.Version = "v0.0.0-" + strings.Repeat("a", 129) }},
		{"invalid expected commit", func(f *evidenceFixture) { f.expected.Commit = evidenceSentinel }},
		{"wrong provenance version", func(f *evidenceFixture) {
			f.editBuildDefinition(func(doc map[string]any) { doc["externalParameters"].(map[string]any)["version"] = "v9.9.9" })
		}},
		{"wrong provenance ref", func(f *evidenceFixture) {
			f.editBuildDefinition(func(doc map[string]any) { doc["externalParameters"].(map[string]any)["ref"] = "main" })
		}},
		{"wrong provenance source commit", func(f *evidenceFixture) {
			f.editBuildDefinition(func(doc map[string]any) {
				doc["resolvedDependencies"].([]any)[0].(map[string]any)["digest"].(map[string]any)["gitCommit"] = strings.Repeat("1", 40)
			})
		}},
		{"wrong provenance source URI", func(f *evidenceFixture) {
			f.editBuildDefinition(func(doc map[string]any) {
				doc["resolvedDependencies"].([]any)[0].(map[string]any)["uri"] = "https://example.invalid/" + evidenceSentinel
			})
		}},
		{"wrong provenance build type", func(f *evidenceFixture) {
			f.editBuildDefinition(func(doc map[string]any) { doc["buildType"] = evidenceSentinel })
		}},
		{"wrong provenance toolchain", func(f *evidenceFixture) {
			f.editBuildDefinition(func(doc map[string]any) { doc["internalParameters"].(map[string]any)["goToolchain"] = "go1.0" })
		}},
		{"wrong provenance builder", func(f *evidenceFixture) {
			f.editJSON("provenance.intoto.json", func(doc map[string]any) {
				doc["predicate"].(map[string]any)["runDetails"].(map[string]any)["builder"].(map[string]any)["id"] = evidenceSentinel
			})
		}},
		{"wrong provenance schema", func(f *evidenceFixture) {
			f.editJSON("provenance.intoto.json", func(doc map[string]any) { doc["predicateType"] = "https://slsa.dev/provenance/v0.2" })
		}},
		{"duplicate provenance subject", func(f *evidenceFixture) {
			f.editJSON("provenance.intoto.json", func(doc map[string]any) {
				subjects := doc["subject"].([]any)
				doc["subject"] = append(subjects, subjects[0])
			})
		}},
		{"missing provenance subject", func(f *evidenceFixture) {
			f.editJSON("provenance.intoto.json", func(doc map[string]any) { doc["subject"] = doc["subject"].([]any)[1:] })
		}},
		{"unexpected provenance subject", func(f *evidenceFixture) {
			f.editJSON("provenance.intoto.json", func(doc map[string]any) {
				doc["subject"].([]any)[0].(map[string]any)["name"] = evidenceSentinel
			})
		}},
		{"duplicate checksum", func(f *evidenceFixture) {
			lines := strings.SplitAfter(string(f.read("checksums.txt")), "\n")
			f.write("checksums.txt", []byte(strings.Join(lines, "")+lines[0]))
			f.writeProvenance()
		}},
		{"missing checksum", func(f *evidenceFixture) {
			lines := strings.SplitAfter(string(f.read("checksums.txt")), "\n")
			f.write("checksums.txt", []byte(strings.Join(lines[1:], "")))
			f.writeProvenance()
		}},
		{"checksum path traversal", func(f *evidenceFixture) {
			f.write("checksums.txt", bytes.Replace(f.read("checksums.txt"), []byte("install.sh"), []byte("../"+evidenceSentinel), 1))
			f.writeProvenance()
		}},
		{"duplicate provenance JSON key", func(f *evidenceFixture) {
			f.write("provenance.intoto.json", bytes.Replace(f.read("provenance.intoto.json"), []byte(`"_type":`), []byte(`"_type":"ignored","_type":`), 1))
		}},
		{"duplicate nested provenance JSON key", func(f *evidenceFixture) {
			f.write("provenance.intoto.json", bytes.Replace(f.read("provenance.intoto.json"), []byte(`"ref":`), []byte(`"ref":"ignored","ref":`), 1))
		}},
		{"duplicate SBOM JSON key", func(f *evidenceFixture) {
			f.write(f.armSBOM, bytes.Replace(f.read(f.armSBOM), []byte(`"bomFormat":`), []byte(`"bomFormat":"ignored","bomFormat":`), 1))
			f.seal()
		}},
		{"trailing provenance JSON", func(f *evidenceFixture) {
			f.write("provenance.intoto.json", append(f.read("provenance.intoto.json"), []byte("{}")...))
		}},
		{"trailing SBOM JSON", func(f *evidenceFixture) { f.write(f.armSBOM, append(f.read(f.armSBOM), []byte("{}")...)); f.seal() }},
		{"duplicate SBOM property", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				metadata := doc["metadata"].(map[string]any)
				properties := metadata["properties"].([]any)
				metadata["properties"] = append(properties, properties[0])
			})
			f.seal()
		}},
		{"missing SBOM property", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				metadata := doc["metadata"].(map[string]any)
				metadata["properties"] = metadata["properties"].([]any)[1:]
			})
			f.seal()
		}},
		{"wrong SBOM version", func(f *evidenceFixture) { f.setProperty(f.armSBOM, "c6s:release:version", "v9.9.9"); f.seal() }},
		{"wrong SBOM commit", func(f *evidenceFixture) {
			f.setProperty(f.armSBOM, "c6s:release:commit", strings.Repeat("1", 40))
			f.seal()
		}},
		{"wrong SBOM OS", func(f *evidenceFixture) { f.setProperty(f.armSBOM, "c6s:release:goos", "linux"); f.seal() }},
		{"wrong SBOM architecture", func(f *evidenceFixture) { f.setProperty(f.armSBOM, "c6s:release:goarch", "amd64"); f.seal() }},
		{"wrong SBOM format version", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) { doc["specVersion"] = "1.5" })
			f.seal()
		}},
		{"wrong SBOM component", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				doc["metadata"].(map[string]any)["component"].(map[string]any)["name"] = evidenceSentinel
			})
			f.seal()
		}},
		{"wrong SBOM component version", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				doc["metadata"].(map[string]any)["component"].(map[string]any)["version"] = "v9.9.9"
			})
			f.seal()
		}},
		{"unexpected SBOM module with rehashed envelope", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				doc["components"] = []any{map[string]string{"type": "library", "name": "example.invalid/" + evidenceSentinel, "version": "v1.0.0"}}
			})
			f.seal()
		}},
		{"wrong SBOM root purl", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				doc["metadata"].(map[string]any)["component"].(map[string]any)["purl"] = "pkg:golang/github.com/c6svault/cli@v9.9.9?goarch=arm64&goos=darwin&type=module#cmd/c6s"
			})
			f.seal()
		}},
		{"wrong SBOM root bom-ref", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				doc["metadata"].(map[string]any)["component"].(map[string]any)["bom-ref"] = "pkg:golang/github.com/c6svault/cli@v9.9.9?type=module#cmd/c6s"
			})
			f.seal()
		}},
		{"missing SBOM root bom-ref", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				delete(doc["metadata"].(map[string]any)["component"].(map[string]any), "bom-ref")
			})
			f.seal()
		}},
		{"missing SBOM root purl", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				delete(doc["metadata"].(map[string]any)["component"].(map[string]any), "purl")
			})
			f.seal()
		}},
		{"stale SBOM root dependency ref", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				doc["dependencies"].([]any)[0].(map[string]any)["ref"] = "pkg:golang/github.com/c6svault/cli@v9.9.9?type=module#cmd/c6s"
			})
			f.seal()
		}},
		{"dangling SBOM dependsOn", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				doc["dependencies"].([]any)[0].(map[string]any)["dependsOn"] = []string{evidenceSentinel}
			})
			f.seal()
		}},
		{"duplicate SBOM dependency node", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				dependencies := doc["dependencies"].([]any)
				doc["dependencies"] = append(dependencies, dependencies[0])
			})
			f.seal()
		}},
		{"missing SBOM dependencies", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) { delete(doc, "dependencies") })
			f.seal()
		}},
		{"duplicate SBOM build property", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				component := doc["metadata"].(map[string]any)["component"].(map[string]any)
				properties := component["properties"].([]any)
				component["properties"] = append(properties, properties[0])
			})
			f.seal()
		}},
		{"SBOM CGO differs from binary with rehashed envelope", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				component := doc["metadata"].(map[string]any)["component"].(map[string]any)
				for _, property := range component["properties"].([]any) {
					if property.(map[string]any)["name"] == "cdx:gomod:build:env:CGO_ENABLED" {
						property.(map[string]any)["value"] = "1"
					}
				}
			})
			f.seal()
		}},
		{"missing SBOM build property", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				component := doc["metadata"].(map[string]any)["component"].(map[string]any)
				component["properties"] = component["properties"].([]any)[1:]
			})
			f.seal()
		}},
		{"stale SBOM artifact digest with rehashed envelope", func(f *evidenceFixture) {
			f.editArchive(f.armArchive, func(entries []evidenceEntry) []evidenceEntry {
				entries[0].header.ModTime = time.Unix(123456789, 0)
				return entries
			})
			f.seal()
		}},
		{"missing universal SBOM artifact link", func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				metadata := doc["metadata"].(map[string]any)
				var kept []any
				for _, property := range metadata["properties"].([]any) {
					if property.(map[string]any)["name"] != "c6s:release:artifact:"+f.universalArchive {
						kept = append(kept, property)
					}
				}
				metadata["properties"] = kept
			})
			f.seal()
		}},
		{"notice mismatch with rehashed envelope", func(f *evidenceFixture) {
			f.replaceEntry(f.armArchive, "THIRD_PARTY_NOTICES.md", []byte(evidenceSentinel))
			f.relinkAndSeal()
		}},
		{"license mismatch with rehashed envelope", func(f *evidenceFixture) {
			f.replaceEntry(f.universalArchive, "LICENSE", []byte(evidenceSentinel))
			f.relinkAndSeal()
		}},
		{"installer mismatch with rehashed envelope", func(f *evidenceFixture) { f.write("install.sh", []byte(evidenceSentinel)); f.seal() }},
		{"old binary commit with rehashed envelope", func(f *evidenceFixture) {
			f.replaceEntry(f.armArchive, f.binaryName, f.build.oldArm64)
			f.relinkAndSeal()
		}},
		{"old universal slice with rehashed envelope", func(f *evidenceFixture) {
			f.replaceEntry(f.universalArchive, f.binaryName, makeEvidenceFat(f.t, f.build.oldArm64, f.build.amd64))
			f.relinkAndSeal()
		}},
		{"foreign thin architecture", func(f *evidenceFixture) {
			f.replaceEntry(f.armArchive, f.binaryName, f.build.amd64)
			f.relinkAndSeal()
		}},
		{"universal contains duplicate architecture", func(f *evidenceFixture) {
			f.replaceEntry(f.universalArchive, f.binaryName, makeEvidenceFat(f.t, f.build.arm64, f.build.arm64))
			f.relinkAndSeal()
		}},
		{"universal replaced by thin binary", func(f *evidenceFixture) {
			f.replaceEntry(f.universalArchive, f.binaryName, f.build.arm64)
			f.relinkAndSeal()
		}},
		{"absent Go build information", func(f *evidenceFixture) {
			binary := bytes.Replace(f.build.arm64, []byte("\xff Go buildinf:"), []byte("\xff No buildinf:"), 1)
			if bytes.Equal(binary, f.build.arm64) {
				f.t.Fatal("fixture has no Go buildinfo magic")
			}
			f.replaceEntry(f.armArchive, f.binaryName, binary)
			f.relinkAndSeal()
		}},
		{"archive traversal", func(f *evidenceFixture) {
			f.editArchive(f.armArchive, func(entries []evidenceEntry) []evidenceEntry {
				entries[0].header.Name = "../" + evidenceSentinel
				return entries
			})
			f.relinkAndSeal()
		}},
		{"archive absolute path", func(f *evidenceFixture) {
			f.editArchive(f.armArchive, func(entries []evidenceEntry) []evidenceEntry {
				entries[0].header.Name = "/" + evidenceSentinel
				return entries
			})
			f.relinkAndSeal()
		}},
		{"archive symlink", func(f *evidenceFixture) {
			f.editArchive(f.armArchive, func(entries []evidenceEntry) []evidenceEntry {
				entries[0].header.Typeflag = tar.TypeSymlink
				entries[0].header.Linkname = "../" + evidenceSentinel
				entries[0].data = nil
				return entries
			})
			f.relinkAndSeal()
		}},
		{"archive hardlink", func(f *evidenceFixture) {
			f.editArchive(f.armArchive, func(entries []evidenceEntry) []evidenceEntry {
				entries[0].header.Typeflag = tar.TypeLink
				entries[0].header.Linkname = "LICENSE"
				entries[0].data = nil
				return entries
			})
			f.relinkAndSeal()
		}},
		{"archive duplicate entry", func(f *evidenceFixture) {
			f.editArchive(f.armArchive, func(entries []evidenceEntry) []evidenceEntry { return append(entries, entries[0]) })
			f.relinkAndSeal()
		}},
		{"archive unexpected entry", func(f *evidenceFixture) {
			f.editArchive(f.armArchive, func(entries []evidenceEntry) []evidenceEntry {
				return append(entries, evidenceEntry{header: tar.Header{Name: evidenceSentinel, Typeflag: tar.TypeReg, Mode: 0644}, data: []byte("unexpected")})
			})
			f.relinkAndSeal()
		}},
		{"archive missing notice", func(f *evidenceFixture) {
			f.editArchive(f.armArchive, func(entries []evidenceEntry) []evidenceEntry { return entries[:2] })
			f.relinkAndSeal()
		}},
	}
	for _, name := range []string{"GOARCH", "GOOS", "GOVERSION"} {
		cases = append(cases, testCase{"wrong SBOM build " + name, func(f *evidenceFixture) {
			f.editJSON(f.armSBOM, func(doc map[string]any) {
				component := doc["metadata"].(map[string]any)["component"].(map[string]any)
				for _, property := range component["properties"].([]any) {
					if property.(map[string]any)["name"] == "cdx:gomod:build:env:"+name {
						property.(map[string]any)["value"] = evidenceSentinel
					}
				}
			})
			f.seal()
		}})
	}
	for _, name := range []string{"arm archive", "universal archive", "arm SBOM", "amd SBOM", "install.sh", "checksums.txt", "provenance.intoto.json"} {
		cases = append(cases, testCase{"missing " + name, func(f *evidenceFixture) {
			file := map[string]string{"arm archive": f.armArchive, "universal archive": f.universalArchive, "arm SBOM": f.armSBOM, "amd SBOM": f.amdSBOM}[name]
			if file == "" {
				file = name
			}
			mustEvidence(f.t, os.Remove(f.path(file)))
		}})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newEvidenceFixture(t, build, "v0.0.0-test")
			tc.mutate(f)
			err := Verify(f.directory, f.expected)
			if err == nil {
				t.Fatal("Verify accepted invalid release evidence")
			}
			for _, private := range []string{evidenceSentinel, f.directory, f.build.source, f.armArchive, f.universalArchive, f.expected.Version, f.expected.Commit} {
				if private != "" && strings.Contains(err.Error(), private) {
					t.Fatalf("verification error disclosed input %q: %v", private, err)
				}
			}
		})
	}
}

type evidenceBinaries struct {
	source, commit, goVersion string
	arm64, amd64, oldArm64    []byte
}

func buildEvidenceBinaries(t *testing.T) evidenceBinaries {
	t.Helper()
	source := t.TempDir()
	write := func(name, content string) {
		mustEvidence(t, os.MkdirAll(filepath.Dir(filepath.Join(source, name)), 0700))
		mustEvidence(t, os.WriteFile(filepath.Join(source, name), []byte(content), 0600))
	}
	write("go.mod", "module github.com/c6svault/cli\n\ngo 1.27.0\n")
	write("cmd/c6s/main.go", "package main\nfunc main() {}\n")
	write("LICENSE", "Synthetic license fixture\n")
	write("THIRD_PARTY_NOTICES.md", "Synthetic third-party notice fixture\n")
	write("install.sh", "#!/bin/sh\nprintf '%s\\n' fixture\n")
	run := func(name string, args ...string) string {
		command := exec.Command(name, args...)
		command.Dir = source
		command.Env = evidenceEnvironment(map[string]string{"GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_NOSYSTEM": "1"})
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("fixture command %s %v: %v\n%s", name, args, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	run("git", "init", "-q")
	run("git", "config", "user.email", "fixture@example.invalid")
	run("git", "config", "user.name", "Release evidence fixture")
	run("git", "add", ".")
	run("git", "-c", "commit.gpgsign=false", "commit", "-qm", "test: create clean fixture")
	outputDirectory := t.TempDir()
	build := func(arch, name string) []byte {
		output := filepath.Join(outputDirectory, name)
		command := exec.Command("go", "build", "-buildvcs=true", "-trimpath", "-ldflags=-s -w", "-o", output, "./cmd/c6s")
		command.Dir = source
		command.Env = evidenceEnvironment(map[string]string{
			"GOOS": "darwin", "GOARCH": arch, "CGO_ENABLED": "0", "GOFLAGS": "", "GOWORK": "off", "GOENV": "off",
			"GOTOOLCHAIN": "local",
		})
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("build %s fixture: %v\n%s", arch, err, output)
		}
		data, err := os.ReadFile(output)
		mustEvidence(t, err)
		return data
	}
	oldArm64 := build("arm64", "old-arm64")
	write("cmd/c6s/main.go", "package main\nfunc main() { println(\"fixture\") }\n")
	run("git", "add", ".")
	run("git", "-c", "commit.gpgsign=false", "commit", "-qm", "test: update fixture revision")
	commit := run("git", "rev-parse", "HEAD")
	arm64, amd64 := build("arm64", "arm64"), build("amd64", "amd64")
	if status := run("git", "status", "--porcelain"); status != "" {
		t.Fatalf("fixture source is dirty: %s", status)
	}
	info, err := buildinfo.Read(bytes.NewReader(arm64))
	mustEvidence(t, err)
	return evidenceBinaries{source: source, commit: commit, goVersion: info.GoVersion, arm64: arm64, amd64: amd64, oldArm64: oldArm64}
}

func evidenceEnvironment(overrides map[string]string) []string {
	var environment []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if _, replaced := overrides[name]; !replaced {
			environment = append(environment, entry)
		}
	}
	for name, value := range overrides {
		environment = append(environment, name+"="+value)
	}
	return environment
}

type evidenceFixture struct {
	t                              *testing.T
	build                          evidenceBinaries
	expected                       Expected
	directory, version, binaryName string
	armArchive, universalArchive   string
	armSBOM, amdSBOM               string
	payloads                       []string
}

func newEvidenceFixture(t *testing.T, build evidenceBinaries, version string) *evidenceFixture {
	t.Helper()
	f := &evidenceFixture{t: t, build: build, directory: t.TempDir(), version: version, binaryName: "c6s"}
	f.expected = Expected{Version: version, Commit: build.commit, SourceDirectory: build.source}
	if strings.Contains(version, "-beta.") {
		f.binaryName = "c6s-beta"
	}
	f.armArchive = f.binaryName + "_" + version + "_darwin_arm64.tar.gz"
	f.universalArchive = f.binaryName + "_" + version + "_darwin_universal.tar.gz"
	f.armSBOM = "c6s_" + version + "_darwin_arm64.cdx.json"
	f.amdSBOM = "c6s_" + version + "_darwin_amd64.cdx.json"
	f.payloads = []string{f.armArchive, f.universalArchive, f.armSBOM, f.amdSBOM, "install.sh"}
	sort.Strings(f.payloads)
	for _, artifact := range []struct {
		name   string
		binary []byte
	}{{f.armArchive, build.arm64}, {f.universalArchive, makeEvidenceFat(t, build.arm64, build.amd64)}} {
		entries := []evidenceEntry{{header: tar.Header{Name: f.binaryName, Mode: 0755, Typeflag: tar.TypeReg}, data: artifact.binary}}
		for _, name := range []string{"LICENSE", "THIRD_PARTY_NOTICES.md"} {
			data, err := os.ReadFile(filepath.Join(build.source, name))
			mustEvidence(t, err)
			entries = append(entries, evidenceEntry{header: tar.Header{Name: name, Mode: 0644, Typeflag: tar.TypeReg}, data: data})
		}
		f.writeArchive(artifact.name, entries)
	}
	installer, err := os.ReadFile(filepath.Join(build.source, "install.sh"))
	mustEvidence(t, err)
	f.write("install.sh", installer)
	f.relinkAndSeal()
	return f
}

func (f *evidenceFixture) path(name string) string { return filepath.Join(f.directory, name) }
func (f *evidenceFixture) write(name string, data []byte) {
	f.t.Helper()
	mustEvidence(f.t, os.WriteFile(f.path(name), data, 0600))
}
func (f *evidenceFixture) read(name string) []byte {
	f.t.Helper()
	data, err := os.ReadFile(f.path(name))
	mustEvidence(f.t, err)
	return data
}
func (f *evidenceFixture) digest(name string) string {
	sum := sha256.Sum256(f.read(name))
	return hex.EncodeToString(sum[:])
}
func (f *evidenceFixture) writeJSON(name string, doc any) {
	f.t.Helper()
	data, err := json.MarshalIndent(doc, "", "  ")
	mustEvidence(f.t, err)
	f.write(name, data)
}
func (f *evidenceFixture) editJSON(name string, edit func(map[string]any)) {
	f.t.Helper()
	var doc map[string]any
	mustEvidence(f.t, json.Unmarshal(f.read(name), &doc))
	edit(doc)
	f.writeJSON(name, doc)
}
func (f *evidenceFixture) editBuildDefinition(edit func(map[string]any)) {
	f.editJSON("provenance.intoto.json", func(doc map[string]any) { edit(doc["predicate"].(map[string]any)["buildDefinition"].(map[string]any)) })
}
func (f *evidenceFixture) setProperty(name, property, value string) {
	f.editJSON(name, func(doc map[string]any) {
		for _, item := range doc["metadata"].(map[string]any)["properties"].([]any) {
			if item.(map[string]any)["name"] == property {
				item.(map[string]any)["value"] = value
				return
			}
		}
		f.t.Fatalf("fixture property %s not found", property)
	})
}

// relinkAndSeal is deliberately distinct from seal: the stale SBOM tests update
// every outer digest while leaving an obsolete inner artifact binding in place.
func (f *evidenceFixture) relinkAndSeal() {
	for _, architecture := range []struct {
		name, arch string
		archives   []string
	}{{f.armSBOM, "arm64", []string{f.armArchive, f.universalArchive}}, {f.amdSBOM, "amd64", []string{f.universalArchive}}} {
		properties := []map[string]string{
			{"name": "c6s:release:version", "value": f.version},
			{"name": "c6s:release:commit", "value": f.build.commit},
			{"name": "c6s:release:goos", "value": "darwin"},
			{"name": "c6s:release:goarch", "value": architecture.arch},
		}
		for _, name := range architecture.archives {
			properties = append(properties, map[string]string{"name": "c6s:release:artifact:" + name, "value": f.digest(name)})
		}
		f.writeJSON(architecture.name, map[string]any{
			"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
			"metadata": map[string]any{"component": map[string]any{
				"type": "application", "name": "github.com/c6svault/cli", "version": f.version,
				"bom-ref": "pkg:golang/github.com/c6svault/cli@" + f.version + "?type=module#cmd/c6s",
				"purl":    "pkg:golang/github.com/c6svault/cli@" + f.version + "?goarch=" + architecture.arch + "&goos=darwin&type=module#cmd/c6s",
				"properties": []map[string]string{
					{"name": "cdx:gomod:build:env:GOARCH", "value": architecture.arch},
					{"name": "cdx:gomod:build:env:GOOS", "value": "darwin"},
					{"name": "cdx:gomod:build:env:GOVERSION", "value": f.build.goVersion},
					{"name": "cdx:gomod:build:env:CGO_ENABLED", "value": "0"},
				},
			}, "properties": properties},
			"components":   []any{},
			"dependencies": []any{map[string]string{"ref": "pkg:golang/github.com/c6svault/cli@" + f.version + "?type=module#cmd/c6s"}},
		})
	}
	f.seal()
}

func (f *evidenceFixture) seal() {
	var sums strings.Builder
	for _, name := range f.payloads {
		fmt.Fprintf(&sums, "%s  %s\n", f.digest(name), name)
	}
	f.write("checksums.txt", []byte(sums.String()))
	f.writeProvenance()
}

func (f *evidenceFixture) writeProvenance() {
	var subjects []map[string]any
	for _, name := range append(append([]string{}, f.payloads...), "checksums.txt") {
		subjects = append(subjects, map[string]any{"name": name, "digest": map[string]string{"sha256": f.digest(name)}})
	}
	f.writeJSON("provenance.intoto.json", map[string]any{
		"_type": "https://in-toto.io/Statement/v1", "subject": subjects, "predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType":            "https://c6s.whitekiwi.link/build-types/go-cli-release/v1",
				"externalParameters":   map[string]string{"version": f.version, "ref": f.version},
				"internalParameters":   map[string]string{"goToolchain": f.build.goVersion},
				"resolvedDependencies": []any{map[string]any{"uri": "https://github.com/c6svault/cli@" + f.build.commit, "digest": map[string]string{"gitCommit": f.build.commit}}},
			},
			"runDetails": map[string]any{"builder": map[string]string{"id": "https://github.com/c6svault/cli/actions/workflows/release.yml"}},
		},
	})
}

type evidenceEntry struct {
	header tar.Header
	data   []byte
}

func (f *evidenceFixture) writeArchive(name string, entries []evidenceEntry) {
	f.t.Helper()
	var buffer bytes.Buffer
	gzipWriter, err := gzip.NewWriterLevel(&buffer, gzip.BestSpeed)
	mustEvidence(f.t, err)
	tarWriter := tar.NewWriter(gzipWriter)
	for _, entry := range entries {
		entry.header.Size = int64(len(entry.data))
		mustEvidence(f.t, tarWriter.WriteHeader(&entry.header))
		_, err := tarWriter.Write(entry.data)
		mustEvidence(f.t, err)
	}
	mustEvidence(f.t, tarWriter.Close())
	mustEvidence(f.t, gzipWriter.Close())
	f.write(name, buffer.Bytes())
}

func (f *evidenceFixture) editArchive(name string, edit func([]evidenceEntry) []evidenceEntry) {
	f.t.Helper()
	gzipReader, err := gzip.NewReader(bytes.NewReader(f.read(name)))
	mustEvidence(f.t, err)
	tarReader := tar.NewReader(gzipReader)
	var entries []evidenceEntry
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		mustEvidence(f.t, err)
		data, err := io.ReadAll(tarReader)
		mustEvidence(f.t, err)
		entries = append(entries, evidenceEntry{header: *header, data: data})
	}
	mustEvidence(f.t, gzipReader.Close())
	f.writeArchive(name, edit(entries))
}

func (f *evidenceFixture) replaceEntry(archive, name string, data []byte) {
	f.editArchive(archive, func(entries []evidenceEntry) []evidenceEntry {
		for i := range entries {
			if entries[i].header.Name == name {
				entries[i].data = data
				return entries
			}
		}
		f.t.Fatalf("fixture archive entry %s not found", name)
		return entries
	})
}

// A fat Mach-O container is just a big-endian architecture table and aligned
// thin slices; constructing it avoids requiring Apple's lipo on Linux CI.
func makeEvidenceFat(t *testing.T, slices ...[]byte) []byte {
	t.Helper()
	const alignment = 1 << 14
	align := func(size int) int { return (size + alignment - 1) &^ (alignment - 1) }
	size := align(8 + 20*len(slices))
	for _, slice := range slices {
		size = align(size + len(slice))
	}
	result := make([]byte, size)
	binary.BigEndian.PutUint32(result[:4], macho.MagicFat)
	binary.BigEndian.PutUint32(result[4:8], uint32(len(slices)))
	offset := align(8 + 20*len(slices))
	for i, slice := range slices {
		file, err := macho.NewFile(bytes.NewReader(slice))
		mustEvidence(t, err)
		header := result[8+20*i : 8+20*(i+1)]
		for j, value := range []uint32{uint32(file.Cpu), file.SubCpu, uint32(offset), uint32(len(slice)), 14} {
			binary.BigEndian.PutUint32(header[j*4:], value)
		}
		copy(result[offset:], slice)
		offset = align(offset + len(slice))
	}
	return result
}

func mustEvidence(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
