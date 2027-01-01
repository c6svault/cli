// Package releaseevidence checks the consistency of an unsigned CLI release set.
// It does not authenticate a publisher or replace native signature verification.
package releaseevidence

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/macho"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
)

const (
	module      = "github.com/c6svault/cli"
	source      = "https://github.com/c6svault/cli"
	maxMetadata = 8 << 20
	maxArtifact = 128 << 20
)

var (
	invalid          = errors.New("release evidence verification failed")
	versionPattern   = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$`)
	commitPattern    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	toolchainPattern = regexp.MustCompile(`^go[0-9]+\.[0-9]+(\.[0-9]+)?$`)
)

// Expected must come from a trusted checkout/release selection, not the evidence.
// SourceDirectory supplies the reviewed LICENSE, THIRD_PARTY_NOTICES.md and install.sh.
type Expected struct {
	Version         string
	Commit          string
	SourceDirectory string
}

type targetInfo struct {
	Modules    map[string]string
	CGOEnabled string
}

// Verify reads bounded regular files and never extracts or executes release code.
// The directory must be the seven-file pre-signing set; detached signatures are
// verified separately after this gate and must not be carried over from an old run.
// Errors deliberately contain no paths, JSON values, subprocess output or secrets.
func Verify(directory string, expected Expected) error {
	if len(expected.Version) > 128 || !versionPattern.MatchString(expected.Version) || !commitPattern.MatchString(expected.Commit) {
		return invalid
	}
	binary := "c6s"
	if strings.Contains(expected.Version, "-beta.") {
		binary = "c6s-beta"
	}
	thin := binary + "_" + expected.Version + "_darwin_arm64.tar.gz"
	fat := binary + "_" + expected.Version + "_darwin_universal.tar.gz"
	armSBOM := "c6s_" + expected.Version + "_darwin_arm64.cdx.json"
	amdSBOM := "c6s_" + expected.Version + "_darwin_amd64.cdx.json"
	payloads := []string{thin, fat, armSBOM, amdSBOM, "install.sh"}
	files := make(map[string][]byte)
	for _, name := range append(append([]string{}, payloads...), "checksums.txt", "provenance.intoto.json") {
		limit := int64(maxMetadata)
		if name == thin || name == fat {
			limit = maxArtifact
		}
		data, err := readRegular(filepath.Join(directory, name), limit)
		if err != nil {
			return invalid
		}
		files[name] = data
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != len(files) {
		return invalid
	}
	for _, entry := range entries {
		if _, ok := files[entry.Name()]; !ok {
			return invalid
		}
	}
	checksums := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(files["checksums.txt"]), "\n"), "\n") {
		if len(line) < 67 || line[64:66] != "  " {
			return invalid
		}
		name := line[66:]
		if _, exists := checksums[name]; exists {
			return invalid
		}
		checksums[name] = line[:64]
	}
	if len(checksums) != len(payloads) {
		return invalid
	}
	for _, name := range payloads {
		if checksums[name] != digest(files[name]) {
			return invalid
		}
	}
	provenance, err := jsonObject(files["provenance.intoto.json"])
	if err != nil {
		return invalid
	}
	predicate, ok := provenance["predicate"].(map[string]any)
	if !ok {
		return invalid
	}
	definition, ok := predicate["buildDefinition"].(map[string]any)
	if !ok {
		return invalid
	}
	internal, ok := definition["internalParameters"].(map[string]any)
	if !ok {
		return invalid
	}
	toolchain, ok := internal["goToolchain"].(string)
	if !ok || !toolchainPattern.MatchString(toolchain) {
		return invalid
	}
	// Preserve array order only for subjects; all other provenance fields are an
	// exact allowlist, preventing unnoticed environment/path/credential additions.
	subjects, ok := provenance["subject"].([]any)
	if !ok || len(subjects) != len(payloads)+1 {
		return invalid
	}
	seen := map[string]bool{}
	for _, item := range subjects {
		subject, ok := item.(map[string]any)
		if !ok {
			return invalid
		}
		name, ok := subject["name"].(string)
		data, exists := files[name]
		if !ok || !exists || name == "provenance.intoto.json" || seen[name] {
			return invalid
		}
		if !reflect.DeepEqual(subject, map[string]any{"name": name, "digest": map[string]any{"sha256": digest(data)}}) {
			return invalid
		}
		seen[name] = true
	}
	expectedProvenance := map[string]any{
		"_type": "https://in-toto.io/Statement/v1", "subject": subjects,
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType":            "https://c6s.whitekiwi.link/build-types/go-cli-release/v1",
				"externalParameters":   map[string]any{"version": expected.Version, "ref": expected.Version},
				"internalParameters":   map[string]any{"goToolchain": toolchain},
				"resolvedDependencies": []any{map[string]any{"uri": source + "@" + expected.Commit, "digest": map[string]any{"gitCommit": expected.Commit}}},
			},
			"runDetails": map[string]any{"builder": map[string]any{"id": source + "/actions/workflows/release.yml"}},
		},
	}
	if !reflect.DeepEqual(provenance, expectedProvenance) {
		return invalid
	}
	trusted := map[string][]byte{}
	for _, name := range []string{"LICENSE", "THIRD_PARTY_NOTICES.md", "install.sh"} {
		data, err := readRegular(filepath.Join(expected.SourceDirectory, name), maxMetadata)
		if err != nil {
			return invalid
		}
		trusted[name] = data
	}
	if !bytes.Equal(files["install.sh"], trusted["install.sh"]) {
		return invalid
	}
	inventory := map[string]targetInfo{}
	if err := verifyArchive(files[thin], binary, false, expected.Commit, toolchain, trusted, inventory); err != nil {
		return invalid
	}
	if err := verifyArchive(files[fat], binary, true, expected.Commit, toolchain, trusted, inventory); err != nil {
		return invalid
	}
	if err := verifySBOM(files[armSBOM], "arm64", toolchain, expected, inventory["arm64"], map[string]string{thin: digest(files[thin]), fat: digest(files[fat])}); err != nil {
		return invalid
	}
	if err := verifySBOM(files[amdSBOM], "amd64", toolchain, expected, inventory["amd64"], map[string]string{fat: digest(files[fat])}); err != nil {
		return invalid
	}
	return nil
}

func digest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func readRegular(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return nil, invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, invalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit || int64(len(data)) != info.Size() {
		return nil, invalid
	}
	return data, nil
}

func verifyArchive(compressed []byte, binary string, universal bool, commit, toolchain string, trusted map[string][]byte, inventory map[string]targetInfo) error {
	input := bytes.NewReader(compressed)
	gz, err := gzip.NewReader(input)
	if err != nil {
		return invalid
	}
	gz.Multistream(false)
	data, err := io.ReadAll(io.LimitReader(gz, maxArtifact+1))
	closeErr := gz.Close()
	if err != nil || closeErr != nil || len(data) > maxArtifact || input.Len() != 0 {
		return invalid
	}
	reader := bytes.NewReader(data)
	archive := tar.NewReader(reader)
	seen := map[string]bool{}
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil || seen[header.Name] || len(seen) >= 3 {
			return invalid
		}
		if header.Typeflag != tar.TypeReg || header.Linkname != "" || len(header.PAXRecords) != 0 || len(header.Xattrs) != 0 {
			return invalid
		}
		if header.Name != binary && header.Name != "LICENSE" && header.Name != "THIRD_PARTY_NOTICES.md" {
			return invalid
		}
		if header.Size < 1 || header.Size > maxArtifact || header.Mode&07000 != 0 {
			return invalid
		}
		member, err := io.ReadAll(archive)
		if err != nil {
			return invalid
		}
		seen[header.Name] = true
		if header.Name == binary {
			if header.Mode&0111 == 0 || verifyBinary(member, universal, commit, toolchain, inventory) != nil {
				return invalid
			}
		} else if !bytes.Equal(member, trusted[header.Name]) {
			return invalid
		}
	}
	if len(seen) != 3 {
		return invalid
	}
	// tar permits padding after its end markers, but never hidden payload bytes.
	padding, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(padding, make([]byte, len(padding))) {
		return invalid
	}
	return nil
}

func verifyBinary(data []byte, universal bool, commit, toolchain string, inventory map[string]targetInfo) error {
	if !universal {
		return verifySlice(data, "arm64", commit, toolchain, inventory)
	}
	fat, err := macho.NewFatFile(bytes.NewReader(data))
	if err != nil || len(fat.Arches) != 2 {
		return invalid
	}
	seen := map[string]bool{}
	var ranges [][2]uint64
	for _, arch := range fat.Arches {
		name := ""
		switch arch.Cpu {
		case macho.CpuArm64:
			name = "arm64"
		case macho.CpuAmd64:
			name = "amd64"
		default:
			return invalid
		}
		start, end := uint64(arch.Offset), uint64(arch.Offset)+uint64(arch.Size)
		if seen[name] || start < 48 || start >= end || end > uint64(len(data)) {
			return invalid
		}
		for _, other := range ranges {
			if start < other[1] && other[0] < end {
				return invalid
			}
		}
		ranges = append(ranges, [2]uint64{start, end})
		seen[name] = true
		if verifySlice(data[start:end], name, commit, toolchain, inventory) != nil {
			return invalid
		}
	}
	return nil
}

func verifySlice(data []byte, arch, commit, toolchain string, inventory map[string]targetInfo) error {
	file, err := macho.NewFile(bytes.NewReader(data))
	if err != nil || file.Type != macho.TypeExec {
		return invalid
	}
	if (arch == "arm64" && file.Cpu != macho.CpuArm64) || (arch == "amd64" && file.Cpu != macho.CpuAmd64) {
		return invalid
	}
	info, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil || info.Path != module+"/cmd/c6s" || info.Main.Path != module || info.GoVersion != toolchain || info.Main.Replace != nil {
		return invalid
	}
	modules := map[string]string{}
	for _, dependency := range info.Deps {
		if dependency.Replace != nil || dependency.Path == "" || dependency.Version == "" {
			return invalid
		}
		if _, exists := modules[dependency.Path]; exists {
			return invalid
		}
		modules[dependency.Path] = dependency.Version
	}
	settings := map[string]string{}
	for _, setting := range info.Settings {
		if _, exists := settings[setting.Key]; exists {
			return invalid
		}
		settings[setting.Key] = setting.Value
	}
	cgo := settings["CGO_ENABLED"]
	if cgo != "0" && cgo != "1" {
		return invalid
	}
	identity := targetInfo{Modules: modules, CGOEnabled: cgo}
	if previous, exists := inventory[arch]; exists && !reflect.DeepEqual(previous, identity) {
		return invalid
	}
	inventory[arch] = identity
	for key, value := range map[string]string{"GOOS": "darwin", "GOARCH": arch, "vcs": "git", "vcs.revision": commit, "vcs.modified": "false", "-trimpath": "true"} {
		if settings[key] != value {
			return invalid
		}
	}
	return nil
}

func verifySBOM(data []byte, arch, toolchain string, expected Expected, target targetInfo, artifacts map[string]string) error {
	bom, err := jsonObject(data)
	if err != nil || bom["bomFormat"] != "CycloneDX" || bom["specVersion"] != "1.6" || bom["version"] != json.Number("1") {
		return invalid
	}
	metadata, ok := bom["metadata"].(map[string]any)
	if !ok {
		return invalid
	}
	component, ok := metadata["component"].(map[string]any)
	if !ok || component["type"] != "application" || component["name"] != module || component["version"] != expected.Version {
		return invalid
	}
	rootRef := "pkg:golang/" + module + "@" + expected.Version + "?type=module#cmd/c6s"
	if component["bom-ref"] != rootRef || component["purl"] != "pkg:golang/"+module+"@"+expected.Version+"?goarch="+arch+"&goos=darwin&type=module#cmd/c6s" {
		return invalid
	}
	refs := map[string]bool{rootRef: true}

	// Compare the module inventory to build info from every packaged Mach-O
	// slice, rather than trusting a freshly rehashed SBOM envelope alone.
	listed := map[string]string{}
	if raw, exists := bom["components"]; exists {
		components, ok := raw.([]any)
		if !ok {
			return invalid
		}
		for _, raw := range components {
			dependency, ok := raw.(map[string]any)
			if !ok || dependency["type"] != "library" {
				return invalid
			}
			name, isName := dependency["name"].(string)
			version, isVersion := dependency["version"].(string)
			if !isName || !isVersion {
				return invalid
			}
			if _, exists := listed[name]; exists {
				return invalid
			}
			ref, isRef := dependency["bom-ref"].(string)
			if !isRef || ref == "" || refs[ref] {
				return invalid
			}
			refs[ref] = true
			listed[name] = version
		}
	}
	if !reflect.DeepEqual(listed, target.Modules) {
		return invalid
	}
	dependencies, ok := bom["dependencies"].([]any)
	if !ok || len(dependencies) != len(refs) {
		return invalid
	}
	graph := map[string][]string{}
	for _, raw := range dependencies {
		node, ok := raw.(map[string]any)
		if !ok || len(node) < 1 || len(node) > 2 {
			return invalid
		}
		ref, isRef := node["ref"].(string)
		if !isRef || !refs[ref] {
			return invalid
		}
		if _, exists := graph[ref]; exists {
			return invalid
		}
		graph[ref] = nil
		if raw, exists := node["dependsOn"]; exists {
			edges, ok := raw.([]any)
			if !ok {
				return invalid
			}
			seen := map[string]bool{}
			for _, raw := range edges {
				edge, ok := raw.(string)
				if !ok || !refs[edge] || edge == ref || seen[edge] {
					return invalid
				}
				seen[edge] = true
				graph[ref] = append(graph[ref], edge)
			}
		} else if len(node) != 1 {
			return invalid
		}
	}
	visited := map[string]bool{}
	pending := []string{rootRef}
	for len(pending) != 0 {
		ref := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if visited[ref] {
			continue
		}
		visited[ref] = true
		pending = append(pending, graph[ref]...)
	}
	if len(visited) != len(refs) {
		return invalid
	}
	buildProperties, ok := component["properties"].([]any)
	if !ok || len(buildProperties) != 4 {
		return invalid
	}
	build := map[string]string{}
	for _, item := range buildProperties {
		property, ok := item.(map[string]any)
		if !ok || len(property) != 2 {
			return invalid
		}
		name, isName := property["name"].(string)
		value, isValue := property["value"].(string)
		if !isName || !isValue {
			return invalid
		}
		if _, exists := build[name]; exists {
			return invalid
		}
		build[name] = value
	}
	for name, value := range map[string]string{"GOARCH": arch, "GOOS": "darwin", "GOVERSION": toolchain, "CGO_ENABLED": target.CGOEnabled} {
		if build["cdx:gomod:build:env:"+name] != value {
			return invalid
		}
	}
	if !strings.HasPrefix(expected.Version, "v0.0.0-") && target.CGOEnabled != "1" {
		return invalid
	}
	properties, ok := metadata["properties"].([]any)
	if !ok {
		return invalid
	}
	wanted := map[string]string{"c6s:release:version": expected.Version, "c6s:release:commit": expected.Commit, "c6s:release:goos": "darwin", "c6s:release:goarch": arch}
	for name, hash := range artifacts {
		wanted["c6s:release:artifact:"+name] = hash
	}
	if len(properties) != len(wanted) {
		return invalid
	}
	found := map[string]bool{}
	for _, property := range properties {
		p, ok := property.(map[string]any)
		if !ok || len(p) != 2 {
			return invalid
		}
		name, ok := p["name"].(string)
		value, isString := p["value"].(string)
		if !ok || !isString || found[name] {
			return invalid
		}
		found[name] = true
		if strings.HasPrefix(name, "c6s:release:") {
			if expectedValue, exists := wanted[name]; !exists || value != expectedValue {
				return invalid
			}
		}
	}
	for name := range wanted {
		if !found[name] {
			return invalid
		}
	}
	return nil
}

// jsonObject rejects duplicate keys at every depth, trailing JSON and local paths.
// It never includes parser error text in a diagnostic.
func jsonObject(data []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := jsonValue(decoder, 0)
	if err != nil {
		return nil, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalid
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, invalid
	}
	return object, nil
}

func jsonValue(decoder *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, invalid
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, invalid
	}
	switch token := token.(type) {
	case json.Delim:
		switch token {
		case '{':
			object := map[string]any{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				key, ok := keyToken.(string)
				if err != nil || !ok {
					return nil, invalid
				}
				if _, exists := object[key]; exists {
					return nil, invalid
				}
				value, err := jsonValue(decoder, depth+1)
				if err != nil {
					return nil, invalid
				}
				object[key] = value
			}
			if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
				return nil, invalid
			}
			return object, nil
		case '[':
			array := []any{}
			for decoder.More() {
				value, err := jsonValue(decoder, depth+1)
				if err != nil {
					return nil, invalid
				}
				array = append(array, value)
			}
			if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
				return nil, invalid
			}
			return array, nil
		default:
			return nil, invalid
		}
	case string:
		if strings.HasPrefix(token, "/") || strings.HasPrefix(token, "file:") || strings.HasPrefix(token, `\\`) || (len(token) > 2 && token[1] == ':' && (token[2] == '/' || token[2] == '\\')) || strings.Contains(token, "-----BEGIN ") {
			return nil, invalid
		}
	}
	return token, nil
}
