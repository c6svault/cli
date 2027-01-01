package cicontract

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// These packages will become the published c6s-crypto module, so production code
// may import only the standard library and other engine packages.
func TestEnginePackagesStaySeparable(t *testing.T) {
	const internal = "github.com/c6svault/cli/internal/"
	engine := []string{"cryptobox", "actionintent", "attachmentcrypto", "directwrite", "hybriddevice", "sealedresult", "secretfields", "totp", "typedvault"}
	for _, name := range engine {
		files, err := filepath.Glob(filepath.Join("..", name, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("engine package %s has no source: %v", name, err)
		}
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			source, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, source, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, spec := range file.Imports {
				imported := strings.Trim(spec.Path.Value, `"`)
				own, inside := strings.CutPrefix(imported, internal)
				standard := !strings.Contains(strings.Split(imported, "/")[0], ".")
				if !standard && !(inside && slices.Contains(engine, own)) {
					t.Errorf("%s imports %s", path, imported)
				}
			}
		}
	}
}
