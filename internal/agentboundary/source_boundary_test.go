package agentboundary

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// Reject accidental linkage without executing any current CLI command or
// opening a credential store. The sole production source has no imports even
// from the standard library and no exported runtime entry point or init hook.
func TestDormantPackageCannotLinkOwnerOrRuntime(t *testing.T) {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("source fixture unavailable")
	}
	dir := filepath.Dir(filename)
	root := filepath.Dir(filepath.Dir(dir))
	entries, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal("source fixture unavailable")
	}
	productionCount := 0
	for _, path := range entries {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		productionCount++
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil || len(file.Imports) != 0 {
			t.Fatal("inert package imported a dependency or source failed")
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Name.IsExported() || d.Name.Name == "init" {
					t.Fatal("inert package exposed a runtime entry point")
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							t.Fatal("inert package exposed a runtime type")
						}
					case *ast.ValueSpec:
						if d.Tok == token.VAR {
							t.Fatal("inert package acquired mutable globals")
						}
						for _, ident := range s.Names {
							if ident.IsExported() {
								t.Fatal("inert package exposed a capability")
							}
						}
					}
				}
			}
		}
	}
	if productionCount != 1 {
		t.Fatal("inert source package changed shape")
	}

	if err := noAgentRuntimeImport(root, dir); err != nil {
		t.Fatal(err)
	}
}

// Scan repository production Go source, not just current runtime directories.
// In particular existing scripts and future top-level packages must not link
// the dormant classifier. Only files in the exact already shape-checked package
// directory are excluded, not newly nested packages. This is a source
// assertion, not OS isolation.
func noAgentRuntimeImport(root, excludedDir string) error {
	const dormantPath = "github.com/c6svault/cli/internal/agentboundary"
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Dir(path) == excludedDir || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("non-regular Go source: %s", filepath.Base(path))
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			v, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if v == dormantPath {
				return fmt.Errorf("runtime source linked dormant package: %s", filepath.Base(path))
			}
		}
		return nil
	})
}

func TestAgentRuntimeImportGuardIncludesRepositoryRootAndScripts(t *testing.T) {
	root := t.TempDir()
	own := filepath.Join(root, "internal", "agentboundary")
	if err := os.MkdirAll(filepath.Join(own, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "scripts"), 0700); err != nil {
		t.Fatal(err)
	}
	// These are parser-only inert snippets; never compiled or executed.
	const prohibited = `package sample
 import "github.com/c6svault/cli/internal/agentboundary"
 `
	if err := os.WriteFile(filepath.Join(root, "fixture_test.go"), []byte(prohibited), 0600); err != nil {
		t.Fatal(err)
	}
	if err := noAgentRuntimeImport(root, own); err != nil {
		t.Fatal("test-only import was rejected")
	}
	for _, rel := range []string{"root.go", "scripts/tool.go", "internal/agentboundary/nested/tool.go"} {
		path := filepath.Join(root, rel)
		if err := os.WriteFile(path, []byte(prohibited), 0600); err != nil {
			t.Fatal(err)
		}
		if err := noAgentRuntimeImport(root, own); err == nil {
			t.Fatalf("production import was not detected: %s", rel)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}
