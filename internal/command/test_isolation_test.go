package command

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"
)

// Test fixtures must inject temp paths, never derive the signed-in owner's state
// location. XDG_CONFIG_HOME alone does not isolate os.UserConfigDir on macOS.
func TestCommandFixturesNeverResolveOwnerStatePaths(t *testing.T) {
	paths, err := filepath.Glob("*_test.go")
	if err != nil || len(paths) == 0 {
		t.Fatal("test sources unavailable")
	}
	for _, path := range paths {
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := selector.X.(*ast.Ident)
			if ok && ((selector.Sel.Name == "DefaultPath" && (pkg.Name == "account" || pkg.Name == "localvault")) ||
				(pkg.Name == "os" && (selector.Sel.Name == "UserConfigDir" || selector.Sel.Name == "UserHomeDir")) ||
				(pkg.Name == "keystore" && (selector.Sel.Name == "NewPlatformStore" || selector.Sel.Name == "NewVaultStore" || selector.Sel.Name == "NewSessionStore" || selector.Sel.Name == "NewRemoteStateStore" || selector.Sel.Name == "NewRemoteVaultStore"))) {
				t.Errorf("%s resolves an owner state path; inject t.TempDir() instead", path)
			}
			return true
		})
	}
}

// Cache fixtures that derive UserCacheDir must isolate all supported OS roots.
// Windows ignores HOME/XDG_CACHE_HOME and reads LOCALAPPDATA instead.
func TestCommandCacheFixturesOverrideWindowsAndUnixRoots(t *testing.T) {
	paths, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			fn, ok := declaration.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			readsCache := false
			roots := map[string]bool{}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, ok := selector.X.(*ast.Ident); ok && pkg.Name == "os" && selector.Sel.Name == "UserCacheDir" {
					readsCache = true
				}
				if selector.Sel.Name == "Setenv" && len(call.Args) > 0 {
					if literal, ok := call.Args[0].(*ast.BasicLit); ok {
						roots[literal.Value] = true
					}
				}
				return true
			})
			if readsCache && (!roots[`"HOME"`] || !roots[`"XDG_CACHE_HOME"`] || !roots[`"LOCALAPPDATA"`]) {
				t.Errorf("%s/%s derives a cache path without every OS fixture root", path, fn.Name.Name)
			}
		}
	}
}
