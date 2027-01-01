package otpresultintent

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func fixture() reviewedIntent {
	return reviewedIntent{"org-A", "request-A", "native-A", "recipient-A", "item-A", "field-A", "otp_code_read", "approval_required", "never_agent", 7, 60, 90, 6, 30}
}

func TestReviewedCodeContentBoundary(t *testing.T) {
	r := fixture()
	for _, test := range []struct {
		name   string
		change func(*reviewedIntent)
	}{
		{"foreign org", func(r *reviewedIntent) { r.org += "-B" }},
		{"foreign native", func(r *reviewedIntent) { r.source += "-B" }},
		{"foreign recipient", func(r *reviewedIntent) { r.recipient += "-B" }},
		{"foreign request", func(r *reviewedIntent) { r.request += "-B" }},
		{"foreign item", func(r *reviewedIntent) { r.item += "-B" }},
		{"foreign field", func(r *reviewedIntent) { r.field += "-B" }},
		{"foreign revision", func(r *reviewedIntent) { r.revision++ }},
		{"seed", func(r *reviewedIntent) { r.purpose = "raw_otp_seed" }},
		{"injection", func(r *reviewedIntent) { r.purpose = "otp_code_injection" }},
		{"lease", func(r *reviewedIntent) { r.purpose = "otp_only_session" }},
		{"legacy", func(r *reviewedIntent) { r.purpose = "legacy_otp_get" }},
		{"opt-in", func(r *reviewedIntent) { r.codePolicy = "allow_read" }},
		{"generic agent", func(r *reviewedIntent) { r.agentPolicy = "inject_after_approval" }},
		{"period", func(r *reviewedIntent) { r.period = 60 }},
		{"digits", func(r *reviewedIntent) { r.digits = 8 }},
		{"extended", func(r *reviewedIntent) { r.expiresAt++ }},
	} {
		t.Run(test.name, func(t *testing.T) {
			current := r
			test.change(&current)
			c := newCandidate(r)
			if got, ok := c.acceptContent(current, winnerConfirmed, 62, 61, 90, []byte("000001")); ok || got != (derivedCode{}) {
				t.Fatal("foreign intent accepted")
			}
			if _, ok := c.acceptContent(r, winnerConfirmed, 62, 61, 90, []byte("000001")); ok {
				t.Fatal("denied attempt rearmed")
			}
		})
	}
	for _, test := range []struct {
		name              string
		winner            winnerState
		now, gen, expires int64
		code              string
	}{
		{"unknown", winnerUnknown, 62, 61, 90, "000001"}, {"denied", winnerDenied, 62, 61, 90, "000001"}, {"future winner", winnerState(255), 62, 61, 90, "000001"},
		{"before approval", winnerConfirmed, 59, 59, 60, "000001"}, {"expired approval", winnerConfirmed, 90, 89, 90, "000001"},
		{"old generation", winnerConfirmed, 62, 59, 60, "000001"}, {"future generation", winnerConfirmed, 62, 63, 90, "000001"},
		{"expired code", winnerConfirmed, 89, 61, 89, "000001"}, {"fake validity", winnerConfirmed, 62, 61, 91, "000001"},
		{"truncated code window", winnerConfirmed, 62, 61, 89, "000001"}, {"code too short", winnerConfirmed, 62, 61, 90, "00001"},
		{"code too long", winnerConfirmed, 62, 61, 90, "00000001"}, {"letters", winnerConfirmed, 62, 61, 90, "AAAAAA"},
		{"unicode digit", winnerConfirmed, 62, 61, 90, "００１"}, {"newline", winnerConfirmed, 62, 61, 90, "00001\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := newCandidate(r)
			if got, ok := c.acceptContent(r, test.winner, test.now, test.gen, test.expires, []byte(test.code)); ok || got != (derivedCode{}) {
				t.Fatal("invalid content accepted")
			}
			if _, ok := c.acceptContent(r, winnerConfirmed, 62, 61, 90, []byte("000001")); ok {
				t.Fatal("invalid attempt rearmed")
			}
		})
	}
	for _, digits := range []int64{6, 8} {
		r.digits = digits
		r.expiresAt = 70 // distinct approval/code expiry: no extension of the approval
		code := []byte("00000001")[:digits]
		want := derivedCode{digits: digits, generatedAt: 61, expiresAt: 90}
		copy(want.value[:], code)
		c := newCandidate(r)
		got, ok := c.acceptContent(r, winnerConfirmed, 69, 61, 90, code)
		if !ok || got != want {
			t.Fatal("exact typed content rejected")
		}
		clear(code)
		if got != want {
			t.Fatal("caller mutation changed result")
		}
	}
}

func TestReviewedCodeCandidateOneUseAndInvalidConstruction(t *testing.T) {
	for _, change := range []func(*reviewedIntent){
		func(r *reviewedIntent) { r.org = "" }, func(r *reviewedIntent) { r.request = "" }, func(r *reviewedIntent) { r.source = "" }, func(r *reviewedIntent) { r.recipient = "" }, func(r *reviewedIntent) { r.item = "" }, func(r *reviewedIntent) { r.field = "" }, func(r *reviewedIntent) { r.revision = 0 }, func(r *reviewedIntent) { r.digits = 7 }, func(r *reviewedIntent) { r.period = 14 }, func(r *reviewedIntent) { r.period = 301 }, func(r *reviewedIntent) { r.issuedAt = 0 }, func(r *reviewedIntent) { r.expiresAt = r.issuedAt }, func(r *reviewedIntent) { r.purpose = "otp_only_session" }, func(r *reviewedIntent) { r.codePolicy = "allow_read" }, func(r *reviewedIntent) { r.agentPolicy = "allow_agent" },
	} {
		r := fixture()
		change(&r)
		if newCandidate(r) != nil {
			t.Fatal("invalid reviewed intent constructed")
		}
	}
	// The separate OTP semantic proposal uses positive signed-Int64 revisions.
	// Keep the storage type unsigned here, but reject values that cannot cross
	// the proposed native/server boundary without wrapping or normalization.
	for _, revision := range []uint64{0, 1 << 63, ^uint64(0)} {
		bad := fixture()
		bad.revision = revision
		if newCandidate(bad) != nil {
			t.Fatal("unrepresentable reviewed revision constructed")
		}
	}
	for _, revision := range []uint64{1, 1<<63 - 1} {
		review := fixture()
		review.revision = revision
		candidate := newCandidate(review)
		if candidate == nil {
			t.Fatal("representable reviewed revision denied")
		}
		if _, ok := candidate.acceptContent(review, winnerConfirmed, 62, 61, 90, []byte("000001")); !ok {
			t.Fatal("representable exact revision denied")
		}
		candidate = newCandidate(review)
		changed := review
		changed.revision = 1 << 63
		if got, ok := candidate.acceptContent(changed, winnerConfirmed, 62, 61, 90, []byte("000001")); ok || got != (derivedCode{}) {
			t.Fatal("unrepresentable current revision accepted")
		}
		if _, ok := candidate.acceptContent(review, winnerConfirmed, 62, 61, 90, []byte("000001")); ok {
			t.Fatal("unrepresentable current revision rearmed candidate")
		}
	}
	r := fixture()
	for _, handle := range []*candidate{nil, &candidate{}} {
		if got, ok := handle.acceptContent(r, winnerConfirmed, 62, 61, 90, []byte("000001")); ok || got != (derivedCode{}) {
			t.Fatal("nil/zero handle admitted")
		}
	}
	c := newCandidate(r)
	copied := *c
	var wg sync.WaitGroup
	var wins atomic.Int32
	for range 24 {
		wg.Add(1)
		go func(h candidate) {
			defer wg.Done()
			if _, ok := h.acceptContent(r, winnerConfirmed, 62, 61, 90, []byte("000001")); ok {
				wins.Add(1)
			}
		}(copied)
	}
	wg.Wait()
	if wins.Load() != 1 || !c.state.terminal {
		t.Fatal("copied candidate did not share terminal fence")
	}
}

func TestReviewedCodeCandidateCannotLinkRuntime(t *testing.T) {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("source unavailable")
	}
	dir := filepath.Dir(filename)
	root := filepath.Dir(filepath.Dir(dir))
	entries, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal("source unavailable")
	}
	n := 0
	for _, path := range entries {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		n++
		f, e := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if e != nil || filepath.Base(path) != "intent.go" || len(f.Imports) != 1 || f.Imports[0].Name != nil || f.Imports[0].Path.Value != "\"sync\"" {
			t.Fatal("unexpected source shape")
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Name.IsExported() || d.Name.Name == "init" {
					t.Fatal("exposed entry point")
				}
			case *ast.GenDecl:
				if d.Tok == token.VAR {
					t.Fatal("new mutable global")
				}
				for _, s := range d.Specs {
					switch v := s.(type) {
					case *ast.TypeSpec:
						if v.Name.IsExported() {
							t.Fatal("exposed type")
						}
					case *ast.ValueSpec:
						for _, name := range v.Names {
							if name.IsExported() {
								t.Fatal("exposed value")
							}
						}
					}
				}
			}
		}
	}
	if n != 1 {
		t.Fatal("unexpected production source count")
	}
	for _, subtree := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if d.IsDir() {
				if path == dir {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, e := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if e != nil {
				return e
			}
			for _, imp := range f.Imports {
				v, e := strconv.Unquote(imp.Path.Value)
				if e != nil {
					return e
				}
				if v == "github.com/c6svault/cli/internal/otpresultintent" {
					t.Error("runtime linked dormant code intent")
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal("linkage check failed")
		}
	}
}
