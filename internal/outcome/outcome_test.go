package outcome

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const modulePath = "github.com/HaikeiLabs/kei-connector-runtime"

// TestPackageImportsNothingFromInternal pins the leaf-package rule: this
// package must not import anything from this module's internal/ tree, so any
// internal package can take the outcome vocabulary without a dependency
// cycle.
func TestPackageImportsNothingFromInternal(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the outcome package directory")
	}
	dir := filepath.Dir(file)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	fset := token.NewFileSet()
	parsed := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") {
			continue
		}
		path := filepath.Join(dir, name)
		ast, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		parsed++
		for _, imp := range ast.Imports {
			importPath := strings.Trim(imp.Path.Value, `"`)
			if strings.HasPrefix(importPath, modulePath+"/internal/") {
				t.Errorf("%s imports %s: the outcome package must not import internal/ packages", name, importPath)
			}
		}
	}
	if parsed == 0 {
		t.Fatal("parsed no Go files; check the package directory")
	}
}

// TestConstantValues pins the wire vocabulary: these string values are part
// of the diagnostics contract and must not drift.
func TestConstantValues(t *testing.T) {
	if string(OutcomeSuccess) != "success" {
		t.Errorf("OutcomeSuccess = %q, want success", OutcomeSuccess)
	}
	if string(OutcomeError) != "error" {
		t.Errorf("OutcomeError = %q, want error", OutcomeError)
	}
	if string(OutcomeUnknown) != "unknown" {
		t.Errorf("OutcomeUnknown = %q, want unknown", OutcomeUnknown)
	}
	if string(ErrorTimeout) != "timeout" {
		t.Errorf("ErrorTimeout = %q, want timeout", ErrorTimeout)
	}
	if string(ErrorCancelled) != "cancelled" {
		t.Errorf("ErrorCancelled = %q, want cancelled", ErrorCancelled)
	}
	if string(ErrorExecutionFailed) != "execution_failed" {
		t.Errorf("ErrorExecutionFailed = %q, want execution_failed", ErrorExecutionFailed)
	}
	if string(ErrorUnavailable) != "unavailable" {
		t.Errorf("ErrorUnavailable = %q, want unavailable", ErrorUnavailable)
	}
	if string(ErrorUnknown) != "unknown" {
		t.Errorf("ErrorUnknown = %q, want unknown", ErrorUnknown)
	}
}
