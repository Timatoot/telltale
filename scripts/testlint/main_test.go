package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestLintValidPatterns(t *testing.T) {
	root := t.TempDir()
	writeTestFixture(t, root, "sample_test.go", `package sample

import "testing"

func TestDirect(t *testing.T) {
	t.Fatalf("direct failure")
}

func TestHelperCall(t *testing.T) {
	assertValue(t, 1, 1)
}

func TestTransitive(t *testing.T) {
	outerHelper(t)
}

func TestGenericHelper(t *testing.T) {
	genericHelper[int](t, 1)
}

func TestSubtestClosure(t *testing.T) {
	t.Run("sub", func(t *testing.T) {
		if true {
			t.Fatal("nested failure")
		}
	})
}

func TestTBHelper(t *testing.T) {
	tbAssert(t)
}

func TestMain(m *testing.M) {
	m.Run()
}

func assertValue(t *testing.T, got, want int) {
	t.Helper()
	if got != want {
		t.Fatalf("got %d want %d", got, want)
	}
}

func outerHelper(t *testing.T) {
	t.Helper()
	innerHelper(t)
}

func innerHelper(t *testing.T) {
	t.Helper()
	t.Error("inner failure")
}

func genericHelper[T any](t *testing.T, got T) {
	t.Fatalf("generic failure: %v", got)
}

func tbAssert(tb testing.TB) {
	tb.Helper()
	tb.Fatalf("tb failure")
}
`)
	writeTestFixture(t, root, "tagged_static_test.go", `//go:build staticacceptance

package sample

import "testing"

func TestTaggedStatic(t *testing.T) {
	t.Fatal("tagged static failure")
}
`)
	writeTestFixture(t, root, "tagged_integration_test.go", `//go:build integration

package sample

import "testing"

func TestTaggedIntegration(t *testing.T) {
	t.Fatal("tagged integration failure")
}
`)

	report, err := Lint(root, DefaultAllowlist())
	if err != nil {
		t.Fatalf("Lint: %v", err)
	}
	if len(report.Violations) != 0 {
		t.Fatalf("unexpected violations: %+v", report.Violations)
	}
	if report.Stats.Files != 3 {
		t.Fatalf("files = %d, want 3", report.Stats.Files)
	}
	if report.Stats.TestFuncs != 8 {
		t.Fatalf("Test* functions = %d, want 8", report.Stats.TestFuncs)
	}
	if report.Stats.TestMains != 1 {
		t.Fatalf("TestMain count = %d, want 1", report.Stats.TestMains)
	}
}

func TestLintCatchesAssertionFreeTests(t *testing.T) {
	root := t.TempDir()
	writeTestFixture(t, root, "sample_test.go", `package sample

import "testing"

func TestNoAssertion(t *testing.T) {
	t.Log("nothing checked")
}

func TestOnlyHelperWithoutAssertion(t *testing.T) {
	logHelper(t)
}

func TestNoAssertionTagged(t *testing.T) {
	t.Log("tagged but still checked")
}

func logHelper(t *testing.T) {
	t.Helper()
	t.Log("no assertion here")
}
`)
	writeTestFixture(t, root, "tagged_integration_test.go", `//go:build integration

package sample

import "testing"

func TestTaggedNoAssertion(t *testing.T) {
	t.Log("tagged integration but no assertion")
}
`)

	report, err := Lint(root, DefaultAllowlist())
	if err != nil {
		t.Fatalf("Lint: %v", err)
	}
	if len(report.Violations) != 4 {
		t.Fatalf("violations = %d, want 4: %+v", len(report.Violations), report.Violations)
	}
	for _, violation := range report.Violations {
		if violation.Kind != "assertion" {
			t.Errorf("violation kind = %q, want assertion: %+v", violation.Kind, violation)
		}
	}
}

func TestLintCatchesUnauthorizedSkips(t *testing.T) {
	root := t.TempDir()
	fixture := strings.NewReplacer(
		"@SKIP@", "Skip",
		"@SKIPF@", "Skipf",
		"@SKIPNOW@", "SkipNow",
	).Replace(`package sample

import "testing"

func TestSkip(t *testing.T) {
	t.@SKIP@("not allowed")
	t.Fatal("still asserted")
}

func TestSkipf(t *testing.T) {
	t.@SKIPF@("not allowed %d", 1)
	t.Fatal("still asserted")
}

func TestSkipNow(t *testing.T) {
	t.@SKIPNOW@()
	t.Fatal("still asserted")
}

func TestAllowedSkip(t *testing.T) {
	t.@SKIP@("allowed by test allowlist")
	t.Fatal("still asserted")
}
`)
	writeTestFixture(t, root, "sample_test.go", fixture)
	allow := Allowlist{
		Skip: []AllowEntry{{File: "sample_test.go", Func: "TestAllowedSkip", Reason: "unit test fixture"}},
	}
	report, err := Lint(root, allow)
	if err != nil {
		t.Fatalf("Lint: %v", err)
	}
	if len(report.Violations) != 3 {
		t.Fatalf("violations = %d, want 3: %+v", len(report.Violations), report.Violations)
	}
	for _, violation := range report.Violations {
		if violation.Kind != "skip" {
			t.Errorf("violation kind = %q, want skip: %+v", violation.Kind, violation)
		}
	}
	if report.Stats.SkipAllowEntries != 1 || report.Stats.SkipAllowSites != 1 {
		t.Fatalf("skip allow stats = %d entries/%d sites, want 1/1", report.Stats.SkipAllowEntries, report.Stats.SkipAllowSites)
	}
}

func TestLintCatchesUnauthorizedSleep(t *testing.T) {
	root := t.TempDir()
	writeTestFixture(t, root, "sample_test.go", `package sample

import (
	"testing"
	"time"
)

func TestSleep(t *testing.T) {
	time.Sleep(time.Millisecond)
	t.Fatal("asserted")
}

func TestAllowedSleep(t *testing.T) {
	time.Sleep(time.Millisecond)
	t.Fatal("asserted")
}
`)
	report, err := Lint(root, DefaultAllowlist())
	if err != nil {
		t.Fatalf("Lint: %v", err)
	}
	if len(report.Violations) != 2 {
		t.Fatalf("violations = %d, want 2: %+v", len(report.Violations), report.Violations)
	}
	for _, violation := range report.Violations {
		if violation.Kind != "sleep" {
			t.Errorf("violation kind = %q, want sleep: %+v", violation.Kind, violation)
		}
	}

	allow := Allowlist{
		Sleep: []AllowEntry{{File: "sample_test.go", Func: "TestSleep", Reason: "unit test fixture"}},
	}
	allowedReport, err := Lint(root, allow)
	if err != nil {
		t.Fatalf("Lint with allowlist: %v", err)
	}
	if len(allowedReport.Violations) != 1 || allowedReport.Violations[0].Detail != "unauthorized time.Sleep in TestAllowedSleep" {
		t.Fatalf("unexpected violations with allowlist: %+v", allowedReport.Violations)
	}
	if allowedReport.Stats.SleepAllowEntries != 1 || allowedReport.Stats.SleepAllowSites != 1 {
		t.Fatalf("sleep allow stats = %d entries/%d sites, want 1/1", allowedReport.Stats.SleepAllowEntries, allowedReport.Stats.SleepAllowSites)
	}
}
