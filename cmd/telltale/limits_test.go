package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestInterfileResourceFailures(t *testing.T) {
	for reason, want := range map[string]string{"Timeout": "timeout", "OutOfMemory": "out of memory"} {
		a := fixtureAnalyzer{result: opengrep.Result{ParseErrors: []model.ParseError{{Engine: "opengrep", Reason: reason}}}}
		var stdout, stderr bytes.Buffer
		code := runAudit([]string{"audit", "../../testdata/fixtures/opengrep", "--interfile"}, &stdout, &stderr, a, nil)
		if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", reason, code, stdout.String(), stderr.String())
		}
	}
}
