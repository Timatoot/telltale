// Package opengrep runs the embedded static analysis rules on an ingest snapshot.
package opengrep

import "embed"

//go:embed rules/python/*.yaml rules/typescript/*.yaml selftest_fixture.py selftest_fixture.ts selftest_fixture.js
var assets embed.FS
