// Package opengrep runs the embedded static analysis rules on an ingest snapshot.
package opengrep

import "embed"

//go:embed rules/python/*.yaml rules/typescript/*.yaml selftest_fixture.py selftest_fixture.ts selftest_fixture.js selftest_interfile_*.py selftest_interfile_*.ts
var assets embed.FS
