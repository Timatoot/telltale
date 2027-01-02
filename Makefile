SHELL := /bin/bash

CGO_ENABLED := 1
export CGO_ENABLED

.PHONY: verify-fast verify-full verify-deep

# Fast canonical loop (target: <15s): deterministic unit suite, test-integrity
# linter, and documentation hygiene.
verify-fast:
	go test -count=1 ./...
	go run ./scripts/testlint
	bash scripts/check-docs.sh

# Full canonical loop (target: <60s): race/shuffle unit suite, all build-tag
# lint passes, compile-only tagged checks, test-integrity linter, docs hygiene.
verify-full:
	go test -race -count=1 -shuffle=on ./...
	golangci-lint run ./...
	golangci-lint run --build-tags=staticacceptance ./...
	golangci-lint run --build-tags=integration ./...
	go test -tags=staticacceptance -run='^$$' ./...
	go test -tags=integration -run='^$$' ./...
	go run ./scripts/testlint
	bash scripts/check-docs.sh

# Deep verification: static acceptance suites, scoped mutation baseline, and
# test/corpus diff hygiene review gates.
verify-deep:
	bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration
	bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema
	bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E
	bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus
	go test -tags=staticacceptance -race -count=1 -run 'Test.*ProbeSARIFSchema' ./internal/probe
	bash scripts/check-mutation.sh
	bash scripts/check-test-diff.sh
