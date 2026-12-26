// Package rawprobe provides telltale's SSRF-hardened raw HTTP/MCP wire client.
//
// It deliberately avoids SDK-style normalization so probes can observe exact
// headers, Host overrides, redirects, and malformed JSON-RPC responses. Only
// the networked `telltale probe` surface may import this package; offline
// static packages must remain free of it.
package rawprobe

// Finalized 2026-07-28 JSON-RPC error codes. All probes must use these
// constants rather than hardcoding integers.
const (
	ErrCodeHeaderMismatch                  = -32020
	ErrCodeMissingRequiredClientCapability = -32021
	ErrCodeUnsupportedProtocolVersion      = -32022
	ErrCodeCallbackEndpointError           = -32027
	ErrCodeInvalidParams                   = -32602
	ErrCodeMethodNotFound                  = -32601
	ErrCodeRetiredURLElicitationRequired   = -32042
)

// Stale pre-finalization draft error codes, retained only so probes can detect
// and flag servers that still emit them under 2026-07-28.
const (
	ErrCodeDraftHeaderMismatch     = -32001
	ErrCodeDraftMissingCapability  = -32003
	ErrCodeDraftUnsupportedVersion = -32004
	ErrCodeDraftCallbackError      = -32015
	ErrCodeDraftResourceNotFound   = -32002
)

// finalizedReplacement maps stale draft codes to their finalized 2026-07-28
// equivalents.
var finalizedReplacement = map[int]int{
	ErrCodeDraftHeaderMismatch:     ErrCodeHeaderMismatch,
	ErrCodeDraftMissingCapability:  ErrCodeMissingRequiredClientCapability,
	ErrCodeDraftUnsupportedVersion: ErrCodeUnsupportedProtocolVersion,
	ErrCodeDraftCallbackError:      ErrCodeCallbackEndpointError,
	ErrCodeDraftResourceNotFound:   ErrCodeInvalidParams,
}

// IsStaleDraftCode reports whether code is a pre-finalization draft error code
// that has a finalized 2026-07-28 replacement.
func IsStaleDraftCode(code int) bool {
	_, ok := finalizedReplacement[code]
	return ok
}

// FinalizedErrorCode returns the finalized 2026-07-28 replacement for a stale
// draft code. ok is false when code is not a known stale draft code.
func FinalizedErrorCode(code int) (finalized int, ok bool) {
	finalized, ok = finalizedReplacement[code]
	return finalized, ok
}

// IsFinalizedWireCode reports whether code is one of the finalized 2026-07-28
// wire error codes defined by this package.
func IsFinalizedWireCode(code int) bool {
	switch code {
	case ErrCodeHeaderMismatch,
		ErrCodeMissingRequiredClientCapability,
		ErrCodeUnsupportedProtocolVersion,
		ErrCodeCallbackEndpointError,
		ErrCodeInvalidParams,
		ErrCodeMethodNotFound,
		ErrCodeRetiredURLElicitationRequired:
		return true
	default:
		return false
	}
}
