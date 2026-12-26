package model

// ProbeFingerprint identifies a live probe finding independently of source
// spans and ephemeral request metadata such as timestamps, request IDs, and
// bearer tokens.
func ProbeFingerprint(ruleID, endpoint, surface, anchor string) string {
	return Fingerprint(ruleID, endpoint, surface, anchor)
}
