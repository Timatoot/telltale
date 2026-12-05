package rules

import (
	"strconv"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
)

// EvaluateTransports reports only configuration evidence on HTTP surfaces.
func EvaluateTransports(transports []model.TransportFact, verify bool) []model.Finding {
	var findings []model.Finding
	for _, t := range transports {
		if t.Kind != "sse" && t.Kind != "streamable_http" {
			continue
		}
		ordinal, _ := strconv.Atoi(t.TransportID[strings.LastIndexByte(t.TransportID, '#')+1:])
		emit := func(id, trigger string) {
			fp := model.TransportFingerprint(id, t.Location.Path, t.Kind, trigger, ordinal)
			f := staticFinding(id, model.ToolFact{}, &t.Location, fp, model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceTreeSitter, Detail: trigger})
			f.SurfaceID = t.TransportID
			if verify {
				f.DynamicStatus = model.NotApplicable
			}
			findings = append(findings, f)
		}
		if !t.BindHostUnresolved {
			host := "localhost"
			if t.BindHost != nil {
				host = *t.BindHost
			}
			switch strings.ToLower(host) {
			case "", "0.0.0.0", "::":
				if !t.AuthDetected {
					emit(unauthExposed, "bind="+host)
				}
			case "localhost", "127.0.0.1", "::1":
				if !t.DNSRebindingProtected {
					emit(dnsRebinding, "missing_host_origin_check")
				}
			}
		}
		if t.WildcardCORS {
			emit(wildcardCORS, "cors=*")
		}
	}
	return findings
}
