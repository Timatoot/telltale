// Resource identities are scoped to the registration file, even when the
// callback lives in a different snapshot file.
package facts

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
)

type ResourceIDs struct {
	counts  map[string]int
	unknown int
}

// RFC 6570 simple and reserved expansion, including dotted and percent-encoded varnames.
var templateVariable = regexp.MustCompile(`^[+]?(?:[[:alnum:]_]|%[[:xdigit:]]{2})+(?:\.(?:[[:alnum:]_]|%[[:xdigit:]]{2})+)*$`)

func (ids *ResourceIDs) New(lang, path string, name, uri *string, site *model.Location, readRequest bool) model.ResourceFact {
	r := model.ResourceFact{SourceLocation: site}
	if name != nil {
		r.Name = *name
	}
	key := name
	params := make(map[string]bool)
	if (key != nil && *key == "") || (uri != nil && *uri == "") {
		key = nil
	}
	if uri != nil && *uri != "" {
		key = uri
		r.URITemplate = *uri
		rest := *uri
		for {
			_, after, ok := strings.Cut(rest, "{")
			if !ok {
				break
			}
			var expr string
			expr, rest, ok = strings.Cut(after, "}")
			if !ok {
				break
			}
			if templateVariable.MatchString(expr) {
				params[strings.TrimPrefix(expr, "+")] = true
			}
		}
	}
	if readRequest {
		params["uri"] = true
	}
	for p := range params {
		r.Parameters = append(r.Parameters, p)
	}
	slices.Sort(r.Parameters)
	var ordinal int
	if key == nil {
		ids.unknown++
		ordinal = ids.unknown
	} else {
		if ids.counts == nil {
			ids.counts = make(map[string]int)
		}
		ids.counts[*key]++
		ordinal = ids.counts[*key]
	}
	r.ResourceID = model.ResourceIDForLanguage(lang, path, key, ordinal)
	return r
}

// Exact and prefix guards are kept separately. Ambiguous matches cannot
// establish a handler span. Charge each prefix comparison to the file budget.
type ResourceBranches struct {
	exact, prefixes map[string]*model.Location
}

func (b *ResourceBranches) Add(value string, prefix bool, loc *model.Location) {
	dest := &b.exact
	if prefix {
		dest = &b.prefixes
	}
	if *dest == nil {
		*dest = make(map[string]*model.Location)
	}
	if _, exists := (*dest)[value]; exists {
		loc = nil
	}
	(*dest)[value] = loc
}

func (b *ResourceBranches) MergeFrom(other *ResourceBranches) {
	if other == nil {
		return
	}
	for _, k := range slices.Sorted(maps.Keys(other.exact)) {
		b.Add(k, false, other.exact[k])
	}
	for _, k := range slices.Sorted(maps.Keys(other.prefixes)) {
		b.Add(k, true, other.prefixes[k])
	}
}

func (b *ResourceBranches) Lookup(uri string, remaining *int) *model.Location {
	loc, found := b.exact[uri]
	for _, prefix := range slices.Sorted(maps.Keys(b.prefixes)) {
		candidate := b.prefixes[prefix]
		*remaining -= 1 + min(len(prefix), len(uri))
		if *remaining < 0 {
			return nil
		}
		if strings.HasPrefix(uri, prefix) {
			if found {
				loc = nil
			} else {
				loc = candidate
			}
			found = true
		}
	}
	return loc
}
