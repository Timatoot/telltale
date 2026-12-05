package facts

import (
	"context"

	"github.com/Timatoot/telltale/internal/model"
)

// TransportOptions describes literal settings on one declaration, app, or callback.
type TransportOptions struct {
	Host            *string
	UnknownHost     bool
	Auth, DNS, CORS bool
}

// Bind records explicit listener addresses. Multiple incompatible listeners
// cannot supply a single literal bind_host for a transport declaration.
func (o *TransportOptions) Bind(host *string) {
	if host == nil || (o.Host != nil && *o.Host != *host) {
		o.UnknownHost = true
	}
	o.Host = host
}

func (o *TransportOptions) guards(other TransportOptions) {
	o.Auth = o.Auth || other.Auth
	o.DNS = o.DNS || other.DNS
	o.CORS = o.CORS || other.CORS
}

type transportScope struct {
	TransportOptions
	parents, middleware []uintptr
}

type transportSite struct {
	id   uintptr
	kind string
	loc  model.Location
}

// TransportIndex is local to one parsed file. CST identities associate a
// declaration with its listener and installed middleware, in either source order.
type TransportIndex struct {
	scopes map[uintptr]*transportScope
	sites  []transportSite
}

func (t *TransportIndex) scope(id uintptr) *transportScope {
	if t.scopes == nil {
		t.scopes = make(map[uintptr]*transportScope)
	}
	if t.scopes[id] == nil {
		t.scopes[id] = new(transportScope)
	}
	return t.scopes[id]
}

func (t *TransportIndex) Options(id uintptr) *TransportOptions { return &t.scope(id).TransportOptions }

func (t *TransportIndex) Inherit(id, parent uintptr) {
	if id != 0 && parent != 0 && id != parent {
		s := t.scope(id)
		s.parents = append(s.parents, parent)
	}
}

func (t *TransportIndex) Middleware(id, handler uintptr) {
	if id != 0 && handler != 0 {
		s := t.scope(id)
		s.middleware = append(s.middleware, handler)
	}
}

func (t *TransportIndex) Declare(id uintptr, kind string, loc model.Location) {
	t.sites = append(t.sites, transportSite{id, kind, loc})
}

// A literal on the declaration overrides inherited listener defaults. Conflicting
// inherited hosts stay unresolved. Charge repeated graph visits to the file budget.
func (t *TransportIndex) Finish(ctx context.Context, lang string, remaining *int) []model.TransportFact {
	var out []model.TransportFact
	counts := make(map[string]int)
	for _, site := range t.sites {
		loc, kind := site.loc, site.kind
		counts[kind]++
		fact := model.TransportFact{Kind: kind, Location: loc, TransportID: model.TransportIDForLanguage(lang, loc.Path, kind, counts[kind])}
		*remaining -= 192 + len(fact.TransportID)
		if *remaining < 0 || ctx.Err() != nil {
			return nil
		}
		if kind != "stdio" {
			var options TransportOptions
			direct := t.scopes[site.id]
			override := direct != nil && (direct.Host != nil || direct.UnknownHost)
			seen := make(map[uintptr]bool)
			queue := []uintptr{site.id}
			for len(queue) > 0 {
				id := queue[0]
				queue = queue[1:]
				if seen[id] {
					continue
				}
				seen[id] = true
				s := t.scopes[id]
				if s == nil {
					continue
				}
				*remaining -= 1 + len(s.parents) + len(s.middleware)
				if *remaining < 0 || ctx.Err() != nil {
					return nil
				}
				queue = append(queue, s.parents...)
				options.guards(s.TransportOptions)
				if !override || id == site.id {
					options.UnknownHost = options.UnknownHost || s.UnknownHost
					if s.Host != nil {
						if options.Host != nil && *options.Host != *s.Host {
							options.UnknownHost = true
						}
						options.Host = s.Host
					}
				}
				for _, h := range s.middleware {
					if m := t.scopes[h]; m != nil {
						options.guards(m.TransportOptions)
					}
				}
			}
			fact.BindHostUnresolved = options.UnknownHost
			if !options.UnknownHost && options.Host != nil {
				*remaining -= len(*options.Host)
				if *remaining < 0 || ctx.Err() != nil {
					return nil
				}
				fact.BindHost = options.Host
			}
			fact.AuthDetected, fact.DNSRebindingProtected, fact.WildcardCORS = options.Auth, options.DNS, options.CORS
		}
		out = append(out, fact)
	}
	return out
}
