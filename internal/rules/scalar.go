package rules

import (
	"strings"
	"unicode"
)

const (
	maxScalarTypeDepth = 8
	maxScalarTypeBytes = 8 << 10
)

type scalarType uint8

const (
	unknownType scalarType = iota
	nullType
	nonStringType
)

func isScalarNonStringType(declaredType string) bool {
	if len(declaredType) > maxScalarTypeBytes {
		return false
	}
	p := scalarTypeParser{rest: declaredType}
	return p.union(0) == nonStringType && strings.TrimSpace(p.rest) == ""
}

type scalarTypeParser struct {
	rest string
}

func (p *scalarTypeParser) take(prefix string) bool {
	p.rest = strings.TrimLeftFunc(p.rest, unicode.IsSpace)
	if rest, ok := strings.CutPrefix(p.rest, prefix); ok {
		p.rest = rest
		return true
	}
	return false
}

func (p *scalarTypeParser) union(depth int) scalarType {
	typ := p.member(depth)
	for typ != unknownType && p.take("|") {
		member := p.member(depth)
		if member == unknownType {
			return unknownType
		}
		typ = max(typ, member)
	}
	return typ
}

func (p *scalarTypeParser) member(depth int) scalarType {
	if depth > maxScalarTypeDepth {
		return unknownType
	}
	p.rest = strings.TrimLeftFunc(p.rest, unicode.IsSpace)
	end := strings.IndexFunc(p.rest, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("[],|", r)
	})
	if end < 0 {
		end = len(p.rest)
	}
	name := p.rest[:end]
	p.rest = p.rest[end:]
	switch name {
	case "int", "float", "bool", "builtins.int", "builtins.float", "builtins.bool",
		"number", "integer", "boolean", "bigint":
		return nonStringType
	case "None", "NoneType", "null", "undefined":
		return nullType
	}
	if unqualified, found := strings.CutPrefix(name, "typing."); found {
		name = unqualified
	} else {
		name = strings.TrimPrefix(name, "typing_extensions.")
	}
	if !p.take("[") {
		return unknownType
	}
	typ := p.union(depth + 1)
	switch name {
	case "Optional":
	case "Union":
		for typ != unknownType && p.take(",") {
			if p.take("]") {
				return typ
			}
			member := p.union(depth + 1)
			if member == unknownType {
				return unknownType
			}
			typ = max(typ, member)
		}
	case "Annotated":
		if typ == unknownType || !p.take(",") || !p.skipMetadata() {
			return unknownType
		}
	default:
		return unknownType
	}
	if !p.take("]") {
		return unknownType
	}
	return typ
}

// Skip the opaque Annotated metadata up to the wrapper's closing bracket.
// Brackets and commas inside a string or a nested expression aren't separators.
func (p *scalarTypeParser) skipMetadata() bool {
	var stack [maxScalarTypeDepth]byte
	closing := stack[:0]
	var quote byte
	for i := 0; i < len(p.rest); i++ {
		ch := p.rest[i]
		if quote != 0 {
			switch ch {
			case '\\':
				i++
			case quote:
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case '[', '(', '{':
			if len(closing) == cap(closing) {
				return false
			}
			open := strings.IndexByte("[({", ch)
			closing = append(closing, "])}"[open])
		case ']', ')', '}':
			if len(closing) == 0 {
				metadata := strings.TrimSpace(p.rest[:i])
				p.rest = p.rest[i:]
				return ch == ']' && metadata != "" && metadata[0] != ','
			}
			last := len(closing) - 1
			if closing[last] != ch {
				return false
			}
			closing = closing[:last]
		}
	}
	return false
}
