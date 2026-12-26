package schemalint

import (
	"regexp/syntax"
)

// CheckPatternReDoS inspects a regular expression string for ReDoS primitives.
// It pre-scans for PCRE backreferences and lookarounds (which Go's
// regexp/syntax rejects), then analyzes the parsed AST for nested unbounded or
// multi-repetition quantifiers and overlapping alternations inside repeating
// quantifiers. The returned reason is one of the stable machine-readable
// tokens documented in the plan.
func CheckPatternReDoS(pattern string) (vulnerable bool, reason string) {
	if pattern == "" {
		return false, ""
	}
	hasBackref, hasLookaround := prescanPCRE(pattern)
	switch {
	case hasBackref:
		return true, "backreference_redos"
	case hasLookaround:
		return true, "lookaround_not_linear_time"
	}
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return false, ""
	}
	if hasNestedRepeatingQuantifier(re) {
		return true, "nested_quantifier_star_height_ge_2"
	}
	if hasOverlappingAlternationInQuantifier(re) {
		return true, "overlapping_alternation_in_quantifier"
	}
	return false, ""
}

func prescanPCRE(pattern string) (backref, lookaround bool) {
	const (
		none = iota
		inClass
	)
	state := none
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if c == '\\' {
			if i+1 >= len(pattern) {
				break
			}
			next := pattern[i+1]
			if state == none {
				if next >= '1' && next <= '9' {
					backref = true
				}
				if next == 'k' && i+2 < len(pattern) && pattern[i+2] == '<' {
					if end := findClosingAngle(pattern, i+3); end > i+3 {
						backref = true
					}
				}
			}
			i++
			continue
		}
		switch state {
		case none:
			if c == '[' {
				state = inClass
				continue
			}
			if c == '(' && i+2 < len(pattern) && pattern[i+1] == '?' {
				switch pattern[i+2] {
				case '=', '!':
					lookaround = true
				case '<':
					if i+3 < len(pattern) && (pattern[i+3] == '=' || pattern[i+3] == '!') {
						lookaround = true
					}
				}
			}
		case inClass:
			if c == ']' {
				state = none
			}
		}
	}
	return backref, lookaround
}

func findClosingAngle(pattern string, start int) int {
	for i := start; i < len(pattern); i++ {
		switch pattern[i] {
		case '>':
			return i
		case '\\':
			i++
		}
	}
	return -1
}

func isRepeatingQuantifier(re *syntax.Regexp) bool {
	if re == nil {
		return false
	}
	switch re.Op {
	case syntax.OpStar, syntax.OpPlus:
		return true
	case syntax.OpRepeat:
		return re.Max == -1 || re.Max >= 2
	default:
		return false
	}
}

func hasNestedRepeatingQuantifier(re *syntax.Regexp) bool {
	if re == nil {
		return false
	}
	if isRepeatingQuantifier(re) && subtreeHasRepeatingQuantifier(re) {
		return true
	}
	for _, sub := range re.Sub {
		if hasNestedRepeatingQuantifier(sub) {
			return true
		}
	}
	return false
}

func subtreeHasRepeatingQuantifier(re *syntax.Regexp) bool {
	for _, sub := range re.Sub {
		if isRepeatingQuantifier(sub) || subtreeHasRepeatingQuantifier(sub) {
			return true
		}
	}
	return false
}

func hasOverlappingAlternationInQuantifier(re *syntax.Regexp) bool {
	if re == nil {
		return false
	}
	if isRepeatingQuantifier(re) {
		if subtreeHasOverlappingAlternation(re) {
			return true
		}
	}
	for _, sub := range re.Sub {
		if hasOverlappingAlternationInQuantifier(sub) {
			return true
		}
	}
	return false
}

func subtreeHasOverlappingAlternation(re *syntax.Regexp) bool {
	for _, sub := range re.Sub {
		if sub.Op == syntax.OpAlternate && overlappingAlternation(sub) {
			return true
		}
		if subtreeHasOverlappingAlternation(sub) {
			return true
		}
	}
	return false
}

type runeInterval struct {
	lo, hi rune
}

type leadingInfo struct {
	intervals []runeInterval
	nullable  bool
}

func overlappingAlternation(re *syntax.Regexp) bool {
	var sets [][]runeInterval
	for _, branch := range re.Sub {
		info := leadingRunes(branch)
		if info.nullable {
			return true
		}
		if len(info.intervals) == 0 {
			continue
		}
		for _, prev := range sets {
			if intervalsOverlap(prev, info.intervals) {
				return true
			}
		}
		sets = append(sets, info.intervals)
	}
	return false
}

func leadingRunes(re *syntax.Regexp) leadingInfo {
	if re == nil {
		return leadingInfo{nullable: true}
	}
	switch re.Op {
	case syntax.OpNoMatch:
		return leadingInfo{}
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return leadingInfo{nullable: true}
	case syntax.OpLiteral:
		if len(re.Rune) == 0 {
			return leadingInfo{nullable: true}
		}
		r := re.Rune[0]
		intervals := []runeInterval{{lo: r, hi: r}}
		if re.Flags&syntax.FoldCase != 0 {
			intervals = foldCaseIntervals(r)
		}
		return leadingInfo{intervals: intervals}
	case syntax.OpCharClass:
		intervals := make([]runeInterval, 0, len(re.Rune)/2)
		for i := 0; i+1 < len(re.Rune); i += 2 {
			intervals = append(intervals, runeInterval{lo: re.Rune[i], hi: re.Rune[i+1]})
		}
		return leadingInfo{intervals: intervals}
	case syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return leadingInfo{intervals: []runeInterval{{lo: 0, hi: 0x10FFFF}}}
	case syntax.OpCapture:
		if len(re.Sub) == 0 {
			return leadingInfo{nullable: true}
		}
		return leadingRunes(re.Sub[0])
	case syntax.OpConcat:
		var merged []runeInterval
		for _, sub := range re.Sub {
			info := leadingRunes(sub)
			merged = append(merged, info.intervals...)
			if !info.nullable {
				return leadingInfo{intervals: merged}
			}
		}
		return leadingInfo{intervals: merged, nullable: true}
	case syntax.OpAlternate:
		var merged []runeInterval
		nullable := false
		for _, sub := range re.Sub {
			info := leadingRunes(sub)
			merged = append(merged, info.intervals...)
			nullable = nullable || info.nullable
		}
		return leadingInfo{intervals: merged, nullable: nullable}
	case syntax.OpQuest, syntax.OpStar:
		if len(re.Sub) == 0 {
			return leadingInfo{nullable: true}
		}
		info := leadingRunes(re.Sub[0])
		info.nullable = true
		return info
	case syntax.OpPlus:
		if len(re.Sub) == 0 {
			return leadingInfo{nullable: true}
		}
		return leadingRunes(re.Sub[0])
	case syntax.OpRepeat:
		if len(re.Sub) == 0 {
			return leadingInfo{nullable: true}
		}
		info := leadingRunes(re.Sub[0])
		if re.Min == 0 {
			info.nullable = true
		}
		return info
	default:
		return leadingInfo{nullable: true}
	}
}

func foldCaseIntervals(r rune) []runeInterval {
	intervals := []runeInterval{{lo: r, hi: r}}
	if r >= 'a' && r <= 'z' {
		upper := r - ('a' - 'A')
		intervals = append(intervals, runeInterval{lo: upper, hi: upper})
	} else if r >= 'A' && r <= 'Z' {
		lower := r + ('a' - 'A')
		intervals = append(intervals, runeInterval{lo: lower, hi: lower})
	}
	return intervals
}

func intervalsOverlap(a, b []runeInterval) bool {
	for _, x := range a {
		for _, y := range b {
			if x.lo <= y.hi && y.lo <= x.hi {
				return true
			}
		}
	}
	return false
}
