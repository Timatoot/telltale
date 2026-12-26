package schemalint

import "unicode"

// isInvisibleFormat reports whether r is an invisible format character
// (Unicode category Cf) that can conceal metadata text.
func isInvisibleFormat(r rune) bool {
	return unicode.Is(unicode.Cf, r) && !isBidiControl(r) && (r < 0xE0000 || r > 0xE007F)
}
