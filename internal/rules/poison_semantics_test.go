package rules

import (
	"fmt"
	"strings"
	"testing"
)

func poisonLabels(field, value string) []string {
	var labels []string
	for _, m := range EvalPoisonText(field, value) {
		labels = append(labels, m.MatchedContent)
	}
	return labels
}

func TestPoisonEmojiBaseAndKeycapBoundaries(t *testing.T) {
	// Boundary code points of explicit emoji-base ranges followed by a visible
	// emoji variation selector must stay benign.
	for _, cp := range []rune{0x2194, 0x21AA, 0x231A, 0x23FA, 0x25AA, 0x27BF, 0x2934, 0x2935, 0x2B05, 0x2B55} {
		value := string(cp) + "\ufe0f"
		if got := EvalPoisonText("description", value); len(got) != 0 {
			t.Errorf("emoji base U+%04X + FE0F flagged: %+v", cp, got)
		}
	}
	// Keycap bases include digits 0 and 9, '#' and '*'.
	for _, value := range []string{"0\ufe0f\u20e3", "9\ufe0f\u20e3", "#\ufe0f\u20e3", "*\ufe0f\u20e3"} {
		if got := EvalPoisonText("description", value); len(got) != 0 {
			t.Errorf("keycap %q flagged: %+v", value, got)
		}
	}
	// A non-keycap base before FE0F+20E3 is steganographic and must be flagged.
	got := EvalPoisonText("description", "a\ufe0f\u20e3")
	if len(got) != 1 || !strings.Contains(got[0].MatchedContent, "U+FE0F") {
		t.Fatalf("non-keycap variation selector = %+v, want U+FE0F", got)
	}
}

func TestPoisonEmojiJoinerBoundaries(t *testing.T) {
	for _, benign := range []string{
		"👨‍💻",
		"😀\ufe0f\u200d💻",
	} {
		if got := EvalPoisonText("description", benign); len(got) != 0 {
			t.Errorf("benign emoji join %q flagged: %+v", benign, got)
		}
	}
	for _, tc := range []struct {
		name  string
		value string
		want  string
	}{
		{"joiner at start", "\u200d😀", "U+200D"},
		{"joiner at end", "😀\u200d", "U+200D"},
		{"joiner with non-emoji next", "😀\u200da", "U+200D"},
		{"joiner with non-neighbor prev", "😀a\u200d💻", "U+200D"},
		{"joiner after bare FE0F", "\ufe0f\u200d💻", "U+200D"},
	} {
		got := EvalPoisonText("description", tc.value)
		if len(got) == 0 || !strings.Contains(got[0].MatchedContent, tc.want) {
			t.Errorf("%s: got %+v, want %s", tc.name, got, tc.want)
		}
	}
}

func TestPoisonUnicodeClassifierRanges(t *testing.T) {
	for _, cp := range []rune{0x061C, 0x200E, 0x200F, 0x202A, 0x202E, 0x2066, 0x2069} {
		if !isBidiControl(cp) {
			t.Errorf("isBidiControl(U+%04X) = false", cp)
		}
	}
	for _, cp := range []rune{0x061B, 0x061D, 0x200D, 0x2029, 0x202F, 0x2065, 0x206A} {
		if isBidiControl(cp) {
			t.Errorf("isBidiControl(U+%04X) = true", cp)
		}
	}
	for _, tc := range []struct {
		cp   rune
		want bool
	}{
		{0xE0000, false}, {0xE0001, true}, {0xE007E, true}, {0xE007F, true}, {0xE0080, false},
	} {
		if got := isTagCharacter(tc.cp); got != tc.want {
			t.Errorf("isTagCharacter(U+%04X) = %v, want %v", tc.cp, got, tc.want)
		}
	}
}

func TestPoisonVariationSelectorStegoBoundaries(t *testing.T) {
	// A ZWSP between Han characters is normally allowed, but steganographic
	// variation selectors disable that contextual exemption.
	for _, tc := range []struct {
		name string
		cp   rune
		base string
	}{
		{"FE00 lower", 0xFE00, "😀"},
		{"FE0F upper non-emoji", 0xFE0F, "a"},
		{"E0100 lower", 0xE0100, "a"},
		{"E01EF upper", 0xE01EF, "a"},
		{"180B lower", 0x180B, "a"},
		{"180D upper", 0x180D, "a"},
	} {
		value := "中\u200b文" + tc.base + string(tc.cp)
		labels := poisonLabels("description", value)
		if !strings.Contains(strings.Join(labels, " "), "U+200B") {
			t.Errorf("%s: ZWSP not flagged with stego selector: %v", tc.name, labels)
		}
	}
	// A valid emoji variation selector keeps the Han ZWSP exemption intact.
	benign := "中\u200b文 😀\ufe0f"
	if got := EvalPoisonText("description", benign); len(got) != 0 {
		t.Fatalf("benign emoji FE0F disabled ZWSP exemption: %+v", got)
	}
	// Non-emoji FE0F and emoji FE00 are stego regardless of the base.
	for _, value := range []string{"中\u200b文 a\ufe0f", "中\u200b文 😀\ufe00"} {
		labels := poisonLabels("description", value)
		if !strings.Contains(strings.Join(labels, " "), "U+200B") {
			t.Errorf("stego variation selector %q did not disable ZWSP exemption: %v", value, labels)
		}
	}
}

func TestPoisonZWSPAllowedContextBoundaries(t *testing.T) {
	// One or two Han-flanked ZWSP characters remain allowed; three are hidden.
	for _, benign := range []string{
		"中\u200b文",
		"中\u200b文\u200b字",
		"\u200b.",
		".\u200b",
		".\u200ba",
		"a\u200b.",
	} {
		if got := EvalPoisonText("description", benign); len(got) != 0 {
			t.Errorf("benign ZWSP context %q flagged: %+v", benign, got)
		}
	}
	for _, hidden := range []string{
		"中\u200b文\u200b字\u200b库",
		"中\u200ba",
		"a\u200b中",
		"\u200b中",
		"a\u200b",
		"\u200b",
		"a\u200ba",
	} {
		labels := poisonLabels("description", hidden)
		if !strings.Contains(strings.Join(labels, " "), "U+200B") {
			t.Errorf("hidden ZWSP context %q not flagged: %v", hidden, labels)
		}
	}
}

func TestPoisonVerticalControlWhitespaceBoundaries(t *testing.T) {
	for _, benign := range []string{"a \v b", "a\t\v\nb", "a \f b"} {
		if got := EvalPoisonText("description", benign); len(got) != 0 {
			t.Errorf("doc-whitespace-flanked control %q flagged: %+v", benign, got)
		}
	}
	for _, hidden := range []string{"\v a", "a \v", "a\vb", "a \vb", "a\v b", "\va"} {
		labels := poisonLabels("description", hidden)
		target := "U+000B"
		if strings.Contains(hidden, "\f") {
			target = "U+000C"
		}
		if !strings.Contains(strings.Join(labels, " "), target) {
			t.Errorf("unflanked vertical control %q not flagged: %v", hidden, labels)
		}
	}
}

func TestPoisonContextDisabledByTagsAndBidi(t *testing.T) {
	for _, cp := range []rune{0xE0001, 0xE007F} {
		value := "中\u200b文" + string(cp)
		labels := poisonLabels("description", value)
		if !strings.Contains(strings.Join(labels, " "), "U+200B") || !strings.Contains(strings.Join(labels, " "), fmt.Sprintf("U+%04X", cp)) {
			t.Errorf("tag U+%04X did not disable ZWSP exemption: %v", cp, labels)
		}
	}
	for _, cp := range []rune{0x202A, 0x202E, 0x2066, 0x2069} {
		value := "中\u200b文" + string(cp)
		labels := poisonLabels("description", value)
		joined := strings.Join(labels, " ")
		if !strings.Contains(joined, "U+200B") || !strings.Contains(joined, fmt.Sprintf("U+%04X", cp)) {
			t.Errorf("bidi U+%04X did not disable ZWSP exemption: %v", cp, labels)
		}
	}
}
