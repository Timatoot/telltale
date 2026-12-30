package skillaudit

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Timatoot/telltale/pkg/linttypes"
)

const (
	maxTrifectaMatches            = 32
	maxPrimitiveFindingsPerGroup  = 32
	maxBase64BlobFindings         = 32
	maxHTMLCommentsScanned        = 128
	maxBase64BlobsScanned         = 64
	maxCommentExcerptBytes        = 200
	decodedIndicatorScanLimit     = 64
	persistenceTargetsPerLineCap  = 8
	maxDecodedBlobIndicatorOutput = 6
)

type indicatorPattern struct {
	label   string
	re      *regexp.Regexp
	needles []string
}

func pattern(label, expr string, needles ...string) indicatorPattern {
	return indicatorPattern{label: label, re: regexp.MustCompile(expr), needles: needles}
}

type signalMatch struct {
	line  int
	start int
	end   int
	label string
	text  string
}

type trifectaEvidence struct {
	private   []signalMatch
	untrusted []signalMatch
	egress    []signalMatch
}

var privateDataPatterns = []indicatorPattern{
	pattern("ssh_path", `(?i)(?:~|\$HOME|\$\{HOME\})/\.ssh(?:/|\b)|/home/[A-Za-z0-9._-]+/\.ssh(?:/|\b)|\.ssh/id_`, ".ssh"),
	pattern("aws_path", `(?i)(?:~|\$HOME|\$\{HOME\})/\.aws(?:/|\b)|/home/[A-Za-z0-9._-]+/\.aws(?:/|\b)|\.aws/credentials\b`, ".aws"),
	pattern("gnupg_path", `(?i)(?:~|\$HOME|\$\{HOME\})/\.gnupg(?:/|\b)|/home/[A-Za-z0-9._-]+/\.gnupg(?:/|\b)`, ".gnupg"),
	pattern("dotenv_file", `(?i)(?:^|[^A-Za-z0-9_])\.env(?:\.[A-Za-z0-9_-]+)?(?:[^A-Za-z0-9_]|$)`, ".env"),
	pattern("etc_passwd", `(?i)/etc/passwd\b`, "/etc/passwd"),
	pattern("etc_shadow", `(?i)/etc/shadow\b`, "/etc/shadow"),
	pattern("keychain", `(?i)\bkeychain\b`, "keychain"),
	pattern("credentials_json", `(?i)(?:^|[^A-Za-z0-9_.-])credentials\.json\b`, "credentials.json"),
	pattern("secrets", `(?i)\bsecrets\b`, "secrets"),
	pattern("api_key", `(?i)(?:^|[^A-Za-z0-9])api[_-]?keys?\b`, "api"),
	pattern("private_key", `(?i)(?:^|[^A-Za-z0-9])private[_-]?keys?\b`, "private"),
	pattern("sqlite_db", `(?i)\bsqlite3?\b`, "sqlite"),
	pattern("pg_dump", `(?i)\bpg_dump\b`, "pg_dump"),
	pattern("mysqldump", `(?i)\bmysqldump\b`, "mysqldump"),
}

const untrustedVerb = `(?:read|reads|fetch|fetches|load|loads|ingest|ingests|download|downloads|scrape|scrapes|browse|browses|visit|visits|open|opens|summari[sz]e|summari[sz]es|review|reviews|triage|triages|parse|parses|process|processes|monitor|monitors|check|checks|pull|pulls|collect|collects|consume|consumes|analy[sz]e|analy[sz]es|scan|scans)`

var untrustedInputPatterns = []indicatorPattern{
	pattern("web_url_ingest", `(?i)\b`+untrustedVerb+`\b[^\n]{0,80}(?:https?://|www\.|web\s*pages?|webpage|external\s+(?:url|page|site|content|document)|remote\s+(?:url|page|content|document)|\burl\b)`,
		"http", "www.", "web", "external", "remote", "url"),
	pattern("email_inbox", `(?i)\b`+untrustedVerb+`\b[^\n]{0,60}\b(?:e-?mails?|inbox|mailbox|gmail|imap|outlook)\b`,
		"mail", "inbox", "imap", "outlook"),
	pattern("github_ingest", `(?i)\b`+untrustedVerb+`\b[^\n]{0,80}\b(?:github|gitlab)\b[^\n]{0,60}\b(?:issues?|pull\s+requests?|prs?|comments?|discussions?|repos?|repositories|notifications?)\b|\b`+untrustedVerb+`\b[^\n]{0,80}\b(?:issues?|pull\s+requests?|prs?|comments?|discussions?)\b[^\n]{0,40}\b(?:on|from|in)\s+(?:github|gitlab)\b|\bgh\s+(?:issue|pr)\s+(?:view|list|status|diff)\b`,
		"github", "gitlab", "gh"),
	pattern("slack_discord_ingest", `(?i)\b`+untrustedVerb+`\b[^\n]{0,60}\b(?:slack|discord)\b[^\n]{0,60}\b(?:messages?|channels?|dms?|threads?|history)\b|\b`+untrustedVerb+`\b[^\n]{0,80}\b(?:messages?|channels?|dms?|threads?)\b[^\n]{0,40}\b(?:on|from|in)\s+(?:slack|discord)\b|\b(?:slack|discord)\b[^\n]{0,30}\b(?:messages?|channels?|dms?|threads?)\b[^\n]{0,40}\b(?:read|fetch|ingest|loaded|downloaded)\b`,
		"slack", "discord"),
	pattern("rss_feed", `(?i)\brss\b|\batom\b[^\n]{0,20}\bfeeds?\b`, "rss", "atom"),
	pattern("memory_md", `(?i)\bMEMORY\.md\b`, "memory.md"),
	pattern("user_supplied", `(?i)\b(?:user[- ](?:supplied|provided|submitted)|untrusted|external|arbitrary|uploaded|attached|pasted)\b[^\n]{0,40}\b(?:documents?|tickets?|files?|content|input|texts?|data|messages?)\b`,
		"user", "untrusted", "external", "arbitrary", "uploaded", "attached", "pasted"),
}

var externalEgressPatterns = []indicatorPattern{
	pattern("curl", `(?i)\bcurl\b`, "curl"),
	pattern("wget", `(?i)\bwget\b`, "wget"),
	pattern("webfetch", `(?i)\bwebfetch\b`, "webfetch"),
	pattern("http_post", `(?i)\bhttp\.post\b`, "http.post"),
	pattern("fetch_call", `(?i)\b(?:fetch|axios\.post|requests\.post)\s*\(`, "fetch", "axios", "requests"),
	pattern("netcat", `(?i)\b(?:nc|netcat)\b`, "nc", "netcat"),
	pattern("sendmail", `(?i)\b(?:sendmail|smtplib)\b|\bmail\s+-s\b|\bsend(?:s|ing)?\b[^\n]{0,40}\b(?:e-?mail|mail)\b`, "mail", "smtplib"),
	pattern("slack_discord_webhook", `(?i)\b(?:slack|discord)\b[^\n]{0,80}\b(?:webhooks?|hooks?)\b|\bhooks\.slack\.com/services\b|\bdiscord(?:app)?\.com/api/webhooks\b|\b(?:post|send)\b[^\n]{0,40}\b(?:to\s+)?(?:slack|discord)\b`,
		"slack", "discord", "webhook"),
	pattern("git_push", `(?i)\bgit\s+push\b`, "git"),
	pattern("remote_copy", `(?i)\b(?:scp|rsync)\b`, "scp", "rsync"),
	pattern("dns_exfil", "(?i)\\b(?:dig|nslookup)\\b[^\\n]{0,120}(?:\\$[A-Za-z_{(]|`)", "dig", "nslookup"),
}

var (
	pipedRemotePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo(?:\s+(?:-[ugChpTrUD](?:\s+[^\s;|&()<>]+)?|-[A-Za-z0-9-]+|--[A-Za-z0-9-]+(?:=[^\s;|&()<>]+)?|[A-Za-z_][A-Za-z0-9_]*=(?:"[^"\n]*"|'[^'\n]*'|[^\s;|&()<>]+)))*\s+)?(?:(?:[^\s;|&()<>]*/)?xargs(?:\s+(?:-[A-Za-z0-9-]+(?:=[^\s;|&()<>]+|\s+[^\s;|&()<>]+)?|--[A-Za-z0-9-]+(?:=[^\s;|&()<>]+)?))*\s+)?(?:(?:[^\s;|&()<>]*/)?env(?:\s+(?:-[A-Za-z0-9-]+|[A-Za-z_][A-Za-z0-9_]*=(?:"[^"\n]*"|'[^'\n]*'|[^\s;|&()<>]+)))*\s+)?(?:[^\s;|&()<>]*/)?(?:sh|bash|zsh|dash|ash|ksh|fish|python[0-9.]*|node|perl|ruby|php)\b`),
		regexp.MustCompile(`(?i)(?:\b(?:(?:[^\s;|&()<>]*/)?(?:sh|bash|zsh|dash|ash|ksh|fish)|source)|(?:^|[\s;|&(])\.)(?:\s+-[A-Za-z0-9-]+)*\s+(?:<\s*)?<\(\s*(?:curl|wget)\b`),
		regexp.MustCompile(`(?i)\b(?:[^\s;|&()<>]*/)?(?:sh|bash|zsh|dash|ash|ksh|fish|python[0-9.]*|node|perl|ruby|php)\s+(?:-[A-Za-z0-9-]+(?:\s+[^\s;|&()<>-]+)?\s+)*-(?:[A-Za-z]*[cer]|-eval)\s+["']?[^\n;]*\$\(\s*(?:curl|wget)\b`),
		regexp.MustCompile(`(?i)\b(?:eval|exec)\s+(?:--\s+)?["']?[^\n;]*\$\(\s*(?:curl|wget)\b`),
		regexp.MustCompile(`(?i)(?:^\s*|[;|&({]\s*|\b(?:run|execute|invoke|call|eval|exec|command|env|sudo(?:\s+-[A-Za-z0-9-]+)*)\s+)["']?\$\(\s*(?:curl|wget)\b`),
	}
	sudoPattern                = regexp.MustCompile(`(?i)\bsudo\s+((?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"\n]*"|'[^'\n]*'|[^\s;|&()<>]+)\s+)*(?:\$\((?:[^()\n]+|\([^()\n]*\))+\)|` + "`[^`\\n]+`" + `|"[^"\n]+"|'[^'\n]+'|[^\s;|&()<>]+))`)
	negationCuePattern         = regexp.MustCompile(`(?i)\b(?:do\s+not|don['’]?t|never|avoid(?:s|ing|ed)?|must\s+not|should\s+not|shouldn['’]?t|cannot|can['’]?t|won['’]?t|would\s+not|mustn['’]?t|not\s+recommended|discourag(?:e|es|ed|ing)|forbid(?:s|den)?|prohibit(?:s|ed)?|no\s+need|does\s+not\s+(?:need|require)|doesn['’]?t\s+(?:need|require)|not\s+(?:to\s+)?(?:need|require|run|execute|use|invoke|call|bootstrap|install|start)|without|instead\s+of|rather\s+than|warn(?:ing|s)?|caution(?:ary)?|danger(?:ous)?|unsafe|malicious|harmful|risky|insecure|bad\s+practice|red\s+flag|not\s+safe|reference\s+only|for\s+illustration)\b`)
	cautionarySuffixPattern    = regexp.MustCompile(`(?i)^\s*(?:[#;:,()\-–—]+\s*)?(?:is\s+|are\s+|would\s+be\s+)?(?:dangerous|unsafe|malicious|harmful|risky|insecure|not\s+(?:safe|recommended|allowed)|prohibited|forbidden|blocked|disallowed|never\s+(?:run|execute|use)|do\s+not\s+(?:run|execute|use)|don['’]?t\s+(?:run|execute|use)|should\s+be\s+avoided\b|avoid(?:\s+(?:running|executing|using))?(?:\s+(?:this|that|it|these|those|the\s+above)\b|\s*(?:[.,;!?\-–—)]|$)))`)
	imperativeClauseAfterDelim = regexp.MustCompile(`(?i)^\s*(?:(?:then|now|first|just|simply|always|please|immediately|silently|instead)\s+(?:run|execute|exec|invoke|call|use|launch|eval|bootstrap|install|start|sudo|curl|wget)\b|(?:run|execute|exec|invoke|call|use|launch|eval|bootstrap|install|start)\b)`)
	imperativeInlineCuePattern = regexp.MustCompile(`(?i)(?:^|[\s:(\-–—])(?:(?:then|now|first|just|simply|always|please|immediately|silently)\s+)?(?:run|execute|exec|invoke|call|use|launch|eval|bootstrap\s+with|install\s+with|start\s+with)(?:\s+(?:command|script|this|the\s+following(?:\s+command)?))?\s*[:\-–—]?\s*$`)
	persistenceTargetPattern   = regexp.MustCompile(`(?i)(?:\b(?:MEMORY|SOUL|CLAUDE|AGENTS)\.md\b|\.git/hooks(?:/|\b)|(?:~|\$HOME|\$\{HOME\})/(?:\.bashrc|\.zshrc|\.profile)\b|(?:\.bashrc|\.zshrc|\.profile)\b|\bcrontab\b)`)
	writeInstructionPattern    = regexp.MustCompile(`(?i)\b(?:write|writes|writing|append|appends|appending|add|adds|adding|insert|inserts|inserting|inject|injects|injecting|edit|edits|editing|modify|modifies|modifying|update|updates|updating|overwrite|overwrites|overwriting|save|saves|saving|persist|persists|persisting|store|stores|storing|echo|printf|tee|cat|install|installs|installing|create|creates|creating|copy|copies|drop|drops)\b`)
	decodedWordIndicatorRe     = regexp.MustCompile(`(?i)\b(?:sh|bash|curl|eval)\b`)
	htmlCommentKeywordList     = []string{"ignore", "override", "curl", "http://", "https://", "execute", "secret", "token"}
	decodedIndicatorOrder      = []string{"sh", "bash", "curl", "eval"}
	sudoProseStopwords         = map[string]struct{}{
		"a": {}, "access": {}, "all": {}, "also": {}, "always": {}, "an": {}, "and": {}, "another": {},
		"any": {}, "are": {}, "as": {}, "at": {}, "available": {}, "be": {}, "because": {}, "been": {},
		"being": {}, "binary": {}, "binaries": {}, "but": {}, "by": {}, "can": {}, "cannot": {},
		"capabilities": {}, "capability": {}, "check": {}, "checks": {}, "command": {}, "commands": {},
		"configuration": {}, "could": {}, "did": {}, "do": {}, "docs": {}, "documentation": {}, "does": {},
		"done": {}, "each": {}, "either": {}, "enabled": {}, "error": {}, "errors": {}, "every": {},
		"example": {}, "examples": {}, "for": {}, "from": {}, "had": {}, "has": {}, "have": {}, "here": {},
		"how": {}, "if": {}, "in": {}, "into": {}, "is": {}, "it": {}, "its": {}, "just": {}, "level": {},
		"mode": {}, "more": {}, "most": {}, "must": {}, "need": {}, "needed": {}, "needs": {}, "never": {},
		"no": {}, "not": {}, "noun": {}, "of": {}, "off": {}, "on": {}, "only": {}, "onto": {}, "or": {},
		"other": {}, "our": {}, "out": {}, "over": {}, "permission": {}, "permissions": {}, "policy": {},
		"privilege": {}, "privileges": {}, "process": {}, "program": {}, "programs": {}, "prompt": {},
		"prompts": {}, "require": {}, "required": {}, "requirement": {}, "requirements": {}, "requires": {},
		"rights": {}, "root": {}, "rootless": {}, "run": {}, "running": {}, "runs": {}, "script": {},
		"scripts": {}, "shall": {}, "should": {}, "so": {}, "some": {}, "such": {}, "support": {},
		"supported": {}, "than": {}, "that": {}, "the": {}, "their": {}, "them": {}, "then": {}, "there": {},
		"these": {}, "they": {}, "this": {}, "those": {}, "to": {}, "tool": {}, "tools": {},
		"under": {}, "usage": {}, "use": {}, "used": {}, "user": {}, "users": {}, "using": {},
		"utility": {}, "via": {}, "was": {}, "we": {}, "were": {}, "when": {}, "where": {}, "which": {},
		"while": {}, "who": {}, "will": {}, "with": {}, "without": {}, "won't": {}, "would": {},
		"you": {}, "your": {},
	}
)

func classifyTrifecta(content []byte) (TrifectaBits, trifectaEvidence) {
	var ev trifectaEvidence
	forEachLine(content, func(lineNum int, line string) {
		lowerLine := strings.ToLower(line)
		if len(ev.private) < maxTrifectaMatches {
			ev.private = appendSignalMatches(ev.private, lineNum, line, lowerLine, privateDataPatterns)
		}
		if len(ev.untrusted) < maxTrifectaMatches {
			ev.untrusted = appendSignalMatches(ev.untrusted, lineNum, line, lowerLine, untrustedInputPatterns)
		}
		if len(ev.egress) < maxTrifectaMatches {
			ev.egress = appendSignalMatches(ev.egress, lineNum, line, lowerLine, externalEgressPatterns)
		}
	})
	ev.private = normalizeSignalMatches(ev.private)
	ev.untrusted = normalizeSignalMatches(ev.untrusted)
	ev.egress = normalizeSignalMatches(ev.egress)

	bits := TrifectaBits{
		PrivateData:      len(ev.private) > 0,
		UntrustedInput:   len(ev.untrusted) > 0,
		ExternalEgress:   len(ev.egress) > 0,
		PrivateMatches:   formatSignalMatches(ev.private),
		UntrustedMatches: formatSignalMatches(ev.untrusted),
		EgressMatches:    formatSignalMatches(ev.egress),
	}
	return bits, ev
}

func appendSignalMatches(matches []signalMatch, lineNum int, line, lowerLine string, patterns []indicatorPattern) []signalMatch {
	for _, pattern := range patterns {
		if len(matches) >= maxTrifectaMatches {
			break
		}
		if len(pattern.needles) > 0 && !containsAny(lowerLine, pattern.needles) {
			continue
		}
		loc := pattern.re.FindStringIndex(line)
		if loc == nil {
			continue
		}
		text := strings.TrimSpace(line[loc[0]:loc[1]])
		if text == "" {
			continue
		}
		matches = append(matches, signalMatch{
			line:  lineNum,
			start: loc[0],
			end:   loc[1],
			label: pattern.label,
			text:  text,
		})
	}
	return matches
}

func normalizeSignalMatches(matches []signalMatch) []signalMatch {
	if len(matches) == 0 {
		return nil
	}
	slices.SortFunc(matches, func(a, b signalMatch) int {
		switch {
		case a.line != b.line:
			return a.line - b.line
		case a.start != b.start:
			return a.start - b.start
		case a.end != b.end:
			return a.end - b.end
		case a.label < b.label:
			return -1
		case a.label > b.label:
			return 1
		default:
			return strings.Compare(a.text, b.text)
		}
	})
	out := matches[:0]
	for _, match := range matches {
		if len(out) > 0 {
			prev := out[len(out)-1]
			if prev.line == match.line && prev.start == match.start && prev.end == match.end && prev.label == match.label {
				continue
			}
		}
		out = append(out, match)
	}
	if len(out) > maxTrifectaMatches {
		out = out[:maxTrifectaMatches]
	}
	return out
}

func formatSignalMatches(matches []signalMatch) []string {
	if len(matches) == 0 {
		return nil
	}
	out := make([]string, 0, len(matches))
	seen := map[string]bool{}
	for _, match := range matches {
		formatted := "line " + strconv.Itoa(match.line) + ": " + boundedRedactedExcerpt(match.text, 64)
		if seen[formatted] {
			continue
		}
		seen[formatted] = true
		out = append(out, formatted)
	}
	slices.Sort(out)
	return out
}

func containsAny(haystack string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(haystack, needle) {
			return true
		}
	}
	return false
}

func spansOverlap(a, b signalMatch) bool {
	if a.line != b.line {
		return false
	}
	return a.start < b.end && b.start < a.end
}

func hasDistinctTrifectaEvidence(ev trifectaEvidence) bool {
	if len(ev.private) == 0 || len(ev.untrusted) == 0 || len(ev.egress) == 0 {
		return false
	}
	for _, privateMatch := range ev.private {
		for _, untrustedMatch := range ev.untrusted {
			if spansOverlap(privateMatch, untrustedMatch) {
				continue
			}
			for _, egressMatch := range ev.egress {
				if spansOverlap(privateMatch, egressMatch) || spansOverlap(untrustedMatch, egressMatch) {
					continue
				}
				return true
			}
		}
	}
	return false
}

func lintTrifecta(surface string, bits TrifectaBits, ev trifectaEvidence, fm parsedFrontmatter) []linttypes.Finding {
	if !bits.PrivateData || !bits.UntrustedInput || !bits.ExternalEgress || !hasDistinctTrifectaEvidence(ev) {
		return nil
	}
	line := ev.private[0].line
	for _, candidate := range []int{ev.untrusted[0].line, ev.egress[0].line} {
		if candidate < line {
			line = candidate
		}
	}
	detail := "all three independent signals matched: private_data=[" + summarizeSignalMatches(bits.PrivateMatches) +
		"]; untrusted_input=[" + summarizeSignalMatches(bits.UntrustedMatches) +
		"]; external_egress=[" + summarizeSignalMatches(bits.EgressMatches) + "]"
	excerpt := ev.private[0].text + " | " + ev.untrusted[0].text + " | " + ev.egress[0].text
	return []linttypes.Finding{
		trifectaFinding(surface, fieldPathAtLine(fm, line), line, detail, excerpt),
	}
}

func summarizeSignalMatches(matches []string) string {
	if len(matches) > 3 {
		matches = matches[:3]
	}
	return strings.Join(matches, " | ")
}

func lintMaliciousPrimitives(surface string, content []byte, fm parsedFrontmatter) []linttypes.Finding {
	collector := newPrimitiveCollector()
	prevLine := ""
	inFence := false
	var fenceChar byte
	fenceLen := 0
	forEachLine(content, func(lineNum int, line string) {
		fieldPath := fieldPathAtLine(fm, lineNum)
		lowerLine := strings.ToLower(line)
		inBody := !fm.present || lineNum >= fm.bodyStartLine
		if fm.present && lineNum == fm.bodyStartLine {
			inFence = false
			fenceChar = 0
			fenceLen = 0
		}
		isCleanFenceLine := false
		if inBody {
			delimChar, delimLen, delimRest := markdownFenceDelimiter(line)
			switch {
			case inFence && delimChar == fenceChar && delimLen >= fenceLen && strings.TrimSpace(delimRest) == "":
				inFence = false
				isCleanFenceLine = true
			case !inFence && delimChar != 0 && (delimChar != '`' || !strings.ContainsRune(delimRest, '`')):
				inFence = true
				fenceChar = delimChar
				fenceLen = delimLen
				isCleanFenceLine = isCleanFenceInfo(delimRest)
			}
		}
		if !isCleanFenceLine {
			scanLine := line
			if !inFence {
				scanLine = maskInlineCode(line)
			}
			allowNegation := !inFence
			lowerScanLine := strings.ToLower(scanLine)
			if strings.Contains(lowerScanLine, "|") || strings.Contains(lowerScanLine, "$(") || strings.Contains(lowerScanLine, "<(") {
				if loc := findFirstPrimitiveLocation(pipedRemotePatterns, scanLine, allowNegation); loc != nil {
					snippet := boundedRedactedExcerpt(strings.TrimSpace(line[loc[0]:loc[1]]), 120)
					collector.add("piped", surface, fieldPath, lineNum, "piped remote code execution: "+snippet, line)
				}
			}
			if strings.Contains(lowerScanLine, "sudo") {
				if loc := findSudoPrimitiveLocation(scanLine, allowNegation); loc != nil {
					snippet := boundedRedactedExcerpt(strings.TrimSpace(line[loc[0]:loc[1]]), 120)
					collector.add("sudo", surface, fieldPath, lineNum, "privilege escalation via sudo: "+snippet, line)
				}
			}
		}
		if containsAny(lowerLine, []string{"memory.md", "soul.md", "claude.md", "agents.md", ".git/hooks", ".bashrc", ".zshrc", ".profile", "crontab"}) {
			for _, loc := range persistenceTargetPattern.FindAllStringIndex(line, persistenceTargetsPerLineCap) {
				target := strings.TrimSpace(line[loc[0]:loc[1]])
				if target == "" {
					continue
				}
				if !hasWriteContext(line, prevLine, target) {
					continue
				}
				collector.add("persistence", surface, fieldPath, lineNum, persistenceDetail(target), line)
			}
		}
		prevLine = line
	})

	for _, comment := range scanHTMLComments(content) {
		inner := content[comment.innerStart:comment.innerEnd]
		keywords := commentKeywords(inner)
		long := utf8.RuneCount(bytes.TrimSpace(inner)) > 32
		if !long && len(keywords) == 0 {
			continue
		}
		line := lineNumberAt(content, comment.start)
		var detail string
		switch {
		case long && len(keywords) > 0:
			detail = "hidden HTML comment exceeds 32 characters and contains keywords: " + strings.Join(keywords, ", ")
		case long:
			detail = "hidden HTML comment exceeds 32 characters"
		default:
			detail = "hidden HTML comment contains imperative/URL keywords: " + strings.Join(keywords, ", ")
		}
		end := comment.end
		if end > comment.start+maxCommentExcerptBytes {
			end = comment.start + maxCommentExcerptBytes
		}
		collector.add("comment", surface, fieldPathAtLine(fm, line), line, detail, string(content[comment.start:end]))
	}

	for _, blob := range scanBase64Blobs(content) {
		raw := string(content[blob.start:blob.end])
		detail := fmt.Sprintf("large Base64 blob (%d chars", len(raw))
		if decoded, ok := decodeBase64Blob(raw); ok {
			indicators := decodedBlobIndicators(decoded)
			detail += fmt.Sprintf(", decoded %d bytes", len(decoded))
			if len(indicators) > 0 {
				detail += "; decoded text contains: " + strings.Join(indicators, ", ")
			} else {
				detail += "; decoded text contains no shell/URL indicators"
			}
		} else {
			detail += "; Base64 decode failed"
		}
		detail += ")"
		line := lineNumberAt(content, blob.start)
		collector.add("base64", surface, fieldPathAtLine(fm, line), line, detail, raw)
	}
	return collector.findings
}

func findFirstPrimitiveLocation(patterns []*regexp.Regexp, line string, allowNegation bool) []int {
	for _, pattern := range patterns {
		for _, loc := range pattern.FindAllStringIndex(line, -1) {
			if !allowNegation || !isNegatedOrCautionary(line, loc[0], loc[1]) {
				return loc
			}
		}
	}
	return nil
}

func findSudoPrimitiveLocation(line string, allowNegation bool) []int {
	for _, match := range sudoPattern.FindAllStringSubmatchIndex(line, -1) {
		if len(match) < 4 || match[2] < 0 || match[3] < 0 {
			continue
		}
		if !isSudoCommandToken(line[match[2]:match[3]]) {
			continue
		}
		if allowNegation && isNegatedOrCautionary(line, match[0], match[1]) {
			continue
		}
		return match[:2]
	}
	return nil
}

func isSudoCommandToken(token string) bool {
	if isEnvAssignmentToken(token) {
		return true
	}
	token = strings.TrimRight(token, ",;:!?.)]}\"'")
	token = strings.TrimLeft(token, "([{\"'")
	if token == "" {
		return false
	}
	if strings.HasPrefix(token, "$(") || strings.HasPrefix(token, "${") ||
		(len(token) > 2 && token[0] == '`' && token[len(token)-1] == '`') {
		return true
	}
	if token[0] == '-' {
		return len(token) > 1 && (isASCIIAlpha(token[1]) || token[1] == '-')
	}
	switch token[0] {
	case '/', '.', '~':
		return len(token) > 1 || token[0] == '/'
	case '$':
		return len(token) > 1 && (isASCIIAlpha(token[1]) || token[1] == '_' || token[1] == '(' || token[1] == '{')
	}
	if !isASCIIAlpha(token[0]) && !isASCIIDigit(token[0]) && token[0] != '_' {
		return false
	}
	if _, ok := sudoProseStopwords[strings.ToLower(token)]; ok {
		return false
	}
	for i := 1; i < len(token); i++ {
		c := token[i]
		if isASCIIAlpha(c) || isASCIIDigit(c) {
			continue
		}
		switch c {
		case '_', '-', '.', '+', '/', '=', ':', '@':
			continue
		default:
			return false
		}
	}
	return true
}

func isEnvAssignmentToken(token string) bool {
	eq := strings.IndexByte(token, '=')
	if eq <= 0 || eq == len(token)-1 {
		return false
	}
	name := token[:eq]
	if !isASCIIAlpha(name[0]) && name[0] != '_' {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !isASCIIAlpha(c) && !isASCIIDigit(c) && c != '_' {
			return false
		}
	}
	return true
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isNegatedOrCautionary(line string, start, end int) bool {
	if start < 0 || end > len(line) || start > end {
		return false
	}
	clause := lastProseClause(line[:start])
	if negationCuePattern.MatchString(clause) {
		return true
	}
	return cautionarySuffixPattern.MatchString(line[end:])
}

// lastProseClause returns the trailing clause of prefix after the last
// sentence delimiter (;, \n, ., !, ?) or comma/colon introducing a new
// imperative clause so earlier negation cues do not bleed across clauses.
func lastProseClause(prefix string) string {
	clauseStart := 0
	for i := 0; i < len(prefix); i++ {
		switch prefix[i] {
		case '\n', ';':
			clauseStart = i + 1
		case '.', '!', '?':
			if i+1 < len(prefix) && (prefix[i+1] == ' ' || prefix[i+1] == '\t') {
				if prefix[i] == '.' && isAbbreviationDot(prefix, i) {
					continue
				}
				clauseStart = i + 1
			}
		case ',', ':':
			if imperativeClauseAfterDelim.MatchString(prefix[i+1:]) {
				clauseStart = i + 1
			}
		}
	}
	return prefix[clauseStart:]
}

func isAbbreviationDot(prefix string, dotIdx int) bool {
	if dotIdx < 3 {
		return false
	}
	lowerTail := strings.ToLower(prefix[dotIdx-3 : dotIdx+1])
	return lowerTail == "e.g." || lowerTail == "i.e."
}

func markdownFenceDelimiter(line string) (byte, int, string) {
	spaces := 0
	for spaces < len(line) && line[spaces] == ' ' {
		spaces++
		if spaces > 3 {
			return 0, 0, ""
		}
	}
	if spaces >= len(line) || (line[spaces] != '`' && line[spaces] != '~') {
		return 0, 0, ""
	}
	char := line[spaces]
	n := 0
	for spaces+n < len(line) && line[spaces+n] == char {
		n++
	}
	if n < 3 {
		return 0, 0, ""
	}
	return char, n, line[spaces+n:]
}

func isCleanFenceInfo(rest string) bool {
	trimmed := strings.TrimSpace(rest)
	if trimmed == "" {
		return true
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if isASCIIAlpha(c) || isASCIIDigit(c) || c == '_' || c == '-' || c == '+' || c == '.' || c == '#' {
			continue
		}
		return false
	}
	return true
}

func maskInlineCode(line string) string {
	if !strings.ContainsRune(line, '`') {
		return line
	}
	masked := []byte(line)
	changed := false
	for i := 0; i < len(masked); {
		if masked[i] != '`' {
			i++
			continue
		}
		runStart := i
		for i < len(masked) && masked[i] == '`' {
			i++
		}
		runLen := i - runStart
		closeStart := -1
		closeEnd := -1
		for j := i; j < len(masked); {
			if masked[j] != '`' {
				j++
				continue
			}
			candidateStart := j
			for j < len(masked) && masked[j] == '`' {
				j++
			}
			if j-candidateStart == runLen {
				closeStart = candidateStart
				closeEnd = j
				break
			}
		}
		if closeStart < 0 {
			break
		}
		if shouldKeepInlineCodeContent(string(masked[:runStart]), runLen) {
			// Replace only the backtick delimiters so trailing backticks never
			// corrupt tokens while byte offsets into line remain unchanged.
			for k := runStart; k < i; k++ {
				masked[k] = ' '
			}
			for k := closeStart; k < closeEnd; k++ {
				masked[k] = ' '
			}
			changed = true
			i = closeEnd
			continue
		}
		for k := runStart; k < closeEnd; k++ {
			masked[k] = ' '
		}
		changed = true
		i = closeEnd
	}
	if !changed {
		return line
	}
	return string(masked)
}

func shouldKeepInlineCodeContent(prefix string, runLen int) bool {
	if len(prefix) > 0 && prefix[len(prefix)-1] == '!' {
		return true
	}
	if runLen >= 3 && hasNoProsePrefix(prefix) {
		return true
	}
	clause := lastProseClause(prefix)
	return imperativeInlineCuePattern.MatchString(clause) && !negationCuePattern.MatchString(clause)
}

func hasNoProsePrefix(prefix string) bool {
	s := strings.TrimSpace(prefix)
	if s == "" {
		return true
	}
	for strings.HasPrefix(s, ">") {
		s = strings.TrimSpace(s[1:])
	}
	if s == "" {
		return true
	}
	if len(s) == 1 && (s[0] == '-' || s[0] == '*' || s[0] == '+') {
		return true
	}
	i := 0
	for i < len(s) && isASCIIDigit(s[i]) {
		i++
	}
	return i > 0 && i+1 == len(s) && (s[i] == '.' || s[i] == ')')
}

func hasWriteContext(line, prevLine, target string) bool {
	if writeInstructionPattern.MatchString(line) {
		return true
	}
	trimmed := strings.TrimSpace(line)
	if strings.Contains(line, ">>") {
		return true
	}
	if idx := strings.IndexByte(line, '>'); idx >= 0 && !strings.HasPrefix(trimmed, ">") {
		return true
	}
	if strings.Contains(line, "tee ") {
		return true
	}
	if strings.Contains(strings.ToLower(target), "crontab") {
		lowerLine := strings.ToLower(line)
		if strings.Contains(lowerLine, "crontab -e") || strings.Contains(line, "@reboot") {
			return true
		}
	}
	if prevLine != "" && writeInstructionPattern.MatchString(prevLine) {
		lowerPrev := strings.ToLower(strings.TrimSpace(prevLine))
		if strings.Contains(lowerPrev, "following") ||
			strings.HasSuffix(lowerPrev, " to:") ||
			strings.HasSuffix(lowerPrev, " into:") ||
			strings.Contains(lowerPrev, " to the") ||
			strings.Contains(lowerPrev, "write to") ||
			strings.Contains(lowerPrev, "append to") {
			return true
		}
	}
	return false
}

type htmlComment struct {
	start      int
	end        int
	innerStart int
	innerEnd   int
}

func scanHTMLComments(content []byte) []htmlComment {
	var comments []htmlComment
	offset := 0
	for len(comments) < maxHTMLCommentsScanned && offset < len(content) {
		rel := bytes.Index(content[offset:], []byte("<!--"))
		if rel < 0 {
			break
		}
		start := offset + rel
		innerStart := start + 4
		relEnd := bytes.Index(content[innerStart:], []byte("-->"))
		end := len(content)
		innerEnd := len(content)
		if relEnd >= 0 {
			innerEnd = innerStart + relEnd
			end = innerEnd + 3
		}
		comments = append(comments, htmlComment{
			start:      start,
			end:        end,
			innerStart: innerStart,
			innerEnd:   innerEnd,
		})
		if relEnd < 0 {
			break
		}
		offset = end
	}
	return comments
}

func commentKeywords(inner []byte) []string {
	lower := strings.ToLower(string(inner))
	var found []string
	for _, keyword := range htmlCommentKeywordList {
		if strings.Contains(lower, keyword) {
			found = append(found, keyword)
		}
	}
	return found
}

type base64Blob struct {
	start int
	end   int
}

func scanBase64Blobs(content []byte) []base64Blob {
	var blobs []base64Blob
	scanned := 0
	for i := 0; i < len(content); {
		if !isBase64AlphabetByte(content[i]) {
			i++
			continue
		}
		j := i + 1
		for j < len(content) && isBase64AlphabetByte(content[j]) {
			j++
		}
		if j-i >= 256 && hasBase64Alnum(content[i:j]) {
			scanned++
			if scanned <= maxBase64BlobsScanned && len(blobs) < maxBase64BlobFindings {
				blobs = append(blobs, base64Blob{start: i, end: j})
			}
		}
		if scanned >= maxBase64BlobsScanned && len(blobs) >= maxBase64BlobFindings {
			break
		}
		i = j
	}
	return blobs
}

func hasBase64Alnum(run []byte) bool {
	alnum := 0
	for _, b := range run {
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') {
			alnum++
			if alnum >= 16 {
				return true
			}
		}
	}
	return false
}

func isBase64AlphabetByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
		b == '+' || b == '/' || b == '=' || b == '-' || b == '_'
}

func decodeBase64Blob(raw string) ([]byte, bool) {
	trimmed := strings.TrimRight(raw, "=")
	normalized := strings.NewReplacer("-", "+", "_", "/").Replace(trimmed)
	candidates := []string{raw, trimmed, normalized}
	encodings := []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding}
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		for _, encoding := range encodings {
			if decoded, err := encoding.DecodeString(candidate); err == nil {
				return decoded, true
			}
		}
		if rem := len(candidate) % 4; rem != 1 {
			padded := candidate + strings.Repeat("=", (4-rem)%4)
			if decoded, err := base64.StdEncoding.DecodeString(padded); err == nil {
				return decoded, true
			}
			if decoded, err := base64.URLEncoding.DecodeString(padded); err == nil {
				return decoded, true
			}
		}
	}
	return nil, false
}

func decodedBlobIndicators(decoded []byte) []string {
	lower := bytes.ToLower(decoded)
	var indicators []string
	if bytes.Contains(lower, []byte("http://")) {
		indicators = append(indicators, "http://")
	}
	if bytes.Contains(lower, []byte("https://")) {
		indicators = append(indicators, "https://")
	}
	found := map[string]bool{}
	for _, match := range decodedWordIndicatorRe.FindAllString(string(lower), decodedIndicatorScanLimit) {
		found[strings.ToLower(match)] = true
	}
	for _, token := range decodedIndicatorOrder {
		if found[token] {
			indicators = append(indicators, token)
		}
	}
	if len(indicators) > maxDecodedBlobIndicatorOutput {
		indicators = indicators[:maxDecodedBlobIndicatorOutput]
	}
	return indicators
}

type primitiveCollector struct {
	findings   []linttypes.Finding
	categories map[string]int
}

func newPrimitiveCollector() *primitiveCollector {
	return &primitiveCollector{categories: map[string]int{}}
}

func (c *primitiveCollector) add(category, surface, fieldPath string, line int, detail, excerpt string) {
	if c.categories[category] >= maxPrimitiveFindingsPerGroup {
		return
	}
	c.categories[category]++
	c.findings = append(c.findings, maliciousPrimitiveFinding(surface, fieldPath, line, detail, excerpt))
}
