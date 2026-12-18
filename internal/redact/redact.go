// Package redact removes secrets and personal details from log lines before
// they leave the machine in a support bundle.
//
// ELI5: before you post a letter about a problem, you black out the house
// keys, passwords and phone numbers in it but keep the story, so whoever
// reads it can still help. The redactor reads one line at a time and keeps
// the line's shape (JSON stays JSON, key=value stays key=value) so the
// reader can still follow what happened:
//
//   - a value whose key names a secret (password, token, secret, cookie,
//     authorization, credential, passcode, claim, private key, API or access
//     key, DSN) becomes "[redacted]". Keys that only name a digest or an
//     identifier of a secret (credential_sha256, token_hash, secret_id) stay,
//     because a digest cannot be turned back into the secret and is what a
//     reader needs to match records;
//   - an Authorization, Cookie or Set-Cookie header's value, "Bearer
//     <token>", a password inside a URL (scheme://user:pass@host),
//     a JSON Web Token, and the secret half of a freightctl link fragment
//     (#share=, #invite=, #register=, #request=, #form=, #package=) are
//     replaced wherever they appear;
//   - every PEM or OpenPGP private key block is dropped, also when it spans
//     lines;
//   - email addresses, which identify people, become "[redacted-email]".
//
// It cannot recognize a secret written with no telling key or shape, such as
// a bare 64-hex-digit credential in free text: freightctl logs SHA-256
// digests in that same shape and they must stay readable. freightctl never
// logs credentials; this is the second lock on the door, for logs from
// proxies, scripts and older builds.
package redact

import (
	"regexp"
	"sort"
	"strings"
)

// Counts tallies the replacements by kind.
type Counts map[string]int

// Kinds lists the kinds Counts may hold, in a stable order.
func (c Counts) Kinds() []string {
	out := make([]string, 0, len(c))
	for k := range c {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Add folds other into c.
func (c Counts) Add(other Counts) {
	for k, v := range other {
		c[k] += v
	}
}

const (
	KindField      = "secret_field"
	KindBearer     = "bearer_token"
	KindURLSecret  = "url_password"
	KindJWT        = "json_web_token"
	KindLink       = "link_secret"
	KindPrivateKey = "private_key"
	KindEmail      = "email_address"
)

// secretKey matches a key that names a secret; digestKey one that only
// names a digest, identifier or measurement of it.
var (
	secretKey = regexp.MustCompile(`(?i)(?:^|[_.\-])(?:authorization|cookie|set[_\-]?cookie|password|passwd|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key|passcode|claim|credential|dsn)s?(?:$|[_.\-])`)
	digestKey = regexp.MustCompile(`(?i)(?:sha256|sha512|hash|digest|fingerprint|_id|ids|count|bytes|seconds|_at|expires|revision|kind|type|state|status|required|allowed)$`)
	jsonPair  = regexp.MustCompile(`"((?:[^"\\]|\\.){1,128})"(\s*:\s*)"((?:[^"\\]|\\.)*)"`)
	textPair  = regexp.MustCompile(`(?i)(^|[\s,;&?{(\[])([A-Za-z0-9_.\-]{1,128})(\s*=\s*)("(?:[^"\\]|\\.)*"|'[^']*'|[^\s&,;)\]}"']+)`)
	header    = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|cookie|set-cookie)(\s*:\s*)([^\r\n]+)`)
	bearer    = regexp.MustCompile(`(?i)\b(bearer)(\s+)[A-Za-z0-9._~+/\-]{16,}=*`)
	urlSecret = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://[^/\s:@"'<>]*):([^@\s/"'<>]+)@`)
	jwt       = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}`)
	link      = regexp.MustCompile(`#(share|invite|register|request|form|package)=((?:[0-9a-fA-F\-]{36}/){2,3})[^\s"'<>&]+`)
	email     = regexp.MustCompile(`[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63})*\.[A-Za-z]{2,24}`)
	keyBegin  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	keyEnd    = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	keyWhole  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
)

func sensitive(key string) bool {
	key = strings.Trim(key, `"' `)
	return secretKey.MatchString(key) && !digestKey.MatchString(key)
}

// Redactor redacts a stream of lines. It remembers whether it is inside a
// private key block that started on an earlier line.
type Redactor struct {
	Counts Counts
	inKey  bool
}

// New returns a Redactor with empty counts.
func New() *Redactor { return &Redactor{Counts: Counts{}} }

// Line returns the redacted line. Inside a multi-line private key block it
// returns "" and keep=false, so the caller drops the line.
func (r *Redactor) Line(line string) (out string, keep bool) {
	if r.inKey {
		if loc := keyEnd.FindStringIndex(line); loc != nil {
			r.inKey = false
			rest, _ := r.Line(line[loc[1]:])
			return rest, strings.TrimSpace(rest) != ""
		}
		return "", false
	}
	line = keyWhole.ReplaceAllStringFunc(line, func(string) string {
		r.Counts[KindPrivateKey]++
		return "[private key redacted]"
	})
	if loc := keyBegin.FindStringIndex(line); loc != nil {
		r.Counts[KindPrivateKey]++
		head, _ := r.Line(line[:loc[0]])
		r.inKey = true
		return head + "[private key redacted]", true
	}
	line = jsonPair.ReplaceAllStringFunc(line, func(m string) string {
		p := jsonPair.FindStringSubmatch(m)
		if !sensitive(p[1]) || p[3] == "" || p[3] == "[redacted]" {
			return m
		}
		r.Counts[KindField]++
		return `"` + p[1] + `"` + p[2] + `"[redacted]"`
	})
	line = header.ReplaceAllStringFunc(line, func(m string) string {
		p := header.FindStringSubmatch(m)
		if p[3] == "[redacted]" {
			return m
		}
		r.Counts[KindField]++
		return p[1] + p[2] + "[redacted]"
	})
	line = textPair.ReplaceAllStringFunc(line, func(m string) string {
		p := textPair.FindStringSubmatch(m)
		if !sensitive(p[2]) || p[4] == "[redacted]" || p[4] == `"[redacted]"` {
			return m
		}
		r.Counts[KindField]++
		return p[1] + p[2] + p[3] + "[redacted]"
	})
	line = bearer.ReplaceAllStringFunc(line, func(m string) string {
		p := bearer.FindStringSubmatch(m)
		r.Counts[KindBearer]++
		return p[1] + p[2] + "[redacted]"
	})
	line = urlSecret.ReplaceAllStringFunc(line, func(m string) string {
		p := urlSecret.FindStringSubmatch(m)
		r.Counts[KindURLSecret]++
		return p[1] + ":[redacted]@"
	})
	line = jwt.ReplaceAllStringFunc(line, func(string) string {
		r.Counts[KindJWT]++
		return "[redacted-jwt]"
	})
	line = link.ReplaceAllStringFunc(line, func(m string) string {
		p := link.FindStringSubmatch(m)
		r.Counts[KindLink]++
		return "#" + p[1] + "=" + p[2] + "[redacted]"
	})
	line = email.ReplaceAllStringFunc(line, func(string) string {
		r.Counts[KindEmail]++
		return "[redacted-email]"
	})
	return line, true
}
