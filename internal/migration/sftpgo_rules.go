package migration

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/store"
)

// SFTPGo event triggers and action types used by the translation (SFTPGo
// Community 2.7 dataprovider constants).
const (
	sftpgoFilesystemTrigger = 1
	sftpgoHTTPAction        = 1
	sftpgoEmailAction       = 3
)

// NotificationDraft is one SFTPGo upload rule's HTTP action, translated for
// one imported account into a freightctl notification subscription request.
// The request is complete except for what NeedsInput lists, which only the
// operator can supply (the receiver's trusted address, its CA and a new
// signing secret shared with the receiver).
type NotificationDraft struct {
	SourceRule    string                          `json:"source_rule"`
	SourceAction  string                          `json:"source_action"`
	User          string                          `json:"user,omitempty"`
	Disposition   string                          `json:"disposition"` // draft_needs_input or unsupported
	Reason        string                          `json:"reason,omitempty"`
	Request       *store.NotificationSubscription `json:"request,omitempty"`
	NeedsInput    []string                        `json:"needs_input,omitempty"`
	NotTranslated []string                        `json:"not_translated,omitempty"`
}

type sftpgoPattern struct {
	Pattern string `json:"pattern"`
	Inverse bool   `json:"inverse_match"`
}

type sftpgoRuleDetail struct {
	Name       string `json:"name"`
	Status     *int   `json:"status"`
	Trigger    int    `json:"trigger"`
	Conditions struct {
		FSEvents []string `json:"fs_events"`
		Options  struct {
			Names     []sftpgoPattern `json:"names"`
			Groups    []sftpgoPattern `json:"group_names"`
			Roles     []sftpgoPattern `json:"role_names"`
			FSPaths   []sftpgoPattern `json:"fs_paths"`
			Protocols []string        `json:"protocols"`
			MinSize   int64           `json:"min_size"`
			MaxSize   int64           `json:"max_size"`
		} `json:"options"`
	} `json:"conditions"`
	Actions []*sftpgoActionLink `json:"actions"`
}

type sftpgoActionDetail struct {
	Name    string `json:"name"`
	Type    int    `json:"type"`
	Options struct {
		Email struct {
			Recipients  []string `json:"recipients"`
			Bcc         []string `json:"bcc"`
			Subject     string   `json:"subject"`
			Body        string   `json:"body"`
			Attachments []string `json:"attachments"`
			ContentType int      `json:"content_type"`
		} `json:"email_config"`
		HTTP struct {
			Endpoint      string            `json:"endpoint"`
			Method        string            `json:"method"`
			Username      string            `json:"username"`
			Headers       []json.RawMessage `json:"headers"`
			Body          string            `json:"body"`
			Parts         []json.RawMessage `json:"parts"`
			Query         []json.RawMessage `json:"query_parameters"`
			SkipTLSVerify bool              `json:"skip_tls_verify"`
		} `json:"http_config"`
	} `json:"options"`
}

type target struct {
	folder, regex string
	recursive     bool
}

// translateSFTPGoEmail turns an email action into one mail subscription
// draft per recipient, per covered user and path. The relay, its CA, the
// sender address and any sign-in are the operator's to supply; templates,
// copies and attachments are not reproduced (freightctl never mails file
// contents).
func translateSFTPGoEmail(source, actionSource string, a sftpgoActionDetail, link *sftpgoActionLink, reason string, common []string,
	names []sftpgoPattern, users []string, targetRoot string, targets []target) []NotificationDraft {
	e := a.Options.Email
	draft := NotificationDraft{SourceRule: source, SourceAction: actionSource, Disposition: "unsupported"}
	switch {
	case reason != "":
		draft.Reason = reason
	case link.Options.Failure:
		draft.Reason = "failure_actions_have_no_mapping"
	case len(e.Recipients) == 0:
		draft.Reason = "email_without_recipients"
	}
	if draft.Reason != "" {
		return []NotificationDraft{draft}
	}
	notTranslated := append([]string(nil), common...)
	if e.Subject != "" || e.Body != "" || e.ContentType != 0 {
		notTranslated = append(notTranslated, "the subject and body templates (freightctl sends its own plain-text note: path, file id, size, SHA-256)")
	}
	if len(e.Bcc) > 0 {
		notTranslated = append(notTranslated, "blind copies (subscribe each address instead)")
	}
	if len(e.Attachments) > 0 {
		notTranslated = append(notTranslated, "attachments (freightctl never mails file contents; fetching is a separate, authorized step)")
	}
	if link.Options.Synchronous || link.Options.StopOnError {
		notTranslated = append(notTranslated, "synchronous execution (freightctl notifies after the file is safely stored, never blocking the upload)")
	}
	needs := []string{"mail.address, server_name, ca_reference and ca_sha256: the relay and the CA its certificate chains to",
		"mail.from: the sender address", "mail.starttls, user, password_reference and password_sha256 when the relay needs submission with sign-in"}
	var out []NotificationDraft
	for _, user := range users {
		if !matchesPattern(names, user) {
			continue
		}
		for _, to := range e.Recipients {
			if strings.Contains(to, "{{") || !strings.Contains(to, "@") || strings.ContainsAny(to, " <>") {
				d := draft
				d.User, d.Reason = user, "email_recipient_is_a_template_or_not_an_address"
				out = append(out, d)
				continue
			}
			for _, tg := range targets {
				d := draft
				d.User, d.Disposition, d.NeedsInput, d.NotTranslated = user, "draft_needs_input", needs, notTranslated
				d.Request = &store.NotificationSubscription{Folder: path.Join(targetRoot, user, tg.folder), Recursive: tg.recursive, FilenameRegex: tg.regex,
					Mail: &store.NotificationMail{To: strings.ToLower(to)}}
				out = append(out, d)
			}
		}
	}
	return out
}

// globSegment turns one SFTPGo glob segment (*, ?, [...]) into an anchored
// regular expression, or reports that it cannot.
func globSegment(glob string) (string, bool) {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(glob); i++ {
		switch c := glob[i]; c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		case '[', ']', '\\':
			return "", false
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return b.String(), true
}

func matchesPattern(patterns []sftpgoPattern, name string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, p := range patterns {
		if ok, _ := path.Match(p.Pattern, name); ok != p.Inverse {
			return true
		}
	}
	return false
}

// TranslateSFTPGoNotifications reads a format-17 dump and translates each
// enabled filesystem rule that fires on uploads and runs an HTTP POST action
// into one notification subscription draft per selected user it covers,
// with the user's folder under targetRoot (as the account import made it).
// Anything it cannot express faithfully is listed, never approximated.
func TranslateSFTPGoNotifications(data []byte, users []string, targetRoot string) ([]NotificationDraft, error) {
	if _, err := inspectSFTPGoDump(data); err != nil {
		return nil, err
	}
	var dump struct {
		Actions []sftpgoActionDetail `json:"event_actions"`
		Rules   []sftpgoRuleDetail   `json:"event_rules"`
	}
	if json.Unmarshal(data, &dump) != nil {
		return nil, errSFTPGoDump
	}
	actions := map[string]sftpgoActionDetail{}
	for _, a := range dump.Actions {
		actions[a.Name] = a
	}
	selected := append([]string(nil), users...)
	sort.Strings(selected)
	var out []NotificationDraft
	for i, rule := range dump.Rules {
		source := fmt.Sprintf("/event_rules/%d", i)
		if rule.Trigger != sftpgoFilesystemTrigger || rule.Status == nil || *rule.Status != 1 {
			continue
		}
		upload, others := false, []string{}
		for _, e := range rule.Conditions.FSEvents {
			if e == "upload" {
				upload = true
			} else {
				others = append(others, e)
			}
		}
		if !upload {
			continue
		}
		o := rule.Conditions.Options
		var common []string
		if len(others) > 0 {
			common = append(common, "events other than upload ("+strings.Join(others, ", ")+")")
		}
		if len(o.Groups) > 0 || len(o.Roles) > 0 {
			common = append(common, "group and role conditions")
		}
		if len(o.Protocols) > 0 {
			common = append(common, "protocol conditions (freightctl notifies for every way a file is published)")
		}
		if o.MinSize != 0 || o.MaxSize != 0 {
			common = append(common, "file size conditions")
		}
		// The folder and file-name pattern: only globs in the last segment.
		var targets []target
		reason := ""
		if len(o.FSPaths) == 0 {
			targets = append(targets, target{"/", "^.*$", true})
		}
		for _, p := range o.FSPaths {
			dir, name := path.Split(path.Clean("/" + p.Pattern))
			regex, ok := globSegment(name)
			if p.Inverse || strings.ContainsAny(dir, "*?[") || !ok || name == "" {
				reason = "path_pattern_has_no_mapping"
				break
			}
			folder := strings.TrimSuffix(dir, "/")
			if folder == "" {
				folder = "/"
			}
			targets = append(targets, target{folder, regex, false})
		}
		for j, link := range rule.Actions {
			if link == nil {
				continue
			}
			actionSource := fmt.Sprintf("%s/actions/%d", source, j)
			a, ok := actions[link.Name]
			if ok && a.Type == sftpgoEmailAction {
				out = append(out, translateSFTPGoEmail(source, actionSource, a, link, reason, common, rule.Conditions.Options.Names, selected, targetRoot, targets)...)
				continue
			}
			if !ok || a.Type != sftpgoHTTPAction {
				continue // the plan (migration-plan-sftpgo) reports other actions
			}
			h := a.Options.HTTP
			draft := NotificationDraft{SourceRule: source, SourceAction: actionSource, Disposition: "unsupported"}
			u, err := url.Parse(h.Endpoint)
			switch {
			case reason != "":
				draft.Reason = reason
			case link.Options.Failure:
				draft.Reason = "failure_actions_have_no_mapping"
			case !strings.EqualFold(h.Method, "POST"):
				draft.Reason = "only_post_hooks_map_to_notifications"
			case err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil:
				draft.Reason = "hook_url_unusable"
			}
			if draft.Reason != "" {
				out = append(out, draft)
				continue
			}
			notTranslated := append([]string(nil), common...)
			if h.Body != "" || len(h.Parts) > 0 {
				notTranslated = append(notTranslated, "the request body template (freightctl sends its own signed JSON: path, file id, size, SHA-256)")
			}
			if len(h.Headers) > 0 || len(h.Query) > 0 || h.Username != "" || u.RawQuery != "" {
				notTranslated = append(notTranslated, "custom headers, query parameters and HTTP sign-in (freightctl signs each request with HMAC-SHA256 instead)")
			}
			if link.Options.Synchronous || link.Options.StopOnError {
				notTranslated = append(notTranslated, "synchronous execution (freightctl notifies after the file is safely stored, never blocking the upload)")
			}
			if h.SkipTLSVerify {
				notTranslated = append(notTranslated, "skipping TLS verification (freightctl always verifies a pinned CA)")
			}
			needs := []string{"endpoint.ca_reference and ca_sha256: the CA that signs the receiver's certificate",
				"endpoint.secret_reference and secret_sha256: a new signing secret (at least 32 bytes) shared with the receiver"}
			host, port := u.Hostname(), u.Port()
			if port == "" {
				port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
			}
			host = strings.ToLower(host)
			ip, ipErr := netip.ParseAddr(host)
			if ipErr == nil {
				host = ip.String()
			}
			address := net.JoinHostPort(host, port)
			if !egress.ValidAddress(address) {
				address = ""
				needs = append(needs, "endpoint.address: "+host+" is no full DNS name; give one, or an IP address, with the port")
			} else if ipErr == nil && egress.Class(ip) != egress.Public {
				needs = append(needs, "a network rule from whoever runs freightctl: "+address+" is "+egress.Class(ip)+" (freightctl networks)")
			}
			if u.Scheme == "http" {
				needs = append(needs, "the receiver must accept HTTPS: freightctl does not send notifications in clear text")
			}
			endpointPath := u.EscapedPath()
			if endpointPath == "" {
				endpointPath = "/"
			}
			for _, user := range selected {
				if !matchesPattern(rule.Conditions.Options.Names, user) {
					continue
				}
				for _, tg := range targets {
					folder := path.Join(targetRoot, user, tg.folder)
					d := draft
					d.User, d.Disposition = user, "draft_needs_input"
					d.NeedsInput, d.NotTranslated = needs, notTranslated
					d.Request = &store.NotificationSubscription{
						Folder: folder, Recursive: tg.recursive, FilenameRegex: tg.regex,
						Endpoint: &secure.NotificationEndpoint{Address: address, ServerName: host, Path: endpointPath},
					}
					out = append(out, d)
				}
			}
		}
	}
	return out, nil
}
