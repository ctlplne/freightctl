package migration

import (
	"strings"
	"testing"
)

const rulesDump = `{"version":17,
 "event_actions":[
  {"name":"hook","type":1,"options":{"http_config":{"endpoint":"https://hooks.example.test:8443/in?x=1","method":"POST","body":"{{.VirtualPath}}","headers":[{"key":"X","value":"y"}]}}},
  {"name":"get-hook","type":1,"options":{"http_config":{"endpoint":"https://10.0.0.5/get","method":"GET"}}},
  {"name":"ip-hook","type":1,"options":{"http_config":{"endpoint":"http://10.0.0.5/plain","method":"POST"}}},
  {"name":"mail","type":3,"options":{"email_config":{"recipients":["ops@acme.example","{{.Email}}"],"subject":"Upload {{.ObjectName}}","attachments":["{{.VirtualPath}}"]}}}],
 "event_rules":[
  {"name":"csv","status":1,"trigger":1,"conditions":{"fs_events":["upload","download"],"options":{"names":[{"pattern":"acme"}],"fs_paths":[{"pattern":"/invoices/*.csv"}]}},
   "actions":[{"name":"hook","order":1,"relation_options":{"execute_sync":true}},{"name":"mail","order":2}]},
  {"name":"all","status":1,"trigger":1,"conditions":{"fs_events":["upload"]},"actions":[{"name":"ip-hook","order":1},{"name":"get-hook","order":2}]},
  {"name":"deep","status":1,"trigger":1,"conditions":{"fs_events":["upload"],"options":{"fs_paths":[{"pattern":"/in*/x.csv"}]}},"actions":[{"name":"ip-hook","order":1}]},
  {"name":"off","status":0,"trigger":1,"conditions":{"fs_events":["upload"]},"actions":[{"name":"ip-hook","order":1}]},
  {"name":"del","status":1,"trigger":1,"conditions":{"fs_events":["delete"]},"actions":[{"name":"ip-hook","order":1}]}]}`

// A hook keeps the server it had. A name that only the old server's own
// network understands is asked for, and so is a rule for a private network.
func TestTranslatedHooksKeepTheirServer(t *testing.T) {
	for host, want := range map[string]struct{ address, needs string }{
		"Hooks.Example.test":  {"hooks.example.test:443", ""},
		"[2606:4700:0:0::11]": {"[2606:4700::11]:443", ""},
		"192.168.7.9:8443":    {"192.168.7.9:8443", "a network rule"},
		"hooks":               {"", "endpoint.address: hooks is no full DNS name"},
		"10.1":                {"", "endpoint.address: 10.1 is no full DNS name"},
	} {
		drafts, err := TranslateSFTPGoNotifications([]byte(strings.Replace(rulesDump, "https://hooks.example.test:8443/", "https://"+host+"/", 1)), []string{"acme"}, "/accounts")
		if err != nil || len(drafts) == 0 || drafts[0].Request == nil {
			t.Fatal(host, err, drafts)
		}
		needs := strings.Join(drafts[0].NeedsInput, "|")
		if got := drafts[0].Request.Endpoint.Address; got != want.address || want.needs == "" && (strings.Contains(needs, "a network rule") || strings.Contains(needs, "endpoint.address")) || !strings.Contains(needs, want.needs) {
			t.Errorf("%s became %q and needs %s; want %q and %q", host, got, needs, want.address, want.needs)
		}
	}
}

func TestTranslateSFTPGoUploadHooksIntoNotificationDrafts(t *testing.T) {
	drafts, err := TranslateSFTPGoNotifications([]byte(rulesDump), []string{"globex", "acme"}, "/accounts")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range drafts {
		line := d.SourceAction + " " + d.Disposition + " " + d.Reason
		if d.Request != nil {
			line += " " + d.User + " " + d.Request.Folder + " " + d.Request.FilenameRegex
			if d.Request.Mail != nil {
				line += " mail:" + d.Request.Mail.To
			} else {
				line += " " + d.Request.Endpoint.Address + "|" + d.Request.Endpoint.ServerName + "|" + d.Request.Endpoint.Path
			}
			if d.Request.Recursive {
				line += " recursive"
			}
		}
		got = append(got, line)
	}
	want := []string{
		`/event_rules/0/actions/0 draft_needs_input  acme /accounts/acme/invoices ^.*\.csv$ hooks.example.test:8443|hooks.example.test|/in`,
		`/event_rules/0/actions/1 draft_needs_input  acme /accounts/acme/invoices ^.*\.csv$ mail:ops@acme.example`,
		`/event_rules/0/actions/1 unsupported email_recipient_is_a_template_or_not_an_address`,
		`/event_rules/1/actions/0 draft_needs_input  acme /accounts/acme ^.*$ 10.0.0.5:80|10.0.0.5|/plain recursive`,
		`/event_rules/1/actions/0 draft_needs_input  globex /accounts/globex ^.*$ 10.0.0.5:80|10.0.0.5|/plain recursive`,
		`/event_rules/1/actions/1 unsupported only_post_hooks_map_to_notifications`,
		`/event_rules/2/actions/0 unsupported path_pattern_has_no_mapping`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("drafts:\n%s", strings.Join(got, "\n"))
	}
	first := drafts[0]
	joined := strings.Join(first.NotTranslated, "|") + strings.Join(first.NeedsInput, "|")
	for _, want := range []string{"download", "body template", "custom headers", "synchronous", "ca_reference", "secret_reference"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("%q not reported: %s", want, joined)
		}
	}
	if mail := drafts[1]; !strings.Contains(strings.Join(mail.NotTranslated, "|"), "never mails file contents") || !strings.Contains(strings.Join(mail.NeedsInput, "|"), "mail.from") {
		t.Fatalf("mail draft: %+v", mail)
	}
	if plain := strings.Join(drafts[3].NeedsInput, "|"); !strings.Contains(plain, "must accept HTTPS") || !strings.Contains(plain, "a network rule") || !strings.Contains(plain, "10.0.0.5:80 is a private network") {
		t.Fatal("a clear-text hook in a private network was not flagged", plain)
	}
	if strings.Contains(joined, "endpoint.address") || strings.Contains(joined, "network rule") {
		t.Fatal("the hook's own DNS name was not taken over", joined)
	}
}
