package workflow

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// Every protocol that a single delivery stores a file with can be registered as a
// connection. What people see of it names no file on this machine, and what
// moves to another installation names no digest of a secret either.
func TestAConnectionCanSendOverEveryStorageProtocol(t *testing.T) {
	const server = "server.partner.example:443"
	all := receivers(server)
	if len(all) != len(delivery.StepProtocols)-2 {
		t.Fatal("this test knows", len(all), "protocols beside SFTP and FTPS, the code", delivery.StepProtocols)
	}
	for protocol, r := range all {
		if r.Send.Protocol() != protocol || !r.Send.Takes(r.Directory, "file") {
			t.Fatal(protocol, "is refused")
		}
		d := ConnectionDefinition{Schema: 6, Directory: r.Directory, Send: r.Send}
		raw, hash, err := digest(d)
		if err != nil {
			t.Fatal(err)
		}
		c := &store.Configuration{ID: "4b0a8c55-0000-4000-8000-000000000009", Version: 1, Definition: raw, Hash: hash, State: "active", Revision: 1}
		stored, err := DeliveryConnectionDefinition(c)
		if err != nil || stored.stepKind() != protocol+".deliver" {
			t.Fatal(protocol, stored, err)
		}
		view, err := viewConnection(c)
		if err != nil || view.Protocol != protocol || view.Address != server || view.Send == nil || !strings.Contains(view.Send.FinalPath, delivery.Upcoming) {
			t.Fatal(protocol, view.Send, err)
		}
		moved := portableConnectionRegistration(d)
		if moved.Protocol != protocol || moved.Registration.Send == nil || moved.Registration.Directory != r.Directory {
			t.Fatal(protocol, moved)
		}
		filled := 0
		for _, name := range moved.RequiredBindings {
			if !strings.HasPrefix(name, "send.") || !strings.HasSuffix(name, "_reference") && !strings.HasSuffix(name, "_sha256") || strings.HasSuffix(name, ".ca_sha256") {
				t.Error(protocol, "asks for", name)
			}
			filled++
		}
		if want := map[bool]int{true: 2, false: 3}[protocol == "smb"]; filled != want { // SMB pins no certificate authority
			t.Error(protocol, "asks for", moved.RequiredBindings)
		}
		seen, _ := json.Marshal(view)
		travels, _ := json.Marshal(moved)
		if bytes.Contains(seen, []byte("/k/")) || bytes.Contains(travels, []byte("/k/")) || bytes.Contains(travels, []byte(strings.Repeat("b", 64))) {
			t.Errorf("%s gives something away: %s %s", protocol, seen, travels)
		}
		if again, _, _ := digest(d); !bytes.Equal(again, raw) {
			t.Error(protocol, "was changed by looking at it")
		}
	}
}

func TestAConnectionThatSendsIsExact(t *testing.T) {
	all := receivers("server.partner.example:443")
	s3, dav := all["s3"].Send, all["webdav"].Send
	for name, c := range map[string]struct {
		send      *delivery.Receiver
		directory string
	}{
		"nothing":                     {&delivery.Receiver{}, ""},
		"none":                        {nil, ""},
		"two at once":                 {&delivery.Receiver{S3: s3.S3, DAV: dav.DAV}, ""},
		"a folder beside the prefix":  {s3, "/inbox"},
		"WebDAV without a folder":     {dav, ""},
		"WebDAV into its own staging": {dav, "/private-stage"},
		"a folder outside":            {dav, "/../inbox"},
		"a folder of freightctl":      {dav, "/inbox/.freightctl"},
	} {
		if c.send.Takes(c.directory, "file") {
			t.Error("accepted:", name)
		}
	}
	step := func(kind, filename string) Definition {
		return Definition{Schema: 1, Name: "nightly", Steps: []Step{{ID: "send", Kind: kind, Connection: Reference{ID: "4b0a8c55-0000-4000-8000-000000000009", Version: 1, Hash: strings.Repeat("a", 64)}, Filename: filename}}}
	}
	for _, protocol := range delivery.StepProtocols {
		if _, err := Normalize(step(protocol+".deliver", "nightly.csv")); err != nil {
			t.Error(protocol, err)
		}
	}
	for _, bad := range []Definition{step("as2.deliver", "a.csv"), step("s3", "a.csv"), step("s3.collect", "a.csv"), step(".deliver", "a.csv"), step("s3.deliver", "../a.csv"), step("s3.deliver", "a."), step("smb.deliver", "nul"), step("s3.deliver.deliver", "a.csv")} {
		if _, err := Normalize(bad); err == nil {
			t.Error("accepted:", bad.Steps[0].Kind, bad.Steps[0].Filename)
		}
	}
	sealed := step("s3.deliver", "a.csv")
	sealed.Steps[0].Encryption = &store.EncryptionPolicy{Profile: "seipd-v1-aes256"}
	if _, err := Normalize(sealed); err == nil || !strings.Contains(err.Error(), "sftp or ftps") {
		t.Error("recipient encryption over S3:", err)
	}
}
