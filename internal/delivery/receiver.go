package delivery

import (
	"net"
	"reflect"
	"slices"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// Receiver is where a registered connection sends files over one of the
// protocols beside SFTP and FTPS: the part of a delivery's definition that is
// the same for every file. Exactly one field is set. Its fields are those of the
// request for a single delivery, so what works there works here.
type Receiver struct {
	DAV        *DAVDefinition        `json:"dav,omitempty"`
	JetStream  *JetStreamDefinition  `json:"jetstream,omitempty"`
	S3         *S3Definition         `json:"s3,omitempty"`
	AzureBlob  *AzureBlobDefinition  `json:"azure_blob,omitempty"`
	GCS        *GCSDefinition        `json:"gcs,omitempty"`
	SMB        *SMBDefinition        `json:"smb,omitempty"`
	GraphDrive *GraphDriveDefinition `json:"graph_drive,omitempty"`
}

// StepProtocols are the protocols that a workflow can send over, with the names
// that a review shows.
var StepProtocols = []string{"sftp", "ftps", "webdav", "nats-jetstream", "s3", "azure-blob", "gcs", "smb", "msgraph-drive"}

// Protocol is the name of the one protocol that is set, or "".
func (r *Receiver) Protocol() string {
	if r == nil {
		return ""
	}
	set := []string{}
	for i, is := range []bool{r.DAV != nil, r.JetStream != nil, r.S3 != nil, r.AzureBlob != nil, r.GCS != nil, r.SMB != nil, r.GraphDrive != nil} {
		if is {
			set = append(set, StepProtocols[i+2])
		}
	}
	if len(set) != 1 {
		return ""
	}
	return set[0]
}

// Bind makes d a delivery to this receiver.
func (r *Receiver) Bind(d *Definition) {
	switch {
	case r.DAV != nil:
		d.Schema, d.DAV = 3, r.DAV
	case r.JetStream != nil:
		d.Schema, d.JetStream = 5, r.JetStream
	case r.S3 != nil:
		d.Schema, d.S3 = 8, r.S3
	case r.AzureBlob != nil:
		d.Schema, d.AzureBlob = 9, r.AzureBlob
	case r.GCS != nil:
		d.Schema, d.GCS = 10, r.GCS
	case r.SMB != nil:
		d.Schema, d.SMB = 11, r.SMB
	case r.GraphDrive != nil:
		d.Schema, d.GraphDrive = 15, r.GraphDrive
	}
}

// Takes says whether files with this name can go to the receiver. directory is
// where WebDAV puts them; the others name their place themselves and have none.
func (r *Receiver) Takes(directory, filename string) bool {
	if r.Protocol() == "" || !namePattern.MatchString(filename) {
		return false
	}
	d := &Definition{Directory: directory, Filename: filename}
	r.Bind(d)
	return validProtocolDefinition(d)
}

// MaxFile is the largest file that the protocol carries, or 0 if it has no
// limit of its own.
func (r *Receiver) MaxFile() int64 {
	if r != nil && r.JetStream != nil {
		return maxJetStreamFile
	}
	return 0
}

// Upcoming stands for the ID of a delivery that does not exist yet.
const Upcoming = "<delivery UUID>"

// Effect is what a reviewer sees of any delivery to this receiver.
func (r *Receiver) Effect(directory, filename string) *store.OutboundDispatchEffect {
	d := &Definition{Directory: directory, Filename: filename}
	r.Bind(d)
	return protocolEffect(&store.Delivery{ID: Upcoming}, d)
}

// Labels are the names in this receiver that tell whose it is or where a secret
// lies: servers with and without their port, accounts, folders, files with
// credentials. A field that somebody adds later is one, too, unless it is said
// here to be a digest, a plain setting or part of the contract.
func (r *Receiver) Labels() []string {
	labels := []string{}
	var walk func(reflect.Value)
	walk = func(v reflect.Value) {
		for i := range v.NumField() {
			f, name := v.Field(i), v.Type().Field(i).Tag.Get("json")
			name, _, _ = strings.Cut(name, ",")
			switch {
			case f.Kind() == reflect.Pointer && !f.IsNil():
				walk(f.Elem())
			case f.Kind() == reflect.Struct && name != "receiver_contract":
				walk(f)
			case f.Kind() == reflect.String && f.String() != "" && name != "region" && name != "authentication" && !strings.HasSuffix(name, "_sha256"):
				labels = append(labels, f.String())
				if strings.HasSuffix(name, "address") {
					if host, _, err := net.SplitHostPort(f.String()); err == nil {
						labels = append(labels, host)
					}
				}
			}
		}
	}
	walk(reflect.ValueOf(r).Elem())
	return labels
}

// StepTakes says whether a step over this protocol may give a file this name.
func StepTakes(protocol, filename string) bool {
	return slices.Contains(StepProtocols, protocol) && namePattern.MatchString(filename) && (protocol == "sftp" || ValidFTPSFilename(filename)) && (protocol != "smb" || secure.ValidSMBName(filename))
}
