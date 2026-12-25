package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/egress/egresstest"
	"github.com/ctlplne/freightctl/internal/protectedfs"
)

const azureTestSAS = "sv=2025-11-05&sr=c&sp=rw&se=2099-01-01T00%3A00%3A00Z&spr=https&sig=c2VjcmV0LXNpZ25hdHVyZS1ub3QtZm9yLWxvZ3M%3D"

// azureFixture serves handler over TLS 1.3 with a certificate for
// acct.blob.example.test and returns a destination pinned to it.
func azureFixture(t *testing.T, handler http.Handler) AzureBlobDestination {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "acct.blob.example.test"}, DNSNames: []string{"acct.blob.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	private := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	d := AzureBlobDestination{Address: strings.TrimPrefix(server.URL, "https://"), ServerName: "acct.blob.example.test", CAFile: filepath.Join(private, "ca.pem"), CASHA256: Digest(ca),
		Account: "acct", Container: "partner-inbound", SASFile: filepath.Join(private, "sas"), SASSHA256: Digest([]byte(azureTestSAS))}
	for p, data := range map[string][]byte{d.CAFile: ca, d.SASFile: []byte(azureTestSAS)} {
		f, err := protectedfs.CreateExclusive(p)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := f.Write(data)
		if err = errors.Join(writeErr, f.Close()); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func azureTestClient(t *testing.T, d AzureBlobDestination, data []byte) *AzureBlobDeliveryClient {
	t.Helper()
	client, err := NewAzureBlobDeliveryClient(egresstest.Here(t.Context()), d, "acme/invoices/x-invoices.csv", "x", int64(len(data)), Digest(data), func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func TestAzureBlobDestinationsNameTheAccountAndPinTrust(t *testing.T) {
	good := AzureBlobDestination{Address: "127.0.0.1:10000", ServerName: "acct.blob.core.windows.net", CAFile: "/private/ca.pem", CASHA256: strings.Repeat("a", 64),
		Account: "acct", Container: "partner-inbound", SASFile: "/private/blob.sas", SASSHA256: strings.Repeat("b", 64)}
	if ValidateAzureBlobDestination(good) != nil {
		t.Fatal("refused a pinned destination")
	}
	for name, change := range map[string]func(*AzureBlobDestination){
		"name of one label":  func(d *AzureBlobDestination) { d.Address = "blobstore:443" },
		"other account name": func(d *AzureBlobDestination) { d.ServerName = "other.blob.core.windows.net" },
		"not a blob host":    func(d *AzureBlobDestination) { d.ServerName = "acct.file.core.windows.net" },
		"ip server name":     func(d *AzureBlobDestination) { d.ServerName = "127.0.0.1" },
		"upper account":      func(d *AzureBlobDestination) { d.Account = "Acct" },
		"short account":      func(d *AzureBlobDestination) { d.Account, d.ServerName = "ac", "ac.blob.core.windows.net" },
		"upper container":    func(d *AzureBlobDestination) { d.Container = "Partner" },
		"double hyphen":      func(d *AzureBlobDestination) { d.Container = "partner--inbound" },
		"trailing hyphen":    func(d *AzureBlobDestination) { d.Container = "partner-" },
		"relative sas":       func(d *AzureBlobDestination) { d.SASFile = "blob.sas" },
		"unpinned sas":       func(d *AzureBlobDestination) { d.SASSHA256 = "" },
		"unpinned ca":        func(d *AzureBlobDestination) { d.CASHA256 = "x" },
	} {
		d := good
		change(&d)
		if ValidateAzureBlobDestination(d) == nil {
			t.Error("accepted", name)
		}
	}
	for _, sas := range []string{"", "sv=x", "sv=x&sig=", "sig=a&sig=b", "sig=a&comp=list", "sig=a&blockid=x", "sig=a&restype=container", "sig=a#frag", "sig=a b", "?sig=a", "sig=%zz"} {
		if validAzureSAS([]byte(sas)) {
			t.Error("accepted SAS", sas)
		}
	}
	if !validAzureSAS([]byte(azureTestSAS)) {
		t.Fatal("refused a service SAS")
	}
}

// A service that ignores Content-MD5 would stage whatever arrived. Only an
// echo of the exact MD5 freightctl computed counts as the service having
// checked the block.
func TestAzureBlockNeedsTheServiceToEchoTheExactMD5(t *testing.T) {
	var echo atomic.Value
	echo.Store([]string{})
	d := azureFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != http.MethodPut || q.Get("comp") != "block" || q.Get("blockid") == "" || q.Get("sig") == "" || r.Header.Get("Content-MD5") == "" ||
			!strings.HasPrefix(r.Host, "acct.blob.example.test:") || r.URL.Path != "/partner-inbound/acme/invoices/x-invoices.csv" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, e := range echo.Load().([]string) {
			w.Header().Add("Content-MD5", e)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	data := []byte("invoice 1001\n")
	client := azureTestClient(t, d, data)
	for name, reply := range map[string][]string{"no echo": nil, "other echo": {azureMD5([]byte("other"))}, "sha256 echo": {s3Base64SHA256(data)}, "two echoes": {azureMD5(data), azureMD5(data)}} {
		echo.Store(reply)
		if _, err := client.stageBlock(egresstest.Here(t.Context()), "AAAA", data); !errors.Is(err, ErrAzure) {
			t.Errorf("%s: the block counted without the service checking it: %v", name, err)
		}
	}
	echo.Store([]string{azureMD5(data)})
	if block, err := client.stageBlock(egresstest.Here(t.Context()), "AAAA", data); err != nil || block.MD5 != azureMD5(data) || block.Size != int64(len(data)) {
		t.Fatal("the exact echo was refused:", block, err)
	}
}

// The service's error code, not just the status, decides whether a refusal
// is about the credential, the authority, the container, or load.
func TestAzureErrorCodesMapToTheirMeaning(t *testing.T) {
	var reply atomic.Value
	d := azureFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := reply.Load().([2]string)
		if c[1] != "" {
			w.Header().Set("x-ms-error-code", c[1])
		}
		status := map[string]int{"200": 200, "404": 404, "403": 403, "503": 503, "500": 500, "412": 412, "400": 400}[c[0]]
		w.WriteHeader(status)
	}))
	client := azureTestClient(t, d, []byte("x"))
	for _, c := range []struct {
		status, code string
		want         error
	}{
		{"404", "BlobNotFound", nil},
		{"200", "", ErrAzureOccupied},
		{"403", "AuthenticationFailed", ErrAzureCredential},
		{"403", "AuthorizationPermissionMismatch", ErrAzureDenied},
		{"403", "AuthorizationFailure", ErrAzureDenied},
		{"403", "", ErrAzureDenied},
		{"404", "ContainerNotFound", ErrAzureContainer},
		{"503", "ServerBusy", ErrAzureBusy},
		{"500", "OperationTimedOut", ErrAzureBusy},
		{"503", "", ErrAzureBusy},
		{"404", "", ErrAzure},
		{"400", "InvalidBlockId", ErrAzure},
	} {
		reply.Store([2]string{c.status, c.code})
		if err := client.RequireAbsent(egresstest.Here(t.Context())); c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s %s: %v", c.status, c.code, err)
		}
	}
}

// The SAS is a bearer token in the URL. A transport failure must not carry
// that URL into an error, where it could reach a log or an observation.
func TestAzureSASNeverReachesAnError(t *testing.T) {
	d := azureFixture(t, http.NotFoundHandler())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d.Address = l.Addr().String()
	l.Close()
	client := azureTestClient(t, d, []byte("x"))
	err = client.RequireAbsent(egresstest.Here(t.Context()))
	if err == nil || strings.Contains(err.Error(), "sig=") || strings.Contains(err.Error(), "c2VjcmV0") || strings.Contains(err.Error(), "sv=") {
		t.Fatalf("a transport error carried the SAS: %v", err)
	}
}
