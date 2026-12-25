package crypto

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/egress/egresstest"
	"github.com/ctlplne/freightctl/internal/protectedfs"
)

func httpsReadFixture(t *testing.T, handler http.Handler) (HTTPSReadDestination, *httptest.Server) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	private := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	token := bytes.Repeat([]byte("d"), 64)
	d := HTTPSReadDestination{Address: strings.TrimPrefix(server.URL, "https://"), ServerName: "example.com", CAFile: filepath.Join(private, "ca.pem"), CASHA256: Digest(ca), TokenFile: filepath.Join(private, "token"), TokenSHA256: Digest(token)}
	for p, data := range map[string][]byte{d.CAFile: ca, d.TokenFile: token} {
		f, err := protectedfs.CreateExclusive(p)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := f.Write(data)
		syncErr := f.Sync()
		closeErr := f.Close()
		if err = errors.Join(writeErr, syncErr, closeErr); err != nil {
			t.Fatal(err)
		}
	}
	return d, server
}

func TestHTTPSReadRefusesBroadenedCredentialAndMutableTrustBeforeContact(t *testing.T) {
	var hits atomic.Int64
	d, _ := httpsReadFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("inert"))
	}))
	for _, path := range []string{d.CAFile, d.TokenFile} {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		privacyErr := protectedfs.ValidateFile(f)
		closeErr := f.Close()
		if errors.Join(privacyErr, closeErr) != nil {
			t.Fatal("fixture must have actual owner-only access before protocol proof")
		}
	}
	client, err := NewHTTPSReadClient(egresstest.Here(t.Context()), d, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	broadenPrivateFileForTest(t, d.TokenFile)
	if _, err = client.Get(egresstest.Here(t.Context()), "/source"); !errors.Is(err, ErrHTTPSRead) || hits.Load() != 0 {
		t.Fatal("broadened credential was accepted or contacted the source")
	}
	setReferenceAccessForTest(t, d.TokenFile, 0600)
	setReferenceAccessForTest(t, d.CAFile, 0666)
	if mutable, err := NewHTTPSReadClient(egresstest.Here(t.Context()), d, func() error { return nil }); err == nil {
		mutable.Close()
		t.Fatal("another principal could modify pinned trust material")
	} else if !errors.Is(err, ErrHTTPSRead) || hits.Load() != 0 {
		t.Fatal("mutable trust refusal changed or contacted the source")
	}
}

func TestHTTPSReadPinsNativeEndpointAndHasNoAmbientAuthority(t *testing.T) {
	d := HTTPSReadDestination{Address: "127.0.0.1:443", ServerName: "localhost", CAFile: filepath.Join(t.TempDir(), "ca"), CASHA256: strings.Repeat("a", 64), TokenFile: filepath.Join(t.TempDir(), "token"), TokenSHA256: strings.Repeat("b", 64)}
	if ValidateHTTPSReadDestination(d) != nil {
		t.Fatal("exact endpoint/reference shape refused")
	}
	for _, change := range []func(*HTTPSReadDestination){
		func(d *HTTPSReadDestination) { d.Address = "source:443" },
		func(d *HTTPSReadDestination) { d.Address = "0.0.0.0:443" },
		func(d *HTTPSReadDestination) { d.Address = "224.0.0.1:443" },
		func(d *HTTPSReadDestination) { d.Address = "[ff00::1]:443" },
		func(d *HTTPSReadDestination) { d.Address = "127.0.0.1:0443" },
		func(d *HTTPSReadDestination) { d.Address = "127.0.0.1:65536" },
		func(d *HTTPSReadDestination) { d.ServerName = "outside.invalid/path" },
		func(d *HTTPSReadDestination) { d.ServerName = "outside.invalid\r\nOther: value" },
		func(d *HTTPSReadDestination) { d.CAFile = "relative.pem" },
		func(d *HTTPSReadDestination) { d.TokenSHA256 = strings.Repeat("B", 64) },
	} {
		mutated := d
		change(&mutated)
		if ValidateHTTPSReadDestination(mutated) == nil {
			t.Fatal("ambiguous HTTPS source configuration admitted")
		}
	}
}

func TestHTTPSReadVerifiedTLSExactBytesAndCurrentAuthority(t *testing.T) {
	data := bytes.Repeat([]byte("inert pinned source\n"), 5000)
	var hits, malformed atomic.Int64
	d, _ := httpsReadFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != "GET" || r.URL.Path != "/remote/source.dat" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer "+strings.Repeat("d", 64) || r.Header.Get("Accept-Encoding") != "identity" || r.TLS == nil || r.TLS.Version != 0x0304 {
			malformed.Add(1)
		}
		w.Write(data)
	}))
	var revoked atomic.Bool
	denied := errors.New("fixture authority withdrawn")
	check := func() error {
		if revoked.Load() {
			return denied
		}
		return nil
	}
	client, err := NewHTTPSReadClient(egresstest.Here(t.Context()), d, check)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	response, err := client.Get(egresstest.Here(t.Context()), "/remote/source.dat")
	if err != nil {
		t.Fatal(err)
	}
	received, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || !bytes.Equal(received, data) || response.StatusCode != 200 || malformed.Load() != 0 || hits.Load() != 1 {
		t.Fatal("verified read changed bytes,request shape or TLS policy")
	}
	response, err = client.Get(egresstest.Here(t.Context()), "/remote/source.dat")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var first [1]byte
	if _, err = io.ReadFull(response.Body, first[:]); err != nil {
		t.Fatal(err)
	}
	// The stream ends within a quarter of a second (internal/pace), and the
	// machine may be busy.
	revoked.Store(true)
	for withdrawn := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		n, err := response.Body.Read(first[:])
		if n == 0 && errors.Is(err, denied) {
			break
		}
		if err != nil || time.Since(withdrawn) > 2*time.Second {
			t.Fatal("withdrawn authority retained an active byte stream", err)
		}
	}
	if _, err = client.Get(egresstest.Here(t.Context()), "/remote/source.dat"); !errors.Is(err, denied) || hits.Load() != 2 {
		t.Fatal("withdrawn authority contacted the peer again")
	}
}

func TestHTTPSReadNeverFollowsRedirectOrAcceptsWrongTLSIdentity(t *testing.T) {
	var outsideHits atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outsideHits.Add(1) }))
	defer outside.Close()
	d, _ := httpsReadFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", outside.URL+"/steal")
		w.WriteHeader(302)
	}))
	check := func() error { return nil }
	client, err := NewHTTPSReadClient(egresstest.Here(t.Context()), d, check)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Get(egresstest.Here(t.Context()), "/redirect")
	if err != nil || response.StatusCode != 302 {
		t.Fatal("original redirect was not preserved for protocol refusal")
	}
	response.Body.Close()
	client.Close()
	if outsideHits.Load() != 0 {
		t.Fatal("source redirect changed recipient or leaked credentials")
	}
	d.ServerName = "wrong.invalid"
	wrong, err := NewHTTPSReadClient(egresstest.Here(t.Context()), d, check)
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	if _, err = wrong.Get(egresstest.Here(t.Context()), "/redirect"); !errors.Is(err, ErrHTTPSRead) || !errors.Is(err, ErrPeerCertificateNameMismatch) || outsideHits.Load() != 0 {
		t.Fatal("wrong TLS identity was accepted or not named", err)
	}
}

// A partner whose certificate expired is refused with that cause named,
// before any credential is sent.
func TestHTTPSReadNamesAnExpiredPartnerCertificate(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "expired.pem"), filepath.Join(dir, "expired.key")
	if err := DevCertificateValid(cert, key, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	server.StartTLS()
	defer server.Close()
	ca, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	token := bytes.Repeat([]byte("e"), 64)
	d := HTTPSReadDestination{Address: strings.TrimPrefix(server.URL, "https://"), ServerName: "localhost", CAFile: filepath.Join(dir, "ca.pem"), CASHA256: Digest(ca), TokenFile: filepath.Join(dir, "token"), TokenSHA256: Digest(token)}
	for p, data := range map[string][]byte{d.CAFile: ca, d.TokenFile: token} {
		f, err := protectedfs.CreateExclusive(p)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := f.Write(data)
		if err = errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
			t.Fatal(err)
		}
	}
	client, err := NewHTTPSReadClient(egresstest.Here(t.Context()), d, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err = client.Get(egresstest.Here(t.Context()), "/file"); !errors.Is(err, ErrHTTPSRead) || !errors.Is(err, ErrPeerCertificateExpired) || hits.Load() != 0 {
		t.Fatal("an expired partner certificate was accepted or not named", err)
	}
}

func TestHTTPSReadCloseInterruptsAnActiveResponse(t *testing.T) {
	d, _ := httpsReadFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2")
		w.Write([]byte("a"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	ctx, cancel := context.WithTimeout(egresstest.Here(t.Context()), 5*time.Second)
	defer cancel()
	client, err := NewHTTPSReadClient(ctx, d, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	response, err := client.Get(ctx, "/blocked")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var first [1]byte
	if _, err = io.ReadFull(response.Body, first[:]); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := response.Body.Read(first[:]); result <- err }()
	client.Close()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("closed client completed an unreceived byte")
		}
	case <-ctx.Done():
		t.Fatal("closing source transport did not interrupt an active response")
	}
}

func TestHTTPSReadReopensApprovedCredentialAndRejectsChangedTrustBeforeContact(t *testing.T) {
	var hits atomic.Int64
	d, _ := httpsReadFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("inert"))
	}))
	check := func() error { return nil }
	wrong := d
	wrong.CASHA256 = strings.Repeat("a", 64)
	if _, err := NewHTTPSReadClient(egresstest.Here(t.Context()), wrong, check); !errors.Is(err, ErrHTTPSRead) || hits.Load() != 0 {
		t.Fatal("changed pinned CA was accepted or contacted the source")
	}
	client, err := NewHTTPSReadClient(egresstest.Here(t.Context()), d, check)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	response, err := client.Get(egresstest.Here(t.Context()), "/source")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if hits.Load() != 1 {
		t.Fatal("approved credential did not select exactly one source read")
	}
	if err = os.WriteFile(d.TokenFile, []byte("changed-protected-fixture-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Get(egresstest.Here(t.Context()), "/source"); !errors.Is(err, ErrHTTPSRead) || hits.Load() != 1 {
		t.Fatal("changed credential bytes reused the old approval or contacted the source")
	}
}

func TestHTTPSReadBasicProfileRequiresExplicitProtectedCredential(t *testing.T) {
	private := t.TempDir()
	raw, err := json.Marshal(map[string]any{"address": "127.0.0.1:9443", "server_name": "localhost", "ca_reference": filepath.Join(private, "ca.pem"), "ca_sha256": strings.Repeat("a", 64), "authentication": "basic", "user": "source-reader", "password_reference": filepath.Join(private, "password"), "password_sha256": strings.Repeat("b", 64)})
	if err != nil {
		t.Fatal(err)
	}
	var destination HTTPSReadDestination
	if json.Unmarshal(raw, &destination) != nil || ValidateHTTPSReadDestination(destination) != nil {
		t.Fatal("explicit pinned HTTPS Basic source profile unavailable")
	}
}

func TestHTTPSReadBasicUsesExactTLSCredentialWithoutBearerFallback(t *testing.T) {
	var hits atomic.Int64
	d, _ := httpsReadFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		user, password, ok := r.BasicAuth()
		if !ok || user != "source-reader" || password != strings.Repeat("d", 64) || r.TLS == nil || r.TLS.Version != 0x0304 {
			t.Error("Basic source did not use exact approved credential over TLS1.3")
			w.WriteHeader(401)
			return
		}
		w.Write([]byte("inert source"))
	}))
	d.Authentication, d.User = "basic", "source-reader"
	d.PasswordFile, d.PasswordSHA256 = d.TokenFile, d.TokenSHA256
	d.TokenFile, d.TokenSHA256 = "", ""
	for _, change := range []func(*HTTPSReadDestination){
		func(d *HTTPSReadDestination) { d.Authentication = "" },
		func(d *HTTPSReadDestination) { d.Authentication = "digest" },
		func(d *HTTPSReadDestination) { d.User = "bad:user" },
		func(d *HTTPSReadDestination) { d.User = "bad\nuser" },
		func(d *HTTPSReadDestination) { d.TokenFile = d.PasswordFile; d.TokenSHA256 = d.PasswordSHA256 },
	} {
		mixed := d
		change(&mixed)
		if ValidateHTTPSReadDestination(mixed) == nil {
			t.Fatal("Basic credentials were inferred,aliased or mixed with bearer authority")
		}
	}
	client, err := NewHTTPSReadClient(egresstest.Here(t.Context()), d, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	response, err := client.Get(egresstest.Here(t.Context()), "/source")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || string(body) != "inert source" || hits.Load() != 1 {
		t.Fatal("exact Basic source read failed")
	}
	if err = os.WriteFile(d.PasswordFile, []byte("changed-protected-password"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Get(egresstest.Here(t.Context()), "/source"); !errors.Is(err, ErrHTTPSRead) || hits.Load() != 1 {
		t.Fatal("changed password reused an old approval or contacted the source")
	}
	control := []byte("invalid\npassword")
	if err = os.WriteFile(d.PasswordFile, control, 0600); err != nil {
		t.Fatal(err)
	}
	d.PasswordSHA256 = Digest(control)
	invalid, err := NewHTTPSReadClient(egresstest.Here(t.Context()), d, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer invalid.Close()
	if _, err = invalid.Get(egresstest.Here(t.Context()), "/source"); !errors.Is(err, ErrHTTPSRead) || hits.Load() != 1 {
		t.Fatal("control bytes entered a Basic credential or reached the source")
	}
}
