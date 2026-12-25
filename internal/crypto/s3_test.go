package crypto

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/egress/egresstest"
)

// AWS Signature Version 4 examples for S3 (AWS documentation, "Signature
// Calculations for the Authorization Header"), with the published example
// credentials.
func TestS3SignatureMatchesAWSExamples(t *testing.T) {
	secret := []byte("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	now := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	empty := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	for name, c := range map[string]struct {
		method, path string
		query        url.Values
		headers      map[string]string
		signature    string
	}{
		"get object": {"GET", "/test.txt", nil, map[string]string{"host": "examplebucket.s3.amazonaws.com", "range": "bytes=0-9", "x-amz-content-sha256": empty, "x-amz-date": "20130524T000000Z"},
			"f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"},
		"list objects": {"GET", "/", url.Values{"max-keys": {"2"}, "prefix": {"J"}}, map[string]string{"host": "examplebucket.s3.amazonaws.com", "x-amz-content-sha256": empty, "x-amz-date": "20130524T000000Z"},
			"34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"},
		"get lifecycle": {"GET", "/", url.Values{"lifecycle": {""}}, map[string]string{"host": "examplebucket.s3.amazonaws.com", "x-amz-content-sha256": empty, "x-amz-date": "20130524T000000Z"},
			"fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"},
	} {
		got := S3Signature(c.method, c.path, c.query, c.headers, "AKIAIOSFODNN7EXAMPLE", secret, "us-east-1", now)
		if !strings.HasSuffix(got, ",Signature="+c.signature) || !strings.HasPrefix(got, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=") {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestS3KeysAndDestinationsArePlainAndPinned(t *testing.T) {
	for _, key := range []string{"inbound/acme/1-a.csv", "a", strings.Repeat("a", 255)} {
		if !ValidS3Key(key) {
			t.Error("refused", key)
		}
	}
	for _, key := range []string{"", "/a", "a/", "a//b", "a/../b", "./a", "a b", "a?b", "a%2fb", strings.Repeat("a", 256)} {
		if ValidS3Key(key) {
			t.Error("accepted", key)
		}
	}
	good := S3Destination{Address: "127.0.0.1:9000", ServerName: "s3.freightctl.test", CAFile: "/private/ca.pem", CASHA256: strings.Repeat("a", 64), Region: "us-east-1", Bucket: "partner-inbound",
		AccessKeyID: "freightctl-sender", SecretFile: "/private/s3.secret", SecretSHA256: strings.Repeat("b", 64)}
	if ValidateS3Destination(good) != nil {
		t.Fatal("refused a pinned destination")
	}
	for name, change := range map[string]func(*S3Destination){
		"capital name":  func(d *S3Destination) { d.Address = "S3.example.com:443" },
		"ip bucket":     func(d *S3Destination) { d.Bucket = "192.168.1.1" },
		"upper bucket":  func(d *S3Destination) { d.Bucket = "Partner" },
		"dotted bucket": func(d *S3Destination) { d.Bucket = "a..b" },
		"region":        func(d *S3Destination) { d.Region = "US East" },
		"access key":    func(d *S3Destination) { d.AccessKeyID = "a b" },
		"relative ca":   func(d *S3Destination) { d.CAFile = "ca.pem" },
		"secret hash":   func(d *S3Destination) { d.SecretSHA256 = "x" },
	} {
		d := good
		change(&d)
		if ValidateS3Destination(d) == nil {
			t.Error("accepted", name)
		}
	}
}

// A service that ignores x-amz-checksum-sha256 would store whatever arrived.
// Only an echo of the exact SHA-256 freightctl computed counts as the
// service having checked the part; a missing or other echo fails the part.
func TestS3PartNeedsTheServiceToEchoTheExactChecksum(t *testing.T) {
	var echo atomic.Value
	echo.Store("")
	read, _ := httpsReadFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Query().Get("partNumber") != "1" || r.Header.Get("x-amz-checksum-sha256") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if e := echo.Load().(string); e != "" {
			w.Header().Set("x-amz-checksum-sha256", e)
		}
		w.Header().Set("ETag", `"0123456789abcdef0123456789abcdef"`)
	}))
	d := S3Destination{Address: read.Address, ServerName: read.ServerName, CAFile: read.CAFile, CASHA256: read.CASHA256, Region: "us-east-1",
		Bucket: "partner-inbound", AccessKeyID: "freightctl-acme", SecretFile: read.TokenFile, SecretSHA256: read.TokenSHA256}
	data := []byte("invoice 1001\n")
	client, err := NewS3DeliveryClient(egresstest.Here(t.Context()), d, "acme/invoices/x-invoices.csv", "x", int64(len(data)), Digest(data), func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for name, reply := range map[string]string{"no echo": "", "other echo": s3Base64SHA256([]byte("other")), "hex echo": Digest(data)} {
		echo.Store(reply)
		if _, err := client.uploadPart(egresstest.Here(t.Context()), "upload", 1, data); !errors.Is(err, ErrS3) {
			t.Errorf("%s: the part counted without the service checking it: %v", name, err)
		}
	}
	echo.Store(s3Base64SHA256(data))
	if part, err := client.uploadPart(egresstest.Here(t.Context()), "upload", 1, data); err != nil || part.ChecksumSHA256 != s3Base64SHA256(data) {
		t.Fatal("the exact echo was refused:", part, err)
	}
}
