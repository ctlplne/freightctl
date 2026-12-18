package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// tlsListeners are the listener commands that present the --cert
// certificate to partners and have no /metrics of their own. serve reports
// its certificate on /metrics, and the AS2 and AS4 listeners are HTTPS like
// it, so they may write the textfile too.
var tlsListeners = []string{"serve-ftps", "serve-smtps", "serve-oftp2", "serve-pesit", "serve-as2", "serve-as2-mdn", "serve-as4", "serve-as4-pull"}

func tlsListener(command string) bool { return slices.Contains(tlsListeners, command) }

// writeListenerCertificateMetrics replaces path, atomically and readable by
// a node_exporter textfile collector, with one gauge: when the certificate
// the listener presents stops being valid. It is written once, at start,
// because a listener changes its certificate only by restarting. An
// unreadable certificate is an error, so the listener does not start with
// a warning that could never fire.
func writeListenerCertificateMetrics(path, listener, certificate string) error {
	notAfter, err := secure.CertificateNotAfter(certificate)
	if err != nil {
		return fmt.Errorf("reading the listener certificate's expiry: %w", err)
	}
	var b strings.Builder
	b.WriteString("# HELP freightctl_tls_certificate_expiry_timestamp_seconds Unix time when the TLS certificate this listener presents stops being valid; alert when little time is left.\n")
	b.WriteString("# TYPE freightctl_tls_certificate_expiry_timestamp_seconds gauge\n")
	fmt.Fprintf(&b, "freightctl_tls_certificate_expiry_timestamp_seconds{listener=%q} %d\n", listener, notAfter.Unix())
	tmp, err := os.CreateTemp(filepath.Dir(path), ".freightctl-listener-*.prom")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err = tmp.WriteString(b.String()); err == nil {
		err = tmp.Chmod(0o644)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}
