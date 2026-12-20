package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// reloadableCertificate is a listener's swappable TLS identity:
// secure.ServingCertificate for the HTTPS server, secure.FTPSIdentity for
// the FTPS, SMTPS, OFTP2 and PeSIT listeners.
type reloadableCertificate interface {
	Reload() error
	Fingerprint() string
	NotAfter() time.Time
}

// reloadCertificateOnHangup makes SIGHUP reload the listener's certificate
// and key from the same paths until ctx ends, like changing the name plate
// on a shop door while customers are inside: sessions already open keep
// their certificate and new ones get the new plate. A pair that does not
// match, is not valid now, cannot be read or whose key file is not private
// is refused and logged, and the current certificate stays. After a reload
// the --metrics-file expiry gauge, if any, is rewritten.
func reloadCertificateOnHangup(ctx context.Context, listener string, c reloadableCertificate, log *slog.Logger, metricsFile, certPath string) {
	hangup := make(chan os.Signal, 1)
	signal.Notify(hangup, syscall.SIGHUP)
	go func() {
		defer signal.Stop(hangup)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hangup:
				if err := c.Reload(); err != nil {
					log.Warn("TLS certificate reload refused; the current certificate stays", "event", "tls_reload_refused", "listener", listener,
						"reason", "unusable_certificate", "fingerprint", c.Fingerprint())
					continue
				}
				log.Info("TLS certificate reloaded", "event", "tls_reloaded", "listener", listener, "fingerprint", c.Fingerprint(),
					"not_after", c.NotAfter().UTC().Format(time.RFC3339))
				if metricsFile != "" {
					if err := writeListenerCertificateMetrics(metricsFile, listener, certPath); err != nil {
						log.Warn("TLS certificate expiry file not rewritten", "event", "tls_metrics_file_failed", "listener", listener)
					}
				}
			}
		}
	}()
}
