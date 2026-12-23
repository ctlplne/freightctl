package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/smtpd"
	"github.com/ctlplne/freightctl/internal/store"
)

type smtpsOptions struct {
	ProxyFrom                                          forwarders
	DSN, Storage, Listen, Cert, Key, Config, LogFormat string
	MetricsFile                                        string
	MaxFile, MaxStored                                 int64
	NamespaceMax                                       int
}

// runServeSMTPS runs the inbound mail drop: implicit TLS from the first byte,
// AUTH PLAIN with a partner credential, attachments into custody.
func runServeSMTPS(ctx context.Context, o smtpsOptions) error {
	host, _, err := net.SplitHostPort(o.Listen)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("development mail drop profile requires a numeric loopback listen address")
	}
	raw, err := secure.ReadSecret(o.Config, 64<<10)
	if err != nil {
		return err
	}
	cfg, err := smtpd.ParseConfig(bytes.NewReader(raw.Bytes))
	raw.Close()
	if err != nil {
		return err
	}
	var logs slog.Handler
	switch o.LogFormat {
	case "json":
		logs = slog.NewJSONHandler(os.Stderr, nil)
	case "text":
		logs = slog.NewTextHandler(os.Stderr, nil)
	case "off":
		logs = slog.DiscardHandler
	default:
		return errors.New("log format must be json, text or off")
	}
	db, err := store.Open(ctx, o.DSN)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	disk, err := custody.Open(o.Storage)
	if err != nil {
		return err
	}
	defer disk.Close()
	defer tendStore(ctx, db, disk, slog.New(logs))()
	server, err := smtpd.New(cfg, &custody.Service{DB: db, Disk: disk, MaxFile: o.MaxFile, MaxStored: o.MaxStored, NamespaceMaxEntries: o.NamespaceMax}, slog.New(logs))
	if err != nil {
		return err
	}
	if a := cfg.AS1Reconcile; a != nil {
		credential, err := secure.ReadSecret(a.CredentialReference, 64)
		if err != nil {
			return errors.New("cannot read the AS1 reconcile credential reference")
		}
		scope := store.Scope{Tenant: a.Tenant, Partner: a.Partner, TokenHash: secure.Digest(credential.Bytes)}
		credential.Close()
		deliveries := &delivery.Service{Custody: &custody.Service{DB: db, Disk: disk, MaxFile: o.MaxFile, MaxStored: o.MaxStored, NamespaceMaxEntries: o.NamespaceMax}}
		server.SetReconciler(func(ctx context.Context, id string) (string, error) {
			d, err := deliveries.Reconcile(ctx, scope, id)
			if err != nil {
				return "", err
			}
			return d.State, nil
		})
	}
	tcp, err := listenTCP(o.Listen, o.ProxyFrom)
	if err != nil {
		return errors.New("cannot open mail drop listener")
	}
	identity, err := secure.LoadFTPSIdentity(o.Cert, o.Key)
	if err != nil {
		tcp.Close()
		return err
	}
	listener := identity.ImplicitTLSListener(tcp)
	defer listener.Close()
	stop, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer cancel()
	reloadCertificateOnHangup(stop, "serve-smtps", identity, slog.New(logs), o.MetricsFile, o.Cert)
	fmt.Println("freightctl SMTPS mail drop listening on", tcp.Addr(), "(implicit TLS 1.3, AUTH PLAIN; development profile)")
	return server.Serve(stop, listener)
}
