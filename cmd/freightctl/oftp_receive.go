package main

import (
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
	"github.com/ctlplne/freightctl/internal/oftprecv"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

type oftpReceiveOptions struct {
	ProxyFrom                                                       forwarders
	DSN, Storage, Listen, Cert, Key, Config, Tenant, Partner, Token string
	MetricsFile                                                     string
	MaxFile, MaxStored                                              int64
	NamespaceMax                                                    int
}

// configureOFTPReceiver reads one partner agreement (a protected JSON file
// naming the password, certificate and key references and pins, never
// their values) and the write credential the receiver acts as.
func configureOFTPReceiver(ctx context.Context, service *custody.Service, tenant, partner, credentialFile, configFile string) (*oftprecv.Server, error) {
	data, err := secure.ReadSecret(configFile, 16<<10)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	var cfg oftprecv.Config
	if workflow.Decode(data.Bytes, &cfg) != nil {
		return nil, oftprecv.ErrConfiguration
	}
	credential, err := secure.ReadSecret(credentialFile, 64)
	if err != nil {
		return nil, err
	}
	defer credential.Close()
	scope := store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(credential.Bytes)}
	return oftprecv.New(ctx, service, scope, cfg)
}

func runServeOFTP2(ctx context.Context, o oftpReceiveOptions) error {
	host, _, err := net.SplitHostPort(o.Listen)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("initial development profile requires a numeric loopback listen address")
	}
	if o.MaxFile < 1 || o.MaxFile > 1<<30 || o.MaxStored < o.MaxFile || o.NamespaceMax < 1 {
		return errors.New("file limit must be 1 byte to 1 GiB; custody quota must cover one file")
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
	defer tendStore(ctx, db, disk, slog.New(slog.NewJSONHandler(os.Stderr, nil)))()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: o.MaxFile, MaxStored: o.MaxStored, NamespaceMaxEntries: o.NamespaceMax}
	server, err := configureOFTPReceiver(ctx, service, o.Tenant, o.Partner, o.Token, o.Config)
	if err != nil {
		return err
	}
	tcp, err := listenTCP(o.Listen, o.ProxyFrom)
	if err != nil {
		return errors.New("cannot open OFTP2 listener")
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
	reloadCertificateOnHangup(stop, "serve-oftp2", identity, slog.New(slog.NewJSONHandler(os.Stderr, nil)), o.MetricsFile, o.Cert)
	fmt.Println("freightctl OFTP2 receiver listening on", tcp.Addr(), "(TLS 1.3; development profile)")
	return server.Serve(stop, listener)
}
