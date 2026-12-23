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
	"github.com/ctlplne/freightctl/internal/pesitrecv"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

type pesitReceiveOptions struct {
	ProxyFrom                                                       forwarders
	DSN, Storage, Listen, Cert, Key, Config, Tenant, Partner, Token string
	MetricsFile                                                     string
	MaxFile, MaxStored                                              int64
	NamespaceMax                                                    int
}

// configurePeSITReceiver reads the server identity and partner list (a
// protected JSON file holding password SHA-256 pins, never passwords) and
// the write credential the receiver acts as.
func configurePeSITReceiver(ctx context.Context, service *custody.Service, tenant, partner, credentialFile, configFile string) (*pesitrecv.Server, error) {
	data, err := secure.ReadSecret(configFile, 16<<10)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	var cfg pesitrecv.Config
	if workflow.Decode(data.Bytes, &cfg) != nil {
		return nil, pesitrecv.ErrConfiguration
	}
	credential, err := secure.ReadSecret(credentialFile, 64)
	if err != nil {
		return nil, err
	}
	defer credential.Close()
	scope := store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(credential.Bytes)}
	return pesitrecv.New(ctx, service, scope, cfg)
}

func runServePeSIT(ctx context.Context, o pesitReceiveOptions) error {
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
	server, err := configurePeSITReceiver(ctx, service, o.Tenant, o.Partner, o.Token, o.Config)
	if err != nil {
		return err
	}
	tcp, err := listenTCP(o.Listen, o.ProxyFrom)
	if err != nil {
		return errors.New("cannot open PeSIT listener")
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
	reloadCertificateOnHangup(stop, "serve-pesit", identity, slog.New(slog.NewJSONHandler(os.Stderr, nil)), o.MetricsFile, o.Cert)
	fmt.Println("freightctl PeSIT receiver listening on", tcp.Addr(), "(TLS 1.3; development profile)")
	return server.Serve(stop, listener)
}
