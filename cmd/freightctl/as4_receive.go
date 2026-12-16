package main

import (
	"context"

	"github.com/ctlplne/freightctl/internal/as4offer"
	"github.com/ctlplne/freightctl/internal/as4recv"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// configureAS4Receiver reads one partner agreement (a protected JSON file
// naming certificate and key references, never their contents) and the
// write credential the receiver acts as.
func configureAS4Receiver(ctx context.Context, service *custody.Service, tenant, partner, credentialFile, configFile string) (*as4recv.Handler, error) {
	data, err := secure.ReadSecret(configFile, 16<<10)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	var cfg as4recv.Config
	if workflow.Decode(data.Bytes, &cfg) != nil {
		return nil, as4recv.ErrConfiguration
	}
	credential, err := secure.ReadSecret(credentialFile, 64)
	if err != nil {
		return nil, err
	}
	defer credential.Close()
	scope := store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(credential.Bytes)}
	return as4recv.New(ctx, service, scope, cfg)
}

// configureAS4Offer reads one pull channel (a protected JSON file naming
// the channel and the pinned puller certificate reference) and the
// delivery owner's credential the responder acts as.
func configureAS4Offer(service *custody.Service, tenant, partner, credentialFile, configFile string) (*as4offer.Handler, error) {
	data, err := secure.ReadSecret(configFile, 16<<10)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	var cfg as4offer.Config
	if workflow.Decode(data.Bytes, &cfg) != nil {
		return nil, as4offer.ErrConfiguration
	}
	credential, err := secure.ReadSecret(credentialFile, 64)
	if err != nil {
		return nil, err
	}
	defer credential.Close()
	scope := store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(credential.Bytes)}
	return as4offer.New(&delivery.Service{Custody: service}, scope, cfg)
}
