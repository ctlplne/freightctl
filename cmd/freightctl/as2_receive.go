package main

import (
	"context"
	"net/http"

	"github.com/ctlplne/freightctl/internal/as2recv"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

func configureAS2Receiver(ctx context.Context, service *custody.Service, tenant, partner, credentialFile, configFile string) (http.Handler, error) {
	data, err := secure.ReadSecret(configFile, 16<<10)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	var cfg as2recv.Config
	if workflow.Decode(data.Bytes, &cfg) != nil {
		return nil, as2recv.ErrConfiguration
	}
	credential, err := secure.ReadSecret(credentialFile, 64)
	if err != nil {
		return nil, err
	}
	defer credential.Close()
	scope := store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(credential.Bytes)}
	return as2recv.New(ctx, service, scope, cfg)
}

func configureAS2Callback(ctx context.Context, service *custody.Service, tenant, partner, credentialFile, deliveryID, hash string) (http.Handler, error) {
	credential, err := secure.ReadSecret(credentialFile, 64)
	if err != nil {
		return nil, err
	}
	defer credential.Close()
	scope := store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(credential.Bytes)}
	target := delivery.AS2CallbackTarget{DeliveryID: deliveryID, DefinitionHash: hash}
	return as2recv.NewCallback(ctx, &delivery.Service{Custody: service}, scope, target)
}
