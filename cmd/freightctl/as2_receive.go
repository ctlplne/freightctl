package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"

	"github.com/ctlplne/freightctl/internal/as2recv"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

func configureAS2Receiver(ctx context.Context, service *custody.Service, tenant, partner, credentialFile, configFile string) (*as2recv.Handler, error) {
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

func runAS2InboundReceiptJob(ctx context.Context, action, dsn, storage, tenant, partner, credentialFile, configFile, fileID, messageID string, revision, maxStored int64) error {
	if (fileID == "") == (messageID == "") || (fileID != "" && !store.ValidID(fileID)) ||
		maxStored < 1 || (action == "as2-inbound-mdn-cancel" && revision < 1) {
		return as2recv.ErrConfiguration
	}
	db, err := store.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	disk, err := custody.Open(storage)
	if err != nil {
		return err
	}
	defer disk.Close()
	h, err := configureAS2Receiver(ctx, &custody.Service{DB: db, Disk: disk, MaxStored: maxStored}, tenant, partner, credentialFile, configFile)
	if err != nil {
		return err
	}
	job, err := h.ReceiptJob(ctx, action, fileID, messageID, revision)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(job)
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
