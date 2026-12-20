package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

func runDelivery(ctx context.Context, command, dsn, token, tenant, partner, storage, input, key, id, hash, output string, revision, maxFile, maxStored int64) error {
	if maxFile < 1 || maxFile > 1<<30 {
		return errors.New("invalid delivery file budget")
	}
	if command == "delivery-receipt-export" || command == "as2-outbound-export" || command == "as2-mdn-export" {
		if err := validatePortableOutput(output); err != nil {
			return err
		}
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	custodyService := &custody.Service{DB: db, MaxFile: maxFile, MaxStored: maxStored}
	if command == "delivery-create" || command == "delivery-work" || command == "delivery-reconcile" ||
		command == "as2-outbound-prepare" || command == "as2-outbound-export" || command == "as2-mdn-export" {
		disk, err := custody.OpenExisting(storage)
		if err != nil {
			return err
		}
		defer disk.Close()
		custodyService.Disk = disk
	}
	service := &delivery.Service{Custody: custodyService}
	var result any
	switch command {
	case "as2-outbound-prepare":
		selected, readErr := secure.ReadSecret(input, 16<<10)
		if readErr != nil {
			return readErr
		}
		var request struct {
			delivery.AS2PreparationRequest
			Keys delivery.AS2KeyFiles `json:"key_files"`
		}
		decodeErr := workflow.Decode(selected.Bytes, &request)
		selected.Close()
		if decodeErr != nil {
			return errors.New("invalid AS2 preparation request JSON")
		}
		result, err = service.PrepareAS2(ctx, scope, key, request.AS2PreparationRequest, request.Keys)
	case "as2-outbound-export":
		return writePortableArtifact(ctx, output, "as2-envelope", func(staged io.Writer) (*store.AS2Preparation, error) {
			return service.ExportAS2Preparation(ctx, scope, id, hash, staged)
		}, os.Stdout)
	case "as2-mdn-export":
		ref := delivery.ReceiptReference{ID: id, Revision: revision, Hash: hash}
		return writePortableArtifact(ctx, output, "as2-mdn", func(staged io.Writer) (*delivery.AS2ReceiptExport, error) {
			return service.ExportAS2Receipt(ctx, scope, ref, staged)
		}, os.Stdout)
	case "delivery-create":
		f, openErr := os.Open(input)
		if openErr != nil {
			return errors.New("cannot open delivery request reference")
		}
		defer f.Close()
		st, statErr := f.Stat()
		if statErr != nil || !st.Mode().IsRegular() || st.Size() > 16<<10 {
			return errors.New("delivery request must be bounded regular JSON")
		}
		request, decodeErr := decodeDeliveryRequest(f)
		if decodeErr != nil {
			return errors.New("invalid delivery request JSON")
		}
		result, err = service.Create(ctx, scope, key, request)
	case "delivery-status":
		result, err = service.Status(ctx, scope, id)
	case "delivery-acknowledgements":
		result, err = service.PeSITAcknowledgements(ctx, scope, id)
	case "delivery-receipt-export":
		ref := delivery.ReceiptReference{ID: id, Revision: revision, Hash: hash}
		return writePortableArtifact(ctx, output, "delivery-receipt", func(staged io.Writer) (*delivery.PortableExportReceipt, error) {
			return service.PreparePortableReceipt(ctx, scope, ref, staged)
		}, os.Stdout)
	case "delivery-approve", "delivery-cancel", "delivery-release", "delivery-retry":
		result, err = service.Command(ctx, scope, id, key, strings.TrimPrefix(command, "delivery-"), hash, revision)
	case "delivery-work":
		result, err = service.Work(ctx, scope, id)
	case "delivery-reconcile":
		result, err = service.Reconcile(ctx, scope, id)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

// runDeliveryList prints one page of the caller's own direct deliveries,
// the same page GET outbound-deliveries answers: each delivery's state,
// revision, latest change, source file and effect, never its definition.
func runDeliveryList(ctx context.Context, dsn, token, tenant, partner, after, state string, limit int, stdout io.Writer) error {
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	page, err := (&delivery.Service{Custody: &custody.Service{DB: db}}).DeliveriesInState(ctx, scope, after, state, limit)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(page)
}
