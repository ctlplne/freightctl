package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/pesitrecv"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// pesit-pull reads one file from a partner's PeSIT server (SELECT/READ
// inside TLS 1.3), keeps it in custody before telling the server the
// transfer is complete, and prints what happened as one JSON line.
func runPeSITPull(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("pesit-pull", flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", "", "protected 64-character credential with write")
	storage := f.String("storage", ".private/custody", "private custody directory")
	requestFile := f.String("request-file", "", "protected PeSIT pull JSON (destination, identities, password reference, file, folder)")
	maxFile := f.Int64("max-file-bytes", 64<<20, "largest file to read")
	maxStored := f.Int64("max-stored-bytes", 1<<30, "total custody quota, including retained orphans")
	storedObjects(f)
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *token == "" || *requestFile == "" || *maxFile < 1 || *maxFile > 1<<30 || *maxStored < *maxFile {
		return errors.New("pesit-pull needs --tenant, --partner, --token-file, --request-file and a file limit of 1 byte to 1 GiB within the quota")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	data, err := secure.ReadSecret(*requestFile, 16<<10)
	if err != nil {
		return err
	}
	var cfg pesitrecv.PullConfig
	err = workflow.Decode(data.Bytes, &cfg)
	data.Close()
	if err != nil {
		return pesitrecv.ErrConfiguration
	}
	credential, err := secure.ReadSecret(*token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(credential.Bytes)}
	credential.Close()
	db, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	disk, err := custody.Open(*storage)
	if err != nil {
		return err
	}
	defer disk.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: *maxFile, MaxStored: *maxStored}
	puller, err := pesitrecv.NewPuller(ctx, service, scope, cfg)
	if err != nil {
		return err
	}
	result, err := puller.PullOnce(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}
