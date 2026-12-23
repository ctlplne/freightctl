package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"strconv"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// storedObjects adds the settings for how many objects the custody store
// takes, next to its quota in bytes, how much of both one tenant may hold,
// and how many files of one account may wait for their checks. They take effect as the flags are read, so before
// any store is opened.
func storedObjects(f *flag.FlagSet) {
	f.Var(waitingCeiling(store.DefaultWaitingChecks), "max-waiting-checks", "files of one account that may wait for their check or release at once, 1 to 1000000")
	f.Var(objectCeiling(custody.DefaultObjectLimit), "max-stored-objects", "objects the custody store takes in all, 1 to 5000000")
	f.Var(tenantPercent(100), "tenant-storage-percent", "the most of --max-stored-bytes and --max-stored-objects one tenant may hold, 1 to 100 percent")
}

type tenantPercent int64

func (p tenantPercent) String() string { return strconv.FormatInt(int64(p), 10) }

func (p tenantPercent) Set(raw string) error {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return err
	}
	return custody.SetTenantPercent(n)
}

// runStorageTenants tells whoever runs the server what each tenant holds.
// It asks the storage alone and needs no database.
func runStorageTenants(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("storage-tenants", flag.ContinueOnError)
	f.SetOutput(stderr)
	storage := f.String("storage", ".private/custody", "private custody root")
	maximum := f.Int64("max-stored-bytes", 1<<30, "total custody quota, as the servers have it")
	storedObjects(f)
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *maximum < 1 {
		return errors.New("storage-tenants takes --storage and the storage limits the servers have")
	}
	disk, err := custody.OpenExisting(*storage)
	if err != nil {
		return err
	}
	defer disk.Close()
	tenants, err := disk.Tenants()
	if errors.Is(err, custody.ErrTenantsUncounted) {
		if _, err = disk.Recount(ctx); err == nil {
			tenants, err = disk.Tenants()
		}
	}
	if err != nil {
		return err
	}
	bytes, objects, err := disk.Usage()
	if err != nil {
		return err
	}
	report := storageTenants{Bytes: bytes, Objects: objects, MaxBytes: *maximum, MaxObjects: disk.ObjectLimit(), Tenants: append([]custody.TenantUse{}, tenants...)}
	report.TenantBytes, report.TenantObjects = disk.TenantLimit(*maximum)
	out := json.NewEncoder(stdout)
	out.SetIndent("", "  ")
	return out.Encode(report)
}

type storageTenants struct {
	Bytes         int64               `json:"stored_bytes"`
	Objects       int64               `json:"stored_objects"`
	MaxBytes      int64               `json:"max_stored_bytes"`
	MaxObjects    int64               `json:"max_stored_objects"`
	TenantBytes   int64               `json:"tenant_max_bytes"`
	TenantObjects int64               `json:"tenant_max_objects"`
	Tenants       []custody.TenantUse `json:"tenants"`
}

type waitingCeiling int

func (c waitingCeiling) String() string { return strconv.Itoa(int(c)) }

func (c waitingCeiling) Set(raw string) error {
	n, err := strconv.Atoi(raw)
	if err != nil {
		return err
	}
	return store.SetWaitingChecks(n)
}

type objectCeiling int64

func (c objectCeiling) String() string { return strconv.FormatInt(int64(c), 10) }

func (c objectCeiling) Set(raw string) error {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return err
	}
	return custody.SetObjectLimit(n)
}

// tendStore recounts the custody store in the background for as long as a
// server runs, so that its quota stays true. The returned function ends it.
func tendStore(ctx context.Context, disk *custody.Disk, logs *slog.Logger) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		disk.Tend(ctx, func(err error) {
			logs.Warn("the custody store could not be recounted; its quota keeps the last count", "event", "store_recount_failed", "error", err.Error())
		})
	}()
	return func() { cancel(); <-done }
}
