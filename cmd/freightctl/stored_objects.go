package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"time"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// storedObjects adds the settings for how many objects the custody store
// takes, next to its quota in bytes, how much of both one tenant may hold,
// and how many files of one account may wait for their checks. They take
// effect as the flags are read, so before any store is opened.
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

// runStorageLimit gives one tenant a storage limit of its own in PostgreSQL,
// takes it back, or without either lists what it was. The servers put it
// into force.
func runStorageLimit(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("storage-limit", flag.ContinueOnError)
	f.SetOutput(stderr)
	admin := f.String("admin-dsn-file", ".private/pg-admin.dsn", "protected admin database reference")
	tenant := f.String("tenant", "", "tenant UUID")
	bytes := f.Int64("max-bytes", 0, "the most bytes this tenant may store, whatever --tenant-storage-percent says")
	objects := f.Int64("max-objects", 0, "the most objects this tenant may store")
	remove := f.Bool("remove", false, "take the tenant's own limit back, so that --tenant-storage-percent applies again")
	if err := f.Parse(args); err != nil {
		return err
	}
	given := map[string]bool{}
	f.Visit(func(x *flag.Flag) { given[x.Name] = true })
	set := given["max-bytes"] || given["max-objects"]
	if f.NArg() != 0 || set && *remove {
		return store.ErrStorageLimitInput
	}
	out := json.NewEncoder(stdout)
	out.SetIndent("", "  ")
	if !set && !*remove {
		history, err := store.StorageLimitHistory(ctx, *admin, *tenant)
		if err != nil {
			return err
		}
		return out.Encode(struct {
			Limits []store.StorageLimit `json:"limits"`
		}{append([]store.StorageLimit{}, history...)})
	}
	number := func(name string, n *int64) *int64 {
		if given[name] {
			return n
		}
		return nil
	}
	limit, err := store.SetStorageLimit(ctx, *admin, *tenant, number("max-bytes", bytes), number("max-objects", objects))
	if err != nil {
		return err
	}
	fmt.Fprintln(stderr, "freightctl: running servers put this into force within a minute; storage-tenants shows when they have")
	return out.Encode(limit)
}

// applyLimits copies the tenants' own limits from PostgreSQL into the store,
// where every command that stores files finds them.
func applyLimits(ctx context.Context, db *store.Store, disk *custody.Disk) (changed bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	limits, err := db.StorageLimits(ctx)
	if err != nil {
		return false, err
	}
	own := make([]custody.TenantLimit, len(limits))
	for i, l := range limits {
		own[i].Tenant = l.Tenant
		if l.MaxBytes != nil {
			own[i].Bytes = *l.MaxBytes
		}
		if l.MaxObjects != nil {
			own[i].Objects = *l.MaxObjects
		}
	}
	return disk.SetTenantLimits(own)
}

const limitsEvery = 30 * time.Second

// tendStore looks after the custody store in the background for as long as a
// server runs: it recounts it, so that its quota stays true, and keeps the
// tenants' own limits in it current. The returned function ends it.
func tendStore(ctx context.Context, db *store.Store, disk *custody.Disk, logs *slog.Logger) func() {
	ctx, cancel := context.WithCancel(ctx)
	limits, done := make(chan struct{}), make(chan struct{})
	apply := func() {
		changed, err := applyLimits(ctx, db, disk)
		if err != nil && ctx.Err() == nil {
			logs.Warn("the tenants' own storage limits could not be refreshed; the last ones stay in force", "event", "storage_limits_failed", "error", err.Error())
		} else if changed {
			logs.Info("the tenants' own storage limits changed", "event", "storage_limits_changed")
		}
	}
	apply() // before the first file arrives
	go func() {
		defer close(limits)
		for tick := time.NewTicker(limitsEvery); ; {
			select {
			case <-ctx.Done():
				tick.Stop()
				return
			case <-tick.C:
				apply()
			}
		}
	}()
	go func() {
		defer close(done)
		disk.Tend(ctx, func(err error) {
			logs.Warn("the custody store could not be recounted; its quota keeps the last count", "event", "store_recount_failed", "error", err.Error())
		})
	}()
	return func() { cancel(); <-done; <-limits }
}
