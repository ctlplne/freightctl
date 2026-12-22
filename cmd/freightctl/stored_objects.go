package main

import (
	"context"
	"flag"
	"log/slog"
	"strconv"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// storedObjects adds the settings for how many objects the custody store
// takes, next to its quota in bytes, and how many files of one account may
// wait for their checks. They take effect as the flags are read, so before
// any store is opened.
func storedObjects(f *flag.FlagSet) {
	f.Var(waitingCeiling(store.DefaultWaitingChecks), "max-waiting-checks", "files of one account that may wait for their check or release at once, 1 to 1000000")
	f.Var(objectCeiling(custody.DefaultObjectLimit), "max-stored-objects", "objects the custody store takes in all, 1 to 5000000")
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
