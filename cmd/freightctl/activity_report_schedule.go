package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

type reportScheduleOptions struct {
	auditHistoryOptions
	ID, After, Due, Key, Output string
	Limit, MaxEvents, MaxBytes  int
	Revision                    int64
	Poll, Lease                 time.Duration
	MaxPolls                    int
}

// runActivityReportSchedule exposes actor-owned fixed-UTC report schedules.
// The worker signs only leased due windows; a stopped worker leaves leases to
// expire, and a late worker journals missed windows instead of backfilling.
func runActivityReportSchedule(ctx context.Context, action string, o reportScheduleOptions, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrExchangeInput
	}
	var input *store.ActivityReportScheduleInput
	var due time.Time
	switch action {
	case "audit-report-schedule-create":
		secret, err := secure.ReadSecret(o.Input, 8<<10)
		if err != nil {
			return errors.New("report schedule plan must be a protected bounded regular file")
		}
		input, err = store.DecodeActivityReportSchedule(secret.Bytes)
		secret.Close()
		if err != nil {
			return err
		}
	case "audit-report-schedule-list":
		if o.After != "" && !store.ValidID(o.After) || o.Limit < 1 || o.Limit > 100 {
			return store.ErrLimit
		}
	case "audit-report-schedule-status":
		if !store.ValidID(o.ID) {
			return store.ErrExchangeInput
		}
	case "audit-report-schedule-pause", "audit-report-schedule-resume":
		if !store.ValidID(o.ID) || o.Revision < 1 {
			return store.ErrExchangeInput
		}
	case "audit-report-schedule-result-export":
		var err error
		due, err = time.Parse(time.RFC3339, o.Due)
		if !store.ValidID(o.ID) || err != nil || due.Format(time.RFC3339) != o.Due || due.Location() != time.UTC || o.Output == "" {
			return store.ErrExchangeInput
		}
		for _, path := range []string{o.Output, o.Output + ".selectors.json"} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				return errors.New("report outputs must be new files")
			}
		}
	case "audit-report-schedule-work":
		if o.Key == "" {
			return audit.ErrUnconfigured
		}
		if o.Poll < time.Second || o.Poll > time.Minute || o.MaxPolls < 0 || o.MaxPolls > 1000000 ||
			o.Lease < 2*time.Second || o.Lease > 120*time.Second || o.Lease%time.Second != 0 || o.Limit < 1 || o.Limit > 100 {
			return store.ErrLimit
		}
	default:
		return store.ErrExchangeInput
	}
	token, err := secure.ReadSecret(o.Token, 64)
	if err != nil {
		return err
	}
	if len(token.Bytes) != 64 {
		token.Close()
		return store.ErrUnauthorized
	}
	scope := store.Scope{Tenant: o.Tenant, Partner: o.Partner, TokenHash: secure.Digest(token.Bytes)}
	token.Close()
	db, err := store.Open(ctx, o.DSN)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	enc := json.NewEncoder(stdout)
	switch action {
	case "audit-report-schedule-create":
		s, err := db.CreateActivityReportSchedule(ctx, scope, *input)
		if err != nil {
			return err
		}
		return enc.Encode(s)
	case "audit-report-schedule-list":
		page, err := db.ActivityReportSchedules(ctx, scope, o.After, o.Limit)
		if err != nil {
			return err
		}
		return enc.Encode(page)
	case "audit-report-schedule-status":
		s, err := db.ActivityReportSchedule(ctx, scope, o.ID)
		if err != nil {
			return err
		}
		return enc.Encode(s)
	case "audit-report-schedule-pause", "audit-report-schedule-resume":
		s, err := db.SetActivityReportScheduleState(ctx, scope, o.ID, o.Revision, action == "audit-report-schedule-resume")
		if err != nil {
			return err
		}
		return enc.Encode(s)
	case "audit-report-schedule-result-export":
		return exportScheduledReportResult(ctx, db, scope, o.ID, due, o.Output)
	case "audit-report-schedule-work":
		stop, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer cancel()
		service := &audit.Service{DB: db, KeyFile: o.Key, MaxEvents: o.MaxEvents, MaxBytes: o.MaxBytes}
		return reportScheduleWorker(stop, service, scope, o, enc)
	}
	return store.ErrExchangeInput
}

// The sidecar carries the exact selectors the saved definition fixes at this
// due instant, so an independent verifier can recount without trusting us.
func exportScheduledReportResult(ctx context.Context, db *store.Store, scope store.Scope, id string, due time.Time, output string) error {
	result, err := db.ActivityReportScheduleResult(ctx, scope, id, due)
	if err != nil {
		return err
	}
	schedule, err := db.ActivityReportSchedule(ctx, scope, id)
	if err != nil {
		return err
	}
	definition, err := db.ActivityReportDefinition(ctx, scope, schedule.DefinitionID)
	if err != nil {
		return err
	}
	if definition.Hash != result.DefinitionHash {
		return store.ErrRevision
	}
	request, err := definition.ActivityReportDefinitionInput.At(result.Due)
	if err != nil {
		return err
	}
	if err = writeArtifact(output+".selectors.json", request); err != nil {
		return err
	}
	return writeArtifact(output, result.Envelope)
}

func reportScheduleWorker(ctx context.Context, service *audit.Service, scope store.Scope, o reportScheduleOptions, enc *json.Encoder) error {
	worker := secure.NewID()
	if err := enc.Encode(map[string]string{"state": "started", "worker": worker}); err != nil {
		return err
	}
	for poll := 0; o.MaxPolls == 0 || poll < o.MaxPolls; poll++ {
		if ctx.Err() != nil {
			return nil
		}
		outcomes, err := service.WorkDueActivityReports(ctx, scope, worker, o.Lease, o.Limit)
		for _, outcome := range outcomes {
			if e := enc.Encode(outcome); e != nil {
				return e
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if o.MaxPolls > 0 && poll+1 >= o.MaxPolls {
			break
		}
		timer := time.NewTimer(o.Poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}
