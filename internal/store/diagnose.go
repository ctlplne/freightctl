package store

import (
	"context"
	"time"
)

// Diagnosis is what a support bundle records about the database: whether
// the runtime reference reaches it, the first startup check that fails (the
// same gate Open and readiness use, named but never with database text),
// the newest applied schema version beside the one this binary carries, the
// server's version, and how far the database clock is from this host's.
type Diagnosis struct {
	Reachable       bool   `json:"reachable"`
	FailedCheck     string `json:"failed_check"`
	AppliedSchema   int    `json:"applied_schema_version"`
	BinarySchema    int    `json:"binary_schema_version"`
	ServerVersion   string `json:"server_version"`
	ClockSkewMillis int64  `json:"clock_skew_milliseconds"`
}

// Diagnose connects with the runtime reference at path and reads only
// facts about the installation, never tenant data. It does not open the
// store for work, so a database that fails the startup gate can still be
// described.
func Diagnose(ctx context.Context, path string) Diagnosis {
	out := Diagnosis{BinarySchema: SchemaVersion()}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	p, err := connect(ctx, path)
	if err != nil {
		out.FailedCheck = "database"
		return out
	}
	defer p.Close()
	out.Reachable = true
	before := time.Now()
	var server time.Time
	if p.QueryRow(ctx, `SELECT current_setting('server_version'),clock_timestamp()`).Scan(&out.ServerVersion, &server) == nil {
		after := time.Now()
		out.ClockSkewMillis = server.Sub(before.Add(after.Sub(before) / 2)).Milliseconds()
	}
	if p.QueryRow(ctx, `SELECT coalesce(max(version),0) FROM freightctl_schema`).Scan(&out.AppliedSchema) != nil {
		out.AppliedSchema = 0
	}
	out.FailedCheck, _ = verifyRuntime(ctx, p)
	return out
}
