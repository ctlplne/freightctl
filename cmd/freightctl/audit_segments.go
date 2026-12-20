package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// maxAuditSegments bounds one segmented export: with the default 10,000
// events a segment, a billion events.
const maxAuditSegments = 100000

// auditSegmentsIndex is the unsigned table of contents audit-export-segments
// writes last. The signed segments themselves carry the chain; the index
// only says which files to read, in order, and what each holds.
type auditSegmentsIndex struct {
	Profile  string              `json:"profile"`
	ExportID string              `json:"export_id"`
	Tenant   string              `json:"tenant_id"`
	Partner  string              `json:"partner_id"`
	Events   int64               `json:"event_count"`
	Segments []auditSegmentEntry `json:"segments"`
}

type auditSegmentEntry struct {
	File          string `json:"file"`
	Sequence      int    `json:"sequence"`
	EventCount    int    `json:"event_count"`
	PayloadSHA256 string `json:"payload_sha256"`
	Complete      bool   `json:"complete"`
}

// runAuditExportSegments writes a segmented signed audit export into a new,
// empty protected directory: audit-segment-000001.json and on, each a
// signed envelope like audit-export's, then audit-segments.json. Segments
// are read one after another until one holds the last event; each holds at
// most maxEvents events and maxBytes bytes, so no partner's history is too
// long to export. If an event commits late into a range already exported,
// the export stops (audit.ErrLateEvent) and the directory is left
// incomplete, with no index: start a new export in a new directory.
func runAuditExportSegments(ctx context.Context, dsn, token, tenant, partner, keyFile, outputDir string, maxEvents, maxBytes int, stdout io.Writer) error {
	if outputDir == "" {
		return errors.New("audit-export-segments needs --output-dir, a new or empty private directory")
	}
	if err := os.MkdirAll(outputDir, 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(outputDir); err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("--output-dir must be a private directory (mode 0700)")
	}
	if entries, err := os.ReadDir(outputDir); err != nil || len(entries) != 0 {
		return errors.New("--output-dir must be empty")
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
	service := &audit.Service{DB: db, KeyFile: keyFile, MaxEvents: maxEvents, MaxBytes: maxBytes}
	index := auditSegmentsIndex{Profile: "freightctl-audit-segments-index-v1", ExportID: secure.NewID(), Tenant: tenant, Partner: partner, Segments: []auditSegmentEntry{}}
	request := audit.SegmentRequest{ExportID: index.ExportID, Sequence: 1}
	for {
		if request.Sequence > maxAuditSegments {
			return store.ErrLimit
		}
		result, err := service.ExportSegment(ctx, scope, request)
		if err != nil {
			return fmt.Errorf("segment %d: %w", request.Sequence, err)
		}
		name := fmt.Sprintf("audit-segment-%06d.json", request.Sequence)
		if err = writeArtifact(filepath.Join(outputDir, name), result.Envelope); err != nil {
			return err
		}
		index.Segments = append(index.Segments, auditSegmentEntry{File: name, Sequence: request.Sequence, EventCount: result.EventCount,
			PayloadSHA256: result.PayloadSHA256, Complete: result.Complete})
		index.Events += int64(result.EventCount)
		if result.Complete {
			break
		}
		request = audit.SegmentRequest{ExportID: index.ExportID, Sequence: request.Sequence + 1, After: result.Last, PriorCount: index.Events, Previous: result.PayloadSHA256}
	}
	if err = writeArtifact(filepath.Join(outputDir, "audit-segments.json"), index); err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"export_id": index.ExportID, "segments": len(index.Segments), "event_count": index.Events, "index": "audit-segments.json"})
}
