package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ctlplne/freightctl/internal/accel"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// accelerated-upload sends one local file into a segmented upload session
// over up to eight TLS 1.3 connections, adding a connection only while the
// path shows no growing queue, and completes it only when the server has
// verified the whole file's SHA-256. An interrupted run prints its session
// ID; --resume sends only the segments the server does not hold.
func runAcceleratedUpload(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("accelerated-upload", flag.ContinueOnError)
	f.SetOutput(stderr)
	base := f.String("url", "", "https origin of the freightctl listener, for example https://files.example.net:8443")
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	tokenFile := f.String("token-file", "", "protected 64-character bearer credential reference")
	caFile := f.String("ca-file", "", "PEM CA bundle trusted for the listener, in addition to system roots")
	file := f.String("file", "", "local file to send")
	path := f.String("path", "", "destination path for a new session (uploads never overwrite)")
	resume := f.String("resume", "", "UUID of an interrupted segmented session to finish instead of creating one")
	segment := f.Int64("segment-size", 4<<20, "bytes per segment: a multiple of 65536 from 65536 to 8388608")
	lanes := f.Int("max-lanes", accel.MaxLanes, "most TLS connections at once, 1 to 8; the controller decides how many to use")
	timeout := f.Duration("timeout", 6*time.Hour, "whole-run deadline, 1s to 72h")
	progress := f.Bool("progress", false, "write one JSON line per controller tick to stderr")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *file == "" || *tokenFile == "" || *timeout < time.Second || *timeout > 72*time.Hour {
		return accel.ErrInput
	}
	token, err := secure.ReadSecret(*tokenFile, 64)
	if err != nil {
		return err
	}
	defer token.Close()
	var ca []byte
	if *caFile != "" {
		if ca, err = os.ReadFile(*caFile); err != nil {
			return err
		}
	}
	in, err := os.Open(*file)
	if err != nil {
		return err
	}
	defer in.Close()
	if st, err := in.Stat(); err != nil || !st.Mode().IsRegular() {
		return errors.New("accelerated upload sends one regular file")
	}
	size, digest, err := accel.HashFile(in)
	if err != nil {
		return err
	}
	o := accel.Options{Base: *base, Tenant: *tenant, Partner: *partner, Token: token.Bytes, CAPEM: ca, File: in, Size: size, SHA256: digest, Path: *path, Resume: *resume, SegmentSize: *segment, MaxLanes: *lanes}
	if *progress {
		enc := json.NewEncoder(stderr)
		o.OnSample = func(s accel.Sample) { _ = enc.Encode(s) }
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	result, sendErr := accel.Send(ctx, o)
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		return err
	}
	if sendErr != nil {
		if result.UploadID != "" {
			return fmt.Errorf("accelerated upload stopped at %s (%s); finish it with --resume %s", result.Stage, result.Refusal, result.UploadID)
		}
		return fmt.Errorf("accelerated upload failed at %s (%s): %w", result.Stage, result.Refusal, sendErr)
	}
	return nil
}
