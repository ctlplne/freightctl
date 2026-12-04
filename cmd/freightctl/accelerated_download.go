package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ctlplne/freightctl/internal/accel"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// accelerated-download reads one stored file revision as ranged segments
// over up to eight TLS 1.3 connections, adding a connection only while a
// small probe shows no growing queue, and leaves the file at --out only when
// its whole SHA-256 matches the server's. An interrupted run keeps its
// partial file and journal next to --out; --resume fetches only what is
// missing.
func runAcceleratedDownload(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("accelerated-download", flag.ContinueOnError)
	f.SetOutput(stderr)
	base := f.String("url", "", "https origin of the freightctl listener, for example https://files.example.net:8443")
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	tokenFile := f.String("token-file", "", "protected 64-character bearer credential reference")
	caFile := f.String("ca-file", "", "PEM CA bundle trusted for the listener, in addition to system roots")
	file := f.String("file", "", "UUID of the stored file revision to read")
	out := f.String("out", "", "local path to create; it must not exist and appears only once verified")
	resume := f.Bool("resume", false, "continue the partial download left next to --out by an earlier run")
	segment := f.Int64("segment-size", 4<<20, "bytes per ranged request: a multiple of 65536 from 65536 to 8388608 (ignored on --resume)")
	lanes := f.Int("max-lanes", accel.MaxLanes, "most TLS connections at once, 1 to 8; the controller decides how many to use")
	timeout := f.Duration("timeout", 6*time.Hour, "whole-run deadline, 1s to 72h")
	progress := f.Bool("progress", false, "write one JSON line per controller tick to stderr")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *tokenFile == "" || *timeout < time.Second || *timeout > 72*time.Hour {
		return accel.ErrReceiveInput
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
	o := accel.ReceiveOptions{Base: *base, Tenant: *tenant, Partner: *partner, Token: token.Bytes, CAPEM: ca, FileID: *file, Out: *out, Resume: *resume, SegmentSize: *segment, MaxLanes: *lanes}
	if *progress {
		enc := json.NewEncoder(stderr)
		o.OnSample = func(s accel.Sample) { _ = enc.Encode(s) }
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	result, recvErr := accel.Receive(ctx, o)
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		return err
	}
	if recvErr != nil {
		if _, err := os.Stat(*out + accel.JournalSuffix); err == nil {
			return fmt.Errorf("accelerated download stopped at %s (%s); finish it with --resume", result.Stage, result.Refusal)
		}
		return fmt.Errorf("accelerated download failed at %s (%s): %w", result.Stage, result.Refusal, recvErr)
	}
	return nil
}
