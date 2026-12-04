//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/accel"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func TestAcceleratedDownloadVerifiesResumesRefusesAndBoundsLanes(t *testing.T) {
	service, scope, token, server := browserAPI(t, 600*time.Second)
	service.MaxFile, service.MaxStored = 64<<20, 1<<30
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	auth := map[string]string{"Authorization": "Bearer " + string(token.Bytes)}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	store := func(name string, data []byte) string {
		r, err := accel.Send(context.Background(), accel.Options{Base: server.URL, Tenant: scope.Tenant, Partner: scope.Partner, Token: token.Bytes, CAPEM: ca,
			File: bytes.NewReader(data), Size: int64(len(data)), SHA256: secure.Digest(data), Path: name, SegmentSize: 1 << 20, MaxLanes: 2, Tick: 50 * time.Millisecond})
		if err != nil || r.Result != "accepted" {
			t.Fatalf("store %s: %v %+v", name, err, r)
		}
		return r.FileID
	}
	data := make([]byte, 6<<20+12345)
	secure.FillRandom(data)
	id := store("/download-source.bin", data)
	dir := t.TempDir()
	base := accel.ReceiveOptions{Base: server.URL, Tenant: scope.Tenant, Partner: scope.Partner, Token: token.Bytes, CAPEM: ca, FileID: id, SegmentSize: 256 << 10, MaxLanes: 4, Tick: 50 * time.Millisecond}
	leftovers := func(out string) {
		t.Helper()
		for _, p := range []string{out + accel.PartialSuffix, out + accel.JournalSuffix} {
			if _, err := os.Stat(p); err == nil {
				t.Fatalf("%s left behind", p)
			}
		}
	}

	t.Run("receive", func(t *testing.T) {
		o := base
		o.Out = filepath.Join(dir, "whole.bin")
		r, err := accel.Receive(context.Background(), o)
		if err != nil || r.Result != "verified" || r.Received != 25 || r.Segments != 25 || r.Skipped != 0 || r.SHA256 != secure.Digest(data) || r.RTTSource != "https_probe" {
			t.Fatalf("receive: %v %+v", err, r)
		}
		got, err := os.ReadFile(o.Out)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal("received bytes differ")
		}
		leftovers(o.Out)
		// The output is never overwritten.
		if r, err := accel.Receive(context.Background(), o); err == nil || r.Refusal != "output_exists" {
			t.Fatalf("existing output must be refused: %v %+v", err, r)
		}
	})

	t.Run("interrupt-then-resume", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		o := base
		o.Out = filepath.Join(dir, "resumed.bin")
		o.MaxLanes = 1
		o.OnSample = func(s accel.Sample) {
			if s.Held >= 3*256<<10 {
				cancel()
			}
		}
		first, err := accel.Receive(ctx, o)
		cancel()
		if err == nil || first.Result != "failed" || first.Received < 3 || first.Received >= 25 {
			t.Fatalf("an interrupted run must fail after some segments: %v %+v", err, first)
		}
		if _, err := os.Stat(o.Out); err == nil {
			t.Fatal("partial bytes appeared at the output path")
		}
		// A fresh run may not silently restart over the partial.
		o.OnSample = nil
		if r, err := accel.Receive(context.Background(), o); err == nil || r.Refusal != "partial_exists_use_resume" {
			t.Fatalf("a second fresh run must be refused: %v %+v", err, r)
		}
		o.Resume, o.MaxLanes = true, 4
		second, err := accel.Receive(context.Background(), o)
		if err != nil || second.Result != "verified" || second.Skipped != first.Received || second.Skipped+second.Received != 25 {
			t.Fatalf("resume must fetch only what is missing: %v first %+v second %+v", err, first, second)
		}
		got, err := os.ReadFile(o.Out)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal("resumed bytes differ")
		}
		leftovers(o.Out)
	})

	t.Run("a-damaged-partial-never-becomes-the-output", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		o := base
		o.Out = filepath.Join(dir, "damaged.bin")
		o.MaxLanes = 1
		o.OnSample = func(s accel.Sample) {
			if s.Held >= 2*256<<10 {
				cancel()
			}
		}
		if _, err := accel.Receive(ctx, o); err == nil {
			t.Fatal("interrupt")
		}
		cancel()
		o.OnSample, o.Resume = nil, true
		// Damage a byte the journal says is already on disk.
		f, err := os.OpenFile(o.Out+accel.PartialSuffix, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte{data[100] ^ 0xff}, 100); err != nil {
			t.Fatal(err)
		}
		f.Close()
		r, err := accel.Receive(context.Background(), o)
		if err == nil || r.Refusal != "sha256_mismatch" {
			t.Fatalf("a damaged partial must fail verification: %v %+v", err, r)
		}
		if _, err := os.Stat(o.Out); err == nil {
			t.Fatal("unverified bytes appeared at the output path")
		}
		leftovers(o.Out)
		// A journal naming other bytes is never resumed.
		o.Resume = false
		ctx, cancel = context.WithCancel(context.Background())
		o.OnSample = func(s accel.Sample) {
			if s.Held > 0 {
				cancel()
			}
		}
		accel.Receive(ctx, o)
		cancel()
		raw, err := os.ReadFile(o.Out + accel.JournalSuffix)
		if err != nil {
			t.Fatal(err)
		}
		var j map[string]any
		if json.Unmarshal(raw, &j) != nil {
			t.Fatal("journal")
		}
		j["sha256"] = secure.Digest([]byte("other"))
		raw, _ = json.Marshal(j)
		if err := os.WriteFile(o.Out+accel.JournalSuffix, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		o.OnSample, o.Resume = nil, true
		if r, err := accel.Receive(context.Background(), o); err == nil || r.Refusal != "partial_describes_other_bytes" {
			t.Fatalf("a journal for other bytes must be refused: %v %+v", err, r)
		}
	})

	t.Run("empty-file", func(t *testing.T) {
		empty := store("/download-empty.bin", nil)
		o := base
		o.FileID, o.Out = empty, filepath.Join(dir, "empty.bin")
		r, err := accel.Receive(context.Background(), o)
		if err != nil || r.Result != "verified" || r.Size != 0 || r.Segments != 0 {
			t.Fatalf("empty file: %v %+v", err, r)
		}
		if st, err := os.Stat(o.Out); err != nil || st.Size() != 0 {
			t.Fatal("empty output")
		}
		leftovers(o.Out)
	})

	t.Run("refusals", func(t *testing.T) {
		o := base
		o.FileID, o.Out = secure.NewID(), filepath.Join(dir, "missing.bin")
		if r, err := accel.Receive(context.Background(), o); err == nil || r.Stage != "describe" || r.Refusal == "" {
			t.Fatalf("an unknown file must be refused: %v %+v", err, r)
		}
		leftovers(o.Out)
		o = base
		o.Token, o.Out = bytes.Repeat([]byte("a"), 64), filepath.Join(dir, "unauthorized.bin")
		if r, err := accel.Receive(context.Background(), o); err == nil || r.Stage != "describe" {
			t.Fatalf("another credential must be refused: %v %+v", err, r)
		}
		leftovers(o.Out)
	})

	t.Run("lanes-are-bounded-and-the-control-api-stays-up", func(t *testing.T) {
		big := make([]byte, 48<<20)
		secure.FillRandom(big)
		bigID := store("/download-lanes.bin", big)
		ranged := func(ctx context.Context) (*http.Response, error) {
			req, _ := http.NewRequestWithContext(ctx, "GET", server.URL+prefix+"/files/"+bigID, nil)
			req.Header.Set("Authorization", "Bearer "+string(token.Bytes))
			req.Header.Set("Range", "bytes=0-")
			return server.Client().Do(req)
		}
		// Eight ranged reads whose bodies nobody reads, like eight stalled
		// WAN lanes: each handler blocks once the socket buffers fill.
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var held []*http.Response
		var mu sync.Mutex
		for range 8 {
			resp, err := ranged(ctx)
			if err != nil || resp.StatusCode != 206 {
				t.Fatal("ranged read", err)
			}
			mu.Lock()
			held = append(held, resp)
			mu.Unlock()
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			resp, err := ranged(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
			resp.Body.Close()
			if resp.StatusCode == 503 && bytes.Contains(b, []byte("download_lanes_busy")) && resp.Header.Get("Retry-After") == "1" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("a ninth concurrent ranged read for one credential must be refused, got %d", resp.StatusCode)
			}
			time.Sleep(20 * time.Millisecond)
		}
		// Eight stalled reads used to hold all eight general API slots.
		for range 3 {
			exchangeAPIRequest(t, server, "GET", "/healthz", nil, nil, nil, 200)
			exchangeAPIRequest(t, server, "GET", prefix+"/uploads", nil, auth, nil, 200)
		}
		cancel()
		for _, resp := range held {
			resp.Body.Close()
		}
	})
}
