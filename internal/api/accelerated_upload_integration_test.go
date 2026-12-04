//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/accel"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
)

// cancellingFile cancels the run once a lane reads past a byte offset, to
// interrupt a transfer midway the way a dropped link or killed process would.
type cancellingFile struct {
	data   []byte
	after  int64
	cancel context.CancelFunc
}

func (c *cancellingFile) ReadAt(p []byte, off int64) (int, error) {
	if off >= c.after {
		c.cancel()
	}
	return copy(p, c.data[off:]), nil
}

func TestAcceleratedUploadSendsInterruptsResumesAndKeepsTheControlAPIAvailable(t *testing.T) {
	_, scope, token, server := browserAPI(t, 600*time.Second)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	auth := map[string]string{"Authorization": "Bearer " + string(token.Bytes)}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	data := make([]byte, 6<<20+12345)
	secure.FillRandom(data)
	digest := secure.Digest(data)
	download := func(id string) []byte {
		req, _ := http.NewRequest("GET", server.URL+prefix+"/files/"+id, nil)
		req.Header.Set("Authorization", "Bearer "+string(token.Bytes))
		resp, err := server.Client().Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatal("download", err)
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	base := accel.Options{Base: server.URL, Tenant: scope.Tenant, Partner: scope.Partner, Token: token.Bytes, CAPEM: ca, File: bytes.NewReader(data), Size: int64(len(data)), SHA256: digest, SegmentSize: 256 << 10, MaxLanes: 4, Tick: 50 * time.Millisecond}

	t.Run("send", func(t *testing.T) {
		o := base
		o.Path = "/accelerated-whole.bin"
		r, err := accel.Send(context.Background(), o)
		if err != nil || r.Result != "accepted" || r.Sent != 25 || r.Skipped != 0 || r.Segments != 25 {
			t.Fatalf("send: %v %+v", err, r)
		}
		if !bytes.Equal(download(r.FileID), data) {
			t.Fatal("accepted bytes differ from the sent file")
		}
	})

	t.Run("interrupt-then-resume", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		o := base
		o.Path = "/accelerated-resumed.bin"
		o.File = &cancellingFile{data: data, after: 3 << 20, cancel: cancel}
		first, err := accel.Send(ctx, o)
		cancel()
		if err == nil || first.Result != "failed" || first.UploadID == "" || first.FileID != "" {
			t.Fatalf("an interrupted run must fail and name its session: %v %+v", err, first)
		}
		_, raw := exchangeAPIRequest(t, server, "GET", prefix+"/uploads/"+first.UploadID, nil, auth, nil, 200)
		var held custody.UploadView
		if json.Unmarshal(raw, &held) != nil || held.State != "open" || held.SegmentSize != 256<<10 || held.Offset == 0 || held.Offset == int64(len(data)) || len(held.Received) == 0 {
			t.Fatalf("the interrupted session must hold some but not all bytes: %s", raw)
		}
		o.Path, o.Resume, o.File = "", first.UploadID, bytes.NewReader(data)
		second, err := accel.Send(context.Background(), o)
		if err != nil || second.Result != "accepted" || second.UploadID != first.UploadID || second.Skipped == 0 || second.Skipped+second.Sent != 25 {
			t.Fatalf("resume must send only what is missing: %v %+v", err, second)
		}
		if !bytes.Equal(download(second.FileID), data) {
			t.Fatal("resumed bytes differ")
		}
		// Resuming a finished session only re-reads its acceptance.
		third, err := accel.Send(context.Background(), o)
		if err != nil || third.FileID != second.FileID || third.Sent != 0 {
			t.Fatalf("resuming a completed session must replay its acceptance: %v %+v", err, third)
		}
		// A different file can never resume someone else's session.
		other := bytes.Clone(data)
		other[0] ^= 1
		o.File, o.SHA256 = bytes.NewReader(other), secure.Digest(other)
		if r, err := accel.Send(context.Background(), o); err == nil || r.Refusal != "session_describes_other_bytes" {
			t.Fatalf("resume with other bytes must be refused: %v %+v", err, r)
		}
	})

	t.Run("lanes-are-bounded-and-the-control-api-stays-up", func(t *testing.T) {
		segment := int64(256 << 10)
		_, raw := exchangeAPIRequest(t, server, "POST", prefix+"/uploads", nil, map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "lanes-session"}, exchangeAPIJSON(t, custody.CreateUpload{Path: "/accelerated-lanes.bin", Size: int64(len(data)), SHA256: digest, SegmentSize: &segment}), 201)
		var created custody.UploadResult
		if json.Unmarshal(raw, &created) != nil {
			t.Fatal("create")
		}
		id := created.Upload.ID
		patch := func(off int64, body io.Reader) (*http.Response, error) {
			req, _ := http.NewRequest("PATCH", server.URL+prefix+"/uploads/"+id, body)
			req.ContentLength = segment
			req.Header.Set("Authorization", "Bearer "+string(token.Bytes))
			req.Header.Set("Upload-Offset", strconv.FormatInt(off, 10))
			req.Header.Set("X-File-Size", strconv.FormatInt(segment, 10))
			req.Header.Set("X-Content-SHA256", secure.Digest(data[off:off+segment]))
			req.Header.Set("Idempotency-Key", "lanes-"+strconv.FormatInt(off, 10))
			return server.Client().Do(req)
		}
		// Eight bodies that stall mid-transfer, like eight slow WAN lanes.
		writers := []*io.PipeWriter{}
		var wg sync.WaitGroup
		for n := range 8 {
			r, w := io.Pipe()
			writers = append(writers, w)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if resp, err := patch(int64(n)*segment, r); err == nil {
					resp.Body.Close()
				}
			}()
			if _, err := w.Write(data[int64(n)*segment : int64(n)*segment+1024]); err != nil {
				t.Fatal(err)
			}
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			resp, err := patch(8*segment, bytes.NewReader(data[8*segment:9*segment]))
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 503 && bytes.Contains(b, []byte("upload_lanes_busy")) && resp.Header.Get("Retry-After") == "1" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("a ninth concurrent body for one credential must be refused, got %d %s", resp.StatusCode, b)
			}
			time.Sleep(20 * time.Millisecond)
		}
		// Eight slow bodies used to fill all eight general API slots.
		for range 3 {
			exchangeAPIRequest(t, server, "GET", prefix+"/uploads/"+id, nil, auth, nil, 200)
		}
		// Finish the stalled lanes; every one lands.
		for n, w := range writers {
			if _, err := w.Write(data[int64(n)*segment+1024 : int64(n+1)*segment]); err != nil {
				t.Fatal(err)
			}
			w.Close()
		}
		wg.Wait()
		_, raw = exchangeAPIRequest(t, server, "GET", prefix+"/uploads/"+id, nil, auth, nil, 200)
		var view custody.UploadView
		if json.Unmarshal(raw, &view) != nil || view.Chunks != 8 || view.Offset != 8*segment {
			t.Fatalf("the eight slow lanes must each land exactly once: %s", raw)
		}
		// Misplaced segments are refused before any body is buffered.
		resp, err := patch(segment/2, bytes.NewReader(data[:segment]))
		if err != nil || resp.StatusCode != 400 {
			t.Fatal("misaligned segment", err)
		}
		resp.Body.Close()
		// tus reads offsets as a contiguous prefix, so it must not see one.
		req, _ := http.NewRequest("HEAD", server.URL+prefix+"/tus/uploads/"+id, nil)
		req.Header.Set("Authorization", "Bearer "+string(token.Bytes))
		req.Header.Set("Tus-Resumable", "1.0.0")
		resp, err = server.Client().Do(req)
		if err != nil || resp.StatusCode != 409 {
			t.Fatal("tus must refuse a segmented session", err)
		}
		resp.Body.Close()
	})
}
