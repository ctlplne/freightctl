//go:build integration

package pesitrecv_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/pesit"
	"github.com/ctlplne/freightctl/internal/pesitrecv"
)

// TestPeSITReceiveTakesWhatFits: a server whose storage has less room left
// than its largest file still takes a small one. A larger one is refused with
// "would exceed the disk quota" as soon as it is announced, and the same
// transfer arrives once there is room.
func TestPeSITReceiveTakesWhatFits(t *testing.T) {
	for name, restart := range map[string]bool{"plain": false, "with restart": true} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			fx := newFixture(t, ctx, 4<<20)
			fx.service.MaxStored = 2 << 20
			srv, err := pesitrecv.New(ctx, fx.service, fx.writerScope, pesitrecv.Config{Schema: 1, ServerID: "FREIGHT", MaxConcurrent: 4, Restart: restart,
				Partners: []pesitrecv.Partner{{RequesterID: "PARTNER", Password: secure.Digest([]byte("SECRET01")), Directory: "/inbound/waarp"}}})
			if err != nil {
				t.Fatal(err)
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			served := make(chan error, 1)
			go func() { served <- srv.Serve(ctx, listener) }()
			t.Cleanup(func() { listener.Close() })
			random := make([]byte, 3<<20)
			secure.FillRandom(random)
			send := func(file string, id uint32, content []byte, announced int64) (*pesit.SendResult, error) {
				t.Helper()
				c, err := net.Dial("tcp", listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				return pesit.Send(ctx, c, pesit.InitiatorConfig{RequesterID: "PARTNER", ServerID: "FREIGHT", Password: []byte("SECRET01"), SyncIntervalKB: 64, SyncWindow: 2, Timeout: 30 * time.Second},
					pesit.OutboundFile{FileName: file, TransferID: id, Created: "261225120000", ArticleLength: 4096, Size: announced,
						Open: func(offset int64) io.Reader { return bytes.NewReader(content[offset:]) }})
			}
			if r, err := send("SMALL", 1, random[:10_000], 10_000); err != nil || r.Stage != pesit.StageConfirm {
				t.Fatalf("a file of 10,000 bytes with 2 MiB free: %+v %v", r, err)
			}
			r, err := send("LATER", 2, random, int64(len(random)))
			if err == nil || !r.Refused || r.Diagnostic != pesit.DiagQuota || r.Bytes != 0 {
				t.Fatalf("a file that does not fit: %+v %v", r, err)
			}
			fx.service.MaxStored = 64 << 20
			if r, err = send("LATER", 2, random, int64(len(random))); err != nil || r.Stage != pesit.StageConfirm {
				t.Fatalf("the same transfer with room: %+v %v", r, err)
			}
		})
	}
}
