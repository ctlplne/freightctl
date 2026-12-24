//go:build integration

package oftprecv_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/oftp"
	"github.com/ctlplne/freightctl/internal/oftprecv"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestOFTPReceiveTellsNoRoomFromTooLarge: a station whose storage has less
// room left than its largest file still takes a small one. A file that does
// not fit now is put off with the retry indicator before it is sent, or, if
// it was announced too small, by ending the session without a word about the
// file. It is never refused for good, and arrives once there is room. Only a
// file over the limit for one file is refused as too large.
func TestOFTPReceiveTellsNoRoomFromTooLarge(t *testing.T) {
	for name, restart := range map[string]bool{"plain": false, "with restart": true} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			const largest = 4 << 20
			fx := newFixture(t, ctx, largest)
			fx.service.MaxStored = 2 << 20
			cfg := fx.cfg
			cfg.Restart = restart
			srv, err := oftprecv.New(ctx, fx.service, fx.writerScope, cfg)
			if err != nil {
				t.Fatal(err)
			}
			login := func() *initiator {
				p := fx.connect(t, srv)
				ssid, _ := (&oftp.SSID{Level: 5, Code: partner, Password: []byte(password), BufferSize: 8192, Mode: 'S', Credit: 16, Restart: restart}).Marshal()
				p.send(ssid)
				own, err := oftp.ParseSSID(p.expect(oftp.CmdSSID))
				if err != nil {
					t.Fatal(err)
				}
				p.buffer, p.credit = own.BufferSize, own.Credit
				return p
			}
			random := make([]byte, 5<<20)
			secure.FillRandom(random)
			key := func(f *oftp.SFID) string {
				b := store.OFTPInboundBinding{Profile: store.OFTPReceiveProfile, StationCode: station, PartnerCode: partner, Originator: partner,
					Destination: station, Dataset: f.Dataset, Date: f.Date, Time: f.Time}
				return b.Key()
			}
			// answered sends a file and takes whatever ends it: the answer to
			// EFID, or the end of the session.
			answered := func(p *initiator, f *oftp.SFID, content []byte) []byte {
				t.Helper()
				sfid, err := f.Marshal()
				if err != nil {
					t.Fatal(err)
				}
				p.send(sfid)
				p.expect(oftp.CmdSFPA)
				read := func() []byte {
					t.Helper()
					_ = p.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
					b, err := oftp.ReadBuffer(p.r, oftp.MaxExchangeBuffer)
					if err != nil {
						t.Fatal(err)
					}
					return b
				}
				sent := 0
				for rest := content; len(rest) > 0; {
					b, used := oftp.EncodeData(rest, p.buffer, true)
					// The station may end the session while data is under way.
					_ = p.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
					if err := oftp.WriteBuffer(p.conn, b); err != nil {
						return read()
					}
					rest = rest[used:]
					if sent++; sent == p.credit {
						if b := read(); b[0] != oftp.CmdCDT {
							return b
						}
						sent = 0
					}
				}
				// The pipe holds nothing: a station that is ending the session
				// at this moment waits for us to read, not to write.
				_ = p.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_ = oftp.WriteBuffer(p.conn, oftp.EFID{Units: int64(len(content))}.Marshal())
				return read()
			}

			small := virtualFile("SMALL.CSV", "1000000001", false, 0, 10_000)
			p := login()
			if b := answered(p, small, random[:10_000]); b[0] != oftp.CmdEFPA {
				t.Fatalf("a file of 10,000 bytes with 2 MiB free was answered %q", b)
			}
			if !bytes.Equal(fx.stored(t, key(small)), random[:10_000]) {
				t.Fatal("the small file differs")
			}

			// Announced as it is: put off before a byte of it travels.
			const size = 3 << 20
			later := virtualFile("LATER.CSV", "1000000002", false, 0, size)
			sfid, _ := later.Marshal()
			p.send(sfid)
			no, err := oftp.ParseSFNA(p.expect(oftp.CmdSFNA))
			if err != nil || !no.Retry || no.Reason == oftp.FileTooBig || !strings.Contains(no.Text, "no room") {
				t.Fatalf("a file that does not fit now: %+v %v", no, err)
			}
			// The same session goes on with what does fit.
			if b := p.transmit(virtualFile("SMALL2.CSV", "1000000003", false, 0, 10_000), random[:10_000], 10_000); b[0] != oftp.CmdEFPA {
				t.Fatalf("the next small file was answered %q", b)
			}

			// Announced smaller than it is: the storage fills on the way.
			sly := virtualFile("SLY.CSV", "1000000004", false, 0, 1000)
			end := answered(p, sly, random[:size])
			if end[0] != oftp.CmdESID {
				t.Fatalf("a file that filled the storage was answered %q", end)
			}
			if why, err := oftp.ParseESID(end); err != nil || why.Reason != oftp.ReasonResources || !strings.Contains(why.Text, "retry later") {
				t.Fatalf("a file that filled the storage: %+v %v", why, err)
			}
			if fx.count(t, "oftp_inbound_files") != 2 {
				t.Fatal("a file without room was recorded")
			}

			// What had arrived of it gives its room back: others go on.
			p = login()
			if b := p.transmit(virtualFile("SMALL3.CSV", "1000000006", false, 0, 10_000), random[:10_000], 10_000); b[0] != oftp.CmdEFPA {
				t.Fatalf("a small file after the storage filled was answered %q", b)
			}

			// Room is made, and both files arrive after all.
			fx.service.MaxStored = 64 << 20
			p = login()
			for _, f := range []*oftp.SFID{later, sly} {
				if b := p.transmit(f, random[:size], size); b[0] != oftp.CmdEFPA {
					t.Fatalf("%s with room was answered %q", f.Dataset, b)
				}
				if !bytes.Equal(fx.stored(t, key(f)), random[:size]) {
					t.Fatalf("%s differs", f.Dataset)
				}
			}

			// Larger than any file this station takes, with room to spare.
			end = answered(p, virtualFile("HUGE.CSV", "1000000005", false, 0, 1000), random[:largest+1])
			switch end[0] {
			case oftp.CmdEFNA:
				if no, err = oftp.ParseEFNA(end); err != nil || no.Reason != oftp.FileTooBig {
					t.Fatalf("a file over the limit: %+v %v", no, err)
				}
			case oftp.CmdESID:
				if no, err = oftp.ParseESID(end); err != nil || !strings.Contains(no.Text, "larger than this station accepts") {
					t.Fatalf("a file over the limit: %+v %v", no, err)
				}
			default:
				t.Fatalf("a file over the limit was answered %q", end)
			}
		})
	}
}
