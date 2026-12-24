package custody

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// passedQuota says when the storage holds more than it may.
func passedQuota(s *Service) error {
	if used, _, err := s.Disk.Usage(); err != nil || used > s.MaxStored {
		return fmt.Errorf("the storage grew to %d bytes past a quota of %d: %v", used, s.MaxStored, err)
	}
	return nil
}

// withinQuota watches that while a file arrives.
type withinQuota struct {
	io.Reader
	s *Service
}

func (r *withinQuota) Read(p []byte) (int, error) {
	if err := passedQuota(r.s); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

// arrivals are the ways a partner's file reaches custody without its exact
// size being known beforehand.
func arrivals(scope store.Scope) map[string]func(context.Context, *Service, []byte) (int64, error) {
	actor := secure.NewID()
	nothing := func() error { return nil }
	oftp := func() store.OFTPInboundBinding {
		return store.OFTPInboundBinding{Profile: store.OFTPReceiveProfile, StationCode: "O0013FREIGHTCTL", PartnerCode: "O0013PARTNER", Originator: "O0013PARTNER",
			Destination: "O0013FREIGHTCTL", Dataset: "ORDERS", Date: "20261225", Time: "1200000001", Format: "U", Target: "/inbound/orders.bin", Authority: 1}
	}
	pesit := func() store.PeSITInboundBinding {
		return store.PeSITInboundBinding{Profile: store.PeSITReceiveProfile, FileName: "ORDERS", ServerID: "FREIGHTCTL", RequesterID: "PARTNER", TransferID: 7,
			DataCode: 2, ArticleFormat: "variable", ArticleLength: 32 << 10, Target: "/inbound/ORDERS", Authority: 1}
	}
	as4 := func(profile, compression string, sent []byte) store.AS4InboundBinding {
		return store.AS4InboundBinding{Profile: profile, Compression: compression, MessageID: "one@partner", PayloadSHA256: secure.Digest(sent), Target: "/inbound/orders.bin", Authority: 1}
	}
	return map[string]func(context.Context, *Service, []byte) (int64, error){
		"OFTP2": func(ctx context.Context, s *Service, data []byte) (int64, error) {
			st, err := s.StageOFTPFile(ctx, scope, actor, oftp(), s.MaxFile, bytes.NewReader(data), nothing)
			if err != nil {
				return 0, err
			}
			return st.Size, nil
		},
		"OFTP2 with restart": func(ctx context.Context, s *Service, data []byte) (int64, error) {
			st, err := s.StageOFTPRestartableFile(ctx, scope, actor, oftp(), 0, s.MaxFile, &withinQuota{bytes.NewReader(data), s}, nothing)
			if err != nil {
				return 0, err
			}
			return st.Size, nil
		},
		"PeSIT": func(ctx context.Context, s *Service, data []byte) (int64, error) {
			st, err := s.StagePeSITFile(ctx, scope, actor, pesit(), s.MaxFile, bytes.NewReader(data))
			if err != nil {
				return 0, err
			}
			return st.Size, nil
		},
		"PeSIT with restart": func(ctx context.Context, s *Service, data []byte) (int64, error) {
			p, err := s.OpenPeSITPartial(ctx, scope, actor, pesit(), false)
			if err != nil {
				return 0, err
			}
			for articles := int64(1); len(data) > 0; articles++ {
				n := min(len(data), 32<<10)
				if err = p.Write(data[:n]); err != nil {
					p.Close()
					return 0, err
				}
				data = data[n:]
				if articles%8 == 0 {
					if err = p.Checkpoint(uint32(articles/8), articles); err != nil {
						p.Close()
						return 0, err
					}
					if err = passedQuota(s); err != nil {
						p.Close()
						return 0, err
					}
				}
			}
			st, err := p.Seal(ctx, scope, actor, pesit())
			if err != nil {
				p.Close()
				return 0, err
			}
			return st.Size, nil
		},
		"AS4": func(ctx context.Context, s *Service, data []byte) (int64, error) {
			n, _, err := s.StageAS4Attachment(ctx, scope, actor, as4(store.AS4ReceiveProfile, "", data), s.MaxFile, bytes.NewReader(data), nothing)
			return n, err
		},
		"AS4 compressed": func(ctx context.Context, s *Service, data []byte) (int64, error) {
			var packed bytes.Buffer
			z := gzip.NewWriter(&packed)
			_, _ = z.Write(data)
			_ = z.Close()
			n, _, err := s.StageAS4Attachment(ctx, scope, actor, as4(store.AS4ReceiveGzipProfile, secure.AS4Gzip, packed.Bytes()), s.MaxFile, bytes.NewReader(packed.Bytes()), nothing)
			return n, err
		},
	}
}

// TestASmallFileNeedsOnlyItsOwnRoom: a sender that does not say beforehand
// how long its file is gets room as the file grows. The largest file the
// server takes is no reason to refuse a small one, a file that does not fit
// is refused as such, and one over the limit for a single file is told apart.
func TestASmallFileNeedsOnlyItsOwnRoom(t *testing.T) {
	const maxStored = 3 << 20
	for _, name := range []string{"OFTP2", "OFTP2 with restart", "PeSIT", "PeSIT with restart", "AS4", "AS4 compressed"} {
		t.Run(name, func(t *testing.T) {
			random := make([]byte, 5<<20)
			secure.FillRandom(random)
			send := func(service *Service, size int) (int64, error) {
				t.Helper()
				scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
				return arrivals(scope)[name](t.Context(), service, random[:size])
			}
			d, path := tallyStore(t)
			small := &Service{Disk: d, MaxFile: 64 << 20, MaxStored: maxStored}
			if n, err := send(small, 10_000); err != nil || n != 10_000 {
				t.Fatalf("a file of 10,000 bytes in an empty store of %d: %d %v", maxStored, n, err)
			}
			exact(t, d, path, "a small file")
			if n, err := send(small, 1_300_000); err != nil || n != 1_300_000 {
				t.Fatalf("a file that fits: %d %v", n, err)
			}
			exact(t, d, path, "a file that fits")
			before, _, _ := d.Usage()
			if _, err := send(small, 5<<20); !errors.Is(err, ErrCapacity) || errors.Is(err, ErrFileLimit) {
				t.Fatalf("a file that does not fit: %v", err)
			}
			// What had arrived must not go on filling the storage for others,
			// not even where an interrupted transfer may be continued later.
			if b, _, err := d.Usage(); err != nil || b != before {
				t.Fatalf("the store held %d bytes and holds %d after a refusal: %v", before, b, err)
			}
			exact(t, d, path, "a file that does not fit")

			roomy, _ := tallyStore(t)
			strict := &Service{Disk: roomy, MaxFile: 1 << 20, MaxStored: 1 << 30}
			_, err := send(strict, 1<<20+1)
			if name == "AS4 compressed" {
				// What unpacks to more than the limit is a decompression
				// failure to the sender.
				if !errors.Is(err, ErrDecompression) {
					t.Fatalf("a file over the limit: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrFileLimit) || !errors.Is(err, ErrCapacity) {
				t.Fatalf("a file over the limit for one file: %v", err)
			}
			if _, err := send(strict, 1<<20); err != nil {
				t.Fatalf("a file exactly at the limit: %v", err)
			}
		})
	}
}
