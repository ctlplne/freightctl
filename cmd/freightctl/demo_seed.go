package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// demo-seed puts safe sample data in one folder of a workspace, for trying
// freightctl without real files (docs/demo.md). Think of the furniture in a
// show home: it looks like the real thing, belongs to nobody, and stays in
// the one room set aside for it. Every name, number and amount is made up
// and the same on every run; nothing outside the chosen folder is touched,
// and nothing is ever overwritten.

// demoFile is one sample file: where it goes and what it holds.
type demoFile struct {
	Path string
	Body []byte
}

// demoSamples are the sample files, relative to the demo folder.
func demoSamples() []demoFile {
	var invoices bytes.Buffer
	invoices.WriteString("invoice,customer,issued,amount,currency\n")
	customers := []string{"Example Freight Co.", "Sample Retail Ltd", "Demo Warehousing GmbH", "Placeholder Imports SA"}
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&invoices, "DEMO-%04d,%s,2026-12-%02d,%d.%02d,EUR\n", 1000+i, customers[i%len(customers)], i, 100*i+17, (i*37)%100)
	}
	order, _ := json.MarshalIndent(map[string]any{
		"order": "DEMO-ORDER-1001", "customer": "Sample Retail Ltd", "placed": "2026-12-03",
		"lines": []map[string]any{{"sku": "DEMO-SKU-01", "quantity": 4, "unit_price": "12.50"}, {"sku": "DEMO-SKU-02", "quantity": 1, "unit_price": "99.00"}},
	}, "", "  ")
	var remittance bytes.Buffer
	for i := 1; i <= 6; i++ {
		fmt.Fprintf(&remittance, "%-12s%-24s%012d%-3s\n", fmt.Sprintf("DEMO-%04d", 1000+i), customers[i%len(customers)], (100*i+17)*100+(i*37)%100, "EUR")
	}
	return []demoFile{
		{"README.txt", []byte("These files are safe sample data made up for trying freightctl.\n" +
			"No name, number or amount in them belongs to a real person or company.\n" +
			"They are the same on every run of `freightctl demo-seed`; see docs/demo.md.\n")},
		{"invoices/2026-12.csv", invoices.Bytes()},
		{"orders/order-1001.json", append(order, '\n')},
		{"shipments/manifest-0001.xml", []byte(`<?xml version="1.0" encoding="UTF-8"?>
<manifest id="DEMO-SHIP-0001" carrier="Example Freight Co.">
  <package id="DEMO-PKG-1" weight_kg="12.5" destination="Demo Warehousing GmbH"/>
  <package id="DEMO-PKG-2" weight_kg="3.2" destination="Sample Retail Ltd"/>
</manifest>
`)},
		{"remittance/remit-2026-12.txt", remittance.Bytes()},
	}
}

// runDemoSeed seeds the sample files under --root. An identical file that
// is already there counts as seeded, so running it again changes nothing;
// a different file at a sample's path stops the run before anything else
// is written there.
func runDemoSeed(args []string, stdout, stderr io.Writer) error {
	f, sel := estateFilesFlags("demo-seed")
	f.SetOutput(stderr)
	root := f.String("root", "/demo", "the folder set aside for the sample data")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || !strings.HasPrefix(*root, "/") || *root == "/" || path.Clean(*root) != *root {
		return errors.New("--root names one folder below /, such as /demo")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	db, disk, scope, err := sel.open(ctx)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	defer disk.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 1 << 30, NamespaceMaxEntries: 10000}
	folder := func(p string) error {
		if at, err := service.StatPath(ctx, scope, p); err == nil {
			if at.Kind != "dir" {
				return fmt.Errorf("%s exists and is not a folder; choose another --root", p)
			}
			return nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		_, err := service.PathCommand(ctx, scope, "demo-seed-dir:"+secure.Digest([]byte(p))[:40], store.PathCommand{Operation: "mkdir", Path: p})
		return err
	}
	type outcome struct {
		Path       string `json:"path"`
		Bytes      int    `json:"size_bytes"`
		SHA256     string `json:"sha256"`
		Outcome    string `json:"outcome"`
		Acceptance string `json:"acceptance,omitempty"`
	}
	report := struct {
		Root  string    `json:"root"`
		Files []outcome `json:"files"`
	}{Root: *root, Files: []outcome{}}
	if err = folder(*root); err != nil {
		return err
	}
	for _, sample := range demoSamples() {
		target := path.Join(*root, sample.Path)
		if err = folder(path.Dir(target)); err != nil {
			return err
		}
		o := outcome{Path: target, Bytes: len(sample.Body), SHA256: secure.Digest(sample.Body)}
		if at, err := service.StatPath(ctx, scope, target); err == nil {
			// Something is there already: only the identical sample is
			// left as it is; anything else is never overwritten. The file
			// record is compared, since checks may still hold its bytes.
			same := false
			if at.Kind == "file" && at.FileID != "" {
				tx, err := db.Begin(ctx, scope)
				if err != nil {
					return err
				}
				file, err := tx.File(ctx, at.FileID)
				tx.Tx.Rollback(ctx)
				same = err == nil && file.Size == int64(len(sample.Body)) && file.SHA256 == o.SHA256
			}
			if !same {
				return fmt.Errorf("%s already holds other content; demo-seed never overwrites a file, so choose another --root", target)
			}
			o.Outcome = "already_seeded"
		} else if errors.Is(err, store.ErrNotFound) {
			file, _, err := service.AcceptAt(ctx, scope, "demo-seed:"+secure.Digest([]byte(target + "\x00" + o.SHA256))[:48], int64(len(sample.Body)), o.SHA256,
				bytes.NewReader(sample.Body), custody.UploadTarget{Path: target, RequireAbsent: true})
			if err != nil {
				return fmt.Errorf("%s: %w", target, err)
			}
			o.Outcome, o.Acceptance = "seeded", custody.Acceptance(file)
		} else {
			return err
		}
		report.Files = append(report.Files, o)
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}
