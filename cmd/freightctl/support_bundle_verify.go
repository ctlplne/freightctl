package main

import (
	"archive/zip"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// support-bundle-verify checks a signed support bundle the way its
// receiver would: the manifest's signature with a public key the receiver
// already trusts (the bundle's own key must be that key), then every entry
// against the size and SHA-256 the signed manifest lists, and nothing in
// the bundle that the manifest does not name.
func runSupportBundleVerify(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("support-bundle-verify", flag.ContinueOnError)
	f.SetOutput(stderr)
	input := f.String("input", "", "the support bundle (zip) to verify")
	trusted := f.String("public-key-file", "", "the signer's Ed25519 public key (PEM), obtained independently of the bundle")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *input == "" || *trusted == "" {
		return errors.New("support-bundle-verify needs -input and -public-key-file")
	}
	key, err := readBounded(*trusted, 4096)
	if err != nil {
		return fmt.Errorf("trusted public key: %w", err)
	}
	r, err := zip.OpenReader(*input)
	if err != nil {
		return err
	}
	defer r.Close()
	if len(r.File) > 64 {
		return errors.New("support bundle has more entries than any freightctl writes")
	}
	files := map[string]*zip.File{}
	for _, file := range r.File {
		if files[file.Name] != nil {
			return fmt.Errorf("support bundle names %s twice", file.Name)
		}
		files[file.Name] = file
	}
	read := func(name string, limit int64) ([]byte, error) {
		file := files[name]
		if file == nil {
			return nil, fmt.Errorf("support bundle has no %s", name)
		}
		rc, err := file.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		data, err := io.ReadAll(io.LimitReader(rc, limit+1))
		if err == nil && int64(len(data)) > limit {
			err = fmt.Errorf("%s exceeds its bound", name)
		}
		return data, err
	}
	if files["manifest.sig"] == nil {
		return errors.New("support bundle is not signed")
	}
	manifestBytes, err := read("manifest.json", 1<<20)
	if err != nil {
		return err
	}
	signature, err := read("manifest.sig", 64)
	if err != nil {
		return err
	}
	embedded, err := read("signer-public.pem", 4096)
	if err != nil {
		return err
	}
	fingerprint, err := secure.VerifySupportManifest(key, embedded, manifestBytes, signature)
	if err != nil {
		return err
	}
	var manifest supportManifest
	decoder := json.NewDecoder(bytes.NewReader(manifestBytes))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&manifest); err != nil || manifest.Schema != 1 || manifest.Format != secure.SupportBundleFormat {
		return errors.New("signed manifest is not a freightctl support bundle manifest")
	}
	listed := map[string]bool{"manifest.json": true, "manifest.sig": true, "signer-public.pem": true}
	for _, entry := range manifest.Entries {
		if listed[entry.Name] {
			return fmt.Errorf("manifest lists %s twice", entry.Name)
		}
		listed[entry.Name] = true
		file := files[entry.Name]
		if file == nil {
			return fmt.Errorf("manifest lists %s, which the bundle does not hold", entry.Name)
		}
		rc, err := file.Open()
		if err != nil {
			return err
		}
		h := secure.NewDigest()
		n, err := io.Copy(h, io.LimitReader(rc, entry.Bytes+1))
		rc.Close()
		if err != nil || n != entry.Bytes || hex.EncodeToString(h.Sum(nil)) != entry.SHA256 {
			return fmt.Errorf("%s differs from the signed manifest", entry.Name)
		}
	}
	for name := range files {
		if !listed[name] {
			return fmt.Errorf("support bundle holds %s, which the signed manifest does not list", name)
		}
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"verified": true, "entries": len(manifest.Entries), "created_at": manifest.CreatedAt,
		"signer_key_sha256_der": fingerprint})
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("file exceeds its bound")
	}
	return data, err
}
