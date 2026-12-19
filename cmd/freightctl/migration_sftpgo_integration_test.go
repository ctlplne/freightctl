//go:build integration && sftpgopeer && (linux || darwin)

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/migration"
	"github.com/ctlplne/freightctl/internal/store"
)

// The incumbent is stock SFTPGo Community 2.7.6 in a task-owned container.
// Its account's files are written through SFTPGo itself by the stock
// OpenSSH sftp client, then freightctl copies them over SFTP read-only.
const sftpgoImage = "drakkan/sftpgo:v2.7.6-alpine@sha256:484f430b2115ec8e015644b1a5e54a5f5b8568f883cb5146e9043885f691d8f7"

func TestMigrationCopiesAndComparesAStockSFTPGoEstate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("task-owned PostgreSQL is required")
	}
	for _, tool := range []string{"docker", "ssh-keygen", "sftp"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is required", tool)
		}
	}
	dir, err := os.MkdirTemp("", "fc-mig-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err = os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := func(name string) string { return filepath.Join(dir, name) }
	root, _ := filepath.Abs("../..")
	binary := path("freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}

	// freightctl: one writer account and private custody.
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	tokenFile := path("writer.token")
	if err = secure.WriteToken(tokenFile); err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, tokenFile); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenFile, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(token.Bytes)
	token.Close()
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	storage := path("custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 8 << 20, MaxStored: 1 << 30}

	// The incumbent: stock SFTPGo with its own admin, created at first start.
	id := secure.NewID()[:8]
	container, adminPassword := "freightctl-sftpgo-"+id, secure.NewID()
	if out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--name", container, "--label", "freightctl.purpose=migration",
		"--memory", "256m", "--cpus", "1", "-p", "127.0.0.1::2022", "-p", "127.0.0.1::8080",
		"-e", "SFTPGO_DATA_PROVIDER__CREATE_DEFAULT_ADMIN=true", "-e", "SFTPGO_DEFAULT_ADMIN_USERNAME=admin", "-e", "SFTPGO_DEFAULT_ADMIN_PASSWORD="+adminPassword,
		sftpgoImage).CombinedOutput(); err != nil {
		t.Fatalf("sftpgo: %v %s", err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := exec.Command("docker", "logs", "--tail", "40", container).CombinedOutput()
			t.Logf("SFTPGo log:\n%s", logs)
		}
		exec.Command("docker", "rm", "-f", container).Run()
	})
	port := func(inner string) string {
		out, err := exec.CommandContext(ctx, "docker", "port", container, inner+"/tcp").Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(strings.Split(string(out), "\n")[0])
	}
	sftpAddress, apiAddress := port("2022"), port("8080")
	api := "http://" + apiAddress + "/api/v2"
	var bearer string
	deadline := time.Now().Add(90 * time.Second)
	for bearer == "" {
		req, _ := http.NewRequestWithContext(ctx, "GET", api+"/token", nil)
		req.SetBasicAuth("admin", adminPassword)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			var tok struct {
				AccessToken string `json:"access_token"`
			}
			json.NewDecoder(resp.Body).Decode(&tok)
			resp.Body.Close()
			bearer = tok.AccessToken
		}
		if bearer == "" {
			if time.Now().After(deadline) {
				t.Fatal("SFTPGo's admin API did not answer")
			}
			time.Sleep(time.Second)
		}
	}
	// Our client key, made by stock ssh-keygen, is the account's only key.
	if out, err := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "freightctl-migration", "-f", path("client")).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	public, _ := os.ReadFile(path("client.pub"))
	fp, err := exec.CommandContext(ctx, "ssh-keygen", "-l", "-E", "sha256", "-f", path("client.pub")).Output()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.Fields(string(fp))[1]
	user, _ := json.Marshal(map[string]any{"username": "acme", "status": 1, "public_keys": []string{strings.TrimSpace(string(public))},
		"permissions": map[string][]string{"/": {"*"}}, "home_dir": "/srv/sftpgo/data/acme"})
	req, _ := http.NewRequestWithContext(ctx, "POST", api+"/users", bytes.NewReader(user))
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		body := []byte{}
		if resp != nil {
			body, _ = io.ReadAll(resp.Body)
		}
		t.Fatalf("create SFTPGo user: %v %s", err, body)
	}
	resp.Body.Close()
	// SFTPGo's own host key is pinned; nothing is trusted on first use.
	// SFTPGo writes its host keys when its SFTP service starts, which can
	// be after its admin API answers.
	var hostKey []byte
	for wait := time.Now().Add(60 * time.Second); ; time.Sleep(time.Second) {
		if hostKey, err = exec.CommandContext(ctx, "docker", "exec", container, "cat", "/var/lib/sftpgo/id_ed25519.pub").Output(); err == nil {
			break
		}
		if time.Now().After(wait) {
			t.Fatal("SFTPGo wrote no host key", err)
		}
	}
	if err = os.WriteFile(path("sftpgo-host.pub"), hostKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path("known_hosts"), []byte("[127.0.0.1]:"+strings.Split(sftpAddress, ":")[1]+" "+string(hostKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	// stock OpenSSH sftp writes the estate through SFTPGo.
	stockSFTP := func(batch string) string {
		t.Helper()
		if err := os.WriteFile(path("batch"), []byte(batch), 0o600); err != nil {
			t.Fatal(err)
		}
		host, p, _ := strings.Cut(sftpAddress, ":")
		out, err := exec.CommandContext(ctx, "sftp", "-q", "-b", path("batch"), "-i", path("client"), "-P", p,
			"-o", "UserKnownHostsFile="+path("known_hosts"), "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "acme@"+host).CombinedOutput()
		if err != nil {
			t.Fatalf("stock sftp: %v %s", err, out)
		}
		return string(out)
	}
	files := map[string][]byte{
		"invoices/2026-11.csv": []byte("invoice;amount\r\n1001;1200.00\n1002;75.10\r\n"),
		"invoices/scan.bin":    bytes.Repeat([]byte{0, 1, 2, 3, 250, 251, 252, 253}, 300000),
		"archive/2026/q3.txt":  []byte("third quarter\n"),
		"readme.txt":           []byte("estate root\n"),
	}
	for name, data := range files {
		if err := os.MkdirAll(filepath.Dir(path("local/"+name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path("local/"+name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stockSFTP("mkdir invoices\nmkdir archive\nmkdir archive/2026\n" +
		"put " + path("local/invoices/2026-11.csv") + " invoices/2026-11.csv\n" +
		"put " + path("local/invoices/scan.bin") + " invoices/scan.bin\n" +
		"put " + path("local/archive/2026/q3.txt") + " archive/2026/q3.txt\n" +
		"put " + path("local/readme.txt") + " readme.txt\n")
	// SFTPGo refuses to create links over SFTP, but an estate on disk can
	// hold one; make it where SFTPGo keeps the account's files.
	if out, err := exec.CommandContext(ctx, "docker", "exec", container, "ln", "-s", "readme.txt", "/srv/sftpgo/data/acme/latest").CombinedOutput(); err != nil {
		t.Fatalf("link: %v %s", err, out)
	}

	source, _ := json.Marshal(map[string]any{"schema_version": 1, "address": sftpAddress, "user": "acme", "host_public_reference": path("sftpgo-host.pub"),
		"key_reference": path("client"), "key_fingerprint": fingerprint, "root": "/"})
	if err = os.WriteFile(path("source.json"), source, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) ([]byte, error) {
		full := append(args, "--tenant", scope.Tenant, "--partner", scope.Partner, "--dsn-file", runtimeRef, "--token-file", tokenFile,
			"--storage", storage, "--source-file", path("source.json"), "--max-file-bytes", "8388608")
		return exec.CommandContext(ctx, binary, full...).CombinedOutput()
	}
	cli := func(args ...string) []byte {
		t.Helper()
		out, err := run(args...)
		if err != nil {
			t.Fatalf("freightctl %s: %v %s", args[0], err, out)
		}
		return out
	}
	readJSON := func(name string, v any) {
		t.Helper()
		data, err := os.ReadFile(path(name))
		if err != nil || json.Unmarshal(data, v) != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	wave := secure.NewID()

	// 1. Copy: every regular file lands at the same relative path with its
	// exact bytes; the link is listed as refused, not followed.
	copied := cli("migration-copy-sftp", "--progress", "--wave", wave, "--target", "/migrated/acme", "--out", path("manifest-1.json"))
	var m migration.Manifest
	readJSON("manifest-1.json", &m)
	// With --progress, standard error ends with every source entry done
	// and the bytes the manifest records.
	var done, total int
	var bytesCopied int64
	for _, line := range strings.Split(string(copied), "\n") {
		if strings.HasPrefix(line, "migration-copy-sftp: ") {
			if n, err := fmt.Sscanf(line, "migration-copy-sftp: %d of %d entries, %d bytes copied", &done, &total, &bytesCopied); err != nil || n != 3 {
				t.Fatalf("progress line %q", line)
			}
		}
	}
	if total == 0 || done != total || bytesCopied != m.Bytes {
		t.Fatalf("the last progress line said %d of %d entries and %d bytes; the manifest copied %d bytes:\n%s", done, total, bytesCopied, m.Bytes, copied)
	}
	outcomes := map[string]string{}
	for _, it := range m.Items {
		outcomes[it.Path] = it.Outcome
	}
	if m.Copied != 4 || m.Refused != 1 || outcomes["latest"] != "refused_symlink" {
		t.Fatalf("first wave: copied %d refused %d: %v", m.Copied, m.Refused, outcomes)
	}
	for name, want := range files {
		_, f, err := service.DownloadPath(ctx, scope, "/migrated/acme/"+name)
		if err != nil {
			t.Fatalf("%s not in custody: %v", name, err)
		}
		got, _ := io.ReadAll(f)
		f.Close()
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: %d bytes in custody, want the exact %d", name, len(got), len(want))
		}
	}

	// 2. Running the same wave again copies nothing twice.
	cli("migration-copy-sftp", "--wave", wave, "--target", "/migrated/acme", "--out", path("manifest-resume.json"))
	var again migration.Manifest
	readJSON("manifest-resume.json", &again)
	if again.Copied != 0 || again.Already != 4 || again.Bytes != 0 {
		t.Fatalf("resume: copied %d already %d bytes %d", again.Copied, again.Already, again.Bytes)
	}

	// 3. Compare right after the copy: everything identical.
	cli("migration-compare-sftp", "--manifest", path("manifest-1.json"), "--out", path("compare-1.json"))
	var c migration.Comparison
	readJSON("compare-1.json", &c)
	if c.Identical != 4 || len(c.Differences) != 0 {
		t.Fatalf("first comparison: %d identical, differences %+v", c.Identical, c.Differences)
	}

	// 4. The estate keeps living on the incumbent: one file changes, one
	// appears, one goes. The comparison names each.
	changed := []byte("invoice;amount\r\n1001;1250.00\n")
	os.WriteFile(path("local/invoices/2026-11.csv"), changed, 0o600)
	os.WriteFile(path("local/invoices/2026-12.csv"), []byte("invoice;amount\n2001;9.99\n"), 0o600)
	stockSFTP("put " + path("local/invoices/2026-11.csv") + " invoices/2026-11.csv\n" +
		"put " + path("local/invoices/2026-12.csv") + " invoices/2026-12.csv\n" +
		"rm archive/2026/q3.txt\n")
	cli("migration-compare-sftp", "--manifest", path("manifest-1.json"), "--out", path("compare-2.json"))
	var c2 migration.Comparison
	readJSON("compare-2.json", &c2)
	status := map[string]string{}
	for _, d := range c2.Differences {
		status[d.Path] = d.Status
	}
	if c2.Identical != 2 || status["invoices/2026-11.csv"] != "source_changed" || status["invoices/2026-12.csv"] != "new_at_source" ||
		status["archive/2026/q3.txt"] != "gone_from_source" || len(c2.Differences) != 3 {
		t.Fatalf("second comparison: %d identical, %v", c2.Identical, status)
	}
	// Both checks are filed with the wave, newest first, each bound to its
	// report file by SHA-256, with every difference in report order.
	reportDigest := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(path(name))
		if err != nil {
			t.Fatal(err)
		}
		return secure.Digest(data)
	}
	filed := func(id string) []store.MigrationComparison {
		t.Helper()
		page, err := db.MigrationComparisons(ctx, scope, id, "", 100)
		if err != nil {
			t.Fatal(err)
		}
		return page.Comparisons
	}
	checks := filed(wave)
	if len(checks) != 2 || checks[0].ReportSHA256 != reportDigest("compare-2.json") || checks[1].ReportSHA256 != reportDigest("compare-1.json") ||
		checks[0].Purpose != "check" || checks[0].Identical != 2 || checks[0].SourceChanged != 1 || checks[0].NewAtSource != 1 || checks[0].GoneFromSource != 1 ||
		checks[1].Identical != 4 || checks[1].Differences() != 0 || checks[0].ID != store.MigrationComparisonID(wave, checks[0].ReportSHA256) {
		t.Fatalf("filed checks %+v", checks)
	}
	detail, err := db.MigrationComparisonDifferences(ctx, scope, wave, checks[0].ID, 0, 100)
	if err != nil || len(detail.Differences) != 3 ||
		detail.Differences[0] != (store.MigrationDifference{Ordinal: 1, Path: "archive/2026/q3.txt", Status: "gone_from_source", Copied: secure.Digest(files["archive/2026/q3.txt"])}) ||
		detail.Differences[1] != (store.MigrationDifference{Ordinal: 2, Path: "invoices/2026-11.csv", Status: "source_changed", Source: secure.Digest(changed),
			Copied: secure.Digest(files["invoices/2026-11.csv"])}) ||
		detail.Differences[2] != (store.MigrationDifference{Ordinal: 3, Path: "invoices/2026-12.csv", Status: "new_at_source"}) {
		t.Fatalf("filed differences %+v %v", detail, err)
	}

	// 5. A delta wave copies the new file; the changed file is not written
	// over its earlier copy (that needs an operator's decision).
	cli("migration-copy-sftp", "--wave", secure.NewID(), "--target", "/migrated/acme", "--out", path("manifest-2.json"))
	var delta migration.Manifest
	readJSON("manifest-2.json", &delta)
	deltaOut := map[string]string{}
	for _, it := range delta.Items {
		deltaOut[it.Path] = it.Outcome
	}
	if deltaOut["invoices/2026-12.csv"] != "copied" || deltaOut["invoices/2026-11.csv"] != "refused_target_occupied" || delta.Copied != 1 {
		t.Fatalf("delta wave: %v", deltaOut)
	}
	_, f, err := service.DownloadPath(ctx, scope, "/migrated/acme/invoices/2026-11.csv")
	if err != nil {
		t.Fatal(err)
	}
	kept, _ := io.ReadAll(f)
	f.Close()
	if !bytes.Equal(kept, files["invoices/2026-11.csv"]) {
		t.Fatal("the delta wave replaced an earlier copy")
	}
	waveState := func(id string) string {
		t.Helper()
		w, err := db.MigrationWaveStatus(ctx, scope, id)
		if err != nil {
			t.Fatal(err)
		}
		return w.State
	}
	if waveState(wave) != "copied" {
		t.Fatal("the first wave was not recorded as copied")
	}

	// 6. The first wave cannot be cut over while the incumbent and the copy
	// differ: the comparison is written and the wave stays copied.
	if out, err := run("migration-cutover-sftp", "--manifest", path("manifest-1.json"), "--out", path("cutover-refused.json")); err == nil {
		t.Fatalf("cut-over with differences was accepted: %s", out)
	}
	var refusedCompare migration.Comparison
	readJSON("cutover-refused.json", &refusedCompare)
	if len(refusedCompare.Differences) == 0 || waveState(wave) != "copied" {
		t.Fatalf("refused cut-over: %d differences, state %s", len(refusedCompare.Differences), waveState(wave))
	}
	// The refused cut-over's comparison is filed too, as a cut-over
	// comparison with its differences.
	if filedNow := filed(wave); len(filedNow) != 3 || filedNow[0].Purpose != "cut_over" || filedNow[0].ReportSHA256 != reportDigest("cutover-refused.json") ||
		filedNow[0].Differences() != len(refusedCompare.Differences) {
		t.Fatalf("refused cut-over comparison %+v", filedNow)
	}

	// 7. A fresh wave of the estate as it is now cuts over cleanly, but not
	// while the account manager has declared a freeze window: the
	// cut-over is refused naming the window, and goes ahead once the
	// window is cancelled.
	final := secure.NewID()
	cli("migration-copy-sftp", "--wave", final, "--target", "/migrated/acme-final", "--out", path("manifest-final.json"))
	freeze := func(args ...string) ([]byte, error) {
		full := append(args, "--tenant", scope.Tenant, "--partner", scope.Partner, "--dsn-file", runtimeRef, "--token-file", tokenFile)
		return exec.CommandContext(ctx, binary, full...).CombinedOutput()
	}
	start := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	raw, err := freeze("migration-freeze-declare", "--idempotency-key", "cli-freeze-close", "--starts-at", start.Format(time.RFC3339),
		"--ends-at", start.Add(2*time.Hour).Format(time.RFC3339), "--reason", "month-end close")
	var window store.MigrationFreezeWindow
	if err != nil || json.Unmarshal(raw, &window) != nil || window.State != "in_force" {
		t.Fatalf("declaring a freeze: %v %s", err, raw)
	}
	if out, err := run("migration-cutover-sftp", "--manifest", path("manifest-final.json"), "--out", path("cutover-frozen.json")); err == nil ||
		!strings.Contains(string(out), "freeze window is in force until "+window.EndsAt.Format(time.RFC3339)+" (month-end close)") {
		t.Fatalf("a cut-over during a freeze: %v %s", err, out)
	}
	if waveState(final) != "copied" {
		t.Fatal("a refused cut-over changed the wave")
	}
	if raw, err = freeze("migration-freeze-list"); err != nil || !strings.Contains(string(raw), window.ID) {
		t.Fatalf("listing freezes: %v %s", err, raw)
	}
	if raw, err = freeze("migration-freeze-cancel", "--window", window.ID); err != nil || json.Unmarshal(raw, &window) != nil || window.State != "cancelled" {
		t.Fatalf("cancelling the freeze: %v %s", err, raw)
	}
	cli("migration-cutover-sftp", "--manifest", path("manifest-final.json"), "--out", path("cutover-final.json"))
	if waveState(final) != "cut_over" {
		t.Fatalf("final wave: %s", waveState(final))
	}
	// It went into effect on its filed, identical cut-over comparison; the
	// attempt refused by the freeze filed its own comparison first.
	finalWave, err := db.MigrationWaveStatus(ctx, scope, final)
	if filedNow := filed(final); err != nil || len(filedNow) != 2 || filedNow[0].Purpose != "cut_over" || filedNow[0].Differences() != 0 ||
		filedNow[0].ReportSHA256 != reportDigest("cutover-final.json") || finalWave.ComparisonSHA256 != filedNow[0].ReportSHA256 ||
		filedNow[1].ReportSHA256 != reportDigest("cutover-frozen.json") {
		t.Fatalf("final cut-over comparison %+v %+v %v", filedNow, finalWave, err)
	}
	// A second wave cannot be in effect for the same folder.
	other := secure.NewID()
	cli("migration-copy-sftp", "--wave", other, "--target", "/migrated/acme-final", "--out", path("manifest-other.json"))
	if out, err := run("migration-cutover-sftp", "--manifest", path("manifest-other.json"), "--out", path("cutover-other.json")); err == nil {
		t.Fatalf("a second wave was cut over for the same folder: %s", out)
	}

	// 8. After the cut-over a partner sends a file to freightctl. Rolling
	// back carries it to the incumbent, but not while a different file
	// waits at the incumbent under the same name.
	arrived := []byte("invoice;amount\n3001;42.00\n")
	modified := time.Now().UTC()
	if _, _, err := service.AcceptAt(ctx, scope, "after-cutover-1", int64(len(arrived)), secure.Digest(arrived), bytes.NewReader(arrived),
		custody.UploadTarget{Path: "/migrated/acme-final/invoices/2027-01.csv", Modified: &modified, RequireAbsent: true}); err != nil {
		t.Fatal(err)
	}
	clash := []byte("late;both\n")
	if _, _, err := service.AcceptAt(ctx, scope, "after-cutover-2", int64(len(clash)), secure.Digest(clash), bytes.NewReader(clash),
		custody.UploadTarget{Path: "/migrated/acme-final/late.txt", Modified: &modified, RequireAbsent: true}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path("local/late.txt"), []byte("late;incumbent\n"), 0o600)
	stockSFTP("put " + path("local/late.txt") + " late.txt\n")
	// During the cut-over a partner also takes two copied files and deletes
	// them in freightctl. Left at the incumbent, they would reappear there
	// after a rollback and could be taken twice.
	var finalManifest migration.Manifest
	readJSON("manifest-final.json", &finalManifest)
	var taken []migration.Item
	for _, it := range finalManifest.Items {
		if it.FileID != "" && (it.Path == "invoices/2026-12.csv" || it.Path == "readme.txt") {
			taken = append(taken, it)
		}
	}
	if len(taken) != 2 {
		t.Fatalf("the final wave copied %d files to take", len(taken))
	}
	for i, it := range taken {
		entry, err := service.StatPath(ctx, scope, it.Target)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = service.PathCommand(ctx, scope, fmt.Sprintf("taken-%d", i), store.PathCommand{Operation: "remove", Path: it.Target, ExpectedRevision: &entry.Revision}); err != nil {
			t.Fatal(err)
		}
	}
	outcomeOf := func(r migration.Rollback, rel string) string {
		for _, f := range r.Files {
			if f.Path == rel {
				return f.Outcome
			}
		}
		return ""
	}
	// Without --carry-deletions the report lists them and they stay at the
	// incumbent; the clash at late.txt still refuses the rollback.
	if out, err := run("migration-rollback-sftp", "--manifest", path("manifest-final.json"), "--out", path("rollback-refused.json")); err == nil {
		t.Fatalf("rollback with a conflict was accepted: %s", out)
	}
	var refusedRollback migration.Rollback
	readJSON("rollback-refused.json", &refusedRollback)
	if refusedRollback.Conflicts != 1 || refusedRollback.Deleted != 0 || waveState(final) != "cut_over" ||
		outcomeOf(refusedRollback, taken[0].Path) != "deleted_in_freightctl_kept_at_source" || outcomeOf(refusedRollback, taken[1].Path) != "deleted_in_freightctl_kept_at_source" {
		t.Fatalf("refused rollback: %+v state %s", refusedRollback, waveState(final))
	}
	stockSFTP("get " + taken[0].Path + " " + path("kept-0") + "\nget " + taken[1].Path + " " + path("kept-1") + "\n")
	// The operator settles the clash at late.txt, and someone at the
	// incumbent changes the second taken file. With --carry-deletions the
	// first, still exactly the copied bytes, is removed from the incumbent;
	// the changed one is a conflict and is put back untouched.
	stockSFTP("rm late.txt\n")
	changedAtSource := []byte("edited at the incumbent during the cut-over\n")
	os.WriteFile(path("local/changed-at-source"), changedAtSource, 0o600)
	stockSFTP("put " + path("local/changed-at-source") + " " + taken[1].Path + "\n")
	if out, err := run("migration-rollback-sftp", "--manifest", path("manifest-final.json"), "--carry-deletions", "--out", path("rollback-changed.json")); err == nil {
		t.Fatalf("rollback over a changed incumbent copy was accepted: %s", out)
	}
	var changedRollback migration.Rollback
	readJSON("rollback-changed.json", &changedRollback)
	if changedRollback.Conflicts != 1 || changedRollback.Deleted != 1 || waveState(final) != "cut_over" ||
		outcomeOf(changedRollback, taken[0].Path) != "deleted_at_source" || outcomeOf(changedRollback, taken[1].Path) != "conflict_changed_at_source" {
		t.Fatalf("rollback with a changed incumbent copy: %+v state %s", changedRollback, waveState(final))
	}
	stockSFTP("get " + taken[1].Path + " " + path("still-changed") + "\n")
	if got, _ := os.ReadFile(path("still-changed")); !bytes.Equal(got, changedAtSource) {
		t.Fatal("the incumbent's changed copy was not put back untouched")
	}
	// The operator settles that one too; rollback completes.
	stockSFTP("rm " + taken[1].Path + "\n")
	cli("migration-rollback-sftp", "--manifest", path("manifest-final.json"), "--carry-deletions", "--out", path("rollback.json"))
	var rolled migration.Rollback
	readJSON("rollback.json", &rolled)
	if rolled.Returned != 2 || rolled.Deleted != 2 || rolled.Conflicts != 0 || waveState(final) != "rolled_back" ||
		outcomeOf(rolled, taken[0].Path) != "already_deleted_at_source" || outcomeOf(rolled, taken[1].Path) != "already_deleted_at_source" {
		t.Fatalf("rollback: %+v state %s", rolled, waveState(final))
	}
	// Stock sftp at the incumbent: neither taken file is there now, and no
	// set-aside copy was left behind.
	folderOf := func(rel string) string {
		if i := strings.LastIndex(rel, "/"); i >= 0 {
			return rel[:i]
		}
		return "."
	}
	listing := stockSFTP("ls -la " + folderOf(taken[0].Path) + "\nls -la " + folderOf(taken[1].Path) + "\n")
	for _, it := range taken {
		if strings.Contains(listing, it.Path[strings.LastIndex(it.Path, "/")+1:]) {
			t.Fatalf("%s is still at the incumbent after the rollback:\n%s", it.Path, listing)
		}
	}
	if strings.Contains(listing, ".freightctl-rollback-") {
		t.Fatalf("a set-aside copy was left at the incumbent:\n%s", listing)
	}
	stockSFTP("get invoices/2027-01.csv " + path("back-2027-01.csv") + "\nget late.txt " + path("back-late.txt") + "\n")
	if got, _ := os.ReadFile(path("back-2027-01.csv")); !bytes.Equal(got, arrived) {
		t.Fatal("the incumbent does not hold the exact returned bytes")
	}
	if got, _ := os.ReadFile(path("back-late.txt")); !bytes.Equal(got, clash) {
		t.Fatal("the incumbent does not hold freightctl's late.txt after the rollback")
	}

	// 9. PostgreSQL keeps the waves honest whatever the runtime role tries.
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{`UPDATE migration_waves SET state='copied',returned=NULL,rollback_sha256=NULL,rolled_back_at=NULL,rolled_back_event_id=NULL,comparison_sha256=NULL,cut_over_at=NULL,cut_over_event_id=NULL WHERE wave_id=$1`,
		`UPDATE migration_waves SET target='/elsewhere' WHERE wave_id=$1`, `DELETE FROM migration_waves WHERE wave_id=$1`} {
		if _, err := tx.Tx.Exec(ctx, "SAVEPOINT forge"); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Tx.Exec(ctx, sql, final); err == nil {
			t.Fatalf("forged wave change accepted: %s", sql)
		}
		tx.Tx.Exec(ctx, "ROLLBACK TO SAVEPOINT forge")
	}
	tx.Tx.Rollback(ctx)
	// 10. Accounts: SFTPGo's own dump is exported through its admin API, and
	// user acme becomes a freightctl account rooted where its files were
	// copied, with its SSH key. The same stock sftp and key sign in to
	// freightctl, read a migrated file and send a new one.
	// Before the dump, an upload rule with an HTTP hook, created through
	// SFTPGo's own admin API (which validates it), to be translated below.
	for _, created := range []struct{ route, body string }{
		{"/eventactions", `{"name":"notify-hook","type":1,"options":{"http_config":{"endpoint":"https://notify.test/hooks/files","method":"POST","timeout":10,"body":"{\"path\":\"{{.VirtualPath}}\"}"}}}`},
		{"/eventrules", `{"name":"csv-upload","status":1,"trigger":1,"conditions":{"fs_events":["upload"],"options":{"names":[{"pattern":"acme"}],"fs_paths":[{"pattern":"/invoices/*.csv"}]}},"actions":[{"name":"notify-hook","order":1}]}`},
	} {
		creq, _ := http.NewRequestWithContext(ctx, "POST", api+created.route, strings.NewReader(created.body))
		creq.Header.Set("Authorization", "Bearer "+bearer)
		creq.Header.Set("Content-Type", "application/json")
		cresp, err := http.DefaultClient.Do(creq)
		if err != nil || cresp.StatusCode != http.StatusCreated {
			body := []byte{}
			if cresp != nil {
				body, _ = io.ReadAll(cresp.Body)
			}
			t.Fatalf("create SFTPGo %s: %v %s", created.route, err, body)
		}
		cresp.Body.Close()
	}
	dreq, _ := http.NewRequestWithContext(ctx, "GET", api+"/dumpdata?output-data=1", nil)
	dreq.Header.Set("Authorization", "Bearer "+bearer)
	dresp, err := http.DefaultClient.Do(dreq)
	if err != nil || dresp.StatusCode != http.StatusOK {
		t.Fatalf("SFTPGo dump: %v", err)
	}
	dumpRaw, _ := io.ReadAll(io.LimitReader(dresp.Body, 8<<20))
	dresp.Body.Close()
	if err = os.WriteFile(path("sftpgo-dump.json"), dumpRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	importArgs := func(out string) []string {
		return []string{"migration-import-sftpgo-accounts", "--tenant", scope.Tenant, "--partner", scope.Partner, "--dsn-file", runtimeRef, "--admin-dsn-file", adminRef,
			"--token-file", tokenFile, "--storage", storage, "--source-file", path("sftpgo-dump.json"), "--users", "acme,ghost",
			"--target-root", "/accounts", "--token-dir", path("imported-tokens"), "--out", path(out)}
	}
	if out, err := exec.CommandContext(ctx, binary, importArgs("import-1.json")...).CombinedOutput(); err != nil {
		t.Fatalf("import: %v %s", err, out)
	}
	var imported migration.AccountImport
	readJSON("import-1.json", &imported)
	byUser := map[string]migration.ImportedAccount{}
	for _, a := range imported.Accounts {
		byUser[a.SourceUser] = a
	}
	acme := byUser["acme"]
	if acme.Outcome != "imported" || acme.Root != "/accounts/acme" || acme.Alias != "acme" || strings.Join(acme.Permissions, ",") != "list,read,write,manage_paths" || len(acme.Keys) != 1 ||
		acme.Keys[0] != fingerprint || byUser["ghost"].Outcome != "not_in_dump" {
		t.Fatalf("import: %+v", imported.Accounts)
	}
	if out, err := exec.CommandContext(ctx, binary, importArgs("import-2.json")...).CombinedOutput(); err != nil {
		t.Fatalf("import again: %v %s", err, out)
	}
	var again2 migration.AccountImport
	readJSON("import-2.json", &again2)
	for _, a := range again2.Accounts {
		if a.SourceUser == "acme" && (a.Outcome != "already_imported" || a.AccountID != acme.AccountID) {
			t.Fatalf("a repeated import changed the account: %+v", a)
		}
	}
	// Accounts first, then files: the imported account copies its own files
	// into its own root with its own credential, so it owns them.
	accountWave := secure.NewID()
	if out, err := exec.CommandContext(ctx, binary, "migration-copy-sftp", "--tenant", scope.Tenant, "--partner", scope.Partner, "--dsn-file", runtimeRef,
		"--token-file", acme.TokenFile, "--storage", storage, "--source-file", path("source.json"), "--max-file-bytes", "8388608",
		"--wave", accountWave, "--target", "/", "--out", path("manifest-account.json")).CombinedOutput(); err != nil {
		t.Fatalf("copy as the imported account: %v %s", err, out)
	}
	var accountCopy migration.Manifest
	readJSON("manifest-account.json", &accountCopy)
	if accountCopy.Copied < 4 {
		t.Fatalf("the imported account's copy: %+v", accountCopy)
	}
	// 11. Rules: the upload hook becomes a notification subscription draft
	// for acme's migrated folder. The operator supplies what only it can
	// (the receiver's trusted address, CA and a new signing secret) and
	// subscribes; an independent HTTPS receiver then hears about acme's next
	// upload.
	if out, err := exec.CommandContext(ctx, binary, "migration-translate-sftpgo-rules", "--source-file", path("sftpgo-dump.json"), "--users", "acme",
		"--target-root", "/accounts", "--out", path("notification-drafts.json")).CombinedOutput(); err != nil {
		t.Fatalf("translate rules: %v %s", err, out)
	}
	var drafts []migration.NotificationDraft
	readJSON("notification-drafts.json", &drafts)
	if len(drafts) != 1 || drafts[0].Disposition != "draft_needs_input" || drafts[0].User != "acme" || drafts[0].Request.Folder != "/accounts/acme/invoices" ||
		drafts[0].Request.FilenameRegex != `^.*\.csv$` || drafts[0].Request.Endpoint.ServerName != "notify.test" || drafts[0].Request.Endpoint.Path != "/hooks/files" ||
		drafts[0].Request.Endpoint.Address != "" || len(drafts[0].NeedsInput) != 3 || !strings.Contains(strings.Join(drafts[0].NotTranslated, "|"), "body template") {
		t.Fatalf("drafts: %+v", drafts)
	}
	os.WriteFile(path("tls.cnf"), []byte("[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=notify.test\n[v3]\nsubjectAltName=DNS:notify.test\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"), 0o600)
	if out, err := exec.CommandContext(ctx, "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
		"-config", path("tls.cnf"), "-keyout", path("receiver.key"), "-out", path("receiver.pem")).CombinedOutput(); err != nil {
		t.Fatalf("openssl: %v %s", err, out)
	}
	os.Chmod(path("receiver.pem"), 0o644)
	hookSecret := []byte(secure.NewID() + secure.NewID())
	os.WriteFile(path("hook.secret"), hookSecret, 0o600)
	os.WriteFile(path("receiver.py"), []byte(notificationReceiver), 0o600)
	receiver := exec.Command("python3", "-I", path("receiver.py"), path("receiver.pem"), path("receiver.key"), path("hook.secret"), path("received.jsonl"), path("receiver.port"))
	if err = receiver.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { receiver.Process.Kill(); receiver.Wait() })
	var receiverPort []byte
	for i := 0; len(receiverPort) == 0; i++ {
		if receiverPort, _ = os.ReadFile(path("receiver.port")); len(receiverPort) == 0 {
			if i > 100 {
				t.Fatal("receiver did not start")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	receiverPEM, _ := os.ReadFile(path("receiver.pem"))
	completed := *drafts[0].Request
	completed.Endpoint.Address = "127.0.0.1:" + string(receiverPort)
	completed.Endpoint.CAReference, completed.Endpoint.CASHA256 = path("receiver.pem"), secure.Digest(receiverPEM)
	completed.Endpoint.SecretReference, completed.Endpoint.SecretSHA256 = path("hook.secret"), secure.Digest(hookSecret)
	completedRaw, _ := json.Marshal(completed)
	os.WriteFile(path("subscription.json"), completedRaw, 0o600)
	managerSelectors := []string{"--tenant", scope.Tenant, "--partner", scope.Partner, "--dsn-file", runtimeRef, "--token-file", tokenFile, "--storage", storage}
	if out, err := exec.CommandContext(ctx, binary, append([]string{"notification-subscribe", "--request-file", path("subscription.json")}, managerSelectors...)...).CombinedOutput(); err != nil {
		t.Fatalf("subscribe: %v %s", err, out)
	}
	// Host-key transition: freightctl answers with SFTPGo's own host keys,
	// copied into owner-only files, so the partner's existing pins match.
	keys := map[string][]byte{}
	for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
		private, err := exec.CommandContext(ctx, "docker", "exec", container, "cat", "/var/lib/sftpgo/"+name).Output()
		if err != nil {
			t.Fatal("SFTPGo host key", name, err)
		}
		if err = os.WriteFile(path("sftpgo-"+name), private, 0o600); err != nil {
			t.Fatal(err)
		}
		if keys[name], err = exec.CommandContext(ctx, "docker", "exec", container, "cat", "/var/lib/sftpgo/"+name+".pub").Output(); err != nil {
			t.Fatal("SFTPGo host public key", name, err)
		}
	}
	hostKeyFile := path("sftpgo-id_ed25519")
	if err := os.WriteFile(hostKeyFile+".pub", keys["id_ed25519"], 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sftpListen := ln.Addr().String()
	ln.Close()
	daemon := exec.Command(binary, "serve-sftp", "--dsn-file", runtimeRef, "--storage", storage, "--listen", sftpListen, "--ssh-host-key-file", hostKeyFile,
		"--ssh-transition-host-key-file", path("sftpgo-id_ecdsa"), "--ssh-transition-host-key-file", path("sftpgo-id_rsa"),
		"--max-file-bytes", "8388608", "--max-stored-bytes", "1073741824", "--sftp-login-alias-scope", scope.Tenant+"/"+scope.Partner)
	daemonLog, _ := os.Create(path("serve-sftp.log"))
	daemon.Stdout, daemon.Stderr = daemonLog, daemonLog
	if err = daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { daemon.Process.Kill(); daemon.Wait() })
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", sftpListen); err == nil {
			c.Close()
			break
		}
		if i > 100 {
			log, _ := os.ReadFile(path("serve-sftp.log"))
			t.Fatalf("serve-sftp did not listen: %s", log)
		}
		time.Sleep(100 * time.Millisecond)
	}
	freightHost, _ := os.ReadFile(hostKeyFile + ".pub")
	_, fport, _ := strings.Cut(sftpListen, ":")
	os.WriteFile(path("known_hosts_freightctl"), []byte("[127.0.0.1]:"+fport+" "+string(freightHost)), 0o600)
	// The listener names the keys it serves: SFTPGo's three, by fingerprint.
	var want []string
	for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
		fingerprint, err := exec.CommandContext(ctx, "ssh-keygen", "-lf", path("sftpgo-"+name)).Output()
		f := strings.Fields(string(fingerprint))
		if err != nil || len(f) < 2 {
			t.Fatal(name, err)
		}
		want = append(want, f[1])
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		served, _ := os.ReadFile(path("serve-sftp.log"))
		missing := ""
		for _, f := range want {
			if !strings.Contains(string(served), f) {
				missing = f
			}
		}
		if missing == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("freightctl did not name SFTPGo's host key %s: %s", missing, served)
		}
	}
	// A partner that pinned SFTPGo's ECDSA or RSA key, and asks for that
	// type, finds the same key at freightctl.
	for name, algorithm := range map[string]string{"id_ecdsa": "ecdsa-sha2-nistp256", "id_rsa": "rsa-sha2-512"} {
		os.WriteFile(path("known_hosts_"+name), []byte("[127.0.0.1]:"+fport+" "+string(keys[name])), 0o600)
		os.WriteFile(path("batch-pin"), []byte("ls invoices\n"), 0o600)
		if out, err := exec.CommandContext(ctx, "sftp", "-q", "-b", path("batch-pin"), "-i", path("client"), "-P", fport,
			"-o", "UserKnownHostsFile="+path("known_hosts_"+name), "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlgorithms="+algorithm,
			"-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "acme@127.0.0.1").CombinedOutput(); err != nil || !strings.Contains(string(out), "2026-11.csv") {
			t.Fatalf("a partner pinned to SFTPGo's %s: %v %s", name, err, out)
		}
	}
	os.WriteFile(path("local/2027-02.csv"), []byte("invoice;amount\n4001;1.00\n"), 0o600)
	os.WriteFile(path("batch-freightctl"), []byte("ls invoices\nget invoices/scan.bin "+path("from-freightctl.bin")+"\nput "+path("local/2027-02.csv")+" invoices/2027-02.csv\n"), 0o600)
	sout, err := exec.CommandContext(ctx, "sftp", "-q", "-b", path("batch-freightctl"), "-i", path("client"), "-P", fport,
		"-o", "UserKnownHostsFile="+path("known_hosts_freightctl"), "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"acme@127.0.0.1").CombinedOutput()
	if err != nil || !strings.Contains(string(sout), "2026-11.csv") {
		log, _ := os.ReadFile(path("serve-sftp.log"))
		t.Fatalf("stock sftp into freightctl with the migrated key: %v %s\n%s", err, sout, log)
	}
	if got, _ := os.ReadFile(path("from-freightctl.bin")); !bytes.Equal(got, files["invoices/scan.bin"]) {
		t.Fatal("the migrated file read through freightctl's SFTP differs")
	}
	// The partner's upload over freightctl SFTP rang the translated hook.
	if out, err := exec.CommandContext(ctx, binary, append([]string{"notify-worker", "--once"}, managerSelectors...)...).CombinedOutput(); err != nil || !strings.Contains(string(out), `"state":"delivered"`) {
		t.Fatalf("notify-worker: %v %s", err, out)
	}
	heard, _ := os.ReadFile(path("received.jsonl"))
	var notice struct {
		Body struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
		} `json:"body"`
	}
	json.Unmarshal(heard, &notice)
	localCSV, _ := os.ReadFile(path("local/2027-02.csv"))
	if notice.Body.Path != "/accounts/acme/invoices/2027-02.csv" || notice.Body.SHA256 != secure.Digest(localCSV) {
		t.Fatalf("the receiver heard: %s", heard)
	}
	// The full login still works; an alias with another key, or an unknown
	// name, does not.
	os.WriteFile(path("batch-ls"), []byte("ls invoices\n"), 0o600)
	signIn := func(user, key string) error {
		return exec.CommandContext(ctx, "sftp", "-q", "-b", path("batch-ls"), "-i", key, "-P", fport,
			"-o", "UserKnownHostsFile="+path("known_hosts_freightctl"), "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
			user+"@127.0.0.1").Run()
	}
	if err := signIn(acme.Login, path("client")); err != nil {
		t.Fatalf("the full login no longer works: %v", err)
	}
	if out, err := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path("stranger")).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	if signIn("acme", path("stranger")) == nil || signIn("nobody", path("client")) == nil {
		t.Fatal("an alias signed in with another key, or an unknown name signed in")
	}
	// Aliases are set once: the runtime role can neither repoint nor drop one.
	atx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{`UPDATE sftp_login_aliases SET alias='mallory' WHERE alias='acme'`, `DELETE FROM sftp_login_aliases WHERE alias='acme'`} {
		atx.Tx.Exec(ctx, "SAVEPOINT forge")
		if _, err := atx.Tx.Exec(ctx, sql); err == nil {
			t.Fatalf("alias change accepted: %s", sql)
		}
		atx.Tx.Exec(ctx, "ROLLBACK TO SAVEPOINT forge")
	}
	atx.Tx.Rollback(ctx)
	if _, f, err := service.DownloadPath(ctx, scope, "/accounts/acme/invoices/2027-02.csv"); err != nil {
		t.Fatalf("the file sent through freightctl's SFTP is not in the migrated folder: %v", err)
	} else {
		f.Close()
	}
	fmt.Fprintf(os.Stderr, "estate copied: %d files, %d bytes; delta %d; cut over and rolled back with %d returned; account %s signed in with its migrated key; its upload rang the translated hook\n", m.Copied, m.Bytes, delta.Copied, rolled.Returned, acme.AccountID)
}
