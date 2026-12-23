//go:build integration && nfspeer

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// Custody on a real network filesystem: stock NFS-Ganesha 6.5 exports a
// volume over NFSv4.2, the stock Linux kernel client mounts it hard, and the
// real freightctl serve process (uid 10001) keeps custody there while stock
// curl uploads and downloads. The server is killed in the middle of an
// upload, the storage directory is replaced under the running process (stale
// file handles), replaced by an empty directory, and mounted soft; and the
// process is killed in the middle of an upload.
func TestCustodyOnStockNFSGanesha(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("task-owned PostgreSQL is required")
	}
	image := os.Getenv("FREIGHTCTL_NFS_PEER_IMAGE")
	if image == "" {
		image = "freightctl-nfs-peer:ganesha-6.5-5"
	}
	database := os.Getenv("FREIGHTCTL_TEST_PG_CONTAINER")
	if database == "" {
		database = "freightctl-postgres-v1"
	}
	for _, tool := range []string{"docker", "openssl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal(tool, "is required")
		}
	}
	dir := privateCLIDirectory(t)
	path := func(name string) string { return filepath.Join(dir, name) }
	docker := func(args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := docker(args...)
		if err != nil {
			t.Fatalf("docker %s: %v %s", strings.Join(args, " "), err, out)
		}
		return out
	}

	suffix := strings.ReplaceAll(secure.NewID(), "-", "")[:12]
	name := "freightctl-nfs-" + suffix
	server, client := name+"-server", name+"-client"
	t.Cleanup(func() {
		// Exact task-owned names only; a hung hard mount is detached first.
		cleanup := context.Background()
		exec.CommandContext(cleanup, "docker", "exec", client, "umount", "-f", "-l", "/mnt/nfs").Run()
		exec.CommandContext(cleanup, "docker", "rm", "-f", client, server).Run()
		exec.CommandContext(cleanup, "docker", "network", "rm", name).Run()
		exec.CommandContext(cleanup, "docker", "volume", "rm", name).Run()
	})
	failed := true
	defer func() {
		if failed {
			logs, _ := docker("exec", client, "sh", "-c", "tail -n 40 /run/freightctl/serve-*.log")
			t.Log("freightctl serve:\n" + logs)
			logs, _ = docker("logs", "--tail", "40", server)
			t.Log("ganesha:\n" + logs)
		}
	}()

	// The server keeps one address across a crash and restart, so the hard
	// mount reconnects to it: a network with an explicit subnet allows that.
	must("network", "create", name)
	subnet := must("network", "inspect", "-f", "{{(index .IPAM.Config 0).Subnet}}", name)
	must("network", "rm", name)
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		t.Fatal("task network subnet", subnet, err)
	}
	must("network", "create", "--subnet", subnet, name)
	address := prefix.Masked().Addr()
	for range 10 {
		address = address.Next()
	}
	must("volume", "create", name)
	must("run", "--rm", "--entrypoint", "sh", "-v", name+":/export", image, "-c",
		"mkdir -p /export/share/custody && chown 10001:10001 /export/share/custody && chmod 700 /export/share/custody")
	must("run", "-d", "--name", server, "--network", name, "--ip", address.String(), "--cap-add", "DAC_READ_SEARCH", "--cap-add", "SYS_RESOURCE",
		"--memory", "512m", "--cpus", "1", "--pids-limit", "512", "-v", name+":/export", "-e", "FREIGHTCTL_NFS_ROLE=server", image)
	// The client mounts NFS, so it is privileged; it reaches PostgreSQL on the
	// default bridge network.
	must("run", "-d", "--name", client, "--network", name, "--privileged", "--memory", "1g", "--cpus", "1", "--pids-limit", "512",
		"-e", "FREIGHTCTL_NFS_ROLE=client", image)
	must("network", "connect", "bridge", client)
	pgAddress := must("inspect", "-f", "{{.NetworkSettings.Networks.bridge.IPAddress}}", database)
	if _, err := netip.ParseAddr(pgAddress); err != nil {
		t.Fatal("PostgreSQL container is not on the default bridge", database, pgAddress)
	}
	fstype, export, lockless := "nfs4", "/share", ""
	mount := func(target, options string) {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for {
			out, err := docker("exec", client, "sh", "-c", "mkdir -p "+target+" && mount -t "+fstype+" -o "+options+" "+address.String()+":"+export+" "+target)
			if err == nil {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("NFS mount", target, err, out)
			}
			time.Sleep(time.Second)
		}
	}
	// Linux clients that ask for directory delegations (nfsv4
	// directory_delegations=Y, new in recent kernels) send GET_DIR_DELEGATION
	// on NFSv4.1+; NFS-Ganesha 6.5 answers NFS4ERR_OP_ILLEGAL instead of
	// NFS4ERR_NOTSUPP, and the client turns that into EIO ("Remote I/O
	// error") on ordinary lookups. That client and this server only work
	// together over NFSv4.0, which has no directory delegations.
	version := "4.2"
	if deleg, _ := docker("exec", client, "cat", "/sys/module/nfsv4/parameters/directory_delegations"); deleg == "Y" {
		version = "4.0"
		t.Log("client kernel requests directory delegations, which NFS-Ganesha 6.5 rejects as an illegal operation; using NFSv4.0")
	} else {
		// Not every such kernel has that setting, so the mount itself is asked:
		// a few looks at one directory are enough to see the error.
		mount("/mnt/probe", "vers=4.2,soft,proto=tcp,timeo=50,retrans=2")
		out, err := docker("exec", "-u", "10001:10001", client, "sh", "-c", "for i in 1 2 3 4 5 6 7 8; do stat /mnt/probe && ls -la /mnt/probe || exit 1; done")
		if err != nil && strings.Contains(strings.ToLower(out), "remote i/o error") {
			version = "4.0"
			t.Log("NFSv4.2 between this kernel and NFS-Ganesha 6.5 answers lookups with", out, "; using NFSv4.0")
		} else if err != nil {
			t.Fatal("look at the NFSv4.2 mount", err, out)
		}
		must("exec", client, "umount", "/mnt/probe")
	}
	if os.Getenv("FREIGHTCTL_NFS_VERSION") == "3" {
		// NFSv3: the export path itself, the mount service found through
		// rpcbind, and no lock manager (serve refuses NFSv3 before any use).
		version, fstype, export, lockless = "3", "nfs", "/export/share", ",nolock,mountproto=tcp"
	}
	mount("/mnt/nfs", "vers="+version+",hard,proto=tcp,timeo=50,retrans=2"+lockless)
	mountInfo := must("exec", client, "grep", " /mnt/nfs ", "/proc/self/mountinfo")
	if !strings.Contains(mountInfo, " "+fstype+" ") || !strings.Contains(mountInfo, "vers="+version) || !strings.Contains(mountInfo, "hard") {
		t.Fatal("custody is not on a hard NFSv"+version+" mount", mountInfo)
	}
	t.Log("custody mount:", mountInfo)

	// The real Linux binary for the daemon's architecture.
	arch := must("version", "-f", "{{.Server.Arch}}")
	if arch != "amd64" && arch != "arm64" {
		t.Fatal("unsupported Docker server architecture", arch)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=false", "-o", path("freightctl"), "./cmd/freightctl")
	build.Dir = root
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal("linux build", err, string(out))
	}

	// Credentials: a provisioned tenant, its bearer token for curl, the
	// runtime DSN pointed at the PostgreSQL container, and a TLS identity.
	tokenRef := path("admin.token")
	if err := secure.WriteToken(tokenRef); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenRef, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	tenant, partner := secure.NewID(), secure.NewID()
	if err := store.Provision(ctx, adminRef, tenant, partner, tokenRef); err != nil {
		t.Fatal(err)
	}
	writeProtectedCLIReference(t, path("auth.header"), []byte("Authorization: Bearer "+string(token.Bytes)+"\n"))
	dsn, err := secure.ReadSecret(runtimeRef, 4096)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(string(dsn.Bytes))
	dsn.Close()
	if err != nil {
		t.Fatal("runtime DSN does not parse")
	}
	parsed.Host = pgAddress + ":5432"
	writeProtectedCLIReference(t, path("runtime.dsn"), []byte(parsed.String()))
	ssl := exec.CommandContext(ctx, "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1",
		"-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", "server.key", "-out", "server.pem")
	ssl.Dir = dir
	if out, err := ssl.CombinedOutput(); err != nil {
		t.Fatal("openssl", err, string(out))
	}
	for _, f := range []string{"server.key", "server.pem"} {
		if err := os.Chmod(path(f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	must("exec", client, "mkdir", "-m", "700", "/run/freightctl", "/run/client")
	must("cp", path("freightctl"), client+":/usr/local/bin/freightctl")
	for _, f := range []string{"runtime.dsn", "server.key", "server.pem"} {
		must("cp", path(f), client+":/run/freightctl/"+f)
	}
	for _, f := range []string{"auth.header", "server.pem"} {
		must("cp", path(f), client+":/run/client/"+f)
	}
	must("exec", client, "sh", "-c", "chown root:root /usr/local/bin/freightctl && chmod 755 /usr/local/bin/freightctl && "+
		"chown -R 10001:10001 /run/freightctl && chmod 600 /run/freightctl/* && chown -R root:root /run/client && chmod 600 /run/client/*")

	serveArgs := func(storage, listen string) string {
		return "/usr/local/bin/freightctl serve --dsn-file /run/freightctl/runtime.dsn --storage " + storage + " --listen " + listen +
			" --cert /run/freightctl/server.pem --key /run/freightctl/server.key --max-file-bytes 16777216 --max-stored-bytes 268435456"
	}
	starts := 0
	start := func() {
		t.Helper()
		starts++
		must("exec", "-d", "-u", "10001:10001", client, "sh", "-c",
			"echo $$ > /run/freightctl/serve.pid; exec "+serveArgs("/mnt/nfs/custody", "127.0.0.1:8443")+" > /run/freightctl/serve-"+strconv.Itoa(starts)+".log 2>&1")
		deadline := time.Now().Add(30 * time.Second)
		for {
			if out, err := docker("exec", client, "curl", "--noproxy", "*", "-sS", "--max-time", "5", "--cacert", "/run/client/server.pem",
				"-o", "/dev/null", "-w", "%{http_code}", "https://127.0.0.1:8443/healthz"); err == nil && out == "200" {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("freightctl serve did not become healthy on the NFS custody")
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	routes := "https://127.0.0.1:8443/v1/tenants/" + tenant + "/partners/" + partner
	type answer struct {
		Code int
		Body string
		Err  error
	}
	curlCommand := func(seconds int, output string, args ...string) *exec.Cmd {
		full := append([]string{"exec", client, "curl", "--noproxy", "*", "--proto", "=https", "-sS", "--max-time", strconv.Itoa(seconds),
			"--cacert", "/run/client/server.pem", "-H", "@/run/client/auth.header", "-o", output, "-w", "%{http_code}"}, args...)
		return exec.CommandContext(ctx, "docker", full...)
	}
	finish := func(cmd *exec.Cmd, out []byte, err error) answer {
		a := answer{Err: err}
		code, convErr := strconv.Atoi(strings.TrimSpace(string(out)))
		if convErr == nil {
			a.Code = code
		}
		if body, err := docker("exec", client, "cat", "/run/client/response.json"); err == nil {
			a.Body = body
		}
		return a
	}
	type payload struct {
		Name   string
		Data   []byte
		SHA256 string
		Key    string
	}
	newPayload := func(label string, size int) payload {
		t.Helper()
		var seed [32]byte
		copy(seed[:], label+suffix)
		data := make([]byte, size)
		rand.NewChaCha8(seed).Read(data)
		// Text lines with both endings at the front: no newline conversion.
		copy(data, "id,amount\r\n1,10\n2,20\r\n")
		writeProtectedCLIReference(t, path(label), data)
		must("cp", path(label), client+":/run/client/"+label)
		return payload{Name: label, Data: data, SHA256: secure.Digest(data), Key: "nfs-" + label + "-" + suffix}
	}
	uploadCommand := func(p payload, seconds int, extra ...string) *exec.Cmd {
		args := append([]string{"-X", "POST", "--data-binary", "@/run/client/" + p.Name, "-H", "Content-Type: application/octet-stream",
			"-H", "X-File-Size: " + strconv.Itoa(len(p.Data)), "-H", "X-Content-SHA256: " + p.SHA256, "-H", "Idempotency-Key: " + p.Key}, extra...)
		args = append(args, routes+"/files")
		must("exec", client, "rm", "-f", "/run/client/response.json")
		return curlCommand(seconds, "/run/client/response.json", args...)
	}
	upload := func(p payload) answer {
		cmd := uploadCommand(p, 60)
		out, err := cmd.Output()
		return finish(cmd, out, err)
	}
	download := func(id string) (answer, []byte) {
		must("exec", client, "rm", "-f", "/run/client/download.bin", "/run/client/response.json")
		cmd := curlCommand(60, "/run/client/download.bin", routes+"/files/"+id)
		out, err := cmd.Output()
		a := finish(cmd, out, err)
		if a.Code != 200 {
			a.Body, _ = docker("exec", client, "cat", "/run/client/download.bin")
			return a, nil
		}
		must("cp", client+":/run/client/download.bin", path("download.bin"))
		data, err := os.ReadFile(path("download.bin"))
		if err != nil {
			t.Fatal(err)
		}
		os.Remove(path("download.bin"))
		return a, data
	}
	fileID := func(a answer) string {
		t.Helper()
		var r struct {
			File     store.File `json:"file"`
			Replayed bool       `json:"replayed"`
		}
		if err := json.Unmarshal([]byte(a.Body), &r); err != nil || r.File.ID == "" {
			t.Fatal("upload answer has no file", a.Code, a.Body, err)
		}
		return r.File.ID
	}
	mustDownload := func(label, id string, want []byte) {
		t.Helper()
		a, data := download(id)
		if a.Code != 200 || !bytes.Equal(data, want) {
			t.Fatalf("%s: download %d %q, %d bytes, exact %v", label, a.Code, a.Body, len(data), bytes.Equal(data, want))
		}
	}
	adminSecret, err := secure.ReadSecret(adminRef, 4096)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(ctx, string(adminSecret.Bytes))
	adminSecret.Close()
	if err != nil {
		t.Fatal("administration connection failed")
	}
	defer admin.Close(context.Background())
	filesWith := func(sha string) int {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, "SELECT count(*) FROM files WHERE tenant_id = $1 AND partner_id = $2 AND sha256 = $3", tenant, partner, sha).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	onServer := func(script string) string {
		t.Helper()
		return must("exec", server, "sh", "-c", "cd /export/share && "+script)
	}

	// 0. A soft mount is refused before the daemon listens or writes.
	if version == "3" {
		// Over NFSv3 the server answered reads from a replaced storage
		// directory through the old handle (F767), so freightctl refuses
		// custody there before listening, as on a soft mount.
		if !strings.Contains(mountInfo, " nfs ") || !strings.Contains(mountInfo, "vers=3") || !strings.Contains(mountInfo, "hard") {
			t.Fatal("custody is not on a hard NFSv3 mount", mountInfo)
		}
		refused, err := docker("exec", "-u", "10001:10001", client, "sh", "-c", "timeout 30 "+serveArgs("/mnt/nfs/custody", "127.0.0.1:8443"))
		if err == nil || !strings.Contains(refused, "NFSv3 mount") {
			t.Fatal("serve accepted custody on an NFSv3 mount", err, refused)
		}
		if listing := onServer("ls -A custody"); listing != "" {
			t.Fatal("the refused daemon wrote into custody", listing)
		}
		t.Log("NFSv3 mount refused before listening:", refused)
		failed = false
		return
	}
	mount("/mnt/soft", "vers="+version+",soft,proto=tcp,timeo=50,retrans=2"+lockless)
	soft, err := docker("exec", "-u", "10001:10001", client, "sh", "-c", "timeout 30 "+serveArgs("/mnt/soft/custody", "127.0.0.1:8444"))
	if err == nil || !strings.Contains(soft, "NFS soft mount") {
		t.Fatal("serve accepted custody on a soft NFS mount", err, soft)
	}
	if listing := onServer("ls -A custody"); listing != "" {
		t.Fatal("the refused daemon wrote into custody", listing)
	}
	must("exec", client, "umount", "/mnt/soft")
	t.Log("soft mount refused before listening:", soft)

	// 1. Baseline: exact bytes in and out through the hard mount.
	start()
	first := newPayload("first.csv", 3<<20+17)
	a := upload(first)
	if a.Code != 201 {
		t.Fatal("first upload", a.Code, a.Body, a.Err)
	}
	firstID := fileID(a)
	mustDownload("first", firstID, first.Data)
	if owner := onServer("stat -c '%u %a' custody"); owner != "10001 700" {
		t.Fatal("custody root on the NFS server is not private to uid 10001", owner)
	}
	t.Log("baseline upload and download exact over NFSv"+version+":", len(first.Data), "bytes")

	// 2. The NFS server crashes in the middle of an upload. While it is down
	// freightctl must not acknowledge; once it is back, retrying with the
	// same idempotency key leaves exactly one file with the exact bytes.
	outage := newPayload("outage.bin", 8<<20)
	must("exec", client, "rm", "-f", "/run/client/response.json")
	inFlight := uploadCommand(outage, 120, "--limit-rate", "2M")
	var inFlightOut bytes.Buffer
	inFlight.Stdout = &inFlightOut
	if err := inFlight.Start(); err != nil {
		t.Fatal(err)
	}
	inFlightDone := make(chan error, 1)
	go func() { inFlightDone <- inFlight.Wait() }()
	time.Sleep(1500 * time.Millisecond)
	must("kill", "--signal", "KILL", server)
	killedAt := time.Now()
	select {
	case err := <-inFlightDone:
		a := finish(inFlight, inFlightOut.Bytes(), err)
		if a.Code >= 200 && a.Code < 300 {
			t.Fatal("upload acknowledged while the NFS server was down", a.Code, a.Body)
		}
		t.Log("upload during the outage ended without acknowledgement:", a.Code, a.Err)
		inFlightDone = nil
	case <-time.After(25 * time.Second):
		t.Log("upload still waiting after 25 s with the NFS server down (no acknowledgement)")
	}
	must("start", server)
	t.Log("NFS server restarted after", time.Since(killedAt).Round(time.Second))
	if inFlightDone != nil {
		err := <-inFlightDone
		a := finish(inFlight, inFlightOut.Bytes(), err)
		t.Log("the original upload after the restart:", a.Code, a.Err)
		if a.Code != 0 && a.Code != 201 && a.Code != 503 {
			t.Fatal("unexpected answer to the original upload", a.Code, a.Body)
		}
	}
	var outageID string
	deadline := time.Now().Add(90 * time.Second)
	for {
		a := upload(outage)
		if a.Code == 200 || a.Code == 201 {
			outageID = fileID(a)
			t.Log("retry with the same key after recovery:", a.Code)
			break
		}
		if a.Code != 503 && a.Code != 0 || time.Now().After(deadline) {
			t.Fatal("retry after the NFS server recovered", a.Code, a.Body, a.Err)
		}
		time.Sleep(2 * time.Second)
	}
	if again := upload(outage); again.Code != 200 || fileID(again) != outageID {
		t.Fatal("the same key did not replay the same file", again.Code, again.Body)
	}
	if n := filesWith(outage.SHA256); n != 1 {
		t.Fatal("files with the outage payload:", n)
	}
	mustDownload("outage", outageID, outage.Data)
	mustDownload("first after the outage", firstID, first.Data)

	// The kernel client may keep resolving the storage path to the old
	// directory from its lookup cache (until the parent's attribute cache
	// expires, acdirmax, 60 s by default), so replacements are observed
	// within a bound. Every answer meanwhile must be a refusal; none may be
	// served from or written to the wrong place.
	poll := func(label string, done func() bool) {
		t.Helper()
		deadline := time.Now().Add(150 * time.Second)
		for !done() {
			if time.Now().After(deadline) {
				t.Fatal(label, "did not settle within 150 s")
			}
			time.Sleep(2 * time.Second)
		}
	}
	refusal := func(a answer, allowed ...string) bool {
		if a.Code != 503 && a.Code != 409 {
			return false
		}
		for _, code := range allowed {
			if strings.Contains(a.Body, `"`+code+`"`) {
				return true
			}
		}
		return false
	}

	// 3. The storage directory is replaced by a copy under the running daemon
	// (as after a restore or an export re-created on the server). Once the
	// client sees the new directory, one request reopens the same storage
	// and asks for a retry; the retry is served from the copy.
	onServer("cp -a custody custody.copy && rm -rf custody && mv custody.copy custody")
	replacedAt := time.Now()
	reopened, waits := false, 0
	poll("reopening the replaced directory", func() bool {
		a, data := download(firstID)
		switch {
		case a.Code == 503 && strings.Contains(a.Body, "storage_reopened_retry"):
			reopened = true
			return false
		case a.Code == 200 && reopened:
			if !bytes.Equal(data, first.Data) {
				t.Fatal("bytes after reopening differ")
			}
			return true
		case refusal(a, "operation_unavailable") && !reopened:
			waits++
			return false
		}
		t.Fatal("replaced directory: unexpected answer", a.Code, a.Body, "reopened", reopened)
		return false
	})
	t.Log("replaced directory reopened after", time.Since(replacedAt).Round(time.Second), "with", waits, "refusals while the client still resolved the old directory")
	mustDownload("outage after reopening", outageID, outage.Data)
	second := newPayload("second.csv", 1<<20+3)
	if a := upload(second); a.Code != 201 {
		t.Fatal("upload after reopening", a.Code, a.Body)
	} else {
		mustDownload("second", fileID(a), second.Data)
	}

	// 4. The directory is replaced by an empty one: freightctl refuses to use
	// storage that is not its own and writes nothing there; when the real
	// storage is back it heals.
	onServer("cp -a custody /export/custody.saved && rm -rf custody && mkdir custody && chown 10001:10001 custody && chmod 700 custody")
	third := newPayload("third.csv", 512<<10)
	emptyAt := time.Now()
	poll("refusing the empty replacement", func() bool {
		up := upload(third)
		down, _ := download(firstID)
		for _, a := range []answer{up, down} {
			if !refusal(a, "storage_identity_mismatch", "operation_unavailable") {
				t.Fatal("empty replacement: unexpected answer", a.Code, a.Body)
			}
		}
		return down.Code == 409 && strings.Contains(down.Body, "storage_identity_mismatch")
	})
	if a := upload(third); a.Code != 409 || !strings.Contains(a.Body, "storage_identity_mismatch") {
		t.Fatal("empty replacement: upload", a.Code, a.Body)
	}
	t.Log("empty replacement refused with storage_identity_mismatch after", time.Since(emptyAt).Round(time.Second))
	if listing := onServer("ls -A custody"); listing != "" {
		t.Fatal("freightctl wrote into foreign storage", listing)
	}
	if n := filesWith(third.SHA256); n != 0 {
		t.Fatal("a file was recorded while storage was foreign", n)
	}
	onServer("rm -rf custody && cp -a /export/custody.saved custody && rm -rf /export/custody.saved")
	restoredAt := time.Now()
	poll("healing after the storage was restored", func() bool {
		a, data := download(firstID)
		if a.Code == 200 {
			if !bytes.Equal(data, first.Data) {
				t.Fatal("bytes after restore differ")
			}
			return true
		}
		if !refusal(a, "storage_identity_mismatch", "storage_reopened_retry", "operation_unavailable") {
			t.Fatal("after restoring storage: unexpected answer", a.Code, a.Body)
		}
		return false
	})
	if a := upload(third); a.Code != 201 {
		t.Fatal("the refused upload with the same key after healing", a.Code, a.Body)
	} else {
		mustDownload("third", fileID(a), third.Data)
	}
	t.Log("restored storage healed after", time.Since(restoredAt).Round(time.Second))

	// 5. A restarted daemon reopens the same storage and serves every file.
	must("exec", client, "sh", "-c", "kill $(cat /run/freightctl/serve.pid)")
	time.Sleep(time.Second)
	start()
	mustDownload("first after daemon restart", firstID, first.Data)
	mustDownload("outage after daemon restart", outageID, outage.Data)

	// 6. An upload reserves its place before its bytes arrive and marks it
	// as in use; over NFS that mark is a lock the server keeps. A storage
	// check must see a slow upload as on its way, and must see at once that
	// its receiver is gone after the daemon is killed: only a mark that
	// works tells the two apart. The recount at a later start then clears
	// the place, and the tally it keeps is locked over NFS as well.
	storageCheck := func() (bool, map[string]int) {
		t.Helper()
		must("exec", client, "rm", "-f", "/run/client/response.json")
		cmd := curlCommand(30, "/run/client/response.json", routes+"/custody/reconcile")
		out, err := cmd.Output()
		a := finish(cmd, out, err)
		var report struct {
			Consistent bool           `json:"consistent"`
			Counts     map[string]int `json:"counts"`
		}
		if a.Code != 200 || json.Unmarshal([]byte(a.Body), &report) != nil {
			t.Fatal("storage check over NFS", a.Code, a.Body, a.Err)
		}
		return report.Consistent, report.Counts
	}
	slow := newPayload("slow.bin", 8<<20)
	sending := uploadCommand(slow, 120, "--limit-rate", "200k")
	if err := sending.Start(); err != nil {
		t.Fatal(err)
	}
	poll("a slow upload to be on its way", func() bool { return onServer("ls -A custody | grep -c '^recv_' || true") == "1" })
	if consistent, counts := storageCheck(); !consistent || counts["receiving"] != 1 {
		t.Fatal("a storage check during a slow upload", consistent, counts)
	}
	must("exec", client, "sh", "-c", "kill -KILL $(cat /run/freightctl/serve.pid)")
	_ = sending.Wait()
	start()
	if consistent, counts := storageCheck(); consistent || counts["receiving"] != 0 || counts["unreferenced_bytes"] != 1 {
		t.Fatal("a storage check after the receiver was killed", consistent, counts)
	}
	if a := upload(newPayload("beside.bin", 300<<10)); a.Code != 201 {
		t.Fatal("upload beside a dead receiver's place", a.Code, a.Body)
	}
	// Aged through the daemon's own mount: a change made on the server stays
	// unseen for as long as this kernel remembers the file's old time, and
	// the recount at the start would find the place too fresh to judge.
	must("exec", "-u", "10001:10001", client, "sh", "-c", "touch -d '10 minutes ago' /mnt/nfs/custody/recv_*")
	must("exec", client, "sh", "-c", "kill $(cat /run/freightctl/serve.pid)")
	time.Sleep(time.Second)
	start()
	poll("clearing the dead receiver's place", func() bool {
		consistent, counts := storageCheck()
		return consistent && counts["unreferenced_bytes"] == 0
	})
	if line := onServer("cat custody/.freightctl-usage"); !strings.HasPrefix(line, "freightctl-usage-v1 bytes ") {
		t.Fatal("the store keeps no tally over NFS:", line)
	}
	if n := filesWith(slow.SHA256); n != 0 {
		t.Fatal("the killed upload was recorded", n)
	}
	t.Log("a slow receiver is recognised over NFS, and so is a dead one; the next start's recount cleared its place")
	if runtime.GOOS != "linux" {
		t.Log("host", runtime.GOOS, "drove a Linux", arch, "daemon")
	}
	failed = false
}
