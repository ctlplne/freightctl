//go:build integration && containerpeer

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"net"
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
)

// postgresImage is the PostgreSQL the evaluation deployment runs, pinned; it
// is also the toolbox that prepares the volumes, because the freightctl image
// has no shell (deploy/container/evaluate.sh).
const postgresImage = "postgres:16.15-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea"

// TestContainerEvaluationDeploymentServesThroughTheGatewayAsNonRoot runs the
// containerised evaluation deployment through its documented commands
// (docs/containers.md): scripts/container-image.sh builds the image from the
// reproducible release binary, then deploy/container/evaluate.sh up rolls
// the database passwords inside the volumes, runs init, setup-plan, setup,
// dev-cert and both gateway identities as one-shot containers, and starts
// PostgreSQL, serve, gateway-link (inside serve's network namespace) and the
// gateway edge (the only published port). Every freightctl container runs as
// user 65532 with a read-only root, no capabilities and no new privileges,
// and the image holds no shell. Stock curl on the host signs in with the
// first administrator's credential and moves an artifact up and down through
// the edge, verifying serve's own certificate end to end. stop and start
// keep the artifact; a second up, a second password roll and delete-data
// while running are all refused without changing anything.
func TestContainerEvaluationDeploymentServesThroughTheGatewayAsNonRoot(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the container evaluation journey")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	id := secure.NewID()[:8]
	image, name := "freightctl-test:"+id, "freightctl-"+id
	private, err := os.MkdirTemp("../../.private", "freightctl-container-")
	if err != nil {
		t.Fatal(err)
	}
	if private, err = filepath.Abs(private); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(private, "first-run")
	prepare, err := os.ReadFile("../../deploy/container/prepare.sh")
	if err != nil {
		t.Fatal(err)
	}
	// command runs one program from the repository root under c; stdout
	// comes back apart from stderr.
	command := func(c context.Context, stdin []byte, env []string, program string, args ...string) (string, string, error) {
		cmd := exec.CommandContext(c, program, args...)
		cmd.Dir = "../.."
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr, cmd.Env = &stdout, &stderr, append(os.Environ(), env...)
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}
	must := func(program string, args ...string) string {
		t.Helper()
		stdout, stderr, err := command(ctx, nil, nil, program, args...)
		if err != nil {
			t.Fatalf("%s %s: %v\n%.3000s", program, strings.Join(args[:min(3, len(args))], " "), err, stderr)
		}
		return stdout
	}
	evaluate := func(args ...string) string {
		t.Helper()
		return must("sh", append([]string{"deploy/container/evaluate.sh"}, args...)...)
	}
	refused := func(want string, args ...string) {
		t.Helper()
		if _, stderr, err := command(ctx, nil, nil, "sh", append([]string{"deploy/container/evaluate.sh"}, args...)...); err == nil || !strings.Contains(stderr, want) {
			t.Fatalf("evaluate.sh %s must refuse with %q: %v %s", args[0], want, err, stderr)
		}
	}
	// Cleanup runs after the test's own context is cancelled, so it carries
	// its own deadline, uses the documented stop and delete-data, and checks
	// that nothing of this deployment remains.
	t.Cleanup(func() {
		c, stop := context.WithTimeout(context.Background(), 3*time.Minute)
		defer stop()
		if t.Failed() {
			for _, part := range []string{"pg", "serve", "worker", "link", "edge"} {
				stdout, stderr, _ := command(c, nil, nil, "docker", "logs", name+"-"+part)
				os.WriteFile(filepath.Join(private, part+".log"), []byte(stdout+stderr), 0o600)
			}
		}
		for _, args := range [][]string{{"deploy/container/evaluate.sh", "stop", name}, {"deploy/container/evaluate.sh", "delete-data", name}} {
			if _, stderr, err := command(c, nil, nil, "sh", args...); err != nil {
				t.Errorf("cleanup %s: %v %s", args[1], err, stderr)
			}
		}
		command(c, nil, nil, "docker", "image", "rm", image)
		for _, list := range [][]string{{"ps", "--all"}, {"volume", "ls"}, {"network", "ls"}} {
			if left, _, _ := command(c, nil, nil, "docker", append(list, "--quiet", "--filter", "name="+name)...); strings.TrimSpace(left) != "" {
				t.Errorf("cleanup left docker %s: %s", list[0], left)
			}
		}
		if !t.Failed() {
			os.RemoveAll(private)
		}
	})

	// The image: the release binary on the pinned distroless base.
	must("sh", "scripts/container-image.sh", runtime.GOARCH, image)
	var inspect []struct {
		Config struct {
			User       string   `json:"User"`
			Entrypoint []string `json:"Entrypoint"`
		} `json:"Config"`
	}
	if json.Unmarshal([]byte(must("docker", "image", "inspect", image)), &inspect) != nil || len(inspect) != 1 || inspect[0].Config.User != "65532:65532" ||
		strings.Join(inspect[0].Config.Entrypoint, " ") != "/usr/local/bin/freightctl" {
		t.Fatalf("image configuration: %+v", inspect)
	}
	// Whoever gets the image gets its license and those of the libraries in it.
	if text := must("docker", "run", "--rm", image, "licenses"); !strings.Contains(text, "Business Source License 1.1") || !strings.Contains(text, "github.com/jackc/pgx/v5 ") {
		t.Fatalf("the image does not carry its licenses: %.300s", text)
	}
	if label := strings.TrimSpace(must("docker", "image", "inspect", "--format", `{{index .Config.Labels "org.opencontainers.image.licenses"}}`, image)); label != "BUSL-1.1" {
		t.Fatalf("the image says that its license is %q", label)
	}
	must("docker", "create", "--name", name+"-texts", image)
	texts := tar.NewReader(strings.NewReader(must("docker", "cp", name+"-texts:/usr/share/doc/freightctl", "-")))
	must("docker", "rm", name+"-texts")
	found := map[string]int64{}
	for h, err := texts.Next(); err == nil; h, err = texts.Next() {
		found[filepath.Base(h.Name)] = h.Size
	}
	if found["LICENSE"] < 1000 || found["THIRD_PARTY_NOTICES.txt"] < 1000 {
		t.Fatalf("the texts in the image: %v", found)
	}
	if _, _, err := command(ctx, nil, nil, "docker", "run", "--rm", "--entrypoint", "/bin/sh", image, "-c", "true"); err == nil {
		t.Fatal("the image has a shell")
	}
	// An empty volume takes the owner and mode of the image's own folder, so
	// that folder must be private whichever builder made the image.
	must("docker", "create", "--name", name+"-look", image)
	folder, err := tar.NewReader(strings.NewReader(must("docker", "cp", name+"-look:/var/lib/freightctl/.private", "-"))).Next()
	must("docker", "rm", name+"-look")
	if err != nil || folder.Uid != 65532 || folder.Gid != 65532 || folder.FileInfo().Mode().Perm() != 0o700 {
		t.Fatalf("the image's own .private folder: %v %+v", err, folder)
	}

	// up: the whole first run, then the edge on the host's loopback.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	evaluate("up", image, port, out, name)

	owners := must("docker", "run", "--rm", "-v", name+"-pgsecret:/pgsecret", "-v", name+"-state:/state", "-v", name+"-edgestate:/edge", "--entrypoint", "stat", postgresImage,
		"-c", "%u:%g %a %n", "/pgsecret", "/pgsecret/pg-admin-password", "/state", "/state/pg-admin.dsn", "/state/pg-runtime.dsn", "/state/pg-runtime-password",
		"/state/first-admin.token", "/edge", "/edge/gateway.json", "/edge/edge.key")
	if want := "70:70 700 /pgsecret\n70:70 600 /pgsecret/pg-admin-password\n65532:65532 700 /state\n65532:65532 600 /state/pg-admin.dsn\n" +
		"65532:65532 600 /state/pg-runtime.dsn\n65532:65532 600 /state/pg-runtime-password\n65532:65532 600 /state/first-admin.token\n" +
		"65532:65532 700 /edge\n65532:65532 600 /edge/gateway.json\n65532:65532 600 /edge/edge.key\n"; owners != want {
		t.Fatalf("volume ownership:\n%s\nwant:\n%s", owners, want)
	}
	for _, f := range []string{"", "workspace.json", "first-admin.token", "freightctl-ca.pem"} {
		st, err := os.Stat(filepath.Join(out, f))
		if err != nil || (f == "" && st.Mode().Perm() != 0o700) || (f != "" && st.Mode().Perm() != 0o600) {
			t.Fatalf("first-run output %q: %v %v", f, err, st)
		}
	}

	// Refusals that change nothing: a second up, a second password roll,
	// a malformed gateway pin, and delete-data while the deployment runs.
	readDSN := func() string {
		t.Helper()
		return must("docker", "run", "--rm", "--user", "65532:65532", "-v", name+"-state:/state:ro", "--entrypoint", "cat", postgresImage, "/state/pg-admin.dsn")
	}
	firstDSN := readDSN()
	refused("already exists; use start", "up", image, port, filepath.Join(private, "second"), name)
	toolbox := []string{"run", "--rm", "-i", "-e", "LINK_PIN", "-e", "EDGE_PIN", "-v", name + "-pgsecret:/pgsecret", "-v", name + "-state:/state",
		"-v", name + "-edgestate:/edge", "--entrypoint", "sh", postgresImage, "-s"}
	if _, stderr, err := command(ctx, prepare, nil, "docker", append(toolbox, "secrets")...); err == nil || !strings.Contains(stderr, "already exists; nothing changed") {
		t.Fatalf("a second password roll must refuse: %v %s", err, stderr)
	}
	if _, stderr, err := command(ctx, prepare, []string{"LINK_PIN=" + strings.Repeat("a", 64), "EDGE_PIN=not-a-pin"}, "docker", append(toolbox, "gateway")...); err == nil ||
		!strings.Contains(stderr, "nothing written") {
		t.Fatalf("a malformed pin must be refused: %v %s", err, stderr)
	}
	refused("still exists; stop first, nothing deleted", "delete-data", name)
	if readDSN() != firstDSN {
		t.Fatal("a refused command changed the database reference")
	}
	if _, err := os.Stat(filepath.Join(private, "second")); !os.IsNotExist(err) {
		t.Fatal("the refused second up created its output directory")
	}

	// Stock curl on the host, trusting only serve's own certificate.
	var workspace struct {
		Tenant  string `json:"tenant_id"`
		Partner string `json:"partner_id"`
	}
	if data, err := os.ReadFile(filepath.Join(out, "workspace.json")); err != nil || json.Unmarshal(data, &workspace) != nil || workspace.Tenant == "" || workspace.Partner == "" {
		t.Fatalf("workspace.json: %v", err)
	}
	token, err := os.ReadFile(filepath.Join(out, "first-admin.token"))
	if err != nil {
		t.Fatal(err)
	}
	header := filepath.Join(private, "auth.header")
	if err = os.WriteFile(header, []byte("Authorization: Bearer "+strings.TrimSpace(string(token))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	origin := "https://127.0.0.1:" + port
	base := origin + "/v1/tenants/" + workspace.Tenant + "/partners/" + workspace.Partner
	curl := func(args ...string) ([]byte, error) {
		all := append([]string{"--silent", "--show-error", "--fail", "--max-time", "20", "--cacert", filepath.Join(out, "freightctl-ca.pem"), "-H", "@" + header}, args...)
		return exec.CommandContext(ctx, "curl", all...).Output()
	}
	ready := func() {
		t.Helper()
		for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(500 * time.Millisecond) {
			if body, err := curl(origin + "/readyz"); err == nil && bytes.Contains(body, []byte("ready")) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("serve never became ready through the edge")
			}
		}
	}
	ready()
	payload := bytes.Repeat([]byte("container-carried-artifact;"), 40000)
	upload := filepath.Join(private, "payload.dat")
	if err = os.WriteFile(upload, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = curl("-X", "PUT", "-T", upload, "-H", "Content-Type: application/octet-stream", "-H", "X-Content-SHA256: "+secure.Digest(payload),
		"-H", "X-File-Size: "+strconv.Itoa(len(payload)), "-H", "Idempotency-Key: container-"+id, base+"/namespace/file?path=/via-container.dat"); err != nil {
		t.Fatal("no upload through the containerised gateway", err)
	}
	if got, err := curl(base + "/namespace/file?path=/via-container.dat"); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("the download through the containerised gateway differs", err)
	}
	if page, err := curl(origin + "/"); err != nil || !bytes.Contains(page, []byte("<title>freightctl · File exchange</title>")) {
		t.Fatalf("the sign-in page through the edge: %v", err)
	}
	for _, part := range []string{"serve", "worker", "link", "edge"} {
		if got := strings.TrimSpace(must("docker", "inspect", "--format", "{{.Config.User}} {{.HostConfig.ReadonlyRootfs}} {{json .HostConfig.CapDrop}} {{json .HostConfig.SecurityOpt}}", name+"-"+part)); got != `65532:65532 true ["ALL"] ["no-new-privileges"]` {
			t.Fatalf("%s runs as %s", part, got)
		}
	}
	// After carrying the artifact, the edge's only storage still holds just
	// its own certificate, key and configuration: no payload, and none of
	// serve's keys or database references (its root filesystem is read-only).
	if held := must("docker", "run", "--rm", "-v", name+"-edgestate:/edge:ro", "--entrypoint", "ls", postgresImage, "-A", "/edge"); held != "edge.crt\nedge.key\ngateway.json\n" {
		t.Fatalf("the edge's volume holds %q", held)
	}
	if published := strings.TrimSpace(must("docker", "port", name+"-edge")); published != "8443/tcp -> 127.0.0.1:"+port {
		t.Fatalf("the edge publishes %q", published)
	}
	for _, part := range []string{"pg", "serve", "worker"} {
		if published := strings.TrimSpace(must("docker", "port", name+"-"+part)); published != "" {
			t.Fatalf("%s publishes %q", part, published)
		}
	}

	// The worker may only carry out what others approved, and takes up an approved
	// delivery by itself. Nobody listens where this one goes, so it says that and
	// tries again.
	box := func(args ...string) []byte {
		t.Helper()
		return []byte(must("docker", append([]string{"run", "--rm", "--network", name, "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
			"-v", name + "-state:/var/lib/freightctl/.private", image}, args...)...))
	}
	as := func(token string, args ...string) []byte {
		t.Helper()
		return box(append(args, "--tenant", workspace.Tenant, "--partner", workspace.Partner, "--token-file", ".private/"+token)...)
	}
	const mine = "first-admin.token"
	var worker store.Identity
	if json.Unmarshal(as("worker.token", "identity"), &worker) != nil || strings.Join(worker.Permissions, " ") != "operate" {
		t.Fatalf("the worker's account: %+v", worker)
	}
	var entry store.PathEntry
	if json.Unmarshal(as(mine, "namespace-stat", "--path", "/via-container.dat"), &entry) != nil || entry.FileID == "" {
		t.Fatalf("the uploaded file: %+v", entry)
	}
	box("ssh-host-keygen", "--ssh-host-key-file", ".private/closed")
	closed, _ := json.Marshal(map[string]string{"file_id": entry.FileID, "address": "127.0.0.1:9", "user": "nobody", "directory": "/inbox", "filename": "never.dat",
		"host_public_file": ".private/closed.pub", "key_file": ".private/closed", "key_public_file": ".private/closed.pub"})
	if _, stderr, err := command(ctx, closed, nil, "docker", "run", "--rm", "-i", "--user", "65532:65532", "-v", name+"-state:/state", "--entrypoint", "sh", postgresImage, "-c", "umask 077; cat > /state/closed.json"); err != nil {
		t.Fatal(err, stderr)
	}
	var made struct {
		Delivery store.Delivery `json:"delivery"`
	}
	if json.Unmarshal(as(mine, "delivery-create", "--request-file", ".private/closed.json", "--idempotency-key", "closed"), &made) != nil || made.Delivery.ID == "" {
		t.Fatal("no delivery")
	}
	as(mine, "delivery-approve", "--delivery-id", made.Delivery.ID, "--definition-hash", made.Delivery.DefinitionHash, "--expected-revision", strconv.FormatInt(made.Delivery.Revision, 10), "--idempotency-key", "closed-approve")
	tried := func(attempts int) {
		t.Helper()
		for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(time.Second) {
			body, err := curl(base + "/outbound-deliveries/" + made.Delivery.ID)
			var now store.Delivery
			if err == nil && json.Unmarshal(body, &now) == nil && now.State == "retry" && now.Attempts >= attempts {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("the worker did not try the delivery %d times: %.600s %v", attempts, body, err)
			}
		}
	}
	tried(1)

	// stop keeps every byte; start runs init again and reopens the door.
	evaluate("stop", name)
	if _, err := curl(origin + "/readyz"); err == nil {
		t.Fatal("the edge still answers after stop")
	}
	evaluate("start", image, port, name)
	ready()
	if got, err := curl(base + "/namespace/file?path=/via-container.dat"); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("the artifact did not survive stop and start", err)
	}
	tried(4)
	t.Logf("image %s (%s): up, %d bytes up and down through the edge, stop and start kept them; every freightctl container ran as 65532 on a read-only root",
		image, runtime.GOARCH, len(payload))
}
