//go:build integration && sharebrowser && (keycloakpeer || samlpeer) && (linux || darwin)

package api

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// signInLines are the server's log lines about sign-ins. They name classes
// and methods, and no secret.
func signInLines(logs *lockedBuffer) string {
	var said []string
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, "_sign_in") {
			said = append(said, line)
		}
	}
	return strings.Join(said, "\n")
}

// startStepUpKeycloak runs the pinned stock Keycloak image as a task-owned
// container (1 GiB, one CPU, loopback HTTPS with a task-owned certificate)
// whose "freightctl" realm holds Keycloak's documented step-up browser flow:
// a conditional level 1 (password) and level 2 (the authenticator-app code),
// each step carrying the amr value it contributes ("pwd", "otp"), with the
// given clients (each client maps its own class names to the levels). Ana
// is an operator with a password and a TOTP credential. It waits for the
// realm's discovery document and returns the base URL, Keycloak's
// certificate (PEM) and a transport that trusts freightctl and Keycloak.
func startStepUpKeycloak(t *testing.T, dir string, apiCA []byte, clients []map[string]any, anaPW, anaOTP string) (string, []byte, []byte, *http.Transport) {
	t.Helper()
	kcDir := filepath.Join(dir, "keycloak")
	for _, d := range []string{kcDir, filepath.Join(kcDir, "import")} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := secure.DevCertificate(filepath.Join(kcDir, "tls.crt"), filepath.Join(kcDir, "tls.key")); err != nil {
		t.Fatal(err)
	}
	kcPort := freePort(t)
	kcBase := fmt.Sprintf("https://127.0.0.1:%d", kcPort)
	step := func(authenticator string, priority int, extra map[string]any) map[string]any {
		e := map[string]any{"authenticator": authenticator, "requirement": "REQUIRED", "priority": priority, "authenticatorFlow": false, "userSetupAllowed": false}
		for k, v := range extra {
			e[k] = v
		}
		return e
	}
	sub := func(alias string, priority int, requirement string) map[string]any {
		return map[string]any{"flowAlias": alias, "requirement": requirement, "priority": priority, "authenticatorFlow": true, "userSetupAllowed": false}
	}
	flow := func(alias string, top bool, executions ...map[string]any) map[string]any {
		return map[string]any{"alias": alias, "description": alias, "providerId": "basic-flow", "topLevel": top, "builtIn": false, "authenticationExecutions": executions}
	}
	realm, _ := json.Marshal(map[string]any{"realm": "freightctl", "enabled": true,
		"otpPolicyType": "totp", "otpPolicyAlgorithm": "HmacSHA1", "otpPolicyDigits": 6, "otpPolicyPeriod": 30, "otpPolicyLookAheadWindow": 1,
		"browserFlow": "freightctl step-up",
		"authenticationFlows": []map[string]any{
			flow("freightctl step-up", true, step("auth-cookie", 10, map[string]any{"requirement": "ALTERNATIVE"}), sub("freightctl step-up forms", 20, "ALTERNATIVE")),
			flow("freightctl step-up forms", false, sub("freightctl level 1", 10, "CONDITIONAL"), sub("freightctl level 2", 20, "CONDITIONAL")),
			flow("freightctl level 1", false, step("conditional-level-of-authentication", 10, map[string]any{"authenticatorConfig": "level-1"}),
				step("auth-username-password-form", 20, map[string]any{"authenticatorConfig": "says-pwd"})),
			flow("freightctl level 2", false, step("conditional-level-of-authentication", 10, map[string]any{"authenticatorConfig": "level-2"}),
				step("auth-otp-form", 20, map[string]any{"authenticatorConfig": "says-otp"})),
		},
		"authenticatorConfig": []map[string]any{
			{"alias": "level-1", "config": map[string]string{"loa-condition-level": "1", "loa-max-age": "36000"}},
			{"alias": "level-2", "config": map[string]string{"loa-condition-level": "2", "loa-max-age": "0"}},
			// The amr value each step contributes, for the AMR mapper, and for
			// how many seconds after the step. Without an age, or with 0, it
			// counts only in the very second the step was done, and the token
			// is often made in the next one (docs/oidc-sign-in.md).
			{"alias": "says-pwd", "config": map[string]string{"default.reference.value": "pwd", "default.reference.maxAge": "36000"}},
			{"alias": "says-otp", "config": map[string]string{"default.reference.value": "otp", "default.reference.maxAge": "60"}},
		},
		"groups": []map[string]string{{"name": "freightctl-operators"}},
		"users": []map[string]any{{"username": "ana", "enabled": true, "email": "ana@example.test", "emailVerified": true, "firstName": "Ana", "lastName": "Example",
			"groups": []string{"/freightctl-operators"},
			"credentials": []map[string]any{
				{"type": "password", "value": anaPW, "temporary": false},
				{"type": "otp", "userLabel": "phone", "secretData": `{"value":"` + anaOTP + `"}`,
					"credentialData": `{"subType":"totp","digits":6,"counter":0,"period":30,"algorithm":"HmacSHA1"}`}}}},
		"clients": clients,
	})
	writeFile(t, filepath.Join(kcDir, "import", "freightctl-realm.json"), string(realm))
	for _, f := range []string{"tls.crt", "tls.key", "import/freightctl-realm.json"} {
		if err := os.Chmod(filepath.Join(kcDir, f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	name := "freightctl-step-up-keycloak-" + secure.NewID()[:8]
	kcLog, err := os.Create(filepath.Join(dir, "keycloak.log"))
	if err != nil {
		t.Fatal(err)
	}
	kc := exec.Command("docker", "run", "--rm", "--name", name, "--memory", "1g", "--cpus", "1",
		"-p", fmt.Sprintf("127.0.0.1:%d:8443", kcPort), "-v", kcDir+":/etc/freightctl-keycloak:ro", "-v", filepath.Join(kcDir, "import")+":/opt/keycloak/data/import:ro",
		"-e", "JAVA_OPTS_KC_HEAP=-XX:MaxRAMPercentage=50 -XX:InitialRAMPercentage=10",
		keycloakImage, "start-dev", "--import-realm", "--http-enabled=false", "--https-port=8443", "--hostname="+kcBase,
		"--https-certificate-file=/etc/freightctl-keycloak/tls.crt", "--https-certificate-key-file=/etc/freightctl-keycloak/tls.key")
	kc.Stdout, kc.Stderr = kcLog, kcLog
	if err = kc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "stop", "--time", "10", name).Run()
		_ = kc.Wait()
		kcLog.Close()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(dir, "keycloak.log"))
			if len(b) > 8000 {
				b = b[len(b)-8000:]
			}
			t.Logf("keycloak log tail:\n%s", b)
		}
	})
	kcCA, err := os.ReadFile(filepath.Join(kcDir, "tls.crt"))
	if err != nil {
		t.Fatal(err)
	}
	trust, err := secure.TLSConfigWithRoots(append(append([]byte{}, apiCA...), kcCA...))
	if err != nil {
		t.Fatal(err)
	}
	trusting := &http.Transport{TLSClientConfig: trust}
	plain := &http.Client{Timeout: 10 * time.Second, Transport: trusting.Clone()}
	for i := 0; ; i++ {
		resp, err := plain.Get(kcBase + "/realms/freightctl/.well-known/openid-configuration")
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if i > 360 {
			t.Fatal("Keycloak did not become ready")
		}
		time.Sleep(500 * time.Millisecond)
	}
	// A realm with a SAML client also publishes its signing certificate.
	var idpPEM []byte
	for _, c := range clients {
		if c["protocol"] != "saml" {
			continue
		}
		resp, err := plain.Get(kcBase + "/realms/freightctl/protocol/saml/descriptor")
		if err != nil {
			t.Fatal(err)
		}
		descriptor, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		m := regexp.MustCompile(`<(?:ds:|dsig:)?X509Certificate>([A-Za-z0-9+/=\s]+)</`).FindSubmatch(descriptor)
		if m == nil {
			t.Fatalf("no signing certificate in descriptor: %.600s", descriptor)
		}
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(m[1])), ""))
		if err != nil {
			t.Fatal(err)
		}
		idpPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		break
	}
	return kcBase, kcCA, idpPEM, trusting
}
