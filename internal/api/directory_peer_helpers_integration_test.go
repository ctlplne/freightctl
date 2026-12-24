//go:build integration && (oidcpeer || ldappeer || radiuspeer || samlpeer || keycloakpeer)

package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// Directory peers shared by the OIDC (Dex over OpenLDAP) and LDAP sign-in
// journeys: a task-owned stock slapd on loopback and the stock ldapmodify.

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// openLDAP finds the stock directory server and its schemas: macOS keeps them
// in libexec and etc/openldap, Debian and Ubuntu in sbin and etc/ldap.
func openLDAP(t *testing.T) (server, schemas string) {
	t.Helper()
	for _, at := range [][2]string{{"/usr/libexec/slapd", "/etc/openldap/schema"}, {"/usr/sbin/slapd", "/etc/ldap/schema"}} {
		if _, err := os.Stat(at[0]); err == nil {
			return at[0], at[1]
		}
	}
	t.Fatal("stock OpenLDAP (slapd) is required")
	return "", ""
}

func ssha(t *testing.T, password string) string {
	t.Helper()
	out, err := exec.Command("/usr/sbin/slappasswd", "-h", "{SSHA}", "-s", password).Output()
	if err != nil {
		t.Fatal("slappasswd:", err)
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func startSlapd(t *testing.T, dir, rootPW string, people map[string]string, groups map[string][]string, extra string) int {
	t.Helper()
	port := freePort(t)
	server, schemas := openLDAP(t)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "slapd.conf")
	writeFile(t, conf, fmt.Sprintf(`include %[3]s/core.schema
include %[3]s/cosine.schema
include %[3]s/inetorgperson.schema
pidfile %[1]s/slapd.pid
argsfile %[1]s/slapd.args
database ldif
directory %[1]s/db
suffix "dc=freightctl,dc=test"
rootdn "cn=admin,dc=freightctl,dc=test"
rootpw %[2]s
access to attrs=userPassword by anonymous auth by * none
access to * by * read
`, dir, ssha(t, rootPW), schemas))
	if err := os.Mkdir(filepath.Join(dir, "db"), 0o700); err != nil {
		t.Fatal(err)
	}
	var seed strings.Builder
	seed.WriteString("dn: dc=freightctl,dc=test\nobjectClass: dcObject\nobjectClass: organization\no: freightctl test\ndc: freightctl\n\n")
	seed.WriteString("dn: ou=people,dc=freightctl,dc=test\nobjectClass: organizationalUnit\nou: people\n\n")
	seed.WriteString("dn: ou=groups,dc=freightctl,dc=test\nobjectClass: organizationalUnit\nou: groups\n\n")
	for _, uid := range slices.Sorted(func(yield func(string) bool) {
		for k := range people {
			if !yield(k) {
				return
			}
		}
	}) {
		fmt.Fprintf(&seed, "dn: uid=%[1]s,ou=people,dc=freightctl,dc=test\nobjectClass: inetOrgPerson\nuid: %[1]s\ncn: %[1]s person\nsn: person\nmail: %[1]s@freightctl.test\nuserPassword: %[2]s\n\n", uid, ssha(t, people[uid]))
	}
	for name, members := range groups {
		fmt.Fprintf(&seed, "dn: cn=%s,ou=groups,dc=freightctl,dc=test\nobjectClass: groupOfNames\ncn: %s\n", name, name)
		for _, m := range members {
			fmt.Fprintf(&seed, "member: uid=%s,ou=people,dc=freightctl,dc=test\n", m)
		}
		seed.WriteString("\n")
	}
	seed.WriteString(extra)
	writeFile(t, filepath.Join(dir, "seed.ldif"), seed.String())
	if out, err := exec.Command("/usr/sbin/slapadd", "-f", conf, "-l", filepath.Join(dir, "seed.ldif")).CombinedOutput(); err != nil {
		t.Fatalf("slapadd: %v %s", err, out)
	}
	log, err := os.Create(filepath.Join(dir, "slapd.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(server, "-d", "0", "-f", conf, "-h", fmt.Sprintf("ldap://127.0.0.1:%d", port))
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		log.Close()
	})
	for i := 0; ; i++ {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err == nil {
			c.Close()
			return port
		}
		if i > 50 {
			t.Fatal("slapd did not listen")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func ldapModify(t *testing.T, port int, rootPW, ldif string) {
	t.Helper()
	cmd := exec.Command("/usr/bin/ldapmodify", "-x", "-H", fmt.Sprintf("ldap://127.0.0.1:%d", port), "-D", "cn=admin,dc=freightctl,dc=test", "-w", rootPW)
	cmd.Stdin = strings.NewReader(ldif)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ldapmodify: %v %s", err, out)
	}
}

func errorCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	var e struct {
		Error string `json:"error"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if json.Unmarshal(b, &e) != nil {
		t.Fatalf("not a JSON refusal: %d %.200s", resp.StatusCode, b)
	}
	return e.Error
}

func sessionCookie(resp *http.Response) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == browserCookieName && c.MaxAge > 0 {
			return c
		}
	}
	return nil
}

func currentIdentity(t *testing.T, client *http.Client, api string, cookie *http.Cookie) (int, *store.Identity) {
	t.Helper()
	r, _ := http.NewRequest(http.MethodGet, api+"/v1/browser/session", nil)
	r.AddCookie(cookie)
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		Identity *store.Identity `json:"identity"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	_ = json.Unmarshal(b, &body)
	return resp.StatusCode, body.Identity
}

// sameAnswer compares a decoded JSON object with exactly the expected keys
// and values.
func sameAnswer(got, want map[string]any) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}
