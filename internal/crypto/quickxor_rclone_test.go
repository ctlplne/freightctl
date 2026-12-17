//go:build integration && rclonehash

package crypto

import (
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestQuickXorHashMatchesStockRclone compares freightctl's QuickXorHash
// with stock rclone's independent implementation (rclone hashsum
// QuickXorHash) on files of lengths around the 160-bit ring's edges.
func TestQuickXorHashMatchesStockRclone(t *testing.T) {
	rclone, err := exec.LookPath("rclone")
	if err != nil {
		t.Fatal("stock rclone is required: ", err)
	}
	dir := t.TempDir()
	r := rand.New(rand.NewPCG(7, 11))
	want := map[string]string{}
	for _, n := range []int{0, 1, 2, 3, 7, 8, 19, 20, 21, 63, 64, 65, 159, 160, 161, 319, 320, 1000, 4096, 100000, 1048577, 10<<20 + 3} {
		data := make([]byte, n)
		for i := range data {
			data[i] = byte(r.Uint32())
		}
		name := "f" + strings.Repeat("0", 9-len(itoa(n))) + itoa(n)
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
		h := NewQuickXorHash()
		h.Write(data)
		want[name] = QuickXorBase64(h)
	}
	out, err := exec.Command(rclone, "hashsum", "QuickXorHash", "--base64", "--config", filepath.Join(dir, "none.conf"), dir).Output()
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("rclone line %q", line)
		}
		// rclone prints the URL-safe base64 alphabet; Graph uses the standard one.
		got := strings.NewReplacer("_", "/", "-", "+").Replace(fields[0])
		if want[fields[1]] != got {
			t.Fatalf("%s: freightctl %s, rclone %s", fields[1], want[fields[1]], got)
		}
		seen++
	}
	if seen != len(want) {
		t.Fatalf("rclone hashed %d files, want %d", seen, len(want))
	}
	t.Logf("%d lengths match stock rclone", seen)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}
