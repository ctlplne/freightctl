//go:build integration && (securemailpeer || ldappeer || as1peer)

package api

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
)

// nginxModules is the start of a configuration for this stock nginx.
// Distribution builds (Debian, Ubuntu) ship the mail and stream modules as
// dynamic modules, which a test's own configuration must load.
func nginxModules(nginx string) (load string) {
	v, _ := exec.Command(nginx, "-V").CombinedOutput()
	if !bytes.Contains(v, []byte("--with-mail=dynamic")) && !bytes.Contains(v, []byte("--with-stream=dynamic")) {
		return ""
	}
	for _, m := range []string{"ngx_stream_module.so", "ngx_mail_module.so"} {
		for _, dir := range []string{"/usr/lib/nginx/modules", "/usr/share/nginx/modules"} {
			if _, err := os.Stat(filepath.Join(dir, m)); err == nil {
				load += "load_module " + filepath.Join(dir, m) + ";\n"
				break
			}
		}
	}
	return load
}
