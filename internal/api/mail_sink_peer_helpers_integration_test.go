//go:build integration && (securemailpeer || as1peer)

package api

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// mailSink is a small SMTP server written on Python's standard library
// (socketserver; the old smtpd module is gone from Python 3.12). It keeps
// every message it accepts, and refuses any message for a "nobody" mailbox
// at the end of its data.
const mailSink = `
import json, os, socketserver, sys, threading
port_file, out = sys.argv[1:3]
LIMIT = int(sys.argv[3])
lock = threading.Lock()
class SMTP(socketserver.StreamRequestHandler):
    def reply(self, line):
        self.wfile.write((line + "\r\n").encode())
        self.wfile.flush()
    def handle(self):
        self.reply("220 sink ESMTP")
        mailfrom, rcpts = None, []
        while True:
            raw = self.rfile.readline(4096)
            if not raw:
                return
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            verb = line[:4].upper()
            if verb == "EHLO":
                self.wfile.write(b"250-sink\r\n250-8BITMIME\r\n250 SIZE %d\r\n" % LIMIT)
                self.wfile.flush()
            elif verb == "HELO" or verb == "NOOP":
                self.reply("250 OK")
            elif verb == "RSET":
                mailfrom, rcpts = None, []
                self.reply("250 OK")
            elif line[:10].upper() == "MAIL FROM:":
                mailfrom, rcpts = line[10:].split()[0].strip("<>"), []
                self.reply("250 OK")
            elif line[:8].upper() == "RCPT TO:":
                if mailfrom is None:
                    self.reply("503 need MAIL")
                    continue
                rcpts.append(line[8:].split()[0].strip("<>"))
                self.reply("250 OK")
            elif verb == "DATA":
                if mailfrom is None or not rcpts:
                    self.reply("503 need RCPT")
                    continue
                self.reply("354 end with .")
                data, size = [], 0
                while True:
                    chunk = self.rfile.readline(1 << 16)
                    if not chunk:
                        return
                    if chunk in (b".\r\n", b".\n"):
                        break
                    if chunk.startswith(b"."):
                        chunk = chunk[1:]
                    # Stored with LF line ends, as smtpd kept them.
                    if chunk.endswith(b"\r\n"):
                        chunk = chunk[:-2] + b"\n"
                    size += len(chunk)
                    data.append(chunk)
                if size > LIMIT:
                    self.reply("552 too big")
                elif any(r.startswith("nobody@") for r in rcpts):
                    self.reply("550 5.1.1 mailbox unavailable")
                else:
                    with lock:
                        n = len([f for f in os.listdir(out) if f.endswith(".eml")])
                        path = os.path.join(out, "%04d" % n)
                        with open(path + ".json", "w") as f:
                            json.dump({"from": mailfrom, "to": rcpts}, f)
                        with open(path + ".tmp", "wb") as f:
                            f.write(b"".join(data))
                        os.rename(path + ".tmp", path + ".eml")
                    self.reply("250 OK queued")
                mailfrom, rcpts = None, []
            elif verb == "QUIT":
                self.reply("221 bye")
                return
            else:
                self.reply("502 not implemented")
class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
s = Server(("127.0.0.1", 0), SMTP)
with open(port_file + ".tmp", "w") as f:
    f.write(str(s.server_address[1]))
os.rename(port_file + ".tmp", port_file)
s.serve_forever()
`

// startMailSink starts the sink on a free loopback port, which it returns.
// Each accepted message becomes one .eml file in spool.
func startMailSink(t *testing.T, dir, spool string, limit int) (port string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("stock Python 3 required")
	}
	os.WriteFile(filepath.Join(dir, "sink.py"), []byte(mailSink), 0o600)
	sink := exec.Command(python, "-I", filepath.Join(dir, "sink.py"), filepath.Join(dir, "sink.port"), spool, strconv.Itoa(limit))
	sink.Stderr = os.Stderr
	if err := sink.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sink.Process.Kill(); sink.Wait() })
	for range 100 {
		time.Sleep(50 * time.Millisecond)
		if b, _ := os.ReadFile(filepath.Join(dir, "sink.port")); len(b) != 0 {
			return string(b)
		}
	}
	t.Fatal("the mail sink did not start")
	return ""
}
