package delivery

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/pkg/sftp"
)

// The kinds of SFTP requests that a test can disturb.
const (
	sftpOpen   = 3
	sftpLstat  = 7
	sftpRemove = 13
	sftpRename = 18
)

// partnerFolder serves a folder over SFTP. If hangUpAfter is not 0, the line
// breaks after the server has carried out the first request of that kind and
// before its answer arrives.
func partnerFolder(t *testing.T, directory string, hangUpAfter byte) *sftp.Client {
	t.Helper()
	here, line := net.Pipe()
	there, serverLine := net.Pipe()
	server, err := sftp.NewServer(there, sftp.WithServerWorkingDirectory(directory))
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	hangUp := func() { here.Close(); line.Close(); there.Close(); serverLine.Close() }
	lost := make(chan uint32, 1)
	carry := func(from, to net.Conn, packet func([]byte) bool) {
		defer hangUp()
		for {
			head := make([]byte, 4)
			if _, err := io.ReadFull(from, head); err != nil {
				return
			}
			body := make([]byte, binary.BigEndian.Uint32(head))
			if _, err := io.ReadFull(from, body); err != nil || !packet(body) {
				return
			}
			if _, err := to.Write(append(head, body...)); err != nil {
				return
			}
		}
	}
	asked := false
	go carry(line, serverLine, func(p []byte) bool {
		if hangUpAfter != 0 && !asked && p[0] == hangUpAfter {
			asked = true
			lost <- binary.BigEndian.Uint32(p[1:])
		}
		return true
	})
	waiting, id := false, uint32(0)
	go carry(serverLine, line, func(p []byte) bool {
		if !waiting {
			select {
			case id = <-lost:
				waiting = true
			default:
			}
		}
		return !waiting || binary.BigEndian.Uint32(p[1:]) != id
	})
	client, err := sftp.NewClientPipe(here, here)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hangUp)
	return client
}

func partialFiles(t *testing.T, directory string) (names []string) {
	t.Helper()
	found, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range found {
		names = append(names, e.Name())
	}
	return names
}

// Whichever answer gets lost while an attempt takes up the temporary files of
// earlier ones, the next attempt knows of every file that is there. In the end
// there is one, and it goes on where the partner has it.
func TestNoTemporaryFileIsForgotten(t *testing.T) {
	const id = "0b14662c-0c66-4817-afaf-529de4a7cb92"
	for name, lost := range map[string]byte{"nothing is lost": 0, "asking for it": sftpLstat, "giving it the new number": sftpRename, "opening it": sftpOpen, "beginning anew": sftpOpen, "removing another": sftpRemove} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			spec := &Definition{Directory: directory, Source: store.File{Size: 5000}}
			leave := func(fence int64, size int) {
				if err := os.WriteFile(stagePath(spec, id, fence), []byte(strings.Repeat("x", size)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// The third attempt has 1000 of the 1300 bytes confirmed; the first
			// one left something that nobody could remove so far.
			leave(3, 1300)
			leave(1, 40)
			confirmed := int64(1000)
			stages := []begunStage{{Fence: 3, Bytes: &confirmed}, {Fence: 1}}
			if name == "beginning anew" {
				confirmed, stages[0].Bytes = 0, nil
			}
			file, kept, err := openStage(partnerFolder(t, directory, lost), spec, id, 4, &stages)
			switch {
			case lost == 0 || lost == sftpRemove: // the other file can wait
				if err != nil || kept != confirmed {
					t.Fatal(kept, err)
				}
			case err == nil || answered(err):
				t.Fatal("the line broke, yet", file, err)
			}
			known := []string{}
			for _, s := range stages {
				known = append(known, filepath.Base(stagePath(spec, id, s.Fence)))
			}
			for _, left := range partialFiles(t, directory) {
				if !slices.Contains(known, left) {
					t.Errorf("nobody knows of %s any more, only of %v", left, known)
				}
			}
			if lost == 0 {
				return
			}
			// What was written down is all that the next attempt gets.
			var next []begunStage
			if said, err := json.Marshal(stages); err != nil || json.Unmarshal(said, &next) != nil {
				t.Fatal(err)
			}
			file, kept, err = openStage(partnerFolder(t, directory, 0), spec, id, 5, &next)
			if err != nil || kept != confirmed || len(next) != 1 || next[0].Fence != 5 {
				t.Fatal("the next attempt", kept, next, err)
			}
			if at, err := file.Seek(0, io.SeekCurrent); err != nil || at != confirmed {
				t.Fatal("it writes at", at, err)
			}
			if left := partialFiles(t, directory); !slices.Equal(left, []string{filepath.Base(stagePath(spec, id, 5))}) {
				t.Fatal("the partner has", left)
			}
		})
	}
}

// A file whose writer disappeared is not taken up, because that writer may only
// be frozen. Neither is a file that is longer than what is sent, nor one that
// is no file at all.
func TestADoubtfulTemporaryFileIsNotTakenUp(t *testing.T) {
	const id = "0b14662c-0c66-4817-afaf-529de4a7cb92"
	confirmed := int64(1000)
	for name, prepare := range map[string]func(string) error{
		"the writer disappeared": func(path string) error { return os.WriteFile(path, make([]byte, 1000), 0o600) },
		"it is too long":         func(path string) error { return os.WriteFile(path, make([]byte, 5001), 0o600) },
		"it is a link":           func(path string) error { return os.Symlink("/etc/hosts", path) },
	} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			spec := &Definition{Directory: directory, Source: store.File{Size: 5000}}
			if err := prepare(stagePath(spec, id, 1)); err != nil {
				t.Fatal(err)
			}
			stages := []begunStage{{Fence: 1, Bytes: &confirmed}}
			if name == "the writer disappeared" {
				stages[0].Bytes = nil
			}
			_, kept, err := openStage(partnerFolder(t, directory, 0), spec, id, 2, &stages)
			if err != nil || kept != 0 || len(stages) != 1 || stages[0].Fence != 2 || stages[0].Bytes != nil {
				t.Fatal(kept, stages, err)
			}
			if left := partialFiles(t, directory); !slices.Equal(left, []string{filepath.Base(stagePath(spec, id, 2))}) {
				t.Fatal("the partner has", left)
			}
			if st, err := os.Stat(stagePath(spec, id, 2)); err != nil || st.Size() != 0 {
				t.Fatal("it does not begin with the first byte", err)
			}
		})
	}
	if answered(io.EOF) || answered(errors.New("connection lost")) || !answered(&sftp.StatusError{Code: 4}) || !answered(os.ErrPermission) {
		t.Error("whether the server answered")
	}
}

// Whatever stops an attempt before it reaches the temporary files, the note
// about them stays, so that the next attempt finds them.
func TestTheNoteAboutTemporaryFilesStays(t *testing.T) {
	bytes := int64(1000)
	stages := []begunStage{{Fence: 7, Bytes: &bytes}, {Fence: 5}}
	const key = "ssh-ed25519 SHA256:aduIGDmhB0gSeri/gauNm3l2eZQD4Avsll0Jn4MpupU"
	for said, want := range map[string]json.RawMessage{
		`{"code":"receiver_connection_failed","stages":[{"fence":7,"bytes":1000},{"fence":5}]}`:                                   observationWith("receiver_connection_failed", stages),
		`{"code":"receiver_connection_failed"}`:                                                                                   observationWith("receiver_connection_failed", nil),
		`{"code":"receiver_host_key_changed","presented_host_key":"` + key + `","stages":[{"fence":7,"bytes":1000},{"fence":5}]}`: hostKeyChangedObservation(key, stages),
		`{"code":"receiver_host_key_changed"}`:                                                                                    hostKeyChangedObservation("a key\nof two lines", nil),
	} {
		if string(want) != said {
			t.Errorf("it notes %s, not %s", want, said)
		}
	}
	if read := stagesOf(hostKeyChangedObservation(key, stages)); len(read) != 2 || read[0].Fence != 7 || *read[0].Bytes != 1000 || read[1].Bytes != nil {
		t.Error("read back", read)
	}
}
