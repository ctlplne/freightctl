package custody

import (
	"errors"
	"testing"
)

func TestCustodyRefusesNFSSoftAndVersion3Mounts(t *testing.T) {
	table := `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
40 22 0:50 / /srv/custody rw,relatime shared:20 - nfs4 server:/export rw,vers=4.2,rsize=1048576,hard,proto=tcp,timeo=600
41 22 0:51 / /srv/soft rw,relatime shared:21 - nfs4 server:/export rw,vers=4.2,soft,proto=tcp,timeo=50
42 41 0:52 / /srv/soft/hard\040inside rw,relatime shared:22 - nfs server:/other rw,vers=3,hard
43 22 0:53 / /srv/softerr rw,relatime - nfs server:/x rw,vers=3,softerr
44 22 0:54 / /srv/ext rw,soft - ext4 /dev/sdb1 rw
45 22 0:55 / /srv/v3 rw,relatime - nfs server:/v3 rw,vers=3,rsize=1048576,hard,nolock,proto=tcp
46 22 0:56 / /srv/v4 rw,relatime - nfs4 server:/v4 rw,vers=4.0,hard,proto=tcp
`
	for path, want := range map[string]error{
		"/var/lib/freightctl":           nil,
		"/srv/custody/storage":          nil,
		"/srv/custody":                  nil,
		"/srv/soft":                     ErrSoftMount,
		"/srv/soft/storage":             ErrSoftMount,
		"/srv/softer/storage":           nil,
		"/srv/soft/hard inside/storage": ErrNFSv3Mount,
		"/srv/v3/storage":               ErrNFSv3Mount,
		"/srv/v4/storage":               nil,
		"/srv/softerr/storage":          ErrSoftMount,
		"/srv/ext/storage":              nil,
	} {
		if err := checkMountInfo(table, path); !errors.Is(err, want) || (want == nil && err != nil) {
			t.Fatalf("%s: got %v, want %v", path, err, want)
		}
	}
}
