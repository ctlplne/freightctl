module github.com/ctlplne/freightctl

go 1.27

toolchain go1.27.4

require (
	github.com/ProtonMail/go-crypto v1.5.2
	github.com/beevik/etree v1.7.0
	github.com/cloudsoda/go-smb2 v0.0.0-20261105190815-95be04a983b8
	github.com/digitorus/pkcs7 v0.0.0-20261104125046-a476de3098e4
	github.com/fclairamb/ftpserverlib v0.32.7
	github.com/google/jsonschema-go v0.4.3
	github.com/jackc/pgx/v5 v5.11.0
	github.com/modelcontextprotocol/go-sdk v1.8.0
	github.com/pkg/sftp v1.13.12
	github.com/russellhaering/goxmldsig v1.6.1
	github.com/spf13/afero v1.15.0
	golang.org/x/crypto v0.58.0
	golang.org/x/sys v0.49.0
	golang.org/x/text v0.43.0
)

// Pinned MIT source and narrow socket/policy hooks; see third_party/ftpserverlib/UPSTREAM.json.
replace github.com/fclairamb/ftpserverlib => ./third_party/ftpserverlib

// Pinned BSD-2-Clause source with a no-replace rename; see third_party/go-smb2/UPSTREAM.json.
replace github.com/cloudsoda/go-smb2 => ./third_party/go-smb2

require (
	github.com/cloudflare/circl v1.6.3 // indirect
	github.com/cloudsoda/sddl v0.0.0-20261105185302-1c8f96799263 // indirect
	github.com/geoffgarside/ber v1.1.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	github.com/jonboulle/clockwork v0.5.0 // indirect
	github.com/kr/fs v0.1.0 // indirect
	github.com/segmentio/asm v1.1.3 // indirect
	github.com/segmentio/encoding v0.5.4 // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	golang.org/x/oauth2 v0.35.0 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/time v0.15.0 // indirect
)
