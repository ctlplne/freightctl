# Pinned SMB client engine

This directory holds the BSD-2-Clause `github.com/cloudsoda/go-smb2` source at
commit `95be04a983b8770c7255d547aa02ee384e9882c7` (Go pseudo-version
`v0.0.0-20261105190815-95be04a983b8`). The original `LICENSE` applies.
`UPSTREAM.json` records every upstream file's SHA-256 and every local file's
SHA-256, each omitted file and why, the added test, and the permitted patch
scope. `scripts/check-smb-engine.py` verifies those bytes. Core uses a local Go
module replacement and never patches the Go module cache.

**Why a copy.** freightctl delivers a file over SMB by writing a hidden
partial file and then renaming it to its final name. Upstream `Rename` always
asks the server to replace whatever sits at the target (`ReplaceIfExists=1`).
That would silently overwrite a file someone else put there. The one code
change adds `RenameNoReplace`, which sends `FileRenameInformation` with
`ReplaceIfExists=0`. The server then refuses with
`STATUS_OBJECT_NAME_COLLISION` instead of replacing the file. `Rename` itself
is unchanged.

**Smaller surface.** The Kerberos initiator (`krb5.go`) is removed, and with
it the `gokrb5` dependency: freightctl authenticates with NTLMv2 only. The
upstream tests, test fixtures, repository automation and a build-ignored
code generator are not copied; they are listed as omitted.

**Cryptographic boundary.** The engine is a documented protocol-library
cryptographic boundary, like the FTP engine. Internally it implements:

- SMB 3.1.1 pre-authentication integrity (SHA-512);
- NTLMv2 (MD4, HMAC-MD5 and RC4 key exchange, inside NTLM only);
- AES-CMAC signing;
- AES-128-CCM/GCM encryption, with its own CCM and CMAC.

Only `internal/crypto` imports it. `internal/crypto/smb.go` enforces the
policy:

- dialect 3.1.1 only;
- signing required;
- guest and anonymous sessions refused;
- every frame after session setup must be an encrypted transform frame.

The architecture test keeps the import inside that boundary.

**Proof.** Run the patch test with
`sh scripts/go.sh -C third_party/go-smb2 test -count=1 ./...`. The SMB
delivery journey against stock Samba proves the no-replace refusal end to end.
Hashes prove source identity, not protocol correctness or security.
