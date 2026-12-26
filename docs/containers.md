# Container image and evaluation deployment

freightctl ships as one container image built from the reproducible release
binary, plus a five-container evaluation deployment with PostgreSQL. Both are
local: nothing here pushes to a registry, publishes an image or fetches
freightctl from anywhere.

**ELI5:** the image is a sealed lunchbox with exactly one thing inside — the
freightctl program. There is no shell to type into, no package manager, and
no root user to borrow. Everything freightctl must remember lives in a locker
(a Docker volume) that you mount from outside, so you can throw the lunchbox
away and bring a new one without losing anything.

## The image

```sh
sh scripts/container-image.sh arm64 freightctl:local   # or amd64
```

[`scripts/container-image.sh`](../scripts/container-image.sh) cross-compiles
`./cmd/freightctl` with exactly the release flags that
[the reproducible-build check](../scripts/qualify-repro-builds.py) requires (`GOOS=linux`,
`CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, `-ldflags=-buildid=`,
`GOAMD64=v1` or `GOARM64=v8.0`), then wraps that binary with
[`deploy/container/Containerfile`](../deploy/container/Containerfile). The
Containerfile compiles nothing. It copies the binary onto
`gcr.io/distroless/static-debian12:nonroot`, pinned by digest, which holds CA
certificates, time zones and `/etc/passwd`, but no shell.

- **User:** `65532:65532`, set explicitly; it is never root. The base
  image's own default is also 65532, and the build sets it anyway.
- **Entrypoint:** `/usr/local/bin/freightctl`. The default command is `serve`.
- **Working directory:** `/var/lib/freightctl`. Its `.private` directory
  (owner 65532, mode 0700) is where you mount the volume.
- **Root filesystem:** never written to. Run every freightctl container with
  `--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges`.

`docker run --rm --entrypoint /bin/sh freightctl:local` fails, because there
is no shell to start. Without its protected references the image refuses to
run: `secret reference must be a regular file, without symlink`.

## Why secrets live in volumes, not bind mounts

freightctl reads every secret through one check
([`internal/protectedfs`](../internal/protectedfs/handles_other.go)). The
file must be a regular file (not a symlink) with no group or other
permission bits, so only its owner can read it. It refuses anything else.

Inside the container freightctl is user 65532, so 65532 has to be that
owner. A file bind-mounted from a Linux host keeps the host's owner, for
example your uid 1000:

- With mode 0600, user 65532 cannot even open it.
- With group or other bits added so that 65532 could read it, freightctl
  refuses it.

Both refusals are correct, not bugs: a secret others could read is not
protected.

So the evaluation deployment writes every secret inside named volumes. The
files belong to 65532, or to PostgreSQL's user 70 for the database
password, with mode 0600 in 0700 directories. Changing host files' owner to
65532 would also work, but needs root on the host.

## The evaluation deployment

```sh
sh deploy/container/evaluate.sh up freightctl:local 8443 ./freightctl-first-run
```

[`deploy/container/evaluate.sh`](../deploy/container/evaluate.sh) builds
this on one private Docker network named `freightctl`:

| Container | Runs | Network | Volume (`.private`) |
|---|---|---|---|
| `freightctl-pg` | pinned `postgres:16.15-alpine`, password from `POSTGRES_PASSWORD_FILE` | `freightctl`, alias `pg`, nothing published | `freightctl-pgsecret` (read-only), `freightctl-pgdata` |
| `freightctl-serve` | `serve` on its own loopback `127.0.0.1:28446` | `freightctl`, nothing published | `freightctl-state` |
| `freightctl-worker` | [`worker`](worker.md): follows schedules, fetches and sends what people approved | `freightctl`, nothing published | `freightctl-state` |
| `freightctl-link` | `gateway-link` | serve's own network namespace (`container:freightctl-serve`) | `freightctl-state` |
| `freightctl-edge` | `gateway` | `freightctl`, alias `edge`, publishes `127.0.0.1:<host-port>` → 8443 | `freightctl-edgestate` |

The only door is the edge, and it opens on the host's loopback only.

serve listens on its own container's loopback, because its development
profile insists on it. The link shares serve's network namespace, so it can
reach that loopback. It dials out to the edge over pinned mutual TLS 1.3
(see [the gateway](gateway.md)). The edge passes client TLS through without
terminating it: your client checks serve's own certificate, end to end.

`up` takes these steps, in order:

1. **Refuse to overwrite.** `up` stops before touching anything if any of
   the four volumes already exists, or if the output directory exists.
2. **Roll the passwords inside the volumes.** The pinned PostgreSQL image
   doubles as a toolbox, because the freightctl image has no shell. It runs
   [`deploy/container/prepare.sh`](../deploy/container/prepare.sh)` secrets`
   as root, with the volumes mounted. The script reads 32 bytes from
   `/dev/urandom` twice and writes these files:
   - PostgreSQL's administrator password: owner 70, mode 0600.
   - `pg-admin.dsn`, `pg-runtime.dsn` and `pg-runtime-password`: owner
     65532, mode 0600.

   The values never appear on your screen, in your shell history or on a
   command line. A second `secrets` run refuses and changes nothing.
   PostgreSQL keeps the password it was first given, so a new one would lock
   you out of your own database.
3. **Start PostgreSQL** and wait for `pg_isready`.
4. **Run the first-run commands**, each as its own hardened one-shot
   container: `init`, `setup-plan`, `setup` and `dev-cert`, the same commands
   as [first-run enrollment](first-run.md). Then two `gateway-identity`
   commands make the link's and the edge's certificates.
5. **Pin the gateway.** `prepare.sh gateway` writes `gateway.json` and
   `link.json`. The edge trusts only the link's certificate, and the link
   only the edge's. A pin that is not 64 lowercase hex digits is refused.
   It also closes the edge's folder to everyone but its owner (mode 0700).
   Images built before 2026-12-25 with an older Docker, such as 28.0, could
   leave that folder listable (0755); the key file in it was 0600 all along.
   To close it in a deployment you already have, with
   `$pg` set to the `pg_image` line of `evaluate.sh`:

   ```sh
   docker run --rm -v freightctl-edgestate:/edge --entrypoint chmod "$pg" 700 /edge
   ```
6. **Hand you three files** in the new output directory (mode 0700, each
   file 0600):
   - `workspace.json`: the tenant and partner IDs.
   - `first-admin.token`: your administrator credential.
   - `freightctl-ca.pem`: the development certificate to trust.
7. **Start serve, the link and the edge.**
8. **Give the worker an account and start it.** The account may only `operate`:
   carry out what others approved, [in their place](worker.md#in-the-owners-place).
   Its credential is made inside the volume and never leaves it.

To change the labels, set these before `up`: `FREIGHTCTL_TENANT_LABEL`,
`FREIGHTCTL_PARTNER_LABEL` and `FREIGHTCTL_ADMIN_LABEL`.

Use it with any client that trusts `freightctl-ca.pem`. For example, in
stock curl:

```sh
curl --cacert ./freightctl-first-run/freightctl-ca.pem https://127.0.0.1:8443/readyz
```

In a browser, open `https://127.0.0.1:8443/` after enrolling trust for that
certificate. Sign in with `workspace.json` and `first-admin.token`, exactly
as in [first-run enrollment](first-run.md).

### Stop, start and delete

```sh
sh deploy/container/evaluate.sh stop
sh deploy/container/evaluate.sh start freightctl:local 8443
sh deploy/container/evaluate.sh delete-data freightctl
```

- **`stop`** stops the edge, the link, the worker, serve and PostgreSQL, in that order,
  with 30 seconds each to finish, and removes the containers. The four
  volumes keep every byte and every record.
- **`start`** reopens the same volumes:
  - It starts PostgreSQL.
  - It runs `init`, which checks the migration ledger and applies any
    migrations the image carries that the database lacks.
  - It starts serve, the link and the edge.
  - It starts the worker, and gives it an account first if the deployment is from
    before 2026-12-26 and has none.

  It refuses if a volume is missing or a container is still there. The
  deployment does not restart by itself after a reboot; run `start`.
- **`delete-data <name>`** is the only destructive command, and it wants the
  name typed out. It refuses while any of the containers exists. After
  `stop`, it removes the four volumes and the network, so the database,
  files, certificates and secrets are gone for good.

Each command takes an optional last argument `name`, `freightctl` by
default; `delete-data` requires it. With a different name, several
deployments can run side by side, each with its own network, volumes and
host port. Names must start with `freightctl` and contain only `a-z`, `0-9`
and `-`.

### If there is no worker

`start` makes the worker's account with the credential of the first administrator that
the volume still holds. If that one was revoked or replaced since, `start` says `no
worker` and opens everything else. Then make the account yourself:

1. Sign in, open **Accounts** and **New account**, and give it the root `/` and only
   `operate`. Keep the credential that the browser shows in a file `worker.token`.
2. Put that file into the volume, with `$pg` set to the `pg_image` line of
   `evaluate.sh`:

   ```sh
   docker run --rm -i -v freightctl-state:/state --entrypoint sh "$pg" -c 'umask 077; cat > /state/worker.token; chown 65532:65532 /state/worker.token' < worker.token
   ```
3. `stop` and `start`.

### What the worker says

```sh
docker logs --follow freightctl-worker
```

Each thing that it does is one line ([what they mean](worker.md#what-it-does)). It
reaches partners on the Internet at once. For servers in your own network you say
first [which ones](networks.md).

## What this proves, and what it does not

`TestContainerEvaluationDeploymentServesThroughTheGatewayAsNonRoot`
(`cmd/freightctl`, tags `integration containerpeer`, needs Docker and stock
curl) runs exactly these commands with a unique name and a free host port.

It checks:

- **The image:** user 65532 and the entrypoint, and that it has no shell.
- **`up` and ownership:** every volume file's owner and mode after `up`,
  and the output directory's modes.
- **Refusals that change nothing:** a second `up`, a second password roll,
  a malformed pin, and `delete-data` while running are each refused, and
  the database reference is unchanged afterwards.
- **The live journey:** an upload and a download through the edge with
  stock curl, trusting only serve's certificate, plus the sign-in page and
  readiness.
- **Container settings:**
  - serve, the worker, the link and the edge each run as 65532 with a read-only
    root, `CapDrop ALL` and `no-new-privileges`.
  - Only the edge publishes, and only on `127.0.0.1`.
- **The worker:** it has an account with nothing but `operate`, and tries an approved
  delivery by itself, also after `stop` and `start`. The server that this delivery
  names does not answer, and the delivery says so.
- **Stop and start:** after `stop` and `start`, the uploaded artifact
  downloads unchanged.

Cleanup uses `stop` and `delete-data`, then checks that no container,
volume or network with that name remains.

It does not prove the following. Each is still required work:

- **Production TLS.** The evaluation runs serve's development profile and
  development certificate. Production needs your own TLS identity and the
  production listener configuration.
- **A worker for an older deployment.** `start` gives it an account. That, and the way
  by hand above, were only rehearsed with a stand-in for Docker.
- **Container upgrades.** `start` runs `init`, but replacing an image with a
  newer schema has not been qualified here; see [upgrades](upgrades.md).
- **Other listeners.** SFTP, FTPS and the other listeners are not in the
  evaluation deployment yet. The gateway can carry them
  ([gateway](gateway.md)).
- **Packaging still to deliver:** Helm charts, gateway and agent packages,
  the air-gapped bundle, signed multi-architecture image manifests, and a
  registry publication. Publication needs explicit owner authorization.
- **Platforms run natively:** only the native host architecture has run here
  (arm64 Linux containers on macOS Docker Desktop). `amd64` builds by the
  same script, but has not been run natively for this record.
