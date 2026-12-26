#!/bin/sh
# The containerised evaluation deployment of freightctl (docs/containers.md):
# PostgreSQL, serve, the worker, gateway-link and the gateway edge as five
# containers on one private Docker network, with everything they must remember in
# four named volumes.
#
#   sh deploy/container/evaluate.sh up <image> <host-port> <output-dir> [name]
#   sh deploy/container/evaluate.sh stop [name]
#   sh deploy/container/evaluate.sh start <image> <host-port> [name]
#   sh deploy/container/evaluate.sh delete-data <name>
#
# ELI5: up builds the house once -- rolls the database passwords inside the
# volumes, creates the database, the first tenant, partner and administrator,
# the development certificate, the two gateway certificates and the worker's
# account -- then opens the front door and puts the worker to its work: it follows
# schedules, fetches and sends whatever people approve. stop closes every door but
# keeps the furniture (the
# volumes). start reopens the doors with the same furniture, first letting
# init bring the database up to the image's schema. delete-data is the only
# command that throws the furniture away, and it wants the name typed out.
#
# The only published port is the gateway edge's, on the host's loopback
# (127.0.0.1:<host-port>). serve itself listens on its own container's
# loopback; gateway-link shares serve's network namespace and carries the
# edge's connections to it, so TLS runs end to end from your client to serve.
# Every freightctl container runs as user 65532 with a read-only root, no
# capabilities and no new privileges. Nothing here pushes, pulls freightctl
# from a registry or publishes anything.
set -eu
cd "$(dirname "$0")/../.."
pg_image=postgres:16.15-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea
hardened="--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges"

usage() {
	cat >&2 <<'EOF'
usage:
  sh deploy/container/evaluate.sh up <image> <host-port> <output-dir> [name]
  sh deploy/container/evaluate.sh stop [name]
  sh deploy/container/evaluate.sh start <image> <host-port> [name]
  sh deploy/container/evaluate.sh delete-data <name>
EOF
	exit 2
}
refuse() {
	echo "refusing: $*" >&2
	exit 1
}
check_name() {
	case "$1" in
	freightctl | freightctl-*) ;;
	*) refuse "the name must be freightctl or start with freightctl-" ;;
	esac
	case "$1" in *[!a-z0-9-]*) refuse "the name may hold only a-z, 0-9 and -" ;; esac
	[ "${#1}" -le 40 ] || refuse "the name is longer than 40 characters"
}
check_image() {
	case "$1" in '' | *[!A-Za-z0-9._:/@-]*) refuse "unsafe image reference" ;; esac
}
check_port() {
	case "$1" in '' | *[!0-9]*) refuse "the host port must be a number" ;; esac
	[ "$1" -ge 1 ] && [ "$1" -le 65535 ] || refuse "the host port must be 1-65535"
}
volume_exists() { docker volume inspect "$1" >/dev/null 2>&1; }
container_exists() { docker container inspect "$1" >/dev/null 2>&1; }

# box runs one freightctl command as a hardened one-shot container with the
# named volume as its private directory.
box() {
	volume=$1
	shift
	# shellcheck disable=SC2086 # hardened is a fixed list of words
	docker run --rm --network "$name" $hardened -v "$name-$volume:/var/lib/freightctl/.private" "$image" "$@"
}
# toolbox runs deploy/container/prepare.sh as root in the PostgreSQL image,
# which has a shell; the freightctl image deliberately has none.
toolbox() {
	docker run --rm -i -e LINK_PIN -e EDGE_PIN -v "$name-pgsecret:/pgsecret" -v "$name-state:/state" -v "$name-edgestate:/edge" \
		--entrypoint sh "$pg_image" -s "$1" <deploy/container/prepare.sh
}
# read_out copies one file out of the serve volume, as its owner.
read_out() {
	docker run --rm --user 65532:65532 -v "$name-state:/state:ro" --entrypoint cat "$pg_image" "/state/$1"
}
start_postgres() {
	docker network inspect "$name" >/dev/null 2>&1 || docker network create "$name" >/dev/null
	docker run -d --name "$name-pg" --network "$name" --network-alias pg --memory 512m \
		-v "$name-pgsecret:/run/secrets:ro" -e POSTGRES_PASSWORD_FILE=/run/secrets/pg-admin-password -e POSTGRES_DB=freightctl \
		-v "$name-pgdata:/var/lib/postgresql/data" "$pg_image" >/dev/null
	tries=0
	until docker exec "$name-pg" pg_isready -q -U postgres -d freightctl; do
		tries=$((tries + 1))
		[ "$tries" -le 120 ] || refuse "PostgreSQL did not become ready; see docker logs $name-pg"
		sleep 1
	done
}
# plan_id reads one ID of the first run out of the serve volume.
plan_id() { read_out setup.json | tr '{},' '[\n*]' | sed -n "s/^[[:space:]]*\"$1\"[[:space:]]*:[[:space:]]*\"\([0-9a-f-]*\)\".*/\1/p" | head -n 1; }
# worker_account gives the worker an account of its own, unless it has one. The
# account may carry out what others approved and nothing else (docs/worker.md),
# and its credential never leaves the volume. It can go on wherever an earlier
# attempt ended.
worker_account() {
	tenant=$(plan_id tenant_id) partner=$(plan_id partner_id)
	[ -n "$tenant" ] && [ -n "$partner" ] || return 1
	toolbox worker || return 1
	if ! read_out worker.token >/dev/null 2>&1; then
		box state token --token-file .private/worker.token || return 1
	fi
	if ! box state identity --tenant "$tenant" --partner "$partner" --token-file .private/worker.token >/dev/null 2>&1; then
		box state account-create --tenant "$tenant" --partner "$partner" --token-file .private/first-admin.token \
			--new-token-file .private/worker.token --request-file .private/worker.json --idempotency-key evaluation-worker >/dev/null || return 1
	fi
}
start_worker() {
	if ! worker_account; then
		echo "no worker: the first administrator's credential in the volume cannot make its account. Give it one as docs/containers.md says, and start again" >&2
		return 0
	fi
	# shellcheck disable=SC2086 # hardened is a fixed list of words
	docker run -d --name "$name-worker" --network "$name" $hardened -v "$name-state:/var/lib/freightctl/.private" "$image" \
		worker --tenant "$tenant" --partner "$partner" --token-file .private/worker.token >/dev/null
}
start_services() {
	# shellcheck disable=SC2086 # hardened is a fixed list of words
	docker run -d --name "$name-serve" --network "$name" $hardened -v "$name-state:/var/lib/freightctl/.private" "$image" serve >/dev/null
	# shellcheck disable=SC2086
	docker run -d --name "$name-link" --network "container:$name-serve" $hardened -v "$name-state:/var/lib/freightctl/.private" \
		"$image" gateway-link --config .private/link.json >/dev/null
	# shellcheck disable=SC2086
	docker run -d --name "$name-edge" --network "$name" --network-alias edge -p "127.0.0.1:$port:8443" $hardened \
		-v "$name-edgestate:/var/lib/freightctl/.private" "$image" gateway --config .private/gateway.json >/dev/null
	echo "serving: https://127.0.0.1:$port (the gateway edge; serve's own certificate answers)"
}
fingerprint() { sed -n 's/^{"fingerprint":"\([0-9a-f]*\)"}$/\1/p'; }

[ "$#" -ge 1 ] || usage
command=$1
shift
case "$command" in
up)
	[ "$#" -eq 3 ] || [ "$#" -eq 4 ] || usage
	image=$1 port=$2 out=$3 name=${4:-freightctl}
	check_image "$image"
	check_port "$port"
	check_name "$name"
	for v in pgsecret pgdata state edgestate; do
		if volume_exists "$name-$v"; then
			refuse "volume $name-$v already exists; use start to reopen this deployment, nothing changed"
		fi
	done
	[ ! -e "$out" ] || refuse "$out already exists; name a new output directory, nothing changed"
	mkdir -m 700 "$out"
	docker network inspect "$name" >/dev/null 2>&1 || docker network create "$name" >/dev/null
	for v in pgsecret pgdata state edgestate; do
		docker volume create "$name-$v" >/dev/null
	done
	toolbox secrets
	start_postgres
	box state init
	box state setup-plan --tenant-label "${FREIGHTCTL_TENANT_LABEL:-Evaluation customer}" \
		--partner-label "${FREIGHTCTL_PARTNER_LABEL:-Evaluation partner}" --admin-label "${FREIGHTCTL_ADMIN_LABEL:-Evaluation administrator}"
	(
		umask 077
		box state setup --request-file .private/setup.json >"$out/workspace.json"
	)
	box state dev-cert
	LINK_PIN=$(box state gateway-identity --cert .private/link.crt --key .private/link.key --name link | fingerprint)
	EDGE_PIN=$(box edgestate gateway-identity --cert .private/edge.crt --key .private/edge.key --name edge | fingerprint)
	export LINK_PIN EDGE_PIN
	toolbox gateway
	(
		umask 077
		read_out first-admin.token >"$out/first-admin.token"
		read_out localhost.crt >"$out/freightctl-ca.pem"
	)
	start_services
	start_worker
	echo "first run: $out holds workspace.json, first-admin.token (your administrator credential) and freightctl-ca.pem (the development certificate to trust)"
	;;
stop)
	[ "$#" -le 1 ] || usage
	name=${1:-freightctl}
	check_name "$name"
	for c in edge link worker serve pg; do
		if container_exists "$name-$c"; then
			docker stop --time 30 "$name-$c" >/dev/null
			docker rm "$name-$c" >/dev/null
		fi
	done
	echo "stopped: the containers are gone; the four $name-* volumes keep every byte and record"
	;;
start)
	[ "$#" -eq 2 ] || [ "$#" -eq 3 ] || usage
	image=$1 port=$2 name=${3:-freightctl}
	check_image "$image"
	check_port "$port"
	check_name "$name"
	for v in pgsecret pgdata state edgestate; do
		volume_exists "$name-$v" || refuse "volume $name-$v is missing; use up for a new deployment"
	done
	for c in pg serve worker link edge; do
		if container_exists "$name-$c"; then refuse "$name-$c is still running; stop first"; fi
	done
	start_postgres
	box state init
	start_services
	start_worker
	;;
delete-data)
	[ "$#" -eq 1 ] || usage
	name=$1
	check_name "$name"
	for c in pg serve worker link edge; do
		if container_exists "$name-$c"; then refuse "$name-$c still exists; stop first, nothing deleted"; fi
	done
	for v in pgsecret pgdata state edgestate; do
		if volume_exists "$name-$v"; then docker volume rm "$name-$v" >/dev/null; fi
	done
	if docker network inspect "$name" >/dev/null 2>&1; then docker network rm "$name" >/dev/null; fi
	echo "deleted: the $name database, files, certificates and secrets are gone for good"
	;;
*)
	usage
	;;
esac
