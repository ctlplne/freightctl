#!/bin/sh
# Prepare the volumes of the containerised evaluation deployment
# (docs/containers.md). This runs INSIDE a throwaway toolbox container -- the
# pinned PostgreSQL image, which has a shell; the freightctl image has none on
# purpose -- with the three volumes mounted at /pgsecret, /state and /edge:
#
#   docker run --rm -i -v freightctl-pgsecret:/pgsecret -v freightctl-state:/state \
#     -v freightctl-edge:/edge --entrypoint sh "$pg" -s secrets < deploy/container/prepare.sh
#
# ELI5: the passwords are rolled inside the sealed boxes and written straight
# into the lockers that need them. They never appear on your screen, in your
# shell history or on a command line, and nobody but the locker's owner can
# open the locker: PostgreSQL's user (70) owns its password, freightctl's user
# (65532) owns everything freightctl reads. freightctl refuses a secret file
# that anyone else could read, so this ownership is required, not decoration.
#
#   secrets  roll the PostgreSQL administrator and runtime passwords and write
#            the two database references freightctl reads. Refuses, changing
#            nothing, if any of them already exists: PostgreSQL keeps the
#            password it was first given, so rolling a new one would lock you
#            out of your own database.
#   gateway  write the edge and link configurations from the two certificate
#            fingerprints in LINK_PIN and EDGE_PIN (each 64 lowercase hex
#            digits, as gateway-identity prints them). Refuses to overwrite.
#   worker   write the request for the worker's account: it may carry out what
#            others approved, and nothing else. Keeps one that is already there,
#            because its account may exist.
set -eu
umask 077
refuse_existing() {
	for f in "$@"; do
		if [ -e "$f" ]; then
			echo "refusing: $f already exists; nothing changed" >&2
			exit 1
		fi
	done
}
case "${1:-}" in
secrets)
	refuse_existing /pgsecret/pg-admin-password /state/pg-admin.dsn /state/pg-runtime.dsn /state/pg-runtime-password
	roll() { od -An -tx1 -N32 /dev/urandom | tr -d ' \n'; }
	admin=$(roll)
	runtime=$(roll)
	if [ "${#admin}" -ne 64 ] || [ "${#runtime}" -ne 64 ]; then
		echo "the random source returned too few bytes; nothing written" >&2
		exit 1
	fi
	printf '%s' "$admin" >/pgsecret/pg-admin-password
	chown 70:70 /pgsecret /pgsecret/pg-admin-password
	chmod 700 /pgsecret
	printf 'postgres://postgres:%s@pg:5432/freightctl?sslmode=disable' "$admin" >/state/pg-admin.dsn
	printf 'postgres://freightctl_runtime:%s@pg:5432/freightctl?sslmode=disable' "$runtime" >/state/pg-runtime.dsn
	printf '%s' "$runtime" >/state/pg-runtime-password
	chown -R 65532:65532 /state /edge
	chmod 700 /state /edge
	echo "prepared: PostgreSQL's administrator password and freightctl's two database references, inside the volumes only"
	;;
gateway)
	for pin in "${LINK_PIN:-}" "${EDGE_PIN:-}"; do
		if [ "${#pin}" -ne 64 ] || [ -n "$(printf '%s' "$pin" | tr -d '0-9a-f')" ]; then
			echo "LINK_PIN and EDGE_PIN must each be 64 lowercase hex digits from gateway-identity; nothing written" >&2
			exit 1
		fi
	done
	refuse_existing /edge/gateway.json /state/link.json
	printf '{"link_listen":"0.0.0.0:9443","identity":{"cert":".private/edge.crt","key":".private/edge.key"},"link_fingerprints":["%s"],"routes":[{"name":"https","listen":"0.0.0.0:8443"}]}\n' "$LINK_PIN" >/edge/gateway.json
	printf '{"gateway":"edge:9443","gateway_fingerprint":"%s","identity":{"cert":".private/link.crt","key":".private/link.key"},"routes":[{"name":"https","target":"127.0.0.1:28446"}],"idle_links":2}\n' "$EDGE_PIN" >/state/link.json
	chown 65532:65532 /edge /edge/gateway.json /state/link.json
	# /edge was still empty when its first container mounted it, so Docker gave
	# it the mode of the image's own folder. Close it again, whatever that was.
	chmod 700 /edge
	echo "prepared: the edge trusts only the link's certificate, and the link only the edge's"
	;;
worker)
	if [ ! -e /state/worker.json ]; then
		id=$(cat /proc/sys/kernel/random/uuid)
		printf '{"operation":"create","account_id":"%s","expected_revision":0,"policy":{"label":"Worker","namespace_root":"/","permissions":["operate"]}}\n' "$id" >/state/worker.json.new
		chown 65532:65532 /state/worker.json.new
		mv /state/worker.json.new /state/worker.json
	fi
	;;
*)
	echo "usage: sh -s secrets|gateway|worker < deploy/container/prepare.sh (inside the toolbox container)" >&2
	exit 2
	;;
esac
