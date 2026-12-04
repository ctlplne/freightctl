#!/bin/sh
# FREIGHTCTL_NFS_ROLE=server: export /export/share (as /share) with stock NFS-Ganesha in the
# foreground (rpcbind first, as Ganesha registers with it).
# FREIGHTCTL_NFS_ROLE=client: stay up so the test can mount and run.
set -eu
case "${FREIGHTCTL_NFS_ROLE:-server}" in
server)
  mkdir -p /export/share /run/rpcbind /var/run/ganesha
  rpcbind -w
  exec ganesha.nfsd -F -L /dev/stdout -f /etc/freightctl-ganesha.conf -N NIV_WARN
  ;;
client)
  exec sleep infinity
  ;;
*)
  echo "unknown FREIGHTCTL_NFS_ROLE" >&2
  exit 2
  ;;
esac
