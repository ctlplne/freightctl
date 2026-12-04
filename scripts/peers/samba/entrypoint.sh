#!/bin/sh
# Starts three stock smbd instances for the freightctl SMB delivery journey.
#   445  the receiver: SMB 3.1.1 only, signing mandatory, encryption required
#   1445 a server that signs but never encrypts (freightctl must refuse it)
#   2445 a server that speaks at most SMB 3.0.2 (freightctl must refuse it)
# The passwords of "acme" (freightctl's account) and "rival" (someone else
# who can write to the same share) arrive on stdin, one per line.
set -eu
read -r acme_password
read -r rival_password
adduser -D -H -s /sbin/nologin acme
adduser -D -H -s /sbin/nologin rival
addgroup partners
addgroup acme partners
addgroup rival partners
mkdir -p /srv/inbound/acme/invoices /srv/readonly
chown -R root:partners /srv/inbound
chmod -R 2775 /srv/inbound
chmod 0755 /srv/readonly

instance() { # name port extra-global-lines
  mkdir -p "/run/samba-$1/lock" "/run/samba-$1/state" "/run/samba-$1/cache" "/run/samba-$1/pid" "/run/samba-$1/ncalrpc"
  cat > "/etc/samba/$1.conf" <<CONF
[global]
  server role = standalone server
  workgroup = PARTNER
  netbios name = FILES
  smb ports = $2
  disable netbios = yes
  map to guest = never
  restrict anonymous = 2
  ntlm auth = ntlmv2-only
  server signing = mandatory
  load printers = no
  printing = bsd
  printcap name = /dev/null
  disable spoolss = yes
  passdb backend = tdbsam:/var/lib/samba/private/passdb.tdb
  private dir = /var/lib/samba/private
  lock directory = /run/samba-$1/lock
  state directory = /run/samba-$1/state
  cache directory = /run/samba-$1/cache
  pid directory = /run/samba-$1/pid
  ncalrpc dir = /run/samba-$1/ncalrpc
  log level = 1
$3
[inbound]
  path = /srv/inbound
  read only = no
  valid users = acme rival
  force group = partners
  create mask = 0664
  directory mask = 2775
[readonly]
  path = /srv/readonly
  read only = yes
  valid users = acme rival
CONF
}
instance receiver 445 "  server min protocol = SMB3_11
  server max protocol = SMB3_11
  server smb encrypt = required"
instance plaintext 1445 "  server min protocol = SMB3_11
  server max protocol = SMB3_11
  server smb encrypt = off"
instance older 2445 "  server min protocol = SMB3_02
  server max protocol = SMB3_02
  server smb encrypt = required"

mkdir -p /var/lib/samba/private
printf '%s\n%s\n' "$acme_password" "$acme_password" | smbpasswd -c /etc/samba/receiver.conf -s -a acme >/dev/null
printf '%s\n%s\n' "$rival_password" "$rival_password" | smbpasswd -c /etc/samba/receiver.conf -s -a rival >/dev/null
umask 077
printf 'username = rival\npassword = %s\n' "$rival_password" > /etc/samba/rival.auth
umask 022
unset acme_password rival_password

for i in plaintext older; do
  smbd --foreground --no-process-group --debug-stdout -s "/etc/samba/$i.conf" > "/var/log/smbd-$i.log" 2>&1 &
done
echo freightctl-samba-ready
exec smbd --foreground --no-process-group --debug-stdout -s /etc/samba/receiver.conf
