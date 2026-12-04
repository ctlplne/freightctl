#!/bin/sh
# Drive the stock mendelson opensource OFTP2 station as freightctl's
# trading partner: it calls freightctl's serve-oftp2 over TLS 1.3, sends
# the files in /work/files, asks for signed end-to-end responses (EERP)
# and checks their signatures with freightctl's EERP certificate.
#
# Like setting up a new supplier's dispatch office: give it a name and
# stamp (its own keys), the customer's address and the customer's seal to
# recognise (freightctl's TLS and EERP certificates), then put the parcels
# in the out-tray and read the dispatch book afterwards.
#
# Inputs (/work): tls.der (freightctl's TLS certificate),
# eerp.der (freightctl's EERP certificate), files/ (what to send).
# Environment: FREIGHTCTL_STATION, FREIGHTCTL_PARTNER, FREIGHTCTL_ADDRESS,
# FREIGHTCTL_PORT, FREIGHTCTL_PASSWORD (what mendelson sends; it checks
# none it receives), FREIGHTCTL_CIPHER (3des|aes256-cbc),
# FREIGHTCTL_SIGNALG (sha-256|sha-512), FREIGHTCTL_WAIT seconds.
# Output (/out): mendelson's transmission rows from its own runtime
# database, its per-transfer log and its console log.
set -eu
: "${FREIGHTCTL_STATION:?}" "${FREIGHTCTL_PARTNER:?}" "${FREIGHTCTL_ADDRESS:?}" "${FREIGHTCTL_PORT:?}" "${FREIGHTCTL_PASSWORD:?}"
CIPHER=${FREIGHTCTL_CIPHER:-aes256-cbc}
SIGNALG=${FREIGHTCTL_SIGNALG:-sha-256}
WAIT=${FREIGHTCTL_WAIT:-240}
# The test writes the inputs with docker exec (so this user owns them) and
# then creates /work/ready.
i=0
until [ -f /work/ready ]; do
  i=$((i + 1)); [ "$i" -gt 600 ] && { echo "inputs never arrived" >&2; exit 1; }
  sleep 0.2
done
cd /opt/oftp2
CP=oftp2.jar
for d in jlib jlib/jpod jlib/oshi jlib/svg jlib/dark jlib/db jlib/jackson jlib/mina jlib/ldap jlib/caffeine jlib/lucene; do
  for j in "$d"/*.jar; do CP=$CP:$j; done
done
sql() { java -cp /opt/freightctl-peer:jlib/db/hsqldb.jar FreightctlPeerSql "jdbc:hsqldb:hsql://localhost:3337/$1"; }
fingerprint() { keytool -printcert -file "$1" | sed -n 's/^[[:space:]]*SHA1: //p'; }

# 1. Keystores, imported by the first start. The station's own keys are
# fresh; freightctl's certificates are trusted entries.
BC=jlib/bcprov-jdk18on-1.83.jar:jlib/bcpkix-jdk18on-1.83.jar:jlib/bcutil-jdk18on-1.83.jar
keystore() { java -cp "/opt/freightctl-peer:$BC" FreightctlPeerKeystore "$@"; }
rm -f certificates.p12 certificates_ssl.p12
LOCAL_FP=$(keystore certificates.p12 partner-sign freightctl-oftp2-partner-sign freightctl-eerp /work/eerp.der)
keystore certificates_ssl.p12 partner-tls freightctl-oftp2-partner-tls freightctl-tls /work/tls.der >/dev/null
FREIGHTCTL_FP=$(fingerprint /work/eerp.der)
echo "partner signing certificate $LOCAL_FP; freightctl EERP certificate $FREIGHTCTL_FP"

Xvfb :9 -screen 0 1280x1024x24 -nolisten tcp >/dev/null 2>&1 &
export DISPLAY=:9
start() {
  java -Xmx384M -Xms64M -classpath "$CP" de.mendelson.comm.oftp2.OFTP2 -lang en >>/out/mendelson.log 2>&1 &
  PID=$!
  i=0
  until grep -q "startup in" /out/mendelson.log 2>/dev/null && [ "$(grep -c 'startup in' /out/mendelson.log)" -ge "$1" ]; do
    i=$((i + 1)); [ "$i" -gt 120 ] && { echo "mendelson did not start" >&2; exit 1; }
    sleep 1
  done
}
start 1

# 2. Point the remote partner entry at freightctl: TLS 1.3, the password
# it sends, no file signing/encryption/compression, signed EERPs
# requested with the chosen suite, freightctl's certificate to verify them.
# Each file gets its own out-tray folder, polled every 5 seconds, whose
# name becomes the virtual file (dataset) name.
polls=
n=1
for f in /work/files/*; do
  name=$(basename "$f")
  polls="$polls
INSERT INTO outboundpoll(id,receiverid,subdir,virtualfilename,pollinterval,recordformat,recordformatlength) VALUES($n,0,'$name','$name',5,'U',0)"
  n=$((n + 1))
done
sql config <<EOF
UPDATE partner SET oftpid='$FREIGHTCTL_PARTNER',name='partner' WHERE id=1
UPDATE partner SET oftpid='$FREIGHTCTL_STATION',name='freightctl',host='$FREIGHTCTL_ADDRESS',port=$FREIGHTCTL_PORT,enabledprotocols='TLSv1.3',signoutbound=0,compressoutbound=0,encryptoutbound=0,requestsignedeerp=1,usepassword=1,password='$FREIGHTCTL_PASSWORD',cipher='$CIPHER',signalg='$SIGNALG',connectionmode=1 WHERE id=0
UPDATE certificates SET fingerprintsha1='$FREIGHTCTL_FP' WHERE partnerid=0
UPDATE certificates SET fingerprintsha1='$LOCAL_FP' WHERE partnerid=1
DELETE FROM outboundpoll$polls
SELECT id,subdir,virtualfilename,pollinterval FROM outboundpoll ORDER BY id
SELECT id,oftpid,name,host,port,enabledprotocols,requestsignedeerp,cipher,signalg FROM partner ORDER BY id
SELECT partnerid,category,fingerprintsha1 FROM certificates ORDER BY partnerid,category
EOF
kill "$PID"; wait "$PID" 2>/dev/null || true
start 2

# 3. Put each file in its out-tray folder and wait until mendelson has
# finished each transfer (it deletes the outbound copy once the EERP was
# received and checked), or the wait ends.
count=0
for f in /work/files/*; do
  dir=messages/freightctl/outbox/$(basename "$f")
  mkdir -p "$dir"
  cp "$f" "$dir/.freightctl-tmp" && mv "$dir/.freightctl-tmp" "$dir/$(basename "$f")"
  count=$((count + 1))
done
i=0
done_count=0
while [ "$i" -lt "$WAIT" ]; do
  done_count=$(cat log/*/oftp2.log 2>/dev/null | grep -c "Outbound transfer file deleted" || true)
  [ "${done_count:-0}" -ge "$count" ] && break
  i=$((i + 5)); sleep 5
done
sleep 2
cat log/*/oftp2.log >/out/transfers.log 2>/dev/null || true
sql runtime >/out/runtime.txt <<EOF
SELECT * FROM transmission ORDER BY 1
EOF
kill "$PID"; wait "$PID" 2>/dev/null || true
echo "files=$count finished=${done_count:-0}"
