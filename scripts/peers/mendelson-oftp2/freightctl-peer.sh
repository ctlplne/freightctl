#!/bin/sh
# Drive the stock mendelson opensource OFTP2 station as freightctl's
# trading partner. Role "send" (the default): it calls freightctl's
# serve-oftp2 over TLS 1.3, sends the files in /work/files, asks for signed
# end-to-end responses (EERP) and checks their signatures with freightctl's
# EERP certificate. Role "receive": it listens over TLS 1.3 for freightctl
# to call and send files, and answers them with EERPs signed by its own key.
#
# Like setting up a new supplier's dispatch office: give it a name and
# stamp (its own keys), the customer's address and the customer's seal to
# recognise (freightctl's TLS and EERP certificates), then put the parcels
# in the out-tray and read the dispatch book afterwards.
#
# Send role inputs (/work): tls.der (freightctl's TLS certificate),
# eerp.der (freightctl's EERP certificate), files/ (what to send).
# Environment: FREIGHTCTL_STATION, FREIGHTCTL_PARTNER, FREIGHTCTL_ADDRESS,
# FREIGHTCTL_PORT, FREIGHTCTL_PASSWORD (what mendelson sends; it checks
# none it receives), FREIGHTCTL_CIPHER (3des|aes256-cbc),
# FREIGHTCTL_SIGNALG (sha-256|sha-512), FREIGHTCTL_COMPRESS (0|1: send
# files ZLIB-compressed in a CMS envelope), FREIGHTCTL_SIGN (0|1: sign
# files; the station then publishes /out/partner-sign.der and
# /out/signing-ready and waits for /work/go), FREIGHTCTL_ENCRYPT (0|1:
# encrypt files to the certificate in eerp.der with FREIGHTCTL_CIPHER),
# FREIGHTCTL_SESSION_AUTH (0|1: require OFTP2 secure authentication with
# freightctl, partner.sessionauth), FREIGHTCTL_RECORD_FORMAT (U|T|F|V) and FREIGHTCTL_RECORD_LENGTH (the
# record length for F, the longest record for V), FREIGHTCTL_WAIT seconds.
# Receive role: optional /work/sender-sign.der (freightctl's file-signing
# certificate, trusted for signed files), FREIGHTCTL_ROLE=receive, FREIGHTCTL_STATION,
# FREIGHTCTL_PARTNER, FREIGHTCTL_PASSWORD, FREIGHTCTL_TLS_NAME (the DNS
# name in mendelson's TLS certificate) and FREIGHTCTL_WAIT; it publishes
# /out/partner-tls.der and /out/partner-sign.der, then /out/listening, and
# runs until /work/done exists or the wait ends.
# Output (/out): mendelson's transmission rows from its own runtime
# database, its per-transfer log, what it received (receive role) and its
# console log.
set -eu
ROLE=${FREIGHTCTL_ROLE:-send}
: "${FREIGHTCTL_STATION:?}" "${FREIGHTCTL_PARTNER:?}" "${FREIGHTCTL_PASSWORD:?}"
case $ROLE in
send) : "${FREIGHTCTL_ADDRESS:?}" "${FREIGHTCTL_PORT:?}" ;;
receive) : "${FREIGHTCTL_TLS_NAME:?}" ;;
*) echo "unknown role $ROLE" >&2; exit 2 ;;
esac
CIPHER=${FREIGHTCTL_CIPHER:-aes256-cbc}
SIGNALG=${FREIGHTCTL_SIGNALG:-sha-256}
COMPRESS=${FREIGHTCTL_COMPRESS:-0}
case $COMPRESS in 0|1) ;; *) echo "FREIGHTCTL_COMPRESS must be 0 or 1" >&2; exit 2 ;; esac
SIGN=${FREIGHTCTL_SIGN:-0}
case $SIGN in 0|1) ;; *) echo "FREIGHTCTL_SIGN must be 0 or 1" >&2; exit 2 ;; esac
# FREIGHTCTL_POLL_MINUTES: how often the sender calls freightctl again on
# its own to collect responses still owed (EERPs, NERPs); default 15.
POLLMINUTES=${FREIGHTCTL_POLL_MINUTES:-15}
case $POLLMINUTES in ''|*[!0-9]*) echo "FREIGHTCTL_POLL_MINUTES must be a number" >&2; exit 2 ;; esac
SESSIONAUTH=${FREIGHTCTL_SESSION_AUTH:-0}
case $SESSIONAUTH in 0|1) ;; *) echo "FREIGHTCTL_SESSION_AUTH must be 0 or 1" >&2; exit 2 ;; esac
RECFMT=${FREIGHTCTL_RECORD_FORMAT:-U}
RECLEN=${FREIGHTCTL_RECORD_LENGTH:-0}
case $RECFMT in U|T|F|V) ;; *) echo "FREIGHTCTL_RECORD_FORMAT must be U, T, F or V" >&2; exit 2 ;; esac
case $RECLEN in ''|*[!0-9]*) echo "FREIGHTCTL_RECORD_LENGTH must be a number" >&2; exit 2 ;; esac
ENCRYPT=${FREIGHTCTL_ENCRYPT:-0}
case $ENCRYPT in 0|1) ;; *) echo "FREIGHTCTL_ENCRYPT must be 0 or 1" >&2; exit 2 ;; esac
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
SENDER_SQL=
# With FREIGHTCTL_LOCAL_IDENTITY (receive role): this station also accepts
# files addressed to that code (SFIDDEST differs from its SSID code), as
# the final station behind a clearing centre, and answers with an EERP
# from it.
LOCAL_IDENTITY_SQL=
if [ -n "${FREIGHTCTL_LOCAL_IDENTITY:-}" ]; then
  case $FREIGHTCTL_LOCAL_IDENTITY in *[!A-Z0-9]*) echo "FREIGHTCTL_LOCAL_IDENTITY must be an Odette code" >&2; exit 2 ;; esac
  LOCAL_IDENTITY_SQL="INSERT INTO partner(oftpid,name,islocal,islocalidentity) VALUES('$FREIGHTCTL_LOCAL_IDENTITY','final station',0,1)"
fi
# The identity signs with the station's own key (every certificate
# category), set once LOCAL_FP is known below.
identity_certificates() {
  [ -n "${FREIGHTCTL_LOCAL_IDENTITY:-}" ] || return 0
  for category in 1 2 3 4; do
    printf "INSERT INTO certificates(partnerid,fingerprintsha1,category,prio) VALUES((SELECT id FROM partner WHERE oftpid='%s'),'%s',%s,1)\n" "$FREIGHTCTL_LOCAL_IDENTITY" "$LOCAL_FP" "$category"
  done
}
if [ "$ROLE" = receive ]; then
  if [ -f /work/sender-sign.der ]; then
    # freightctl signs its files: trust its file-signing certificate.
    LOCAL_FP=$(keystore certificates.p12 partner-sign freightctl-oftp2-partner-sign freightctl-sign /work/sender-sign.der)
    SENDER_SQL="UPDATE certificates SET fingerprintsha1='$(fingerprint /work/sender-sign.der)' WHERE partnerid=0"
  else
    LOCAL_FP=$(keystore certificates.p12 partner-sign freightctl-oftp2-partner-sign)
  fi
  keystore certificates_ssl.p12 partner-tls "$FREIGHTCTL_TLS_NAME" >/dev/null
  cp certificates.p12.der /out/partner-sign.der
  cp certificates_ssl.p12.der /out/partner-tls.der
  echo "partner signing certificate $LOCAL_FP"
else
  LOCAL_FP=$(keystore certificates.p12 partner-sign freightctl-oftp2-partner-sign freightctl-eerp /work/eerp.der)
  keystore certificates_ssl.p12 partner-tls freightctl-oftp2-partner-tls freightctl-tls /work/tls.der >/dev/null
  FREIGHTCTL_FP=$(fingerprint /work/eerp.der)
  echo "partner signing certificate $LOCAL_FP; freightctl EERP certificate $FREIGHTCTL_FP"
  if [ "$SIGN" = 1 ]; then
    # Signed files: freightctl must pin this station's new signing
    # certificate before anything is sent. Publish it and wait for go.
    cp certificates.p12.der /out/partner-sign.der
    : > /out/signing-ready
    i=0
    until [ -f /work/go ]; do
      i=$((i + 1)); [ "$i" -gt 600 ] && { echo "no go after publishing the signing certificate" >&2; exit 1; }
      sleep 0.2
    done
  fi
fi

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

if [ "$ROLE" = receive ]; then
  # The local station is the partner; the remote entry is freightctl, which
  # calls in. mendelson sends FREIGHTCTL_PASSWORD in its own SSID, never
  # calls freightctl itself (no outbound host) and signs EERPs with its own
  # key. Its TLS listener speaks TLS 1.3 only.
  sql config <<EOF
UPDATE partner SET oftpid='$FREIGHTCTL_PARTNER',name='partner' WHERE id=1
UPDATE partner SET oftpid='$FREIGHTCTL_STATION',name='freightctl',host='freightctl.invalid',port=1,enabledprotocols='TLSv1.3',signoutbound=0,compressoutbound=0,encryptoutbound=0,requestsignedeerp=0,usepassword=1,password='$FREIGHTCTL_PASSWORD',sessionauth=$SESSIONAUTH,connectionmode=1,connectionpollminutes=10000 WHERE id=0
UPDATE certificates SET fingerprintsha1='$LOCAL_FP' WHERE partnerid=1
$SENDER_SQL
$LOCAL_IDENTITY_SQL
$(identity_certificates)
UPDATE portlistener SET enabledprotocols='TLSv1.3' WHERE id=3
DELETE FROM outboundpoll
SELECT id,oftpid,name,host,port,enabledprotocols,usepassword FROM partner ORDER BY id
SELECT id,port,enabledprotocols FROM portlistener ORDER BY id
EOF
  kill "$PID"; wait "$PID" 2>/dev/null || true
  start 2
  touch /out/listening
  i=0
  while [ "$i" -lt "$WAIT" ] && [ ! -f /work/done ]; do
    i=$((i + 1)); sleep 1
  done
  sleep 2
  cat log/*/oftp2.log >/out/transfers.log 2>/dev/null || true
  find messages -type f -path '*inbox*' -exec sha256sum {} + >/out/inbox.txt 2>/dev/null || true
  sql runtime >/out/runtime.txt <<EOF
SELECT * FROM transmission ORDER BY 1
EOF
  kill "$PID"; wait "$PID" 2>/dev/null || true
  echo "received=$(wc -l </out/inbox.txt)"
  exit 0
fi

# 2. Point the remote partner entry at freightctl: TLS 1.3, the password
# it sends, no file signing/encryption/compression, signed EERPs
# requested with the chosen suite, freightctl's certificate to verify them.
# Each file gets its own out-tray folder, polled every 5 seconds, whose
# name becomes the virtual file (dataset) name.
# With FREIGHTCTL_SENDER_IDENTITY: the files go out under that local
# identity of this station (SFIDORIG differs from its SSID code), as a
# clearing centre routes another station's files.
IDENTITY_SQL= SENDERCOL= SENDERVAL=
if [ -n "${FREIGHTCTL_SENDER_IDENTITY:-}" ]; then
  case $FREIGHTCTL_SENDER_IDENTITY in *[!A-Z0-9]*) echo "FREIGHTCTL_SENDER_IDENTITY must be an Odette code" >&2; exit 2 ;; esac
  IDENTITY_SQL="INSERT INTO partner(oftpid,name,islocal,islocalidentity) VALUES('$FREIGHTCTL_SENDER_IDENTITY','routed origin',0,1)"
  SENDERCOL=,senderid SENDERVAL=",(SELECT id FROM partner WHERE oftpid='$FREIGHTCTL_SENDER_IDENTITY')"
fi
polls=
n=1
for f in /work/files/*; do
  name=$(basename "$f")
  polls="$polls
INSERT INTO outboundpoll(id,receiverid,subdir,virtualfilename,pollinterval,recordformat,recordformatlength$SENDERCOL) VALUES($n,0,'$name','$name',5,'$RECFMT',$RECLEN$SENDERVAL)"
  n=$((n + 1))
done
sql config <<EOF
UPDATE partner SET oftpid='$FREIGHTCTL_PARTNER',name='partner' WHERE id=1
UPDATE partner SET oftpid='$FREIGHTCTL_STATION',name='freightctl',host='$FREIGHTCTL_ADDRESS',port=$FREIGHTCTL_PORT,enabledprotocols='TLSv1.3',signoutbound=$SIGN,compressoutbound=$COMPRESS,encryptoutbound=$ENCRYPT,requestsignedeerp=1,usepassword=1,password='$FREIGHTCTL_PASSWORD',sessionauth=$SESSIONAUTH,cipher='$CIPHER',signalg='$SIGNALG',connectionmode=1,connectionpollminutes=$POLLMINUTES WHERE id=0
UPDATE certificates SET fingerprintsha1='$FREIGHTCTL_FP' WHERE partnerid=0
UPDATE certificates SET fingerprintsha1='$LOCAL_FP' WHERE partnerid=1
$IDENTITY_SQL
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
