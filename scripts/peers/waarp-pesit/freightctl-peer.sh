#!/bin/sh
# Stock Waarp Gateway 0.18.0 as a PeSIT-TLS partner of freightctl.
#
# With FREIGHTCTL_PEER_ROLE=sender (the default) it is a requester that
# writes files to freightctl's PeSIT server:
#
#   - a PeSIT-TLS client (TLS 1.3 at least);
#   - one remote partner named FREIGHTCTL_SERVER_ID (the PeSIT server
#     identity it calls, PI 4) at FREIGHTCTL_SERVER_ADDRESS, trusting
#     exactly the certificate FREIGHTCTL_TLS_CA_PEM;
#   - the account FREIGHTCTL_LOGIN / FREIGHTCTL_PASSWORD (PI 3 and PI 5),
#     and optionally a second one FREIGHTCTL_BAD_LOGIN /
#     FREIGHTCTL_BAD_PASSWORD for refusal checks;
#   - a "default" rule sending from data/out.
#
# The caller places files in data/out and starts transfers with
# "waarp-gateway transfer add" through the local admin interface.
set -eu

check() {
  case "$1" in ''|*[!A-Za-z0-9._-]*) echo "invalid value" >&2; exit 64 ;; esac
  [ "${#1}" -le "$2" ] || { echo "value too long" >&2; exit 64; }
}

if [ "${FREIGHTCTL_PEER_ROLE:-sender}" = sender ]; then
  : "${FREIGHTCTL_SERVER_ADDRESS:?}" "${FREIGHTCTL_SERVER_ID:?}" "${FREIGHTCTL_LOGIN:?}" "${FREIGHTCTL_PASSWORD:?}" "${FREIGHTCTL_TLS_CA_PEM:?}"
  check "$FREIGHTCTL_SERVER_ID" 24
  check "$FREIGHTCTL_LOGIN" 24
  check "$FREIGHTCTL_PASSWORD" 8
  case "$FREIGHTCTL_SERVER_ADDRESS" in *[!A-Za-z0-9.:-]*) echo "invalid address" >&2; exit 64 ;; esac
  case "$FREIGHTCTL_TLS_CA_PEM" in -----BEGIN\ CERTIFICATE-----*) ;; *) echo "invalid certificate" >&2; exit 64 ;; esac
  pem=$(printf '%s\n' "$FREIGHTCTL_TLS_CA_PEM" | sed 's/^/          /')
  bad=""
  if [ -n "${FREIGHTCTL_BAD_LOGIN:-}" ]; then
    check "$FREIGHTCTL_BAD_LOGIN" 24
    check "${FREIGHTCTL_BAD_PASSWORD:-}" 8
    bad="      - login: $FREIGHTCTL_BAD_LOGIN
        password: $FREIGHTCTL_BAD_PASSWORD"
  fi
  cat > /tmp/freightctl.yaml <<EOF
clients:
  - name: pesit-tls-client
    protocol: pesit-tls
    protoConfig:
      minTLSVersion: v1.3
remotes:
  - name: $FREIGHTCTL_SERVER_ID
    protocol: pesit-tls
    address: "$FREIGHTCTL_SERVER_ADDRESS"
    configuration:
      minTLSVersion: v1.3
    credentials:
      - name: freightctl-tls
        type: trusted_tls_certificate
        value: |
$pem
    accounts:
      - login: $FREIGHTCTL_LOGIN
        password: $FREIGHTCTL_PASSWORD
$bad
rules:
  - name: default
    isSend: true
    localDir: out
  - name: default
    isSend: false
    localDir: in
EOF
  mkdir -p data/out data/in
  bin/waarp-gatewayd import -c etc/gatewayd.ini -s /tmp/freightctl.yaml
  exec bin/waarp-gatewayd server -c etc/gatewayd.ini
fi
# With FREIGHTCTL_PEER_ROLE=receiver it is a PeSIT-TLS server that
# freightctl writes files to:
#
#   - a local server named FREIGHTCTL_SERVER_ID on FREIGHTCTL_LISTEN_NAME
#     (its network alias) port 6330 with the TLS
#     identity FREIGHTCTL_SERVER_CERT_PEM / FREIGHTCTL_SERVER_KEY_PEM
#     (TLS 1.3 at least);
#   - the account FREIGHTCTL_LOGIN / FREIGHTCTL_PASSWORD freightctl calls
#     with;
#   - an "inbound" rule for file names under "in/", kept in data/in, and an
#     "outbound" rule serving data/out to reads of names under "out/".
if [ "${FREIGHTCTL_PEER_ROLE:-sender}" = receiver ]; then
  : "${FREIGHTCTL_SERVER_ID:?}" "${FREIGHTCTL_LOGIN:?}" "${FREIGHTCTL_PASSWORD:?}" "${FREIGHTCTL_SERVER_CERT_PEM:?}" "${FREIGHTCTL_SERVER_KEY_PEM:?}"
  # Waarp checks its certificate against the listen name: the container's
  # network alias, which the certificate carries.
  : "${FREIGHTCTL_LISTEN_NAME:?}"
  case "$FREIGHTCTL_LISTEN_NAME" in ''|*[!a-z0-9.-]*) echo "invalid name" >&2; exit 64 ;; esac
  check "$FREIGHTCTL_SERVER_ID" 24
  check "$FREIGHTCTL_LOGIN" 24
  check "$FREIGHTCTL_PASSWORD" 8
  case "$FREIGHTCTL_SERVER_CERT_PEM" in -----BEGIN\ CERTIFICATE-----*) ;; *) echo "invalid certificate" >&2; exit 64 ;; esac
  case "$FREIGHTCTL_SERVER_KEY_PEM" in -----BEGIN\ PRIVATE\ KEY-----*) ;; *) echo "invalid key" >&2; exit 64 ;; esac
  # With FREIGHTCTL_ACK_ADDRESS (host:port of freightctl's PeSIT server),
  # FREIGHTCTL_ACK_SERVER_ID, FREIGHTCTL_ACK_LOGIN, FREIGHTCTL_ACK_PASSWORD
  # and FREIGHTCTL_ACK_CA_PEM: after each received file Waarp's SENDMESSAGE
  # task calls freightctl's server and sends an acknowledgement message.
  ack_partner="" ack_task=""
  if [ -n "${FREIGHTCTL_ACK_ADDRESS:-}" ]; then
    check "${FREIGHTCTL_ACK_SERVER_ID:-}" 24
    check "${FREIGHTCTL_ACK_LOGIN:-}" 24
    check "${FREIGHTCTL_ACK_PASSWORD:-}" 8
    case "$FREIGHTCTL_ACK_ADDRESS" in *[!A-Za-z0-9.:-]*) echo "invalid address" >&2; exit 64 ;; esac
    case "${FREIGHTCTL_ACK_CA_PEM:-}" in -----BEGIN\ CERTIFICATE-----*) ;; *) echo "invalid certificate" >&2; exit 64 ;; esac
    ackca=$(printf '%s\n' "$FREIGHTCTL_ACK_CA_PEM" | sed 's/^/          /')
    ack_partner="clients:
  - name: pesit-tls-client
    protocol: pesit-tls
    protoConfig:
      minTLSVersion: v1.3
remotes:
  - name: $FREIGHTCTL_ACK_SERVER_ID
    protocol: pesit-tls
    address: \"$FREIGHTCTL_ACK_ADDRESS\"
    configuration:
      minTLSVersion: v1.3
    credentials:
      - name: freightctl-tls
        type: trusted_tls_certificate
        value: |
$ackca
    accounts:
      - login: $FREIGHTCTL_ACK_LOGIN
        password: $FREIGHTCTL_ACK_PASSWORD"
    ack_task="    post:
      - type: SENDMESSAGE
        args:
          partner: \"$FREIGHTCTL_ACK_SERVER_ID\"
          account: \"$FREIGHTCTL_ACK_LOGIN\"
          client: \"pesit-tls-client\"
          message: \"ACK #TRANSFERID# #TRUEFILENAME#\""
  fi
  cert=$(printf '%s\n' "$FREIGHTCTL_SERVER_CERT_PEM" | sed 's/^/          /')
  key=$(printf '%s\n' "$FREIGHTCTL_SERVER_KEY_PEM" | sed 's/^/          /')
  cat > /tmp/freightctl.yaml <<EOF
locals:
  - name: $FREIGHTCTL_SERVER_ID
    protocol: pesit-tls
    address: "$FREIGHTCTL_LISTEN_NAME:6330"
    configuration:
      minTLSVersion: v1.3
    credentials:
      - name: waarp-tls
        type: tls_certificate
        value: |
$cert
        value2: |
$key
    accounts:
      - login: $FREIGHTCTL_LOGIN
        password: $FREIGHTCTL_PASSWORD
$ack_partner
rules:
  - name: inbound
    isSend: false
    path: in
    localDir: in
$ack_task
  - name: outbound
    isSend: true
    path: out
    localDir: out
EOF
  mkdir -p data/in data/out
  bin/waarp-gatewayd import -c etc/gatewayd.ini -s /tmp/freightctl.yaml
  exec bin/waarp-gatewayd server -c etc/gatewayd.ini
fi
echo "unknown FREIGHTCTL_PEER_ROLE" >&2
exit 64
