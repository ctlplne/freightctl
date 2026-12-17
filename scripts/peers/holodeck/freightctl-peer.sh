#!/bin/sh
# Configure stock Holodeck B2B as the receiving AS4 partner for one test
# run, then start it. Everything is generated fresh in this container:
#
#   - three new JKS key stores, replacing the distribution's examples, with
#     the store passwords the stock certmanager_config.xml names (JKS, not
#     keytool's PKCS12 default, because the P-Mode gives the receipt key its
#     own password and PKCS12 stores ignore one);
#   - the sender certificate freightctl will sign with, read from
#     FREIGHTCTL_SENDER_PEM, as the trading-partner and trusted certificate
#     for the alias the P-Mode names;
#   - a new RSA-3072 receipt-signing key, whose certificate is printed
#     between markers so the test can pin it;
#   - one P-Mode: one-way push from urn:freightctl:acme/Sender to
#     urn:partner:receiver/Receiver, signed both ways with RSA-SHA256,
#     a signed receipt in the HTTP response, and duplicate detection.
#
# With FREIGHTCTL_PEER_ROLE=sender it is instead the sending partner that
# pushes to freightctl's AS4 receiver:
#
#   - new RSA-3072 signing keys for the partner and for a stranger the
#     receiver does not pin; the partner's certificate is printed between
#     markers so the test can pin it;
#   - freightctl's receipt certificate (FREIGHTCTL_RECEIPT_PEM) trusted for
#     verifying signed receipts, and the TLS CA (FREIGHTCTL_TLS_CA_PEM)
#     trusted by Holodeck's certificate manager for the HTTPS connection to
#     FREIGHTCTL_RECEIVER_URL;
#   - five push P-Modes (partner/Deliver, stranger/Deliver,
#     partner/Cancel, partner/Deliver with AS4 compression, which gzips
#     the payload before signing, and partner/Deliver with the receipt
#     expected by callback) with signed receipts otherwise expected in the response,
#     reception awareness (resend after 5 seconds, up to 3 times) and
#     receipt and error notifications written to data/msg_in;
#   - the stock workers polling every 2 seconds instead of 10 to 30.
#
# With FREIGHTCTL_PEER_ROLE=pull it is the sending partner that holds
# messages on a channel for freightctl to pull:
#
#   - a new RSA-3072 signing key for the partner (certificate printed
#     between markers) and one for a stranger;
#   - freightctl's AS4 certificate (FREIGHTCTL_RECEIPT_PEM), which signs its
#     PullRequests and receipts, trusted and named as the only key allowed
#     to pull the channel FREIGHTCTL_MPC;
#   - one-way/pull P-Modes (partner/Deliver, stranger/Deliver and
#     partner/Deliver with AS4 compression) whose signed user messages wait
#     on that channel, reception awareness (offered again after 5 seconds
#     without a receipt, up to 3 times) and receipt and error notifications
#     written to data/msg_in;
#   - the stock workers polling every 2 seconds instead of 10 to 30.
#
# With FREIGHTCTL_PEER_ROLE=puller it is the receiving partner that pulls
# what freightctl offers on a channel:
#
#   - a new RSA-3072 key for the partner, which signs its PullRequests and
#     its receipts (certificate printed between markers);
#   - freightctl's AS4 signing certificate (FREIGHTCTL_SENDER_PEM) trusted
#     for the user messages it pulls, and the TLS CA (FREIGHTCTL_TLS_CA_PEM)
#     trusted for the HTTPS connection to FREIGHTCTL_OFFER_URL;
#   - one one-way/pull P-Mode in which Holodeck initiates: it pulls the
#     channel FREIGHTCTL_MPC, verifies freightctl's signature, delivers the
#     payload to data/msg_in once (duplicate detection) and sends its signed
#     receipt back to the same URL (callback);
#   - pulling every 2 seconds, and the stock workers every 2 seconds.
#
# Messages are submitted the stock way: a payload and a message metadata
# (.mmd) document in data/msg_out.
set -eu
cd /opt/holodeckb2b
# Username token values go into P-Mode XML and sed: letters, digits, dot,
# underscore and hyphen only, 1 to 64 characters.
freightctl_check_token() {
  for v in "${FREIGHTCTL_PULL_USERNAME:-}" "${FREIGHTCTL_PULL_PASSWORD:-}"; do
    case "$v" in ''|*[!A-Za-z0-9._-]*) echo "invalid username token value" >&2; exit 64 ;; esac
    [ "${#v}" -le 64 ] || { echo "username token value too long" >&2; exit 64; }
  done
}
if [ "${FREIGHTCTL_PEER_ROLE:-receiver}" = puller ]; then
  : "${FREIGHTCTL_SENDER_PEM:?}" "${FREIGHTCTL_TLS_CA_PEM:?}" "${FREIGHTCTL_OFFER_URL:?}" "${FREIGHTCTL_MPC:?}"
  rm -f repository/certs/*.jks repository/pmodes/*.xml data/msg_out/* 2>/dev/null || true
  keytool -genkeypair -storetype JKS -alias freightctl-partner -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -dname CN=freightctl-partner \
    -validity 2 -ext KeyUsage=digitalSignature -keystore repository/certs/privatekeys.jks -storepass secrets -keypass partnerpw >/dev/null 2>&1
  echo freightctl-partner-certificate-begin
  keytool -exportcert -rfc -alias freightctl-partner -keystore repository/certs/privatekeys.jks -storepass secrets 2>/dev/null
  echo freightctl-partner-certificate-end
  printf '%s\n' "$FREIGHTCTL_SENDER_PEM" > /tmp/sender.pem
  printf '%s\n' "$FREIGHTCTL_TLS_CA_PEM" > /tmp/tls-ca.pem
  keytool -importcert -noprompt -storetype JKS -alias freightctl-sender -file /tmp/sender.pem -keystore repository/certs/trustedcerts.jks -storepass trusted >/dev/null 2>&1
  keytool -importcert -noprompt -storetype JKS -alias freightctl-sender -file /tmp/sender.pem -keystore repository/certs/partnerkeys.jks -storepass nosecrets >/dev/null 2>&1
  keytool -importcert -noprompt -storetype JKS -alias freightctl-tls-ca -file /tmp/tls-ca.pem -keystore repository/certs/trustedcerts.jks -storepass trusted >/dev/null 2>&1
  sed -i -e 's/interval="10"/interval="2"/g' -e 's/interval="30"/interval="2"/g' conf/workers.xml
  sed -i -e 's/refresh="300"/refresh="2"/' -e 's/interval="300"/interval="2"/' conf/pulling_configuration.xml
  cat > repository/pmodes/freightctl-pull-in.xml <<PMODE
<?xml version="1.0" encoding="UTF-8"?>
<PMode xmlns="http://holodeck-b2b.org/schemas/2014/10/pmode">
    <id>freightctl-pull-in</id>
    <mep>http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/oneWay</mep>
    <mepBinding>http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/pull</mepBinding>
    <Initiator>
        <PartyId>urn:partner:receiver</PartyId>
        <Role>Receiver</Role>
        <SecurityConfiguration>
            <Signing>
                <KeystoreAlias password="partnerpw">freightctl-partner</KeystoreAlias>
                <KeyReferenceMethod>BSTReference</KeyReferenceMethod>
                <Algorithm>http://www.w3.org/2001/04/xmldsig-more#rsa-sha256</Algorithm>
                <HashFunction>http://www.w3.org/2001/04/xmlenc#sha256</HashFunction>
            </Signing>
        </SecurityConfiguration>
    </Initiator>
    <Responder>
        <PartyId>urn:freightctl:acme</PartyId>
        <Role>Sender</Role>
    </Responder>
    <Agreement><name>urn:agreement:invoices</name></Agreement>
    <Leg>
        <Protocol><Address>$FREIGHTCTL_OFFER_URL</Address></Protocol>
        <Receipt><ReplyPattern>CALLBACK</ReplyPattern></Receipt>
        <ReceptionAwareness>
            <DuplicateDetection>true</DuplicateDetection>
        </ReceptionAwareness>
        <DefaultDelivery>
            <DeliveryMethod>org.holodeckb2b.backend.file.NotifyAndDeliverOperation</DeliveryMethod>
            <Parameter><name>format</name><value>ebms</value></Parameter>
            <Parameter><name>deliveryDirectory</name><value>data/msg_in</value></Parameter>
        </DefaultDelivery>
        <PullRequestFlow>
            <Mpc>$FREIGHTCTL_MPC</Mpc>
        </PullRequestFlow>
        <UserMessageFlow>
            <BusinessInfo>
                <Action>Deliver</Action>
                <Mpc>$FREIGHTCTL_MPC</Mpc>
                <Service><name>Invoices</name><type>urn:services</type></Service>
            </BusinessInfo>
        </UserMessageFlow>
    </Leg>
</PMode>
PMODE
  # With FREIGHTCTL_PULL_USERNAME and FREIGHTCTL_PULL_PASSWORD: each pull
  # also carries that username token in the ebms-role header.
  if [ -n "${FREIGHTCTL_PULL_USERNAME:-}" ]; then
    freightctl_check_token
    sed -i "0,/<Signing>/s|<Signing>|<UsernameToken target=\"ebms\"><username>$FREIGHTCTL_PULL_USERNAME</username><password>$FREIGHTCTL_PULL_PASSWORD</password></UsernameToken>&|" \
      repository/pmodes/freightctl-pull-in.xml
  fi
  # With FREIGHTCTL_MPC2: the same partner pulls a second channel.
  if [ -n "${FREIGHTCTL_MPC2:-}" ]; then
    sed -e 's|<id>freightctl-pull-in</id>|<id>freightctl-pull-in-2</id>|' -e "s|<Mpc>$FREIGHTCTL_MPC</Mpc>|<Mpc>$FREIGHTCTL_MPC2</Mpc>|g" \
      repository/pmodes/freightctl-pull-in.xml > repository/pmodes/freightctl-pull-in-2.xml
  fi
  exec sh bin/startServer.sh
fi
if [ "${FREIGHTCTL_PEER_ROLE:-receiver}" = pull ]; then
  : "${FREIGHTCTL_RECEIPT_PEM:?}" "${FREIGHTCTL_MPC:?}"
  rm -f repository/certs/*.jks repository/pmodes/*.xml data/msg_out/* 2>/dev/null || true
  for who in partner stranger; do
    keytool -genkeypair -storetype JKS -alias freightctl-$who -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -dname CN=freightctl-$who \
      -validity 2 -ext KeyUsage=digitalSignature -keystore repository/certs/privatekeys.jks -storepass secrets -keypass ${who}pw >/dev/null 2>&1
  done
  echo freightctl-partner-certificate-begin
  keytool -exportcert -rfc -alias freightctl-partner -keystore repository/certs/privatekeys.jks -storepass secrets 2>/dev/null
  echo freightctl-partner-certificate-end
  printf '%s\n' "$FREIGHTCTL_RECEIPT_PEM" > /tmp/puller.pem
  keytool -importcert -noprompt -storetype JKS -alias freightctl-puller -file /tmp/puller.pem -keystore repository/certs/trustedcerts.jks -storepass trusted >/dev/null 2>&1
  keytool -importcert -noprompt -storetype JKS -alias freightctl-puller -file /tmp/puller.pem -keystore repository/certs/partnerkeys.jks -storepass nosecrets >/dev/null 2>&1
  sed -i -e 's/interval="10"/interval="2"/g' -e 's/interval="30"/interval="2"/g' conf/workers.xml
  pmode() {
    cat > repository/pmodes/$1.xml <<PMODE
<?xml version="1.0" encoding="UTF-8"?>
<PMode xmlns="http://holodeck-b2b.org/schemas/2014/10/pmode">
    <id>$1</id>
    <mep>http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/oneWay</mep>
    <mepBinding>http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/pull</mepBinding>
    <Initiator>
        <PartyId>urn:freightctl:acme</PartyId>
        <Role>Receiver</Role>
    </Initiator>
    <Responder>
        <PartyId>urn:partner:sender</PartyId>
        <Role>Sender</Role>
        <SecurityConfiguration>
            <Signing>
                <KeystoreAlias password="$3">$2</KeystoreAlias>
                <KeyReferenceMethod>BSTReference</KeyReferenceMethod>
                <Algorithm>http://www.w3.org/2001/04/xmldsig-more#rsa-sha256</Algorithm>
                <HashFunction>http://www.w3.org/2001/04/xmlenc#sha256</HashFunction>
            </Signing>
        </SecurityConfiguration>
    </Responder>
    <Agreement><name>urn:agreement:invoices</name></Agreement>
    <Leg>
        <Receipt><NotifyReceiptToBusinessApplication>true</NotifyReceiptToBusinessApplication></Receipt>
        <ReceptionAwareness><MaxRetries>3</MaxRetries><RetryInterval>5</RetryInterval></ReceptionAwareness>
        <DefaultDelivery>
            <DeliveryMethod>org.holodeckb2b.backend.file.NotifyAndDeliverOperation</DeliveryMethod>
            <Parameter><name>format</name><value>ebms</value></Parameter>
            <Parameter><name>deliveryDirectory</name><value>data/msg_in</value></Parameter>
        </DefaultDelivery>
        <PullRequestFlow>
            <Mpc>$FREIGHTCTL_MPC</Mpc>
            <SecurityConfiguration>
                <Signing><KeystoreAlias>freightctl-puller</KeystoreAlias></Signing>
            </SecurityConfiguration>
        </PullRequestFlow>
        <UserMessageFlow>
            <BusinessInfo>
                <Action>Deliver</Action>
                <Mpc>$FREIGHTCTL_MPC</Mpc>
                <Service><name>Invoices</name><type>urn:services</type></Service>
            </BusinessInfo>
            <ErrorHandling><NotifyErrorToBusinessApplication>true</NotifyErrorToBusinessApplication></ErrorHandling>${4:-}
        </UserMessageFlow>
    </Leg>
</PMode>
PMODE
  }
  pmode freightctl-pull freightctl-partner partnerpw
  pmode freightctl-pull-stranger freightctl-stranger strangerpw
  pmode freightctl-pull-gzip freightctl-partner partnerpw \
    '<PayloadProfile><UseAS4Compression>true</UseAS4Compression></PayloadProfile>'
  # With FREIGHTCTL_ENCRYPT_PEM: a pull whose payload is signed and then
  # encrypted to that certificate (freightctl, the initiator, decrypts).
  if [ -n "${FREIGHTCTL_ENCRYPT_PEM:-}" ]; then
    printf '%s\n' "$FREIGHTCTL_ENCRYPT_PEM" > /tmp/encrypt.pem
    keytool -importcert -noprompt -storetype JKS -alias freightctl-decrypt -file /tmp/encrypt.pem -keystore repository/certs/partnerkeys.jks -storepass nosecrets >/dev/null 2>&1
    keytool -importcert -noprompt -storetype JKS -alias freightctl-decrypt -file /tmp/encrypt.pem -keystore repository/certs/trustedcerts.jks -storepass trusted >/dev/null 2>&1
    sed -e 's|<id>freightctl-pull</id>|<id>freightctl-pull-encrypted</id>|' \
        -e 's|<Role>Receiver</Role>|<Role>Receiver</Role><SecurityConfiguration><Encryption><KeystoreAlias>freightctl-decrypt</KeystoreAlias><Algorithm>http://www.w3.org/2009/xmlenc11#aes128-gcm</Algorithm><KeyTransport><Algorithm>http://www.w3.org/2009/xmlenc11#rsa-oaep</Algorithm><MGFAlgorithm>http://www.w3.org/2009/xmlenc11#mgf1sha256</MGFAlgorithm><DigestAlgorithm>http://www.w3.org/2001/04/xmlenc#sha256</DigestAlgorithm><KeyReferenceMethod>IssuerSerial</KeyReferenceMethod></KeyTransport></Encryption></SecurityConfiguration>|' \
        repository/pmodes/freightctl-pull.xml > repository/pmodes/freightctl-pull-encrypted.xml
  fi
  # With FREIGHTCTL_PULL_USERNAME and FREIGHTCTL_PULL_PASSWORD: every pull
  # of the channel must also carry that username token (ebms role).
  if [ -n "${FREIGHTCTL_PULL_USERNAME:-}" ]; then
    freightctl_check_token
    sed -i "s|<Signing><KeystoreAlias>freightctl-puller</KeystoreAlias></Signing>|<UsernameToken><username>$FREIGHTCTL_PULL_USERNAME</username><password>$FREIGHTCTL_PULL_PASSWORD</password></UsernameToken>&|" \
      repository/pmodes/freightctl-pull*.xml
  fi
  mkdir -p data/payloads
  exec sh bin/startServer.sh
fi
if [ "${FREIGHTCTL_PEER_ROLE:-receiver}" = sender ]; then
  : "${FREIGHTCTL_RECEIPT_PEM:?}" "${FREIGHTCTL_TLS_CA_PEM:?}" "${FREIGHTCTL_RECEIVER_URL:?}"
  rm -f repository/certs/*.jks repository/pmodes/*.xml data/msg_out/* 2>/dev/null || true
  for who in partner stranger; do
    keytool -genkeypair -storetype JKS -alias freightctl-$who -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -dname CN=freightctl-$who \
      -validity 2 -ext KeyUsage=digitalSignature -keystore repository/certs/privatekeys.jks -storepass secrets -keypass ${who}pw >/dev/null 2>&1
  done
  echo freightctl-partner-certificate-begin
  keytool -exportcert -rfc -alias freightctl-partner -keystore repository/certs/privatekeys.jks -storepass secrets 2>/dev/null
  echo freightctl-partner-certificate-end
  printf '%s\n' "$FREIGHTCTL_RECEIPT_PEM" > /tmp/receipt.pem
  printf '%s\n' "$FREIGHTCTL_TLS_CA_PEM" > /tmp/tls-ca.pem
  keytool -importcert -noprompt -storetype JKS -alias freightctl-receipt -file /tmp/receipt.pem -keystore repository/certs/trustedcerts.jks -storepass trusted >/dev/null 2>&1
  keytool -importcert -noprompt -storetype JKS -alias freightctl-receipt -file /tmp/receipt.pem -keystore repository/certs/partnerkeys.jks -storepass nosecrets >/dev/null 2>&1
  # Holodeck checks the receiver's TLS certificate with its own certificate
  # manager (trustedcerts.jks), not the JVM truststore.
  keytool -importcert -noprompt -storetype JKS -alias freightctl-tls-ca -file /tmp/tls-ca.pem -keystore repository/certs/trustedcerts.jks -storepass trusted >/dev/null 2>&1
  sed -i -e 's/interval="10"/interval="2"/g' -e 's/interval="30"/interval="2"/g' conf/workers.xml
  pmode() {
    cat > repository/pmodes/$1.xml <<PMODE
<?xml version="1.0" encoding="UTF-8"?>
<PMode xmlns="http://holodeck-b2b.org/schemas/2014/10/pmode">
    <id>$1</id>
    <mep>http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/oneWay</mep>
    <mepBinding>http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/push</mepBinding>
    <Initiator>
        <PartyId>urn:partner:sender</PartyId>
        <Role>Sender</Role>
        <SecurityConfiguration>
            <Signing>
                <KeystoreAlias password="$3">$2</KeystoreAlias>
                <KeyReferenceMethod>BSTReference</KeyReferenceMethod>
                <Algorithm>http://www.w3.org/2001/04/xmldsig-more#rsa-sha256</Algorithm>
                <HashFunction>http://www.w3.org/2001/04/xmlenc#sha256</HashFunction>
            </Signing>
        </SecurityConfiguration>
    </Initiator>
    <Responder>
        <PartyId>urn:freightctl:acme</PartyId>
        <Role>Receiver</Role>
    </Responder>
    <Agreement><name>urn:agreement:invoices</name></Agreement>
    <Leg>
        <Protocol><Address>$FREIGHTCTL_RECEIVER_URL</Address></Protocol>
        <Receipt><NotifyReceiptToBusinessApplication>true</NotifyReceiptToBusinessApplication></Receipt>
        <ReceptionAwareness><MaxRetries>3</MaxRetries><RetryInterval>5</RetryInterval></ReceptionAwareness>
        <DefaultDelivery>
            <DeliveryMethod>org.holodeckb2b.backend.file.NotifyAndDeliverOperation</DeliveryMethod>
            <Parameter><name>format</name><value>ebms</value></Parameter>
            <Parameter><name>deliveryDirectory</name><value>data/msg_in</value></Parameter>
        </DefaultDelivery>
        <UserMessageFlow>
            <BusinessInfo>
                <Action>$4</Action>
                <Service><name>Invoices</name><type>urn:services</type></Service>
            </BusinessInfo>
            <ErrorHandling><NotifyErrorToBusinessApplication>true</NotifyErrorToBusinessApplication></ErrorHandling>${5:-}
        </UserMessageFlow>
    </Leg>
</PMode>
PMODE
  }
  pmode freightctl-out freightctl-partner partnerpw Deliver
  pmode freightctl-out-stranger freightctl-stranger strangerpw Deliver
  pmode freightctl-out-cancel freightctl-partner partnerpw Cancel
  # AS4 compression: Holodeck gzips the payload before signing it.
  pmode freightctl-out-gzip freightctl-partner partnerpw Deliver \
    '<PayloadProfile><UseAS4Compression>true</UseAS4Compression></PayloadProfile>'
  # The same push with the receipt expected asynchronously: freightctl
  # answers 202 and posts its signed receipt to this Holodeck's endpoint.
  sed -e 's|<id>freightctl-out</id>|<id>freightctl-out-callback</id>|' \
      -e 's|<Receipt><NotifyReceiptToBusinessApplication>|<Receipt><ReplyPattern>CALLBACK</ReplyPattern><NotifyReceiptToBusinessApplication>|' \
      repository/pmodes/freightctl-out.xml > repository/pmodes/freightctl-out-callback.xml
  # With FREIGHTCTL_SECOND_PARTNER=1: a second partner party
  # (urn:partner:second) that signs with the stranger key, whose
  # certificate is then printed between markers so the test can pin it
  # for a second agreement on the same listener.
  if [ "${FREIGHTCTL_SECOND_PARTNER:-0}" = 1 ]; then
    echo freightctl-second-certificate-begin
    keytool -exportcert -rfc -alias freightctl-stranger -keystore repository/certs/privatekeys.jks -storepass secrets 2>/dev/null
    echo freightctl-second-certificate-end
    sed -e 's|<id>freightctl-out-stranger</id>|<id>freightctl-out-second</id>|' -e 's|<PartyId>urn:partner:sender</PartyId>|<PartyId>urn:partner:second</PartyId>|' \
      repository/pmodes/freightctl-out-stranger.xml > repository/pmodes/freightctl-out-second.xml
  fi
  # With FREIGHTCTL_ENCRYPT_PEM: the same push with the payload encrypted
  # to that certificate the eDelivery AS4 way (AES-128-GCM content key,
  # RSA-OAEP with MGF1-SHA256 key transport, issuer and serial reference),
  # signed first, then encrypted.
  if [ -n "${FREIGHTCTL_ENCRYPT_PEM:-}" ]; then
    printf '%s\n' "$FREIGHTCTL_ENCRYPT_PEM" > /tmp/encrypt.pem
    keytool -importcert -noprompt -storetype JKS -alias freightctl-decrypt -file /tmp/encrypt.pem -keystore repository/certs/partnerkeys.jks -storepass nosecrets >/dev/null 2>&1
    keytool -importcert -noprompt -storetype JKS -alias freightctl-decrypt -file /tmp/encrypt.pem -keystore repository/certs/trustedcerts.jks -storepass trusted >/dev/null 2>&1
    sed -e 's|<id>freightctl-out</id>|<id>freightctl-out-encrypted</id>|' \
        -e 's|<Role>Receiver</Role>|<Role>Receiver</Role><SecurityConfiguration><Encryption><KeystoreAlias>freightctl-decrypt</KeystoreAlias><Algorithm>http://www.w3.org/2009/xmlenc11#aes128-gcm</Algorithm><KeyTransport><Algorithm>http://www.w3.org/2009/xmlenc11#rsa-oaep</Algorithm><MGFAlgorithm>http://www.w3.org/2009/xmlenc11#mgf1sha256</MGFAlgorithm><DigestAlgorithm>http://www.w3.org/2001/04/xmlenc#sha256</DigestAlgorithm><KeyReferenceMethod>IssuerSerial</KeyReferenceMethod></KeyTransport></Encryption></SecurityConfiguration>|' \
        repository/pmodes/freightctl-out.xml > repository/pmodes/freightctl-out-encrypted.xml
  fi
  mkdir -p data/payloads
  exec sh bin/startServer.sh
fi
: "${FREIGHTCTL_SENDER_PEM:?}"
rm -f repository/certs/*.jks repository/pmodes/*.xml data/msg_out/* 2>/dev/null || true
printf '%s\n' "$FREIGHTCTL_SENDER_PEM" > /tmp/sender.pem
keytool -importcert -noprompt -storetype JKS -alias freightctl-sender -file /tmp/sender.pem -keystore repository/certs/partnerkeys.jks -storepass nosecrets >/dev/null 2>&1
keytool -importcert -noprompt -storetype JKS -alias freightctl-sender -file /tmp/sender.pem -keystore repository/certs/trustedcerts.jks -storepass trusted >/dev/null 2>&1
keytool -genkeypair -storetype JKS -alias freightctl-receiver -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -dname CN=freightctl-receiver \
  -validity 2 -ext KeyUsage=digitalSignature -keystore repository/certs/privatekeys.jks -storepass secrets -keypass receiverpw >/dev/null 2>&1
echo freightctl-receiver-certificate-begin
keytool -exportcert -rfc -alias freightctl-receiver -keystore repository/certs/privatekeys.jks -storepass secrets 2>/dev/null
echo freightctl-receiver-certificate-end
cat > repository/pmodes/freightctl-push-nrr.xml <<'PMODE'
<?xml version="1.0" encoding="UTF-8"?>
<PMode xmlns="http://holodeck-b2b.org/schemas/2014/10/pmode">
    <id>freightctl-push-nrr</id>
    <mep>http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/oneWay</mep>
    <mepBinding>http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/push</mepBinding>
    <Initiator>
        <PartyId>urn:freightctl:acme</PartyId>
        <Role>Sender</Role>
        <SecurityConfiguration>
            <Signing>
                <KeystoreAlias>freightctl-sender</KeystoreAlias>
            </Signing>
        </SecurityConfiguration>
    </Initiator>
    <Responder>
        <PartyId>urn:partner:receiver</PartyId>
        <Role>Receiver</Role>
        <SecurityConfiguration>
            <Signing>
                <KeystoreAlias password="receiverpw">freightctl-receiver</KeystoreAlias>
                <KeyReferenceMethod>BSTReference</KeyReferenceMethod>
                <Algorithm>http://www.w3.org/2001/04/xmldsig-more#rsa-sha256</Algorithm>
                <HashFunction>http://www.w3.org/2001/04/xmlenc#sha256</HashFunction>
            </Signing>
        </SecurityConfiguration>
    </Responder>
    <Agreement>
        <name>urn:agreement:invoices</name>
    </Agreement>
    <Leg>
        <Receipt>
            <ReplyPattern>RESPONSE</ReplyPattern>
        </Receipt>
        <ReceptionAwareness>
            <DuplicateDetection>true</DuplicateDetection>
        </ReceptionAwareness>
        <DefaultDelivery>
            <DeliveryMethod>org.holodeckb2b.backend.file.NotifyAndDeliverOperation</DeliveryMethod>
            <Parameter><name>format</name><value>ebms</value></Parameter>
            <Parameter><name>deliveryDirectory</name><value>data/msg_in</value></Parameter>
        </DefaultDelivery>
        <UserMessageFlow>
            <BusinessInfo>
                <Action>Deliver</Action>
                <Service>
                    <name>Invoices</name>
                    <type>urn:services</type>
                </Service>
            </BusinessInfo>
        </UserMessageFlow>
    </Leg>
</PMode>
PMODE
# Encrypted payloads (action Seal): the same push, whose payload freightctl
# signs and then encrypts to a new RSA-3072 decryption key of this partner
# (certificate printed between markers so the test can pin it); Holodeck
# decrypts before it checks the signature.
keytool -genkeypair -storetype JKS -alias freightctl-receiver-decrypt -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -dname CN=freightctl-receiver-decrypt \
  -validity 2 -ext KeyUsage=keyEncipherment -keystore repository/certs/privatekeys.jks -storepass secrets -keypass decryptpw >/dev/null 2>&1
echo freightctl-decrypt-certificate-begin
keytool -exportcert -rfc -alias freightctl-receiver-decrypt -keystore repository/certs/privatekeys.jks -storepass secrets 2>/dev/null
echo freightctl-decrypt-certificate-end
sed -e 's|<id>freightctl-push-nrr</id>|<id>freightctl-push-nrr-encrypted</id>|' -e 's|<Action>Deliver</Action>|<Action>Seal</Action>|' \
    -e '/<\/HashFunction>/{n;s|</Signing>|</Signing><Encryption><KeystoreAlias password="decryptpw">freightctl-receiver-decrypt</KeystoreAlias></Encryption>|}' \
    repository/pmodes/freightctl-push-nrr.xml > repository/pmodes/freightctl-push-nrr-encrypted.xml
exec sh bin/startServer.sh
