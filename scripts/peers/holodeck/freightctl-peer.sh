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
set -eu
: "${FREIGHTCTL_SENDER_PEM:?}"
cd /opt/holodeckb2b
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
exec sh bin/startServer.sh
