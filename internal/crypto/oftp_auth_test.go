package crypto

import (
	"bytes"
	"testing"
)

func TestOFTPSessionAuthProvesKeyPossession(t *testing.T) {
	station, partner, stranger := newStationIdentity(t, "station"), newStationIdentity(t, "partner"), newStationIdentity(t, "stranger")
	key := func(id as4Identity) *Secret { return ProtectBytes(bytes.Clone(id.pkcs8)) }
	ours, err := NewOFTPSessionAuth(station.cert, key(station), station.pin, partner.cert, partner.pin, as4TestNow)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := NewOFTPSessionAuth(partner.cert, key(partner), partner.pin, station.cert, station.pin, as4TestNow)
	if err != nil {
		t.Fatal(err)
	}
	impostor, err := NewOFTPSessionAuth(stranger.cert, key(stranger), stranger.pin, station.cert, station.pin, as4TestNow)
	if err != nil {
		t.Fatal(err)
	}
	challenge, check, err := ours.Challenge()
	if err != nil {
		t.Fatal(err)
	}
	again, _, _ := ours.Challenge()
	if bytes.Equal(challenge, again) {
		t.Fatal("challenges repeat")
	}
	answer, err := theirs.Answer(challenge)
	if err != nil || !check(answer) {
		t.Fatalf("the partner could not answer: %v", err)
	}
	if _, err := impostor.Answer(challenge); err == nil {
		t.Fatal("a stranger opened the partner's challenge")
	}
	if check(bytes.Repeat([]byte{0}, 20)) || check(answer[:19]) {
		t.Fatal("a wrong answer passed")
	}
	// A 3DES challenge (mendelson's default cipher) is opened too.
	plain := bytes.Repeat([]byte{7}, 20)
	if got, err := ours.Answer(envelopedFile(t, station, plain, OFTPSuite3DESSHA256, false)); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("3DES challenge: %v", err)
	}
	signer := newAS4Identity(t, "signer")
	if _, err := NewOFTPSessionAuth(station.cert, key(station), station.pin, signer.cert, signer.pin, as4TestNow); err == nil {
		t.Fatal("a partner certificate without key encipherment was accepted")
	}
	if _, err := NewOFTPSessionAuth(station.cert, key(partner), station.pin, partner.cert, partner.pin, as4TestNow); err == nil {
		t.Fatal("a key that is not the certificate's was accepted")
	}
}
