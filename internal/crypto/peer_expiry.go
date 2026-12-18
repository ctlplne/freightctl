package crypto

import (
	"crypto/tls"
	"sync/atomic"
	"time"
)

// peerCertificateExpiry remembers when the leaf certificate presented on a
// client's newest verified TLS response expires, so a delivery can record
// it in its receipt and Attention can warn before that certificate stops
// working. It is safe for requests running at the same time.
type peerCertificateExpiry struct{ unix atomic.Int64 }

func (p *peerCertificateExpiry) observe(state *tls.ConnectionState) {
	if state != nil && len(state.PeerCertificates) > 0 {
		p.unix.Store(state.PeerCertificates[0].NotAfter.Unix())
	}
}

// PeerCertificateNotAfter is when the certificate the endpoint presented
// on the newest verified response stops being valid; zero before any
// response arrived. X.509 times carry whole seconds, so nothing is lost.
func (p *peerCertificateExpiry) PeerCertificateNotAfter() time.Time {
	if u := p.unix.Load(); u != 0 {
		return time.Unix(u, 0).UTC()
	}
	return time.Time{}
}
