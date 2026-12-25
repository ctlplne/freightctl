package delivery

import (
	"context"
	"errors"

	"github.com/ctlplne/freightctl/internal/egress"
)

// peerAddresses lists the servers a delivery connects to. An AS4 message
// offered for pull goes to none: the partner fetches it.
func (d *Definition) peerAddresses() []string {
	switch {
	case d.AS1 != nil:
		return []string{d.AS1.Destination.Address}
	case d.AS2 != nil:
		return []string{d.AS2.postRequest().Address}
	case d.AS3 != nil:
		return []string{d.AS3.Destination.Address}
	case d.AS4 != nil:
		return []string{d.AS4.Destination.Address}
	case d.AzureBlob != nil:
		return []string{d.AzureBlob.Destination.Address}
	case d.DAV != nil:
		return []string{d.DAV.Destination.Address}
	case d.FTPS != nil:
		return []string{d.FTPS.Destination.Address}
	case d.GCS != nil:
		return []string{d.GCS.Destination.Address}
	case d.GraphDrive != nil:
		g := d.GraphDrive.Destination
		return []string{g.TokenAddress, g.Address, g.ContentAddress}
	case d.JetStream != nil:
		return []string{d.JetStream.Destination.Address}
	case d.OFTP2 != nil:
		return []string{d.OFTP2.Destination.Address}
	case d.PeSIT != nil:
		return []string{d.PeSIT.Destination.Address}
	case d.S3 != nil:
		return []string{d.S3.Destination.Address}
	case d.SMB != nil:
		return []string{d.SMB.Destination.Address}
	}
	return []string{d.Destination.Address}
}

// reachReason names why a connection was not even tried: the operator's
// network rules, or a name without an address. Anything else is "", which the
// protocol explains better.
func reachReason(err error) string {
	switch {
	case errors.Is(err, egress.ErrNotAllowed):
		return "network_not_allowed"
	case errors.Is(err, egress.ErrName):
		return "receiver_name_unknown"
	}
	return ""
}

// unreachable asks before an attempt whether its servers may be contacted at
// all, so that every protocol says so in the same words. The connection
// itself is judged again when it is opened.
func unreachable(ctx context.Context, d *Definition) string {
	for _, address := range d.peerAddresses() {
		if code := reachReason(egress.Check(ctx, address)); code != "" {
			return code
		}
	}
	return ""
}
