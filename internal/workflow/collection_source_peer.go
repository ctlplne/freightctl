package workflow

import (
	"context"
	"io"
	"reflect"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/egress"
)

type collectionReadPeer interface {
	Close() error
	ReadManifest(context.Context, string, func() error) ([]byte, error)
	CopyVerified(context.Context, string, int64, string, io.Writer, func() error) error
}

// openSource opens the peer for a tenant under the network rules as they are
// now.
func (s *Service) openSource(ctx context.Context, tenant string, connection *ConnectionDefinition, kind string, check func() error) (collectionReadPeer, error) {
	ctx, err := s.Custody.DB.Connecting(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if err = sourceReachable(ctx, connection); err != nil {
		return nil, err
	}
	peer, err := openCollectionSourcePeer(ctx, connection, kind, check)
	if err != nil {
		return nil, err
	}
	return &peerUnderRules{peer, func(ctx context.Context) (context.Context, error) { return s.Custody.DB.Connecting(ctx, tenant) }}, nil
}

// peerUnderRules asks for the network rules again before each read: a WebDAV
// or Graph source connects for every read and not when it is opened.
type peerUnderRules struct {
	collectionReadPeer
	connecting func(context.Context) (context.Context, error)
}

func (p *peerUnderRules) ReadManifest(ctx context.Context, name string, check func() error) ([]byte, error) {
	ctx, err := p.connecting(ctx)
	if err != nil {
		return nil, err
	}
	return p.collectionReadPeer.ReadManifest(ctx, name, check)
}

func (p *peerUnderRules) CopyVerified(ctx context.Context, name string, size int64, sha256 string, output io.Writer, check func() error) error {
	ctx, err := p.connecting(ctx)
	if err != nil {
		return err
	}
	return p.collectionReadPeer.CopyVerified(ctx, name, size, sha256, output, check)
}

// sourceReachable asks before anything is opened whether the servers of this
// connection may be contacted at all, so that every protocol gives the reason
// in the same words. Each connection is judged again when it is opened. A
// folder on this machine has no server.
func sourceReachable(ctx context.Context, c *ConnectionDefinition) error {
	var servers []string
	switch {
	case c == nil || c.Local != nil:
	case c.FTPS != nil:
		servers = []string{c.FTPS.Destination.Address}
	case c.DAV != nil:
		servers = []string{c.DAV.Destination.Address}
	case c.GraphDrive != nil:
		g := c.GraphDrive.Destination
		servers = []string{g.TokenAddress, g.Address, g.ContentAddress}
	default:
		servers = []string{c.Destination.Address}
	}
	for _, address := range servers {
		if err := egress.Check(ctx, address); err != nil {
			return err
		}
	}
	return nil
}

func openCollectionSourcePeer(ctx context.Context, connection *ConnectionDefinition, kind string, check func() error) (collectionReadPeer, error) {
	if connection == nil || check == nil {
		return nil, ErrInput
	}
	// A nil concrete pointer inside an interface is not a nil interface. On
	// refusal return no reader,so ordinary worker cleanup cannot dereference one.
	switch kind {
	case "sftp.collect":
		if connection.Schema == 1 && connection.DAV == nil && connection.FTPS == nil && connection.Local == nil {
			peer, err := delivery.OpenCollectionPeer(ctx, connection.Destination, connection.Directory, check)
			if err != nil {
				return nil, err
			}
			return peer, nil
		}
	case "ftps.collect":
		if connection.Schema == 2 && connection.DAV == nil && connection.Local == nil && reflect.DeepEqual(connection.Destination, secure.SSHDestination{}) && connection.FTPS.Valid(connection.Directory) {
			peer, err := delivery.OpenFTPSCollectionPeer(ctx, connection.FTPS.Destination, connection.Directory, check)
			if err != nil {
				return nil, err
			}
			return peer, nil
		}
	case "local.collect":
		if connection.Schema == 3 && connection.DAV == nil && connection.FTPS == nil && reflect.DeepEqual(connection.Destination, secure.SSHDestination{}) && connection.Directory == "/" && connection.Local.Valid() {
			peer, err := delivery.OpenConfiguredLocalCollectionPeer(ctx, connection.Local, check)
			if err != nil {
				return nil, err
			}
			return peer, nil
		}
	case "msgraph.collect":
		if connection.Schema == 5 && connection.Local == nil && connection.FTPS == nil && connection.DAV == nil && reflect.DeepEqual(connection.Destination, secure.SSHDestination{}) && connection.GraphDrive.Valid() {
			peer, err := delivery.OpenGraphCollectionPeer(ctx, connection.GraphDrive, connection.Directory, check)
			if err != nil {
				return nil, err
			}
			return peer, nil
		}
	case "webdav.collect":
		if connection.Schema == 4 && connection.Local == nil && connection.FTPS == nil && reflect.DeepEqual(connection.Destination, secure.SSHDestination{}) && connection.DAV.Valid() {
			peer, err := delivery.OpenDAVCollectionPeer(ctx, connection.DAV, connection.Directory, check)
			if err != nil {
				return nil, err
			}
			return peer, nil
		}
	}
	return nil, ErrInput
}
