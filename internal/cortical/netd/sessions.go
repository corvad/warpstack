package netd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"

	api "github.com/osrg/gobgp/v4/api"
)

type Session struct {
	Address     netip.Addr
	ASN         uint32
	Established bool
	Since       int64
	Received    uint64
	Accepted    uint64
}

func (g *GoBGP) Sessions(ctx context.Context) ([]Session, error) {
	stream, err := g.client.ListPeer(ctx, &api.ListPeerRequest{})
	if err != nil {
		return nil, fmt.Errorf("list peers: %w", err)
	}
	var sessions []Session
	for {
		resp, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return sessions, nil
		}
		if err != nil {
			return nil, fmt.Errorf("list peers: %w", err)
		}
		p := resp.GetPeer()
		addr, err := netip.ParseAddr(p.GetConf().GetNeighborAddress())
		if err != nil {
			continue
		}
		s := Session{
			Address:     addr,
			ASN:         p.GetConf().GetPeerAsn(),
			Established: p.GetState().GetSessionState() == api.PeerState_SESSION_STATE_ESTABLISHED,
		}
		if s.Established {
			s.Since = p.GetTimers().GetState().GetUptime().GetSeconds()
		}
		for _, family := range p.GetAfiSafis() {
			s.Received += family.GetState().GetReceived()
			s.Accepted += family.GetState().GetAccepted()
		}
		sessions = append(sessions, s)
	}
}
