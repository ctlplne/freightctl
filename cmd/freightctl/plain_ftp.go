package main

import (
	"errors"
	"net"
	"strings"

	"github.com/ctlplne/freightctl/internal/ftpsd"
)

// plainFTPPolicy turns the two serve-ftps flags into the ftpsd opt-in. Plain
// FTP stays off unless the operator both enables it and names the client
// networks; naming networks alone, or combining it with implicit FTPS (which
// has no unencrypted phase), is refused so a typo cannot widen or silently
// drop the policy.
func plainFTPPolicy(enabled bool, networks string, implicit bool) (*ftpsd.PlainPolicy, error) {
	if !enabled {
		if networks != "" {
			return nil, errors.New("--plain-ftp-networks needs --plain-ftp-compat")
		}
		return nil, nil
	}
	if implicit {
		return nil, errors.New("--plain-ftp-compat cannot combine with --ftps-implicit")
	}
	if networks == "" {
		return nil, errors.New("--plain-ftp-compat needs --plain-ftp-networks")
	}
	parts := strings.Split(networks, ",")
	if len(parts) > 16 {
		return nil, errors.New("--plain-ftp-networks allows at most 16 networks")
	}
	policy := &ftpsd.PlainPolicy{}
	for _, part := range parts {
		_, n, err := net.ParseCIDR(part)
		if err != nil || n.String() != part {
			return nil, errors.New("--plain-ftp-networks needs canonical CIDRs such as 127.0.0.1/32")
		}
		if ones, _ := n.Mask.Size(); ones == 0 {
			return nil, errors.New("--plain-ftp-networks refuses a network that matches every address")
		}
		policy.Networks = append(policy.Networks, n)
	}
	return policy, nil
}
