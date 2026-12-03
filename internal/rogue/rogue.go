// Package rogue finds file transfers that bypass the sanctioned paths. Like
// a building manager reading the loading-dock log instead of searching every
// office: it reads flow records the network already exports (Zeek conn.log
// JSON lines: who talked to whom, on which port, how many bytes), never
// packet contents, and never installs anything on a host. A flow that moved
// enough bytes, or used a file-transfer port, and matches no sanctioned
// endpoint is a finding.
package rogue

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"sort"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

var ErrRule = errors.New("invalid rogue transfer rule")

// Endpoint is a sanctioned peer: an address or network and the ports it may
// use. Names are labels for the report; matching is on addresses only, so
// the result never depends on DNS.
type Endpoint struct {
	Name    string `json:"name"`
	Network string `json:"network"` // an IP address or CIDR
	Ports   []int  `json:"ports"`
	prefix  netip.Prefix
}

type Rule struct {
	Schema    int    `json:"schema_version"`
	Telemetry string `json:"telemetry"` // "zeek-conn-json"
	// InternalNetworks are this organization's address space. Only flows that
	// cross its edge are evaluated.
	InternalNetworks []string `json:"internal_networks"`
	// Sanctioned egress destinations (partners, freightctl connections) and
	// sanctioned ingress listeners (freightctl's own listeners).
	Destinations []Endpoint `json:"sanctioned_destinations"`
	Listeners    []Endpoint `json:"sanctioned_listeners"`
	// TransferPorts mark a flow as file transfer whatever its size.
	TransferPorts []int `json:"transfer_ports"`
	// MinBytes marks a flow as file transfer when the sending side moved at
	// least this many bytes.
	MinBytes   int64 `json:"min_bytes"`
	MaxRecords int   `json:"max_records,omitempty"`
	internal   []netip.Prefix
	transfer   map[int]bool
}

const maxLine = 16 << 10

// ParseRule reads a strict rule: unknown fields, overlapping duplicates and
// out-of-range values are refused.
func ParseRule(r io.Reader) (*Rule, error) {
	data, err := io.ReadAll(io.LimitReader(r, 256<<10+1))
	if err != nil || len(data) > 256<<10 {
		return nil, ErrRule
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var rule Rule
	if d.Decode(&rule) != nil || d.More() {
		return nil, ErrRule
	}
	if rule.MaxRecords == 0 {
		rule.MaxRecords = 1_000_000
	}
	if rule.Schema != 1 || rule.Telemetry != "zeek-conn-json" || len(rule.InternalNetworks) < 1 || len(rule.InternalNetworks) > 64 ||
		len(rule.Destinations)+len(rule.Listeners) > 1024 || len(rule.TransferPorts) > 64 || rule.MinBytes < 1 || rule.MinBytes > 1<<40 ||
		rule.MaxRecords < 1 || rule.MaxRecords > 10_000_000 {
		return nil, ErrRule
	}
	for _, n := range rule.InternalNetworks {
		p, err := prefix(n)
		if err != nil {
			return nil, ErrRule
		}
		rule.internal = append(rule.internal, p)
	}
	rule.transfer = map[int]bool{}
	for _, port := range rule.TransferPorts {
		if port < 1 || port > 65535 || rule.transfer[port] {
			return nil, ErrRule
		}
		rule.transfer[port] = true
	}
	for _, list := range [][]Endpoint{rule.Destinations, rule.Listeners} {
		for i := range list {
			e := &list[i]
			p, err := prefix(e.Network)
			if err != nil || e.Name == "" || len(e.Name) > 128 || len(e.Ports) < 1 || len(e.Ports) > 64 {
				return nil, ErrRule
			}
			for _, port := range e.Ports {
				if port < 1 || port > 65535 {
					return nil, ErrRule
				}
			}
			e.prefix = p
		}
	}
	return &rule, nil
}

func prefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p != p.Masked() {
			return netip.Prefix{}, ErrRule
		}
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, ErrRule
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func (r *Rule) isInternal(a netip.Addr) bool {
	for _, p := range r.internal {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func match(list []Endpoint, a netip.Addr, port int) string {
	for _, e := range list {
		if e.prefix.Contains(a) {
			for _, p := range e.Ports {
				if p == port {
					return e.Name
				}
			}
		}
	}
	return ""
}

// Finding is one transfer-like flow that no sanctioned endpoint explains.
type Finding struct {
	UID       string  `json:"uid"`
	Time      float64 `json:"ts"`
	Direction string  `json:"direction"` // egress or ingress
	Internal  string  `json:"internal_host"`
	External  string  `json:"external_host"`
	Port      int     `json:"port"`
	Bytes     int64   `json:"bytes_sent"`
	Reason    string  `json:"reason"` // unsanctioned_destination or unsanctioned_listener
	Signal    string  `json:"signal"` // transfer_port, volume or both
}

type Report struct {
	Schema    int    `json:"schema_version"`
	Result    string `json:"result"` // clean, findings or incomplete
	RuleSHA   string `json:"rule_sha256"`
	InputSHA  string `json:"telemetry_sha256"`
	Records   int    `json:"records"`
	Malformed int    `json:"malformed_records"`
	// FirstMalformedLine helps the operator fix the export; content is not echoed.
	FirstMalformedLine int            `json:"first_malformed_line,omitempty"`
	Truncated          bool           `json:"truncated"`
	Crossing           int            `json:"edge_crossing_flows"`
	Transfers          int            `json:"transfer_flows"`
	Sanctioned         map[string]int `json:"sanctioned_by_endpoint"`
	// FindingCount counts every finding; Findings lists the first 10,000.
	FindingCount int       `json:"finding_count"`
	Findings     []Finding `json:"findings"`
}

const maxListedFindings = 10_000

// zeekConn is the subset of Zeek's conn.log JSON this evaluator needs.
type zeekConn struct {
	TS        *float64 `json:"ts"`
	UID       string   `json:"uid"`
	OrigH     string   `json:"id.orig_h"`
	OrigP     *int     `json:"id.orig_p"`
	RespH     string   `json:"id.resp_h"`
	RespP     *int     `json:"id.resp_p"`
	Proto     string   `json:"proto"`
	OrigBytes *int64   `json:"orig_bytes"`
	RespBytes *int64   `json:"resp_bytes"`
}

// Evaluate reads telemetry line by line. An unreadable or incomplete record
// cannot be shown harmless, so any malformed record, or stopping at
// MaxRecords, makes the result "incomplete" rather than "clean".
func Evaluate(rule *Rule, ruleBytes []byte, telemetry io.Reader) (*Report, error) {
	if rule == nil {
		return nil, ErrRule
	}
	digest := secure.NewDigest()
	scanner := bufio.NewScanner(io.TeeReader(telemetry, digest))
	scanner.Buffer(make([]byte, 0, 64<<10), maxLine)
	report := &Report{Schema: 1, RuleSHA: secure.Digest(ruleBytes), Sanctioned: map[string]int{}, Findings: []Finding{}}
	line := 0
	for scanner.Scan() {
		line++
		text := bytes.TrimSpace(scanner.Bytes())
		if len(text) == 0 || text[0] == '#' {
			continue // Zeek headers and blank lines
		}
		if report.Records >= rule.MaxRecords {
			report.Truncated = true
			break
		}
		report.Records++
		var c zeekConn
		if json.Unmarshal(text, &c) != nil || !c.valid() {
			report.Malformed++
			if report.FirstMalformedLine == 0 {
				report.FirstMalformedLine = line
			}
			continue
		}
		rule.evaluate(c, report)
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			report.Malformed++
			if report.FirstMalformedLine == 0 {
				report.FirstMalformedLine = line + 1
			}
			report.Truncated = true
		} else {
			return nil, err
		}
	}
	if !report.Truncated {
		// Hash the whole input only when it was read to the end.
		report.InputSHA = fmt.Sprintf("%x", digest.Sum(nil))
	}
	sort.SliceStable(report.Findings, func(i, j int) bool { return report.Findings[i].Time < report.Findings[j].Time })
	switch {
	case report.Malformed > 0 || report.Truncated:
		report.Result = "incomplete"
	case report.FindingCount > 0:
		report.Result = "findings"
	default:
		report.Result = "clean"
	}
	return report, nil
}

func (c *zeekConn) valid() bool {
	if c.TS == nil || math.IsNaN(*c.TS) || math.IsInf(*c.TS, 0) || c.UID == "" || len(c.UID) > 64 || c.OrigP == nil || c.RespP == nil || c.Proto == "" {
		return false
	}
	if *c.OrigP < 0 || *c.OrigP > 65535 || *c.RespP < 0 || *c.RespP > 65535 {
		return false
	}
	if (c.OrigBytes != nil && *c.OrigBytes < 0) || (c.RespBytes != nil && *c.RespBytes < 0) {
		return false
	}
	_, e1 := netip.ParseAddr(c.OrigH)
	_, e2 := netip.ParseAddr(c.RespH)
	return e1 == nil && e2 == nil
}

func (r *Rule) evaluate(c zeekConn, report *Report) {
	if c.Proto != "tcp" && c.Proto != "udp" {
		return
	}
	orig, _ := netip.ParseAddr(c.OrigH)
	resp, _ := netip.ParseAddr(c.RespH)
	orig, resp = orig.Unmap(), resp.Unmap()
	origIn, respIn := r.isInternal(orig), r.isInternal(resp)
	if origIn == respIn {
		return // stays inside, or never touches this organization
	}
	report.Crossing++
	// The initiator's bytes are what it sent: an upload for egress, a
	// partner's push for ingress. Zeek leaves the field out when unknown.
	var sent int64
	if c.OrigBytes != nil {
		sent = *c.OrigBytes
	}
	port := *c.RespP
	byPort, byVolume := r.transfer[port], sent >= r.MinBytes
	if !byPort && !byVolume {
		return
	}
	report.Transfers++
	f := Finding{UID: c.UID, Time: *c.TS, Port: port, Bytes: sent}
	switch {
	case byPort && byVolume:
		f.Signal = "both"
	case byPort:
		f.Signal = "transfer_port"
	default:
		f.Signal = "volume"
	}
	if origIn {
		if name := match(r.Destinations, resp, port); name != "" {
			report.Sanctioned[name]++
			return
		}
		f.Direction, f.Internal, f.External, f.Reason = "egress", orig.String(), resp.String(), "unsanctioned_destination"
	} else {
		if name := match(r.Listeners, resp, port); name != "" {
			report.Sanctioned[name]++
			return
		}
		f.Direction, f.Internal, f.External, f.Reason = "ingress", resp.String(), orig.String(), "unsanctioned_listener"
	}
	report.FindingCount++
	if len(report.Findings) < maxListedFindings {
		report.Findings = append(report.Findings, f)
	}
}
