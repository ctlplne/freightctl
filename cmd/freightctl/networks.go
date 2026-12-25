package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/store"
)

var errNetworksInput = errors.New("networks takes one of --set FILE or --standard, each with --expected-revision, or --check HOST:PORT with --tenant, or none of them")

// networkCheck is what --check prints: where a destination leads from this
// machine right now, and what the rules say about each address.
type networkCheck struct {
	Address  string           `json:"address"`
	Tenant   string           `json:"tenant_id"`
	Revision int64            `json:"rules_revision"`
	Allowed  bool             `json:"allowed"`
	LeadsTo  []egress.Verdict `json:"leads_to"`
	Error    string           `json:"error,omitempty"`
}

// runNetworks shows, sets or tries out which addresses this installation may
// connect to for its tenants (docs/networks.md). Every server and worker asks
// PostgreSQL for the rules before each connection, so they count at once.
func runNetworks(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("networks", flag.ContinueOnError)
	f.SetOutput(stderr)
	admin := f.String("admin-dsn-file", ".private/pg-admin.dsn", "protected admin database reference; to show or check, a server's own reference is enough")
	file := f.String("set", "", "rules file that replaces the present rules")
	standard := f.Bool("standard", false, "go back to the standard: the Internet and this machine")
	revision := f.Int64("expected-revision", -1, "the revision you replace, 0 if no rules were ever set")
	address := f.String("check", "", "say where HOST:PORT leads and whether the rules allow it, without connecting")
	tenant := f.String("tenant", "", "tenant UUID the check is for")
	if err := f.Parse(args); err != nil {
		return err
	}
	setting := *file != "" || *standard
	if f.NArg() != 0 || *file != "" && *standard || setting && (*address != "" || *revision < 0) || !setting && *revision >= 0 || (*address != "") != (*tenant != "") || *tenant != "" && !store.ValidID(*tenant) {
		return errNetworksInput
	}
	out := json.NewEncoder(stdout)
	out.SetIndent("", "  ")
	if setting {
		var allow []egress.Rule
		if *file != "" {
			raw, err := readBounded(*file, 1<<20)
			if err != nil {
				return err
			}
			if allow, err = egress.Decode(raw); err != nil {
				return err
			}
		}
		rules, err := store.SetNetworkRules(ctx, *admin, allow, *revision)
		if err != nil {
			return err
		}
		return out.Encode(rules)
	}
	rules, checked, err := store.ReadNetworkRules(ctx, *admin)
	if err != nil {
		return err
	}
	if *address == "" {
		return out.Encode(rules)
	}
	result := networkCheck{Address: *address, Tenant: *tenant, Revision: rules.Revision, LeadsTo: []egress.Verdict{}}
	connecting := egress.For(ctx, checked, *tenant)
	verdicts, err := egress.Explain(connecting, *address)
	switch {
	case !egress.ValidAddress(*address):
		return fmt.Errorf("%q is not host:port with an IP address or a DNS name in lower case", *address)
	case errors.Is(err, egress.ErrName):
		result.Error = err.Error()
	case err != nil:
		return err
	default:
		result.LeadsTo, result.Allowed = verdicts, egress.Check(connecting, *address) == nil
	}
	return out.Encode(result)
}
