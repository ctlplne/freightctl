package custody

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// nearLimit is the part of what somebody may store from which on it is worth
// a warning, the same as for the alert FreightctlTenantStorageNearLimit.
const nearLimit = 0.8

// Near is a tenant, or with a name one partner of it, that has used most of
// what it may store.
type Near struct {
	Partner string
	// How much of its limit it holds, 1 being all of it, and whether files
	// are what is running out, or bytes.
	Part  float64
	Files bool
}

// near compares a share with its limits. The one closer to its end counts.
func (s Share) near() (part float64, files, near bool) {
	if s.MaxBytes > 0 {
		part = float64(s.Bytes) / float64(s.MaxBytes)
	}
	if s.MaxObjects > 0 {
		if p := float64(s.Objects) / float64(s.MaxObjects); p > part {
			part, files = p, true
		}
	}
	return part, files, part >= nearLimit
}

// detail says it in the fixed words that Attention shows and counts.
func (n Near) detail() string {
	what, whose := "bytes", "tenant"
	if n.Files {
		what = "files"
	}
	if n.Partner != "" {
		whose = "partner"
	}
	if n.Part >= 1 {
		return fmt.Sprintf("full: all of the %s the %s may store", what, whose)
	}
	return fmt.Sprintf("near_limit: %d percent of the %s the %s may store", int(n.Part*100), what, whose)
}

// NearLimit lists who in this tenant has used most of what it may hold of a
// store of maximum bytes, the fullest first: the tenant itself and all its
// partners, or only the one partner named. Whoever has no limit is not
// listed, because only the storage as a whole sets it an end.
func (d *Disk) NearLimit(tenant, partner string, maximum int64) (list []Near, err error) {
	defer d.heal(&err)
	if err = d.CheckIdentity(); err != nil {
		return nil, err
	}
	err = d.tallied(true, func(l *ledger) error {
		own, err := l.own()
		if err != nil {
			return err
		}
		look := func(partner string) {
			name, percent := tenant, l.percent
			if partner != "" {
				name, percent = tenant+"_"+partner, 100
			}
			if part, files, near := l.share(own, name, percent, maximum).near(); near {
				list = append(list, Near{Partner: partner, Part: part, Files: files})
			}
		}
		if look(partner); partner == "" {
			partners, err := l.partnersOf(tenant)
			if errors.Is(err, errTenantLine) {
				return ErrTenantsUncounted
			}
			if err != nil {
				return err
			}
			for _, partner := range partners {
				if limitFor(own, tenant+"_"+partner) != (TenantLimit{}) {
					look(partner)
				}
			}
		}
		if l.failed == nil && !(l.known && l.partners) {
			return ErrTenantsUncounted
		}
		return l.failed
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].Part > list[j].Part || list[i].Part == list[j].Part && list[i].Partner < list[j].Partner
	})
	return list, nil
}

// Attention is the account's Attention list with what only the storage
// knows: who is about to fill the room it may use. Where that cannot be read,
// or was not counted yet, the section stays hidden, as if the account might
// not see it. So "I do not know" never looks like "nothing to do", and the
// rest of the list is there all the same.
func (s *Service) Attention(ctx context.Context, scope store.Scope, horizon time.Duration) (*store.Attention, error) {
	a, err := s.DB.Attention(ctx, scope, horizon)
	if err != nil || a.Storage == store.NoStorage {
		return a, err
	}
	i := slices.IndexFunc(a.Sections, func(x store.AttentionSection) bool { return x.Kind == store.StorageNearLimit })
	partner := scope.Partner
	if a.Storage == store.TenantStorage {
		partner = ""
	}
	near, err := s.Disk.NearLimit(scope.Tenant, partner, s.MaxStored)
	if i < 0 || err != nil {
		return a, nil
	}
	section := &a.Sections[i]
	if section.Visible = true; len(near) > store.AttentionItems {
		near, section.Truncated = near[:store.AttentionItems], true
	}
	labels := map[string]string{}
	if a.Storage == store.TenantStorage && len(near) > 0 {
		var partners []string
		for _, n := range near {
			if n.Partner != "" {
				partners = append(partners, n.Partner)
			}
		}
		if labels, err = s.DB.PartnerLabels(ctx, scope, partners); err != nil {
			return nil, err
		}
	}
	for _, n := range near {
		id := n.Partner
		if id == "" {
			id = scope.Tenant
		}
		section.Items = append(section.Items, store.AttentionItem{ResourceID: id, Label: labels[n.Partner], At: a.ObservedAt, Detail: n.detail()})
	}
	return a, nil
}
