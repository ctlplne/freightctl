package custody

import (
	"context"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// ApplyLimits copies the tenants' and partners' own storage limits from
// PostgreSQL into the store, where every command that stores files finds
// them (tenant_limits.go), and says whether that changed anything.
func ApplyLimits(ctx context.Context, db *store.Store, disk *Disk) (changed bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	limits, err := db.StorageLimits(ctx)
	if err != nil {
		return false, err
	}
	own := make([]TenantLimit, len(limits))
	for i, l := range limits {
		own[i].Tenant, own[i].Partner, own[i].EveryPartner = l.Tenant, l.Partner, l.Every
		if l.MaxBytes != nil {
			own[i].Bytes = *l.MaxBytes
		}
		if l.MaxObjects != nil {
			own[i].Objects = *l.MaxObjects
		}
	}
	return disk.SetTenantLimits(own)
}

// StorageUse is what a tenant or one of its partners stores, room reserved
// for files that are just arriving included. It is left out until a recount
// has added it up.
type StorageUse struct {
	Bytes   *int64 `json:"stored_bytes,omitempty"`
	Objects *int64 `json:"stored_objects,omitempty"`
}

// PartnerStorage is one partner's part of the tenant's storage.
type PartnerStorage struct {
	ID    string                     `json:"partner_id"`
	Label string                     `json:"label"`
	Use   StorageUse                 `json:"use"`
	Limit *store.PartnerStorageLimit `json:"limit,omitempty"`
}

// PartnerStoragePage says how much a tenant stores and may store, and the
// same for its partners, by ID. The tenant's most is what the server's
// operator allows it; where a number is missing, only the storage as a whole
// sets an end.
type PartnerStoragePage struct {
	Tenant     StorageUse `json:"tenant"`
	MaxBytes   *int64     `json:"tenant_max_bytes,omitempty"`
	MaxObjects *int64     `json:"tenant_max_objects,omitempty"`
	// What the tenant lets every partner store that has no limit of its own.
	Rule     *store.PartnerStorageLimit `json:"every_partner,omitempty"`
	Partners []PartnerStorage           `json:"partners"`
	Next     string                     `json:"next,omitempty"`
}

// PartnerStorage lists what a tenant and its partners store and may store,
// for an administrator of that tenant.
func (s *Service) PartnerStorage(ctx context.Context, scope store.Scope, after string, limit int) (*PartnerStoragePage, error) {
	rule, entries, next, err := s.DB.PartnerStorageLimits(ctx, scope, after, limit)
	if err != nil {
		return nil, err
	}
	partners := make([]string, len(entries))
	for i, e := range entries {
		partners[i] = e.ID
	}
	whole, each, counted, err := s.Disk.Shares(scope.Tenant, partners, s.MaxStored)
	if err != nil {
		return nil, err
	}
	use := func(h Share) (u StorageUse) {
		if counted {
			u.Bytes, u.Objects = &h.Bytes, &h.Objects
		}
		return u
	}
	page := &PartnerStoragePage{Tenant: use(whole), Rule: rule, Partners: make([]PartnerStorage, len(entries)), Next: next}
	if whole.MaxBytes > 0 {
		page.MaxBytes = &whole.MaxBytes
	}
	if whole.MaxObjects > 0 {
		page.MaxObjects = &whole.MaxObjects
	}
	for i, e := range entries {
		page.Partners[i] = PartnerStorage{ID: e.ID, Label: e.Label, Use: use(each[i]), Limit: e.Limit}
	}
	return page, nil
}

// SetPartnerStorage limits what one partner may store, for an administrator
// of its tenant.
func (s *Service) SetPartnerStorage(ctx context.Context, scope store.Scope, key, target string, c store.PartnerStorageCommand) (*store.PartnerStorageLimit, error) {
	limit, err := s.DB.SetPartnerStorageLimit(ctx, scope, key, target, c)
	if err == nil {
		s.applyLimits(ctx)
	}
	return limit, err
}

// SetPartnerStorageRule limits what every partner of the tenant may store
// that has no limit of its own.
func (s *Service) SetPartnerStorageRule(ctx context.Context, scope store.Scope, key string, c store.PartnerStorageCommand) (*store.PartnerStorageLimit, error) {
	rule, err := s.DB.SetPartnerStorageRule(ctx, scope, key, c)
	if err == nil {
		s.applyLimits(ctx)
	}
	return rule, err
}

// applyLimits puts a new decision into force at once for every server on
// this storage. If that fails, the decision stands, and each of them does it
// within half a minute.
func (s *Service) applyLimits(ctx context.Context) { _, _ = ApplyLimits(ctx, s.DB, s.Disk) }
