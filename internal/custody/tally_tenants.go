package custody

import (
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sort"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// Every tenant of a server keeps its files in the same storage. Without a
// limit of its own, one of them could fill it and all the others would be
// refused, like one flat that parks its cars on every space of the house.
//
// So the tally file goes on after its first line with one line per tenant:
// how many bytes and files it holds. An object's name begins with its
// tenant, so whoever counts a file knows where it belongs. All lines change
// under the same lock.
//
// A program from before these lines changes only the first one. Therefore
// a second line says whether the tenants have been counted. Until a recount
// has done so, which every server does when it starts, a tenant's line
// knows only what came since, so it is too low and refuses nobody wrongly.
// The second line also names this set of lines, so that a process that
// remembers where a tenant's line was notices that they were written anew.
//
// A tenant works with several partners, and one of those must not take the
// whole part of the tenant either. So each partner has a line of its own
// among the others, which begins with both names, tenant_partner. The second
// line says on its own whether the partners were counted too, because a
// program from before their lines counts only the tenants.

// ErrTenantCapacity says the tenant holds as much as it may, while the store
// itself may have room. It is a kind of ErrCapacity.
var ErrTenantCapacity = fmt.Errorf("%w: this tenant holds as much as it may (--tenant-storage-percent, or its own storage-limit)", ErrCapacity)

// ErrPartnerCapacity says one partner of the tenant holds as much as the
// tenant lets it, while the tenant itself may have room.
var ErrPartnerCapacity = fmt.Errorf("%w: this partner holds as much as its tenant lets it (partner-storage-limit)", ErrCapacity)

var tenantPercent int64 = 100

// SetTenantPercent chooses how much of the store's bytes and objects one
// tenant may hold. It is called once, before any store is opened.
func SetTenantPercent(n int64) error {
	if n < 1 || n > 100 {
		return errors.New("one tenant's part of the storage must be between 1 and 100 percent")
	}
	tenantPercent = n
	return nil
}

func (d *Disk) tenantPercent() int64 {
	if d.percent > 0 {
		return d.percent
	}
	return tenantPercent
}

// part is that percentage of whole, without overflowing.
func part(whole, percent int64) int64 {
	return whole/100*percent + whole%100*percent/100
}

// holdersOf names those whose bytes a file of the store holds, also while
// they arrive or wait for a restart: its tenant, and that tenant's partner.
// Such a name is also the name of a line.
func holdersOf(name string) (tenant, partner string) {
	name = strings.TrimPrefix(name, incomingPrefix)
	if len(name) < 110 || !validName(name[:110]) {
		return "", ""
	}
	return name[:tenantName], name[:partnerName]
}

const (
	tenantName  = 36              // tenant
	partnerName = tenantName + 37 // tenant_partner
)

// tenantUse is one tenant's line, or one partner's.
type tenantUse struct {
	bytes, objects int64
	// What was added or renamed since the recount named pass began.
	pass                   string
	passBytes, passObjects int64
}

const (
	tenantSet  = "freightctl-usage-tenants-v1"
	tenantRows = 2 * tallyLine // where the first tenant's line begins
)

func sealLine(line string) []byte {
	line += fmt.Sprintf(" check %08x", crc32.ChecksumIEEE([]byte(line)))
	return []byte(line + strings.Repeat(" ", tallyLine-1-len(line)) + "\n")
}

func openLine(b []byte) (string, bool) {
	if len(b) != tallyLine || b[tallyLine-1] != '\n' {
		return "", false
	}
	line, sum, found := strings.Cut(strings.TrimRight(string(b), " \n"), " check ")
	return line, found && sum == fmt.Sprintf("%08x", crc32.ChecksumIEEE([]byte(line)))
}

func encodeTenantSet(set string, counted bool) []byte {
	return sealLine(fmt.Sprintf("%s set %s counted %t partners %t", tenantSet, set, counted, counted))
}

// decodeTenantSet also reads the line of a program that knows no partners.
func decodeTenantSet(b []byte) (set string, counted, partners, ok bool) {
	line, ok := openLine(b)
	if !ok {
		return "", false, false, false
	}
	n, _ := fmt.Sscanf(line, tenantSet+" set %s counted %t partners %t", &set, &counted, &partners)
	return set, counted, partners, n >= 2
}

func (u *tenantUse) encode(tenant string) []byte {
	pass := u.pass
	if pass == "" {
		pass = "-"
	}
	return sealLine(fmt.Sprintf("tenant %s bytes %d objects %d recount %s added %d %d", tenant, u.bytes, u.objects, pass, u.passBytes, u.passObjects))
}

func decodeTenantUse(b []byte) (tenant string, u *tenantUse, ok bool) {
	line, ok := openLine(b)
	if !ok {
		return "", nil, false
	}
	u = &tenantUse{}
	n, err := fmt.Sscanf(line, "tenant %s bytes %d objects %d recount %s added %d %d", &tenant, &u.bytes, &u.objects, &u.pass, &u.passBytes, &u.passObjects)
	if err != nil || n != 6 || u.bytes < 0 || u.objects < 0 || u.passBytes < 0 || u.passObjects < 0 {
		return "", nil, false
	}
	if u.pass == "-" {
		u.pass = ""
	}
	return tenant, u, true
}

// tenantIndex remembers where each tenant's line is, for one set of lines.
type tenantIndex struct {
	set string
	at  map[string]int64
	end int64 // where the first line this process has not read begins
}

// errTenantLine says a tenant's line did not survive, so that only a recount
// can tell what the tenants hold.
var errTenantLine = errors.New("a tenant's usage line is damaged")

// read brings the index up to the end of the file.
func (x *tenantIndex) read(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	buffer := make([]byte, 256*tallyLine)
	for x.end+tallyLine <= st.Size() {
		n, err := f.ReadAt(buffer[:min(int64(len(buffer)), (st.Size()-x.end)/tallyLine*tallyLine)], x.end)
		if err != nil && err != io.EOF {
			return err
		}
		if n < tallyLine {
			return errTenantLine
		}
		for i := 0; i+tallyLine <= n; i += tallyLine {
			tenant, _, ok := decodeTenantUse(buffer[i : i+tallyLine])
			if !ok {
				return errTenantLine
			}
			x.at[tenant] = x.end
			x.end += tallyLine
		}
	}
	return nil
}

// loadTenants reads the second line. The caller holds the lock.
func (l *ledger) loadTenants(h *tallyHandle, line []byte) error {
	set, counted, partners, ok := decodeTenantSet(line)
	if !ok {
		return l.newTenants(h, nil, false)
	}
	if h.tenants.set != set {
		h.tenants = tenantIndex{set: set, at: map[string]int64{}, end: tenantRows}
	}
	l.index, l.known, l.partners = &h.tenants, counted, counted && partners
	return nil
}

// newTenants writes all lines anew, under a new name.
func (l *ledger) newTenants(h *tallyHandle, use map[string]*tenantUse, counted bool) error {
	h.tenants = tenantIndex{set: secure.NewID(), at: map[string]int64{}, end: tenantRows}
	l.index, l.known, l.partners, l.used, l.savedUse = &h.tenants, false, false, nil, nil
	// Until all of them are there, they do not count.
	if _, err := l.file.WriteAt(encodeTenantSet(h.tenants.set, false), tallyLine); err != nil {
		return err
	}
	if err := l.file.Truncate(tenantRows); err != nil {
		return err
	}
	names := make([]string, 0, len(use))
	for tenant, u := range use {
		if u.bytes > 0 || u.objects > 0 {
			names = append(names, tenant)
		}
	}
	sort.Strings(names)
	lines := make([]byte, 0, len(names)*tallyLine)
	for i, tenant := range names {
		lines = append(lines, use[tenant].encode(tenant)...)
		h.tenants.at[tenant] = tenantRows + int64(i)*tallyLine
	}
	if len(lines) > 0 {
		if _, err := l.file.WriteAt(lines, tenantRows); err != nil {
			h.tenants = tenantIndex{}
			return err
		}
	}
	h.tenants.end = tenantRows + int64(len(lines))
	if !counted {
		return nil
	}
	if _, err := l.file.WriteAt(encodeTenantSet(h.tenants.set, true), tallyLine); err != nil {
		return err
	}
	l.known, l.partners = true, true
	return nil
}

// holder finds the line of a tenant or partner, or nil if there is no such
// name or the lines cannot be used.
func (l *ledger) holder(tenant string) *tenantUse {
	if tenant == "" || l.failed != nil || l.damaged {
		return nil
	}
	if u := l.used[tenant]; u != nil {
		return u
	}
	if l.used == nil {
		l.used, l.savedUse = map[string]*tenantUse{}, map[string]tenantUse{}
	}
	u := &tenantUse{}
	if l.file != nil {
		found, err := l.findTenant(tenant)
		if errors.Is(err, errTenantLine) {
			// The first line still counts. A recount writes these anew.
			l.known, l.partners, l.damaged = false, false, true
			return nil
		}
		if err != nil {
			l.failed = err
			return nil
		}
		if found != nil {
			u = found
		}
	} else if !l.known {
		return nil // nobody counted, and there is nowhere to keep it
	}
	l.used[tenant], l.savedUse[tenant] = u, *u
	return u
}

func (l *ledger) findTenant(tenant string) (*tenantUse, error) {
	at, ok := l.index.at[tenant]
	if !ok {
		if err := l.index.read(l.file); err != nil {
			return nil, err
		}
		if at, ok = l.index.at[tenant]; !ok {
			return nil, nil
		}
	}
	line := make([]byte, tallyLine)
	if _, err := l.file.ReadAt(line, at); err != nil && err != io.EOF {
		return nil, err
	}
	named, u, ok := decodeTenantUse(line)
	if !ok || named != tenant {
		return nil, errTenantLine
	}
	return u, nil
}

// saveTenants writes the lines this change touched.
func (l *ledger) saveTenants() error {
	if l.failed != nil || l.file == nil {
		return l.failed
	}
	for tenant, u := range l.used {
		if *u == l.savedUse[tenant] {
			continue
		}
		at, ok := l.index.at[tenant]
		if !ok {
			at = l.index.end
		}
		if _, err := l.file.WriteAt(u.encode(tenant), at); err != nil {
			return err
		}
		if !ok {
			l.index.at[tenant], l.index.end = at, at+tallyLine
		}
		l.savedUse[tenant] = *u
	}
	return nil
}

// holders are the lines a file counts in.
func (l *ledger) holders(name string) (lines []*tenantUse) {
	tenant, partner := holdersOf(name)
	for _, holder := range []string{tenant, partner} {
		if u := l.holder(holder); u != nil {
			lines = append(lines, u)
		}
	}
	return lines
}

func (l *ledger) add(name string, bytes, objects int64) {
	l.tally.add(bytes, objects)
	for _, u := range l.holders(name) {
		u.bytes, u.objects = u.bytes+bytes, u.objects+objects
		u.noted(l.pass, bytes, objects)
	}
}

func (l *ledger) subtract(name string, bytes, objects int64) {
	l.tally.subtract(bytes, objects)
	for _, u := range l.holders(name) {
		u.bytes, u.objects = max(0, u.bytes-bytes), max(0, u.objects-objects)
	}
}

func (l *ledger) noted(name string, bytes, objects int64) {
	l.tally.noted(bytes, objects)
	for _, u := range l.holders(name) {
		u.noted(l.pass, bytes, objects)
	}
}

func (u *tenantUse) noted(pass string, bytes, objects int64) {
	if pass == "" {
		return
	}
	if u.pass != pass {
		u.pass, u.passBytes, u.passObjects = pass, 0, 0
	}
	u.passBytes, u.passObjects = u.passBytes+bytes, u.passObjects+objects
}

// space says whether bytes more fit, into the store and into the parts of
// it that the file's tenant and partner may hold.
func (l *ledger) space(name string, bytes, maximum int64) error {
	if bytes > maximum-l.bytes {
		return ErrCapacity
	}
	for _, h := range l.limited(name, maximum) {
		if maximum != unlimited && bytes > h.bytes-h.use.bytes {
			return h.full
		}
	}
	return l.failed
}

// room says whether bytes more in objects more files fit.
func (l *ledger) room(name string, bytes, objects, maximum int64) error {
	if l.objects+max(objects, 1) > l.limit {
		return ErrCapacity
	}
	if err := l.space(name, bytes, maximum); err != nil {
		return err
	}
	for _, h := range l.limited(name, maximum) {
		if h.use.objects+max(objects, 1) > h.objects {
			return h.full
		}
	}
	return nil
}

// bound is how much one line may reach, and what to say when it has.
type bound struct {
	use            *tenantUse
	bytes, objects int64
	full           error
}

// limited finds the lines of a file's tenant and partner that may not hold
// everything, and how much they may.
func (l *ledger) limited(name string, maximum int64) (bounds []bound) {
	own, err := l.own()
	if err != nil {
		l.failed = err // so nothing is stored on a guess
		return nil
	}
	tenant, partner := holdersOf(name)
	for _, h := range []struct {
		name    string
		percent int64
		full    error
	}{{tenant, l.percent, ErrTenantCapacity}, {partner, 100, ErrPartnerCapacity}} {
		bytes, objects, limited := shareOf(limitFor(own, h.name), h.percent, maximum, l.limit)
		if !limited {
			continue
		}
		if u := l.holder(h.name); u != nil {
			bounds = append(bounds, bound{u, bytes, objects, h.full})
		}
	}
	return bounds
}

// settleTenants ends a recount: what it saw of each tenant, and what was
// added to that tenant meanwhile. If that was lost with a damaged line, the
// lines begin anew, and only the next recount can complete them.
func (l *ledger) settleTenants(h *tallyHandle, seen map[string]*tenantUse, pass string) (complete bool, err error) {
	meanwhile, err := l.allTenants()
	if errors.Is(err, errTenantLine) {
		return false, l.newTenants(h, seen, false)
	}
	if err != nil {
		return false, err
	}
	for tenant, u := range meanwhile {
		if u.pass != pass {
			continue
		}
		if seen[tenant] == nil {
			seen[tenant] = &tenantUse{}
		}
		seen[tenant].bytes += u.passBytes
		seen[tenant].objects += u.passObjects
	}
	return true, l.newTenants(h, seen, true)
}

// partnersOf lists the tenant's partners that have a line. One without holds
// nothing.
func (l *ledger) partnersOf(tenant string) (partners []string, err error) {
	add := func(name string) {
		if len(name) == partnerName && name[:tenantName] == tenant {
			partners = append(partners, name[tenantName+1:])
		}
	}
	if l.file == nil { // storage without file locks was just counted
		for name := range l.used {
			add(name)
		}
		return partners, nil
	}
	if err = l.index.read(l.file); err != nil {
		return nil, err
	}
	for name := range l.index.at {
		add(name)
	}
	return partners, nil
}

func (l *ledger) allTenants() (map[string]*tenantUse, error) {
	x := tenantIndex{at: map[string]int64{}, end: tenantRows}
	if err := x.read(l.file); err != nil {
		return nil, err
	}
	all := make(map[string]*tenantUse, len(x.at))
	lines := make([]byte, x.end-tenantRows)
	if _, err := l.file.ReadAt(lines, tenantRows); err != nil && err != io.EOF {
		return nil, err
	}
	for i := 0; i < len(lines); i += tallyLine {
		tenant, u, ok := decodeTenantUse(lines[i : i+tallyLine])
		if !ok {
			return nil, errTenantLine
		}
		all[tenant] = u
	}
	return all, nil
}

// TenantUse is what one tenant holds of the store.
type TenantUse struct {
	Tenant  string `json:"tenant_id"`
	Bytes   int64  `json:"stored_bytes"`
	Objects int64  `json:"stored_objects"`
	// Its own limit, where it has one.
	MaxBytes   int64 `json:"max_bytes,omitempty"`
	MaxObjects int64 `json:"max_objects,omitempty"`
}

// ErrTenantsUncounted says no recount has added the tenants up yet.
var ErrTenantsUncounted = errors.New("the tenants of this store have not been counted yet; a server does so when it starts")

// Tenants lists what each tenant holds, the largest first, room that is
// reserved but not filled yet included. A tenant with a limit of its own is
// listed even if it holds nothing.
func (d *Disk) Tenants() (list []TenantUse, err error) {
	defer d.heal(&err)
	if err = d.CheckIdentity(); err != nil {
		return nil, err
	}
	err = d.tallied(true, func(l *ledger) error {
		all := l.used // storage without file locks was just counted
		if l.file != nil {
			var err error
			if all, err = l.allTenants(); err != nil && !errors.Is(err, errTenantLine) {
				return err
			} else if err != nil {
				return ErrTenantsUncounted
			}
		}
		if !l.known {
			return ErrTenantsUncounted
		}
		own, err := l.own()
		if err != nil {
			return err
		}
		for tenant, u := range all {
			if len(tenant) == tenantName && (u.bytes > 0 || u.objects > 0) {
				list = append(list, TenantUse{Tenant: tenant, Bytes: u.bytes, Objects: u.objects, MaxBytes: own[tenant].Bytes, MaxObjects: own[tenant].Objects})
			}
		}
		for tenant, limit := range own {
			if u := all[tenant]; len(tenant) == tenantName && (u == nil || u.bytes == 0 && u.objects == 0) {
				list = append(list, TenantUse{Tenant: tenant, MaxBytes: limit.Bytes, MaxObjects: limit.Objects})
			}
		}
		return nil
	})
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		return a.Bytes > b.Bytes || a.Bytes == b.Bytes && (a.Objects > b.Objects || a.Objects == b.Objects && a.Tenant < b.Tenant)
	})
	return list, err
}

// TenantLimit is how many bytes and objects of a store of maximum bytes a
// tenant may hold that has no limit of its own.
func (d *Disk) TenantLimit(maximum int64) (bytes, objects int64) {
	return part(maximum, d.tenantPercent()), max(1, part(d.objectLimit(), d.tenantPercent()))
}

// Share is what a tenant or one partner of it holds, and the most it may
// hold. A limit of 0 says that nothing but the store itself limits it.
type Share struct {
	Bytes, Objects, MaxBytes, MaxObjects int64
}

// share is what the line of this name holds, and the most it may.
func (l *ledger) share(own map[string]TenantLimit, name string, percent, maximum int64) (s Share) {
	if u := l.holder(name); u != nil {
		s.Bytes, s.Objects = u.bytes, u.objects
	}
	bytes, objects, _ := shareOf(limitFor(own, name), percent, maximum, l.limit)
	if bytes < maximum {
		s.MaxBytes = bytes
	}
	if objects < l.limit {
		s.MaxObjects = objects
	}
	return s
}

// Shares says what one tenant holds of a store of maximum bytes, and what
// each of these partners of it does, in their order. Until a recount has
// added them up, counted is false and only the limits mean anything.
func (d *Disk) Shares(tenant string, partners []string, maximum int64) (whole Share, each []Share, counted bool, err error) {
	defer d.heal(&err)
	if err = d.CheckIdentity(); err != nil {
		return whole, nil, false, err
	}
	err = d.tallied(true, func(l *ledger) error {
		own, err := l.own()
		if err != nil {
			return err
		}
		whole, each = l.share(own, tenant, l.percent, maximum), make([]Share, len(partners))
		for i, partner := range partners {
			each[i] = l.share(own, tenant+"_"+partner, 100, maximum)
		}
		counted = l.known && l.partners
		return l.failed
	})
	return whole, each, counted, err
}
