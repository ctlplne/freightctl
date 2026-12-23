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

// ErrTenantCapacity says the tenant holds as much as it may, while the store
// itself may have room. It is a kind of ErrCapacity.
var ErrTenantCapacity = fmt.Errorf("%w: this tenant holds as much as it may (--tenant-storage-percent, or its own storage-limit)", ErrCapacity)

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

// tenantOf names the tenant whose bytes a file of the store holds, also
// while they arrive or wait for a restart.
func tenantOf(name string) string {
	name = strings.TrimPrefix(name, incomingPrefix)
	if len(name) < 110 || !validName(name[:110]) {
		return ""
	}
	return name[:36]
}

// tenantUse is one tenant's line.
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
	return sealLine(fmt.Sprintf("%s set %s counted %t", tenantSet, set, counted))
}

func decodeTenantSet(b []byte) (set string, counted, ok bool) {
	line, ok := openLine(b)
	if !ok {
		return "", false, false
	}
	n, err := fmt.Sscanf(line, tenantSet+" set %s counted %t", &set, &counted)
	return set, counted, err == nil && n == 2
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
	set, counted, ok := decodeTenantSet(line)
	if !ok {
		return l.newTenants(h, nil, false)
	}
	if h.tenants.set != set {
		h.tenants = tenantIndex{set: set, at: map[string]int64{}, end: tenantRows}
	}
	l.index, l.known = &h.tenants, counted
	return nil
}

// newTenants writes all lines anew, under a new name.
func (l *ledger) newTenants(h *tallyHandle, use map[string]*tenantUse, counted bool) error {
	h.tenants = tenantIndex{set: secure.NewID(), at: map[string]int64{}, end: tenantRows}
	l.index, l.known, l.used, l.savedUse = &h.tenants, false, nil, nil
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
	l.known = true
	return nil
}

// tenant finds the line of the tenant a file belongs to, or nil if it
// belongs to none or the lines cannot be used.
func (l *ledger) tenant(name string) *tenantUse {
	tenant := tenantOf(name)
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
			l.known, l.damaged = false, true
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

func (l *ledger) add(name string, bytes, objects int64) {
	l.tally.add(bytes, objects)
	if u := l.tenant(name); u != nil {
		u.bytes, u.objects = u.bytes+bytes, u.objects+objects
		u.noted(l.pass, bytes, objects)
	}
}

func (l *ledger) subtract(name string, bytes, objects int64) {
	l.tally.subtract(bytes, objects)
	if u := l.tenant(name); u != nil {
		u.bytes, u.objects = max(0, u.bytes-bytes), max(0, u.objects-objects)
	}
}

func (l *ledger) noted(name string, bytes, objects int64) {
	l.tally.noted(bytes, objects)
	if u := l.tenant(name); u != nil {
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

// space says whether bytes more fit, into the store and into the part of
// it that the file's tenant may hold.
func (l *ledger) space(name string, bytes, maximum int64) error {
	if bytes > maximum-l.bytes {
		return ErrCapacity
	}
	if u, most, _ := l.limited(name, maximum); u != nil && maximum != unlimited && bytes > most-u.bytes {
		return ErrTenantCapacity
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
	if u, _, most := l.limited(name, maximum); u != nil && u.objects+max(objects, 1) > most {
		return ErrTenantCapacity
	}
	return nil
}

// limited finds the tenant's line and how much it may hold, if that is not
// everything.
func (l *ledger) limited(name string, maximum int64) (u *tenantUse, bytes, objects int64) {
	own, err := l.own()
	if err != nil {
		l.failed = err // so nothing is stored on a guess
		return nil, 0, 0
	}
	bytes, objects, limited := shareOf(own[tenantOf(name)], l.percent, maximum, l.limit)
	if !limited {
		return nil, 0, 0
	}
	return l.tenant(name), bytes, objects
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
			if u.bytes > 0 || u.objects > 0 {
				list = append(list, TenantUse{Tenant: tenant, Bytes: u.bytes, Objects: u.objects, MaxBytes: own[tenant].Bytes, MaxObjects: own[tenant].Objects})
			}
		}
		for tenant, limit := range own {
			if u := all[tenant]; u == nil || u.bytes == 0 && u.objects == 0 {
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
