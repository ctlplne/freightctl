package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Stop notices (migration 168): before the unused-accounts rule stops an
// account with a notice address, an account manager's worker mails that
// address once, through the operator's relay, and records the outcome.

const (
	MinNoticeLeadDays = 1
	MaxNoticeLeadDays = 30
)

// AccountNoticeSettings says whether stop notices are on for the partner,
// how many days ahead of a stop they warn, and the relay they go through
// (its to stays empty: each notice goes to its account's own address).
type AccountNoticeSettings struct {
	LeadDays   *int              `json:"lead_days"`
	Mail       *NotificationMail `json:"mail,omitempty"`
	MailSHA256 string            `json:"mail_sha256,omitempty"`
	Revision   int64             `json:"revision"`
}

// AccountNoticeSettingsCommand turns notices on (lead days and a relay) or
// off (neither), naming the revision it replaces.
type AccountNoticeSettingsCommand struct {
	LeadDays         *int              `json:"lead_days"`
	Mail             *NotificationMail `json:"mail"`
	ExpectedRevision int64             `json:"expected_revision"`
}

type AccountNoticeSettingsResult struct {
	Settings AccountNoticeSettings `json:"settings"`
	Replayed bool                  `json:"replayed"`
}

// AccountStopNoticeJob is one claimed notice: whom it goes to, when the
// account stops, and the relay, or Superseded when it must not be sent
// (notices turned off, the account used since or no longer able to sign
// in, or its address changed).
type AccountStopNoticeJob struct {
	NoticeID   string
	AccountID  string
	Label      string
	StopsAt    time.Time
	Attempts   int
	Fence      int64
	Mail       *NotificationMail
	Superseded bool
}

// AccountStopNoticeOutcome is what one claim ended in: sent, queued (retry
// at RetryAt), failed or superseded. Error is a closed code, relay_refused
// or relay_unanswered, never the relay's own words.
type AccountStopNoticeOutcome struct {
	State   string
	Status  *int
	Error   *string
	RetryAt *time.Time
}

// validNoticeRelay checks a notice relay like a mail channel, except that
// its recipient stays empty.
func validNoticeRelay(m *NotificationMail) bool {
	if m == nil || m.To != "" {
		return false
	}
	relay := *m
	relay.To = m.From
	return ValidNotificationMail(&relay)
}

func (t *Transaction) noticeSettings(ctx context.Context, lock bool) (*AccountNoticeSettings, error) {
	s := &AccountNoticeSettings{}
	var lead *int16
	var mail []byte
	var sha *string
	query := `SELECT lead_days,mail,mail_sha256,revision FROM account_notice_settings`
	if lock {
		query += ` FOR UPDATE`
	}
	err := t.Tx.QueryRow(ctx, query).Scan(&lead, &mail, &sha, &s.Revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if lead != nil {
		days := int(*lead)
		s.LeadDays = &days
		s.Mail = &NotificationMail{}
		if json.Unmarshal(mail, s.Mail) != nil || !validNoticeRelay(s.Mail) || sha == nil {
			return nil, ErrState
		}
		s.MailSHA256 = *sha
	}
	return s, nil
}

// AccountNoticeSettingsStatus reads the partner's stop notice settings, as
// an account manager.
func (s *Store) AccountNoticeSettingsStatus(ctx context.Context, scope Scope) (*AccountNoticeSettings, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	settings, err := t.noticeSettings(ctx, false)
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return settings, t.Tx.Commit(ctx)
}

// SetAccountNoticeSettings turns stop notices on or off for the partner,
// as an account manager. Repeating the change that made the current
// revision answers it again; another stale revision is refused.
func (s *Store) SetAccountNoticeSettings(ctx context.Context, scope Scope, c AccountNoticeSettingsCommand) (*AccountNoticeSettingsResult, error) {
	on := c.LeadDays != nil
	if on != (c.Mail != nil) || c.ExpectedRevision < 0 || (!on && c.ExpectedRevision == 0) ||
		(on && (*c.LeadDays < MinNoticeLeadDays || *c.LeadDays > MaxNoticeLeadDays || !validNoticeRelay(c.Mail))) {
		return nil, ErrNoticeInput
	}
	var mail []byte
	var sha *string
	if on {
		var err error
		if mail, err = json.Marshal(c.Mail); err != nil {
			return nil, ErrNoticeInput
		}
		d := secure.Digest(mail)
		sha = &d
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	current, err := t.noticeSettings(ctx, true)
	if err != nil {
		return nil, err
	}
	same := (current.LeadDays == nil) == !on && (!on || (*current.LeadDays == *c.LeadDays && current.MailSHA256 == *sha))
	if current.Revision == c.ExpectedRevision+1 && same {
		return &AccountNoticeSettingsResult{Settings: *current, Replayed: true}, t.Tx.Commit(ctx)
	}
	if current.Revision != c.ExpectedRevision {
		return nil, ErrRevision
	}
	next := AccountNoticeSettings{LeadDays: c.LeadDays, Revision: c.ExpectedRevision + 1}
	if on {
		next.Mail, next.MailSHA256 = c.Mail, *sha
	}
	event, err := t.Append(ctx, "AccountNoticeSettingsChanged", t.Scope.Partner, map[string]any{"lead_days": c.LeadDays, "mail_sha256": sha, "revision": next.Revision})
	if err != nil {
		return nil, err
	}
	if next.Revision == 1 {
		_, err = t.Tx.Exec(ctx, `INSERT INTO account_notice_settings(tenant_id,partner_id,lead_days,mail,mail_sha256,revision,changed_by,changed_event_id) VALUES($1,$2,$3,$4,$5,1,$6,$7)`,
			t.Scope.Tenant, t.Scope.Partner, c.LeadDays, mail, sha, t.Actor, event)
	} else {
		_, err = t.Tx.Exec(ctx, `UPDATE account_notice_settings SET lead_days=$1,mail=$2,mail_sha256=$3,revision=$4,changed_by=$5,changed_event_id=$6`,
			c.LeadDays, mail, sha, next.Revision, t.Actor, event)
	}
	if err != nil {
		return nil, constraintError(err)
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return &AccountNoticeSettingsResult{Settings: next}, t.Tx.Commit(ctx)
}

// stopDate is when the unused-accounts rule stops each live account that
// is not an account manager (the same rule Attention shows).
const stopDate = `GREATEST(x.enabled_at,y.last_used_at)+make_interval(days=>x.inactive_days)`

// TickAccountStopNotices queues one notice for each account with a notice
// address that the rule stops inside the warning window and that has no
// notice for that stop date yet, as an account manager. It answers how many
// it queued.
func (s *Store) TickAccountStopNotices(ctx context.Context, scope Scope) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return 0, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return 0, err
	}
	settings, err := t.noticeSettings(ctx, false)
	if err != nil || settings.LeadDays == nil {
		return 0, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT c.actor_id::text,`+stopDate+`,encode(sha256(convert_to(a.address,'UTF8')),'hex')
		FROM credentials c
		JOIN account_inactivity_policies x ON (x.tenant_id,x.partner_id)=(c.tenant_id,c.partner_id) AND x.inactive_days IS NOT NULL
		JOIN account_notice_addresses a ON (a.tenant_id,a.partner_id,a.actor_id)=(c.tenant_id,c.partner_id,c.actor_id) AND a.address IS NOT NULL
		LEFT JOIN account_activity y ON (y.tenant_id,y.partner_id,y.actor_id)=(c.tenant_id,c.partner_id,c.actor_id)
		WHERE c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
		 AND NOT (c.namespace_root='/' AND c.permissions @> ARRAY['admin','accounts_manage']::text[])
		 AND `+stopDate+`>clock_timestamp() AND `+stopDate+`<=clock_timestamp()+make_interval(days=>$1)
		 AND NOT EXISTS(SELECT 1 FROM account_stop_notices n WHERE (n.tenant_id,n.partner_id,n.actor_id,n.stops_at)=(c.tenant_id,c.partner_id,c.actor_id,`+stopDate+`))
		ORDER BY 2,1 LIMIT 100`, *settings.LeadDays)
	if err != nil {
		return 0, err
	}
	type due struct {
		account string
		stops   time.Time
		sha     string
	}
	var list []due
	for rows.Next() {
		var d due
		if err = rows.Scan(&d.account, &d.stops, &d.sha); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, d)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return 0, err
	}
	for _, d := range list {
		notice := secure.NewID()
		event, err := t.Append(ctx, "AccountStopNoticeDue", notice, map[string]any{"notice_id": notice, "account_id": d.account,
			"stops_at": d.stops.UTC().Format("2006-01-02T15:04:05.000000Z"), "address_sha256": d.sha})
		if err != nil {
			return 0, err
		}
		if _, err = t.Tx.Exec(ctx, `INSERT INTO account_stop_notices(tenant_id,partner_id,notice_id,actor_id,stops_at,address_sha256,queued_by,state,created_event_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8)`, t.Scope.Tenant, t.Scope.Partner, notice, d.account, d.stops, d.sha, t.Actor, event); err != nil {
			return 0, constraintError(err)
		}
	}
	if err = t.Reauthorize(ctx); err != nil {
		return 0, err
	}
	return len(list), t.Tx.Commit(ctx)
}

// ClaimAccountStopNotice leases the oldest due notice for at most five
// minutes and raises its fence, as an account manager, rechecking that it
// still should be sent.
func (s *Store) ClaimAccountStopNotice(ctx context.Context, scope Scope, lease time.Duration) (*AccountStopNoticeJob, error) {
	if lease < time.Second || lease > 5*time.Minute {
		return nil, ErrNoticeInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	settings, err := t.noticeSettings(ctx, false)
	if err != nil {
		return nil, err
	}
	j := &AccountStopNoticeJob{}
	var queuedSHA string
	var address *string
	var current *time.Time
	err = t.Tx.QueryRow(ctx, `SELECT n.notice_id::text,n.actor_id::text,n.stops_at,n.address_sha256,n.attempts,n.fence,c.account_label,a.address,
		CASE WHEN c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()) AND NOT (c.namespace_root='/' AND c.permissions @> ARRAY['admin','accounts_manage']::text[])
		 THEN `+stopDate+` END
		FROM account_stop_notices n
		JOIN credentials c ON (c.tenant_id,c.partner_id,c.actor_id)=(n.tenant_id,n.partner_id,n.actor_id)
		LEFT JOIN account_notice_addresses a ON (a.tenant_id,a.partner_id,a.actor_id)=(n.tenant_id,n.partner_id,n.actor_id)
		LEFT JOIN account_inactivity_policies x ON (x.tenant_id,x.partner_id)=(n.tenant_id,n.partner_id) AND x.inactive_days IS NOT NULL
		LEFT JOIN account_activity y ON (y.tenant_id,y.partner_id,y.actor_id)=(n.tenant_id,n.partner_id,n.actor_id)
		WHERE n.state='queued' AND n.next_attempt_at<=clock_timestamp() AND (n.lease_until IS NULL OR n.lease_until<=clock_timestamp())
		ORDER BY n.next_attempt_at,n.created_at LIMIT 1 FOR UPDATE OF n SKIP LOCKED`).
		Scan(&j.NoticeID, &j.AccountID, &j.StopsAt, &queuedSHA, &j.Attempts, &j.Fence, &j.Label, &address, &current)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	j.Superseded = settings.LeadDays == nil || address == nil || secure.Digest([]byte(*address)) != queuedSHA || current == nil || !current.Equal(j.StopsAt)
	if !j.Superseded {
		relay := *settings.Mail
		relay.To = *address
		if !ValidNotificationMail(&relay) {
			return nil, ErrState
		}
		j.Mail = &relay
	}
	j.Fence++
	if _, err = t.Tx.Exec(ctx, `UPDATE account_stop_notices SET fence=$2,lease_until=clock_timestamp()+make_interval(secs=>$3) WHERE notice_id=$1`, j.NoticeID, j.Fence, lease.Seconds()); err != nil {
		return nil, constraintError(err)
	}
	return j, t.Tx.Commit(ctx)
}

// FinishAccountStopNotice records one claim's outcome under the job's
// fence, with its event, in one transaction. ErrConflict means the lease
// was lost.
func (s *Store) FinishAccountStopNotice(ctx context.Context, scope Scope, j *AccountStopNoticeJob, o AccountStopNoticeOutcome) error {
	attempts := j.Attempts
	kind := map[string]string{"queued": "AccountStopNoticeAttemptFailed", "sent": "AccountStopNoticeSent", "failed": "AccountStopNoticeFailed",
		"superseded": "AccountStopNoticeSuperseded"}[o.State]
	switch o.State {
	case "queued", "sent", "failed":
		attempts++
	case "superseded":
	default:
		return ErrNoticeInput
	}
	if o.Error != nil && *o.Error != "relay_refused" && *o.Error != "relay_unanswered" || (o.State == "queued") != (o.RetryAt != nil) {
		return ErrNoticeInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	event, err := t.Append(ctx, kind, j.NoticeID, map[string]any{"notice_id": j.NoticeID, "state": o.State, "attempts": attempts, "status": o.Status, "error": o.Error})
	if err != nil {
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE account_stop_notices SET state=$3,attempts=$4,last_status=$5,last_error=$6,outcome_event_id=$7,lease_until=NULL,
		next_attempt_at=coalesce($8::timestamptz,next_attempt_at) WHERE notice_id=$1 AND fence=$2 AND state='queued'`,
		j.NoticeID, j.Fence, o.State, attempts, o.Status, o.Error, event, o.RetryAt)
	if err != nil {
		return constraintError(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return t.Tx.Commit(ctx)
}

// AccountStopNotice is one stop notice as account managers see it: whose,
// for which stop date, and how mailing it went. LastError is a closed code
// (relay_refused, relay_unanswered), never the relay's own words, and the
// address itself is not shown here.
type AccountStopNotice struct {
	NoticeID      string     `json:"notice_id"`
	AccountID     string     `json:"account_id"`
	Label         string     `json:"label"`
	StopsAt       time.Time  `json:"stops_at"`
	QueuedAt      time.Time  `json:"queued_at"`
	State         string     `json:"state"`
	Attempts      int        `json:"attempts"`
	NextAttemptAt *time.Time `json:"next_attempt_at,omitempty"`
	LastStatus    *int       `json:"last_status,omitempty"`
	LastError     *string    `json:"last_error,omitempty"`
}

// AccountStopNoticePage is one page of notices, newest first. Next names
// the last notice on it when older ones follow.
type AccountStopNoticePage struct {
	Notices []AccountStopNotice `json:"notices"`
	Next    string              `json:"next,omitempty"`
}

// AccountStopNotices lists the partner's stop notices to an account
// manager, newest first, limit (1 to 100) at a time after the notice named
// by after. An after that is not one of this partner's notices is refused.
func (s *Store) AccountStopNotices(ctx context.Context, scope Scope, after string, limit int) (*AccountStopNoticePage, error) {
	if (after != "" && !ValidID(after)) || limit < 1 || limit > 100 {
		return nil, ErrNoticeInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	if after != "" {
		var known bool
		if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_stop_notices WHERE notice_id=$1)`, after).Scan(&known); err != nil {
			return nil, err
		}
		if !known {
			return nil, ErrNoticeInput
		}
	}
	rows, err := t.Tx.Query(ctx, `SELECT n.notice_id::text,n.actor_id::text,c.account_label,n.stops_at,n.created_at,n.state,n.attempts,
		CASE WHEN n.state='queued' THEN n.next_attempt_at END,n.last_status,n.last_error
		FROM account_stop_notices n JOIN credentials c ON (c.tenant_id,c.partner_id,c.actor_id)=(n.tenant_id,n.partner_id,n.actor_id)
		WHERE ($1='' OR (n.created_at,n.notice_id)<(SELECT a.created_at,a.notice_id FROM account_stop_notices a WHERE a.notice_id=nullif($1,'')::uuid))
		ORDER BY n.created_at DESC,n.notice_id DESC LIMIT $2`, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := &AccountStopNoticePage{Notices: []AccountStopNotice{}}
	for rows.Next() {
		var n AccountStopNotice
		if err = rows.Scan(&n.NoticeID, &n.AccountID, &n.Label, &n.StopsAt, &n.QueuedAt, &n.State, &n.Attempts, &n.NextAttemptAt, &n.LastStatus, &n.LastError); err != nil {
			rows.Close()
			return nil, err
		}
		n.StopsAt, n.QueuedAt = n.StopsAt.UTC(), n.QueuedAt.UTC()
		if n.NextAttemptAt != nil {
			at := n.NextAttemptAt.UTC()
			n.NextAttemptAt = &at
		}
		page.Notices = append(page.Notices, n)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(page.Notices) > limit {
		page.Next = page.Notices[limit-1].NoticeID
		page.Notices = page.Notices[:limit]
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return page, t.Tx.Commit(ctx)
}
