package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Attention is a deterministic, permission-filtered list of things an
// operator should act on soon. It is computed from current rows at one
// database instant; it is not a log and never claims an item was handled.
type Attention struct {
	ObservedAt time.Time          `json:"observed_at"`
	Horizon    int64              `json:"horizon_seconds"`
	Sections   []AttentionSection `json:"sections"`
	// Storage says whose storage the caller may read about. The numbers
	// stand beside the files, so custody.Service.Attention fills in that
	// section; without it the section stays hidden.
	Storage StorageReach `json:"-"`
}

// StorageNearLimit is the section on who is about to fill its storage.
const StorageNearLimit = "storage_near_limit"

// StorageReach is whose storage an account may read about.
type StorageReach int

const (
	NoStorage StorageReach = iota
	PartnerStorage
	TenantStorage
)

// A section the caller may not read is listed with Visible=false and no
// items, so a missing permission is never mistaken for "nothing to do".
type AttentionSection struct {
	Kind      string          `json:"kind"`
	Visible   bool            `json:"visible"`
	Items     []AttentionItem `json:"items"`
	Truncated bool            `json:"truncated"`
}

type AttentionItem struct {
	ResourceID string    `json:"resource_id"`
	Label      string    `json:"label,omitempty"`
	At         time.Time `json:"at"`
	Detail     string    `json:"detail"`
}

// AttentionItems is how many items a section lists at most.
const AttentionItems = 20

func (s *Store) Attention(ctx context.Context, scope Scope, horizon time.Duration) (*Attention, error) {
	if horizon < time.Hour || horizon > 90*24*time.Hour || horizon%time.Second != 0 {
		return nil, ErrLimit
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.begin(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	out := &Attention{ObservedAt: now.UTC(), Horizon: int64(horizon / time.Second)}
	read := func(kind string, visible bool, query string, args ...any) error {
		section := AttentionSection{Kind: kind, Visible: visible, Items: []AttentionItem{}}
		if visible {
			rows, err := t.Tx.Query(ctx, query, append(args, AttentionItems+1)...)
			if err != nil {
				return err
			}
			for rows.Next() {
				var item AttentionItem
				if err = rows.Scan(&item.ResourceID, &item.Label, &item.At, &item.Detail); err != nil {
					rows.Close()
					return err
				}
				item.At = item.At.UTC()
				if len(section.Items) == AttentionItems {
					section.Truncated = true
					continue
				}
				section.Items = append(section.Items, item)
			}
			rows.Close()
			if err = rows.Err(); err != nil {
				return err
			}
		}
		out.Sections = append(out.Sections, section)
		return nil
	}
	// Credentials that stop working inside the horizon, or already stopped
	// but are not revoked. An expired credential silently breaks a partner.
	if err = read("credential_expiry", t.requireAccountManager() == nil,
		`SELECT actor_id::text,account_label,expires_at,CASE WHEN expires_at<=$1::timestamptz THEN 'expired' ELSE 'expires_soon' END
		 FROM credentials WHERE revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at<=$1::timestamptz+$2::bigint*interval '1 second'
		 ORDER BY expires_at,actor_id LIMIT $3`, now, int64(horizon/time.Second)); err != nil {
		return nil, err
	}
	// An active schedule whose due instant is past grace with no live lease
	// means no worker is running it: the next poll will record a missed window.
	if err = read("report_schedule_overdue", t.reportDefinitionAuthority() == nil,
		`SELECT schedule_id::text,'',next_due,CASE WHEN freightctl_partner_automation_paused(tenant_id,partner_id) THEN 'partner_automation_paused'
		  WHEN lease_owner IS NOT NULL THEN 'lease_expired' ELSE 'no_worker_claimed' END
		 FROM activity_report_schedules WHERE actor_id=$1 AND state='active'
		 AND next_due+(input_wire::jsonb->>'late_grace_seconds')::bigint*interval '1 second'<$2::timestamptz
		 AND (lease_owner IS NULL OR lease_until<=$2::timestamptz) ORDER BY next_due,schedule_id LIMIT $3`, t.Actor, now); err != nil {
		return nil, err
	}
	// Windows already journaled as missed inside the horizon, newest first.
	if err = read("report_windows_missed", t.reportDefinitionAuthority() == nil,
		`SELECT resource_id::text,'',happened_at,'missed '||(payload->>'missed')||' window(s)'
		 FROM events WHERE actor_id=$1 AND kind='ActivityReportScheduleWindowsMissed' AND happened_at>$2::timestamptz-$3::bigint*interval '1 second'
		 ORDER BY happened_at DESC,event_id LIMIT $4`, t.Actor, now, int64(horizon/time.Second)); err != nil {
		return nil, err
	}
	// Deliveries that need a person: ambiguous (the receiver may or may not
	// have the file), blocked, or waiting to retry. Same authority as status.
	// The detail ends with the delivery's closed reason code, such as
	// receiver_host_key_changed, so the list says why, not only that.
	if err = read("delivery_attention", t.Root == "/" && t.Has("read") && t.Has("deliver"),
		`SELECT delivery_id::text,'',next_at,state||' after '||attempts||' attempt(s)'||
		  coalesce(': '||CASE WHEN observation->>'code'~'^[a-z0-9_]{1,80}$' THEN observation->>'code' END,'')
		 FROM delivery_intents WHERE actor_id=$1 AND state IN ('ambiguous','blocked','retry')
		 ORDER BY CASE state WHEN 'ambiguous' THEN 0 WHEN 'blocked' THEN 1 ELSE 2 END,next_at,delivery_id LIMIT $2`, t.Actor); err != nil {
		return nil, err
	}
	// Files held, rejected or failed by intake checks under the caller's root,
	// matching the check list's visibility. Who manages intake also sees what
	// waits for a check in other accounts, but not what those were refused.
	if err = read("held_files", t.Has("write") || t.Has("check_run") || t.Has("check_release"),
		`SELECT c.file_id::text,'',e.happened_at,c.state||':'||c.code
		 FROM file_checks c JOIN events e ON e.tenant_id=c.tenant_id AND e.partner_id=c.partner_id AND e.event_id=c.changed_event_id
		 WHERE (c.actor_id=$1 AND c.binding->>'namespace_root'=$2 AND c.state IN ('held','rejected','failed') OR $3 AND c.actor_id<>$1 AND c.state IN ('held','failed'))
		 ORDER BY e.happened_at,c.file_id LIMIT $4`, t.Actor, t.Root, t.ActsOnChecks()); err != nil {
		return nil, err
	}
	// Expected partner files that have not arrived. An open collection past
	// its cutoff can never be claimed again, so without this it would sit
	// silently as "queued": the missing-file alarm. Same authority as the
	// collection list. Once an attempt failed, the detail ends with the
	// job's closed reason code, such as source_host_key_changed, so the
	// list says why the file is not here, not only that.
	if err = read("collection_missing", t.Has("workflow_manage") || t.Has("workflow_approve") || t.Has("workflow_execute"),
		`SELECT id::text,'',deadline_at,
		  CASE WHEN state IN ('queued','retry','reading') AND deadline_at<=$2::timestamptz THEN 'missed_deadline'
		       WHEN state IN ('queued','retry','reading') THEN 'deadline_soon' ELSE state END||' after '||attempts||' attempt(s)'||
		  CASE WHEN attempts>0 AND state IN ('retry','attention','expired') AND reason~'^[a-z_]{1,64}$' THEN ': '||reason ELSE '' END
		 FROM workflow_collection_jobs WHERE actor_id=$1 AND (
		  (state IN ('queued','retry','reading') AND deadline_at<=$2::timestamptz+$3::bigint*interval '1 second')
		  OR state='attention'
		  OR (state='expired' AND deadline_at>$2::timestamptz-$3::bigint*interval '1 second'))
		 ORDER BY CASE WHEN state IN ('queued','retry','reading') AND deadline_at<=$2::timestamptz THEN 0 WHEN state='expired' THEN 1 WHEN state='attention' THEN 2 ELSE 3 END,deadline_at,id LIMIT $4`,
		t.Actor, now, int64(horizon/time.Second)); err != nil {
		return nil, err
	}
	// Calendar-expected files that are late or did not arrive. A scheduled
	// arrival is a promise that a partner publishes by a cutoff; this is the
	// "expected arrival" end of the timeline. late: past the late boundary and
	// still unobserved. missed_deadline: the arrival cutoff passed but no
	// worker has recorded it yet (a stopped worker looks exactly like this).
	// missing: the cutoff was recorded with no eligible ready manifest.
	// trying: the last look at the source failed and the next one is due soon;
	// the detail ends with its reason code, such as source_host_key_changed, as it
	// does for missing. attention: the same, before schema 213, waiting for an
	// explicit retry. expired: the file
	// was ready but the run was never admitted before the execution cutoff.
	// Same authority as arrival status; only the caller's own arrivals. A
	// schedule name may hold 256 bytes and control characters; the label is
	// a display hint, so control characters become spaces and a long name is
	// cut to 31 characters and an ellipsis (at most 127 bytes).
	if err = read("arrival_missing", t.Has("workflow_manage") || t.Has("workflow_approve") || t.Has("workflow_execute"),
		`WITH a AS (
		  SELECT a.occurrence_id,regexp_replace(coalesce(s.definition->>'name',''),'[\x01-\x1f\x7f-\x9f]',' ','g') AS name,a.state,a.probes,a.reason,a.reason IN ('`+strings.Join(FailedLooks, "','")+`') AS failed,
		   (a.definition->>'late_after_at')::timestamptz AS late_at,(a.definition->>'arrival_deadline_at')::timestamptz AS cutoff,(a.definition->>'deadline_at')::timestamptz AS run_cutoff
		  FROM workflow_schedule_arrivals a JOIN workflow_schedules s ON (s.tenant_id,s.partner_id,s.actor_id,s.schedule_id,s.version)=(a.tenant_id,a.partner_id,a.actor_id,a.schedule_id,a.schedule_version)
		  WHERE a.actor_id=$1 AND a.state IN ('waiting','probing','attention','missing','expired')),
		 w AS (
		  SELECT occurrence_id,name,probes,
		   CASE WHEN state='attention' AND reason~'^[a-z_]{1,64}$' OR failed THEN ': '||reason ELSE '' END AS why,
		   CASE WHEN state IN ('waiting','probing','attention') AND cutoff<=$2::timestamptz THEN 'missed_deadline' WHEN state IN ('waiting','probing') AND late_at>$2::timestamptz THEN 'trying' WHEN state IN ('waiting','probing') THEN 'late' ELSE state END AS word,
		   CASE WHEN state IN ('waiting','probing') AND cutoff>$2::timestamptz THEN late_at WHEN state='expired' THEN run_cutoff ELSE cutoff END AS at
		  FROM a WHERE (state IN ('waiting','probing') AND (late_at<=$2::timestamptz OR failed)) OR state='attention'
		   OR (state='missing' AND cutoff>$2::timestamptz-$3::bigint*interval '1 second')
		   OR (state='expired' AND run_cutoff>$2::timestamptz-$3::bigint*interval '1 second'))
		 SELECT occurrence_id::text,CASE WHEN octet_length(name)<=128 THEN name ELSE left(name,31)||'…' END,at,word||' after '||probes||' probe(s)'||why FROM w
		 ORDER BY CASE word WHEN 'missed_deadline' THEN 0 WHEN 'missing' THEN 1 WHEN 'expired' THEN 2 WHEN 'attention' THEN 3 WHEN 'trying' THEN 4 ELSE 5 END,at,occurrence_id LIMIT $4`,
		t.Actor, now, int64(horizon/time.Second)); err != nil {
		return nil, err
	}
	// Partner certificates that stop being valid inside the horizon, or
	// already did, as the newest successful delivery over TLS to each
	// receiver address recorded them (FTPS, AS3, WebDAV, JetStream, OFTP2,
	// PeSIT, S3, Azure Blob, Cloud Storage, OneDrive/SharePoint, or
	// synchronous AS2 or AS4): the warning before deliveries start
	// failing with receiver_certificate_expired. The address is the caller's
	// own destination; same authority as deliveries. Listed last, so earlier
	// sections keep their positions.
	if err = read("partner_certificate_expiry", t.Root == "/" && t.Has("read") && t.Has("deliver"),
		`WITH latest AS (
		  SELECT DISTINCT ON (address) delivery_id,address,not_after FROM (
		   SELECT d.delivery_id,coalesce(d.definition->'ftps'->'destination'->>'address',d.definition->'dav'->'destination'->>'address',d.definition->'as2'->'target'->>'address',d.definition->'as4'->'destination'->>'address',d.definition->'jetstream'->'destination'->>'address',d.definition->'oftp2'->'destination'->>'address',d.definition->'pesit'->'destination'->>'address',
		     d.definition->'s3'->'destination'->>'address',d.definition->'azure_blob'->'destination'->>'address',d.definition->'gcs'->'destination'->>'address',
		     d.definition->'as3'->'destination'->>'address',d.definition->'graph_drive'->'destination'->>'address',d.definition->'as1'->'destination'->>'address') AS address,
		    (d.observation->>'receiver_certificate_not_after')::timestamptz AS not_after,e.happened_at
		   FROM delivery_intents d JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(d.tenant_id,d.partner_id,d.changed_event_id)
		   WHERE d.actor_id=$1 AND d.state='succeeded' AND (d.definition ? 'ftps' OR d.definition ? 'dav' OR d.definition ? 'as2' OR d.definition ? 'as4' OR d.definition ? 'jetstream' OR d.definition ? 'oftp2' OR d.definition ? 'pesit'
		    OR d.definition ? 's3' OR d.definition ? 'azure_blob' OR d.definition ? 'gcs' OR d.definition ? 'as3' OR d.definition ? 'graph_drive' OR d.definition ? 'as1')
		    AND d.observation->>'receiver_certificate_not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$') r
		  ORDER BY address,happened_at DESC,delivery_id)
		 SELECT delivery_id::text,address,not_after,CASE WHEN not_after<=$2::timestamptz THEN 'expired' ELSE 'expires_soon' END
		 FROM latest WHERE not_after<=$2::timestamptz+$3::bigint*interval '1 second'
		 ORDER BY not_after,delivery_id LIMIT $4`, t.Actor, now, int64(horizon/time.Second)); err != nil {
		return nil, err
	}
	// Guest sign-up requests waiting for a decision: those to the caller's
	// own forms, or every one for an account manager. A request left
	// undecided for seven days expires, so the soonest to expire come first.
	// Visible to anyone who holds or held a guest delegation (they may still
	// decline) and to account managers. Listed last, so earlier sections
	// keep their positions.
	var delegated bool
	if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM guest_delegations WHERE inviter_id=$1)`, t.Actor).Scan(&delegated); err != nil {
		return nil, err
	}
	manager := t.accountManager()
	if err = read("guest_registration_requests", delegated || manager,
		`SELECT request_id::text,name,expires_at,'waiting_for_decision' FROM guest_registration_requests
		 WHERE state='pending' AND expires_at>$1::timestamptz AND (inviter_id=$2 OR $3)
		 ORDER BY expires_at,request_id LIMIT $4`, now, t.Actor, manager); err != nil {
		return nil, err
	}
	// Accounts the partner's unused-accounts rule stops inside the horizon
	// unless they are used first, or has stopped already (migration 155):
	// the warning before a partner's people are refused at sign-in. The stop
	// time is the one sign-in compares with the clock: the earliest the
	// partner's or any of the account's groups' rules gives (migration 174). Account
	// managers are never stopped, so they are never listed. Visible to
	// account managers, who reactivate or revoke. Listed last, so earlier
	// sections keep their positions.
	if err = read("accounts_stopping", manager,
		`WITH s AS (
		  SELECT c.actor_id,c.account_label,freightctl_account_stops_at(c.tenant_id,c.partner_id,c.actor_id) AS stops
		  FROM credentials c
		  WHERE c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>$1::timestamptz)
		   AND NOT (c.namespace_root='/' AND c.permissions @> ARRAY['admin','accounts_manage']::text[]))
		 SELECT actor_id::text,account_label,stops,CASE WHEN stops<=$1::timestamptz THEN 'stopped' ELSE 'stops_unless_used' END FROM s
		 WHERE stops<=$1::timestamptz+$2::bigint*interval '1 second'
		 ORDER BY stops,actor_id LIMIT $3`, now, int64(horizon/time.Second)); err != nil {
		return nil, err
	}
	// Accounts whose stop notice could not be delivered (migration 168)
	// and that still stop on that date inside the horizon: the warning
	// never reached the person, so a manager should tell them another way
	// (a notice is never mailed twice for one stop date). A notice whose
	// account was used since (its stop date moved) or can no longer sign in
	// is not listed. The detail is the closed failure code.
	// Visible to account managers. Listed last, so earlier sections keep
	// their positions.
	if err = read("stop_notices_failed", manager,
		`SELECT n.actor_id::text,c.account_label,n.stops_at,coalesce(n.last_error,'relay_unanswered')
		 FROM account_stop_notices n
		 JOIN credentials c ON (c.tenant_id,c.partner_id,c.actor_id)=(n.tenant_id,n.partner_id,n.actor_id)
		 WHERE n.state='failed' AND n.stops_at>$1::timestamptz AND n.stops_at<=$1::timestamptz+$2::bigint*interval '1 second'
		  AND n.stops_at=freightctl_account_stops_at(n.tenant_id,n.partner_id,n.actor_id)
		  AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>$1::timestamptz)
		 ORDER BY n.stops_at,n.actor_id LIMIT $3`, now, int64(horizon/time.Second)); err != nil {
		return nil, err
	}
	// Who has used most of what it may store: the warning before a
	// partner's files are refused. A tenant administrator, who sets the
	// partners' limits, may read about the tenant and all of them, and an
	// administrator of a partner about that partner. Listed last, so earlier
	// sections keep their positions.
	if t.Root == "/" && t.Has("admin") {
		out.Storage = PartnerStorage
		if _, err = t.tenantAdministrator(ctx); err == nil {
			out.Storage = TenantStorage
		} else if !errors.Is(err, ErrForbidden) {
			return nil, err
		}
	}
	out.Sections = append(out.Sections, AttentionSection{Kind: StorageNearLimit, Items: []AttentionItem{}})
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}
