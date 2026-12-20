//go:build integration

package store

import (
	"errors"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestShareLinksIssueRetrieveLimitLockRecallAndDatabaseRefusals(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	// A sharer with ordinary read/write/list/deliver authority, and a reader
	// without deliver.
	sharerCredential := secure.Digest([]byte("share-sharer-credential"))
	sharerID := secure.NewID()
	if _, err := f.db.ChangeAccount(ctx, f.scope, "create-sharer", AccountCommand{Operation: "create", ID: sharerID, CredentialHash: sharerCredential,
		Policy: &AccountPolicy{Label: "sharer", Root: "/", Permissions: []string{"read", "write", "list", "deliver"}}}); err != nil {
		t.Fatal(err)
	}
	readerCredential := secure.Digest([]byte("share-reader-credential"))
	if _, err := f.db.ChangeAccount(ctx, f.scope, "create-reader", AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: readerCredential,
		Policy: &AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	sharer := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: sharerCredential}
	reader := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: readerCredential}
	accept := func(content string) *File {
		t.Helper()
		tx, err := f.db.Begin(ctx, sharer)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		file := &File{ID: secure.NewID(), Size: int64(len(content)), SHA256: secure.Digest([]byte(content)), Policy: "integrity-only-v1"}
		if err = tx.Accept(ctx, secure.NewID(), Meaning(file.Size, file.SHA256), file); err != nil {
			t.Fatal(err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return file
	}
	file := accept("quarterly manifest")
	in := ShareInput{FileID: file.ID, FileName: "manifest.csv", Recipient: "Acme receiving desk", ExpiresInSeconds: 3600, MaxDownloads: 2}

	for _, bad := range []ShareInput{
		{FileID: file.ID, FileName: "manifest.csv", Recipient: "line\nbreak", ExpiresInSeconds: 3600, MaxDownloads: 1},
		{FileID: file.ID, FileName: "manifest.csv", Recipient: " padded", ExpiresInSeconds: 3600, MaxDownloads: 1},
		{FileID: file.ID, FileName: "manifest.csv", Recipient: "x", ExpiresInSeconds: 60, MaxDownloads: 1},
		{FileID: file.ID, FileName: "manifest.csv", Recipient: "x", ExpiresInSeconds: 31 * 86400, MaxDownloads: 1},
		{FileID: file.ID, FileName: "manifest.csv", Recipient: "x", ExpiresInSeconds: 3600, MaxDownloads: 0},
		{FileID: file.ID, FileName: "manifest.csv", Recipient: "x", ExpiresInSeconds: 3600, MaxDownloads: 21},
		{FileID: "not-an-id", FileName: "manifest.csv", Recipient: "x", ExpiresInSeconds: 3600, MaxDownloads: 1},
		{FileID: file.ID, FileName: "../manifest.csv", Recipient: "x", ExpiresInSeconds: 3600, MaxDownloads: 1},
		{FileID: file.ID, FileName: "..", Recipient: "x", ExpiresInSeconds: 3600, MaxDownloads: 1},
		{FileID: file.ID, FileName: "tab\tname", Recipient: "x", ExpiresInSeconds: 3600, MaxDownloads: 1},
		{FileID: file.ID, Recipient: "x", ExpiresInSeconds: 3600, MaxDownloads: 1},
	} {
		if _, err := f.db.CreateShare(ctx, sharer, secure.NewID(), bad); !errors.Is(err, ErrShareInput) {
			t.Fatal("accepted invalid share", bad, err)
		}
	}
	if _, err := f.db.CreateShare(ctx, reader, "reader-share", in); !errors.Is(err, ErrForbidden) {
		t.Fatal("an account without deliver issued a link", err)
	}
	issue, err := f.db.CreateShare(ctx, sharer, "share-1", in)
	if err != nil || len(issue.Secret) != 64 || len(issue.Passcode) != 11 || issue.Replayed || issue.Share.Status != "available" || issue.Share.FileSHA256 != file.SHA256 {
		t.Fatal("issue", issue, err)
	}
	if again, err := f.db.CreateShare(ctx, sharer, "share-1", in); err != nil || !again.Replayed || again.Secret != "" || again.Passcode != "" || again.Share.ID != issue.Share.ID {
		t.Fatal("replay must not show secrets again", again, err)
	}
	changed := in
	changed.MaxDownloads = 3
	if _, err = f.db.CreateShare(ctx, sharer, "share-1", changed); !errors.Is(err, ErrConflict) {
		t.Fatal("changed replay", err)
	}

	// Presenting a link: the scope is the creator's recorded credential.
	open := func(id, secret string) (Scope, error) {
		d, ok := secure.ShareSecretDigest(secret)
		if !ok {
			return Scope{}, ErrShareNotFound
		}
		return f.db.ShareScope(ctx, f.scope.Tenant, f.scope.Partner, id, d)
	}
	if _, err = open(issue.Share.ID, secure.Digest([]byte("guess"))); !errors.Is(err, ErrShareNotFound) {
		t.Fatal("wrong secret", err)
	}
	if _, err = f.db.ShareScope(ctx, f.scope.Tenant, secure.NewID(), issue.Share.ID, secure.Digest([]byte(issue.Secret))); !errors.Is(err, ErrShareNotFound) {
		t.Fatal("other partner", err)
	}
	scope, err := open(issue.Share.ID, issue.Secret)
	if err != nil || scope.TokenHash != sharerCredential {
		t.Fatal("share scope", err)
	}
	start := func(scope Scope, id, passcode string) (*Share, string, *Transaction, error) {
		t.Helper()
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			return nil, "", nil, err
		}
		s, r, err := tx.AdmitShareRetrieval(ctx, id, passcode)
		if err != nil {
			tx.Tx.Rollback(ctx)
			return nil, "", nil, err
		}
		return s, r, tx, nil
	}
	stream := func(scope Scope, id, retrieval string) error {
		t.Helper()
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			return err
		}
		defer tx.Tx.Rollback(ctx)
		if err = tx.StartShareStream(ctx, id, retrieval); err != nil {
			return err
		}
		return tx.Tx.Commit(ctx)
	}
	if _, _, _, err = start(scope, issue.Share.ID, "0000-00000"); !errors.Is(err, ErrSharePasscode) {
		t.Fatal("wrong passcode", err)
	}
	s, retrieval, tx, err := start(scope, issue.Share.ID, issue.Passcode)
	if err != nil || s.Downloads != 1 || s.Failures != 0 {
		t.Fatal("first retrieval", s, err)
	}
	if err = tx.ShareReadable(ctx, issue.Share.ID, retrieval); !errors.Is(err, ErrShareUnavailable) {
		t.Fatal("bytes readable before the ticket was spent", err)
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = f.db.FinishShareRetrieval(ctx, scope, issue.Share.ID, retrieval, 0, file.Size); !errors.Is(err, ErrShareUnavailable) {
		t.Fatal("finished before starting", err)
	}
	if err = stream(scope, issue.Share.ID, secure.NewID()); !errors.Is(err, ErrShareTicket) {
		t.Fatal("unknown ticket", err)
	}
	if err = stream(scope, issue.Share.ID, retrieval); err != nil {
		t.Fatal("ticket", err)
	}
	if err = stream(scope, issue.Share.ID, retrieval); !errors.Is(err, ErrShareTicket) {
		t.Fatal("a ticket was spent twice", err)
	}
	tx, err = f.db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.ShareReadable(ctx, issue.Share.ID, retrieval); err != nil {
		t.Fatal(err)
	}
	tx.Tx.Rollback(ctx)
	if err = f.db.FinishShareRetrieval(ctx, scope, issue.Share.ID, retrieval, file.Size, file.Size); err != nil {
		t.Fatal(err)
	}
	if err = f.db.FinishShareRetrieval(ctx, scope, issue.Share.ID, retrieval, file.Size, file.Size); !errors.Is(err, ErrShareUnavailable) {
		t.Fatal("a retrieval finished twice", err)
	}
	// Typed loosely, the passcode still works.
	_, second, tx, err := start(scope, issue.Share.ID, " "+issue.Passcode[:5]+issue.Passcode[6:])
	if err != nil {
		t.Fatal("second retrieval", err)
	}
	tx.Tx.Commit(ctx)
	if err = stream(scope, issue.Share.ID, second); err != nil {
		t.Fatal(err)
	}
	if err = f.db.FinishShareRetrieval(ctx, scope, issue.Share.ID, second, 3, file.Size); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = start(scope, issue.Share.ID, issue.Passcode); !errors.Is(err, ErrShareUsedUp) {
		t.Fatal("download limit", err)
	}
	status, err := f.db.ShareStatus(ctx, sharer, issue.Share.ID)
	if err != nil || status.Status != "used_up" || status.Downloads != 2 || status.Completed != 1 || len(status.Retrievals) != 2 ||
		status.Retrievals[0].State != "completed" || status.Retrievals[0].BytesSent != file.Size || status.Retrievals[1].State != "interrupted" || status.Retrievals[1].BytesSent != 3 {
		t.Fatal("status distinguishes completed and interrupted retrievals", status, err)
	}
	if _, err = f.db.ShareStatus(ctx, f.scope, issue.Share.ID); !errors.Is(err, ErrShareNotFound) {
		t.Fatal("another account saw the link", err)
	}

	// Five wrong passcodes lock a link; then even the right one is refused.
	locked, err := f.db.CreateShare(ctx, sharer, "share-locked", ShareInput{FileID: file.ID, FileName: "manifest.csv", Recipient: "guessing target", ExpiresInSeconds: 600, MaxDownloads: 5})
	if err != nil {
		t.Fatal(err)
	}
	lscope, _ := open(locked.Share.ID, locked.Secret)
	for i := 1; i <= ShareMaxFailures; i++ {
		want := ErrSharePasscode
		if i == ShareMaxFailures {
			want = ErrShareLocked
		}
		if _, _, _, err = start(lscope, locked.Share.ID, "ZZZZZ-ZZZZZ"); !errors.Is(err, want) {
			t.Fatal("failure", i, err)
		}
	}
	if _, _, _, err = start(lscope, locked.Share.ID, locked.Passcode); !errors.Is(err, ErrShareLocked) {
		t.Fatal("locked link admitted the right passcode", err)
	}
	recalled, err := f.db.RecallShare(ctx, sharer, "recall-locked", locked.Share.ID)
	if err != nil || recalled.Share.Status != "recalled" || recalled.Share.Failures != 0 {
		t.Fatal("recall a locked link", recalled, err)
	}
	if again, err := f.db.RecallShare(ctx, sharer, "recall-locked", locked.Share.ID); err != nil || !again.Replayed {
		t.Fatal("recall replay", err)
	}
	if _, err = f.db.RecallShare(ctx, sharer, "recall-locked-2", locked.Share.ID); !errors.Is(err, ErrShareRecalled) {
		t.Fatal("double recall", err)
	}

	// A recall stops a retrieval at its next bounded read.
	live, err := f.db.CreateShare(ctx, sharer, "share-live", ShareInput{FileID: file.ID, FileName: "manifest.csv", Recipient: "streaming", ExpiresInSeconds: 600, MaxDownloads: 1})
	if err != nil {
		t.Fatal(err)
	}
	vscope, _ := open(live.Share.ID, live.Secret)
	_, inflight, tx, err := start(vscope, live.Share.ID, live.Passcode)
	if err != nil {
		t.Fatal(err)
	}
	tx.Tx.Commit(ctx)
	if err = stream(vscope, live.Share.ID, inflight); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.RecallShare(ctx, sharer, "recall-live", live.Share.ID); err != nil {
		t.Fatal(err)
	}
	tx, err = f.db.Begin(ctx, vscope)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.ShareReadable(ctx, live.Share.ID, inflight); !errors.Is(err, ErrShareRecalled) {
		t.Fatal("recalled link kept streaming", err)
	}
	tx.Tx.Rollback(ctx)
	if err = f.db.FinishShareRetrieval(ctx, vscope, live.Share.ID, inflight, 1, file.Size); err != nil {
		t.Fatal("interruption after recall", err)
	}

	// Expiry: the test database's owner backdates one link (the guard keeps
	// the runtime role from ever doing this).
	old, err := f.db.CreateShare(ctx, sharer, "share-expired", ShareInput{FileID: file.ID, FileName: "manifest.csv", Recipient: "too late", ExpiresInSeconds: 600, MaxDownloads: 1})
	if err != nil {
		t.Fatal(err)
	}
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	backdate, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`ALTER TABLE file_shares DISABLE TRIGGER file_share_guard`,
		`UPDATE file_shares SET created_at=clock_timestamp()-interval '1 hour',expires_at=clock_timestamp()-interval '1 second' WHERE share_id='` + old.Share.ID + `'`,
		`ALTER TABLE file_shares ENABLE TRIGGER file_share_guard`} {
		if _, err = backdate.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err = backdate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	escope, _ := open(old.Share.ID, old.Secret)
	if _, _, _, err = start(escope, old.Share.ID, old.Passcode); !errors.Is(err, ErrShareExpired) {
		t.Fatal("expired link admitted", err)
	}
	if st, err := f.db.ShareStatus(ctx, sharer, old.Share.ID); err != nil || st.Status != "expired" {
		t.Fatal("expired status", err)
	}

	// A ticket not spent within 60 seconds is refused; its download stays used.
	slow, err := f.db.CreateShare(ctx, sharer, "share-slow", ShareInput{FileID: file.ID, FileName: "manifest.csv", Recipient: "slow", ExpiresInSeconds: 600, MaxDownloads: 1})
	if err != nil {
		t.Fatal(err)
	}
	sscope, _ := open(slow.Share.ID, slow.Secret)
	_, stale, tx, err := start(sscope, slow.Share.ID, slow.Passcode)
	if err != nil {
		t.Fatal(err)
	}
	tx.Tx.Commit(ctx)
	if _, err = admin.Exec(ctx, `BEGIN;ALTER TABLE file_share_retrievals DISABLE TRIGGER file_share_retrieval_guard;UPDATE file_share_retrievals SET admitted_at=admitted_at-interval '61 seconds' WHERE retrieval_id='`+stale+`';ALTER TABLE file_share_retrievals ENABLE TRIGGER file_share_retrieval_guard;COMMIT`); err != nil {
		t.Fatal(err)
	}
	if err = stream(sscope, slow.Share.ID, stale); !errors.Is(err, ErrShareTicket) {
		t.Fatal("stale ticket", err)
	}

	// Rotating the creator's credential ends every link it made.
	rot, err := f.db.CreateShare(ctx, sharer, "share-rotate", ShareInput{FileID: file.ID, FileName: "manifest.csv", Recipient: "after rotation", ExpiresInSeconds: 600, MaxDownloads: 1})
	if err != nil {
		t.Fatal(err)
	}
	rscope, _ := open(rot.Share.ID, rot.Secret)

	// Database refusals, as the creator itself.
	raw := func(sql string, args ...any) error {
		tx, err := f.db.Begin(ctx, sharer)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Tx.Exec(ctx, sql, args...)
		tx.Tx.Rollback(ctx)
		return err
	}
	var pg *pgconn.PgError
	if err = raw(`UPDATE file_shares SET downloads=0,revision=revision+1 WHERE share_id=$1`, issue.Share.ID); !errors.As(err, &pg) || pg.Code != "23514" {
		t.Fatal("download count reset without event proof", err)
	}
	if err = raw(`INSERT INTO file_share_retrievals(tenant_id,partner_id,share_id,retrieval_id,ordinal,state,bytes_sent,admitted_event_id,admitted_at) SELECT tenant_id,partner_id,share_id,$2,2,'admitted',0,changed_event_id,clock_timestamp() FROM file_shares WHERE share_id=$1`, rot.Share.ID, secure.NewID()); !errors.As(err, &pg) || pg.Code != "23514" {
		t.Fatal("retrieval recorded without its counted share change", err)
	}
	if err = raw(`UPDATE file_share_retrievals SET state='completed',bytes_sent=0 WHERE retrieval_id=$1`, second); !errors.As(err, &pg) || pg.Code != "23514" {
		t.Fatal("finished retrieval rewritten", err)
	}
	// Another account cannot even see the row to change it.
	tx, err = f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	tag, err := tx.Tx.Exec(ctx, `UPDATE file_shares SET state='recalled' WHERE share_id=$1`, rot.Share.ID)
	tx.Tx.Rollback(ctx)
	if err != nil || tag.RowsAffected() != 0 {
		t.Fatal("another account changed a link", err)
	}

	if _, err = f.db.ChangeAccount(ctx, f.scope, "rotate-sharer", AccountCommand{Operation: "rotate", ID: sharerID, ExpectedRevision: 1, CredentialHash: secure.Digest([]byte("share-sharer-credential-2"))}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.Begin(ctx, rscope); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("a link outlived its creator's credential", err)
	}
	events, err := f.db.Events(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, e := range events {
		kinds[e.Kind]++
	}
	// Issue, retrieve and fail changes plus finished retrievals, all events.
	if kinds["FileShareChanged"] < 12 || kinds["FileShareRetrievalStarted"] != 3 || kinds["FileShareRetrievalFinished"] != 3 {
		t.Fatal("share events", kinds)
	}

	// Forgeries that bypass the Go checks and carry an exact, well-formed
	// event, but break one database rule each. A valid control beside each
	// proves the forging helper itself is sound, so every refusal belongs to
	// the one rule it names, not to an earlier gate.
	owner := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest([]byte("share-sharer-credential-2"))}
	attempt := func(scope Scope, work func(tx *Transaction) error) error {
		t.Helper()
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		return work(tx)
	}
	refused := func(name, code string, err error) {
		t.Helper()
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != code {
			t.Fatalf("%s was not refused with %s: %v", name, code, err)
		}
	}
	accepted := func(name string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("control %s: %v", name, err)
		}
	}
	current := func(tx *Transaction, id string) Share {
		t.Helper()
		r, err := scanShare(tx.Tx.QueryRow(ctx, `SELECT `+shareColumns+` FROM file_shares WHERE share_id=$1`, id))
		if err != nil {
			t.Fatal(err)
		}
		return r.Share
	}
	change := func(tx *Transaction, next Share, payload map[string]any) error {
		event, err := tx.Append(ctx, "FileShareChanged", next.ID, payload)
		if err != nil {
			return err
		}
		_, err = tx.Tx.Exec(ctx, `UPDATE file_shares SET downloads=$2,failures=$3,state=$4,operation=$5,revision=$6,changed_event_id=$7 WHERE share_id=$1`,
			next.ID, next.Downloads, next.Failures, next.State, next.LastOperation, next.Revision, event)
		return err
	}
	forged := func(id string, edit func(*Share), extra map[string]any) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			next := current(tx, id)
			next.Revision++
			next.Failures++
			next.LastOperation = "fail"
			edit(&next)
			retrieval := ""
			if next.LastOperation == "retrieve" {
				retrieval = secure.NewID()
			}
			payload := sharePayload(next, retrieval)
			for k, v := range extra {
				payload[k] = v
			}
			return change(tx, next, payload)
		}
	}
	target, err := f.db.CreateShare(ctx, owner, "share-forge", ShareInput{FileID: file.ID, FileName: "manifest.csv", Recipient: "forgeries", ExpiresInSeconds: 600, MaxDownloads: 3})
	if err != nil {
		t.Fatal(err)
	}
	id := target.Share.ID
	same := func(*Share) {}
	accepted("one wrong passcode", attempt(owner, forged(id, same, nil)))
	refused("an event with an extra key", "23514", attempt(owner, forged(id, same, map[string]any{"passcode": "K7M2Q-9XRTB"})))
	refused("a revision that skips one", "23514", attempt(owner, forged(id, func(s *Share) { s.Revision++ }, nil)))
	retrieve := func(s *Share) { s.LastOperation, s.Failures, s.Downloads = "retrieve", 0, s.Downloads+1 }
	accepted("one counted download", attempt(owner, forged(id, retrieve, nil)))
	refused("a download counted twice", "23514", attempt(owner, forged(id, func(s *Share) { retrieve(s); s.Downloads++ }, nil)))
	recall := func(s *Share) { s.LastOperation, s.State, s.Failures = "recall", "recalled", 0 }
	accepted("a recall", attempt(owner, forged(id, recall, nil)))
	refused("a recall that also counts a download", "23514", attempt(owner, forged(id, func(s *Share) { recall(s); s.Downloads++ }, nil)))

	// A download on an expired link, with otherwise exact proof.
	lapsed, err := f.db.CreateShare(ctx, owner, "share-forge-lapsed", ShareInput{FileID: file.ID, FileName: "manifest.csv", Recipient: "lapsed", ExpiresInSeconds: 600, MaxDownloads: 3})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(ctx, `BEGIN;ALTER TABLE file_shares DISABLE TRIGGER file_share_guard;UPDATE file_shares SET created_at=clock_timestamp()-interval '1 hour',expires_at=clock_timestamp()-interval '1 second' WHERE share_id='`+lapsed.Share.ID+`';ALTER TABLE file_shares ENABLE TRIGGER file_share_guard;COMMIT`); err != nil {
		t.Fatal(err)
	}
	refused("a download on an expired link", "23514", attempt(owner, forged(lapsed.Share.ID, retrieve, nil)))

	// Issuing: the same INSERT CreateShare makes, with an exact event.
	issueRaw := func(lifetime time.Duration) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			var credential, root string
			if err := tx.Tx.QueryRow(ctx, `SELECT token_hash,namespace_root FROM credentials WHERE actor_id=$1`, tx.Actor).Scan(&credential, &root); err != nil {
				return err
			}
			now, err := tx.DatabaseTime(ctx)
			if err != nil {
				return err
			}
			now = now.UTC().Truncate(time.Microsecond)
			sh := Share{ID: secure.NewID(), FileID: file.ID, FileSHA256: file.SHA256, FileSize: file.Size, FileName: "manifest.csv", Recipient: "raw", MaxDownloads: 1,
				CreatedAt: now, ExpiresAt: now.Add(lifetime), State: "active", Revision: 1, LastOperation: "issue"}
			event, err := tx.Append(ctx, "FileShareChanged", sh.ID, sharePayload(sh, ""))
			if err != nil {
				return err
			}
			_, err = tx.Tx.Exec(ctx, `INSERT INTO file_shares(tenant_id,partner_id,share_id,actor_id,credential_hash,namespace_root,authority_revision,file_id,file_sha256,file_size,file_name,recipient,secret_hash,passcode_hash,max_downloads,downloads,failures,created_at,expires_at,state,operation,revision,changed_event_id)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'manifest.csv','raw',$11,$12,1,0,0,$13,$14,'active','issue',1,$15)`,
				tx.Scope.Tenant, tx.Scope.Partner, sh.ID, tx.Actor, credential, root, tx.AuthorityRevision, sh.FileID, sh.FileSHA256, sh.FileSize,
				secure.Digest([]byte(secure.NewID())), secure.Digest([]byte(secure.NewID())), sh.CreatedAt, sh.ExpiresAt, event)
			return err
		}
	}
	accepted("a raw issue", attempt(owner, issueRaw(10*time.Minute)))
	refused("a link that expires in one minute", "23514", attempt(owner, issueRaw(time.Minute)))
	refused("a link from an account without deliver", "42501", attempt(reader, issueRaw(10*time.Minute)))

	// Retrievals: admitted only with a fresh counting change, started within
	// 60 seconds, completed only with every byte.
	admitRaw := func(admittedAgo string) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			next := current(tx, id)
			next.Revision, next.Failures, next.LastOperation, next.Downloads = next.Revision+1, 0, "retrieve", next.Downloads+1
			retrieval := secure.NewID()
			event, err := tx.Append(ctx, "FileShareChanged", id, sharePayload(next, retrieval))
			if err != nil {
				return err
			}
			if _, err = tx.Tx.Exec(ctx, `UPDATE file_shares SET downloads=$2,failures=0,operation='retrieve',revision=$3,changed_event_id=$4 WHERE share_id=$1`, id, next.Downloads, next.Revision, event); err != nil {
				return err
			}
			_, err = tx.Tx.Exec(ctx, `INSERT INTO file_share_retrievals(tenant_id,partner_id,share_id,retrieval_id,ordinal,state,bytes_sent,admitted_event_id,admitted_at) VALUES($1,$2,$3,$4,$5,'admitted',0,$6,clock_timestamp()-$7::interval)`,
				tx.Scope.Tenant, tx.Scope.Partner, id, retrieval, next.Downloads, event, admittedAgo)
			return err
		}
	}
	accepted("a fresh admission", attempt(owner, admitRaw("0 seconds")))
	refused("an admission dated two minutes ago", "23514", attempt(owner, admitRaw("2 minutes")))
	fscope, err := open(id, target.Secret)
	if err != nil {
		t.Fatal(err)
	}
	_, late, tx, err := start(fscope, id, target.Passcode)
	if err != nil {
		t.Fatal(err)
	}
	tx.Tx.Commit(ctx)
	_, onTime, tx, err := start(fscope, id, target.Passcode)
	if err != nil {
		t.Fatal(err)
	}
	tx.Tx.Commit(ctx)
	if _, err = admin.Exec(ctx, `BEGIN;ALTER TABLE file_share_retrievals DISABLE TRIGGER file_share_retrieval_guard;UPDATE file_share_retrievals SET admitted_at=admitted_at-interval '61 seconds' WHERE retrieval_id='`+late+`';ALTER TABLE file_share_retrievals ENABLE TRIGGER file_share_retrieval_guard;COMMIT`); err != nil {
		t.Fatal(err)
	}
	startRaw := func(retrieval string) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			event, err := tx.Append(ctx, "FileShareRetrievalStarted", id, map[string]any{"retrieval_id": retrieval})
			if err != nil {
				return err
			}
			_, err = tx.Tx.Exec(ctx, `UPDATE file_share_retrievals SET state='started',started_event_id=$3,started_at=clock_timestamp() WHERE share_id=$1 AND retrieval_id=$2`, id, retrieval, event)
			return err
		}
	}
	refused("a ticket spent after 61 seconds", "23514", attempt(owner, startRaw(late)))
	if err = stream(fscope, id, onTime); err != nil {
		t.Fatal(err)
	}
	// A first attempt streams from byte 0, so what it streamed in all
	// (bytes_total, migration 181) is what it sent.
	finishRaw := func(state string, sent int64) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			event, err := tx.Append(ctx, "FileShareRetrievalFinished", id, map[string]any{"retrieval_id": onTime, "state": state, "bytes_sent": sent, "bytes_total": sent})
			if err != nil {
				return err
			}
			_, err = tx.Tx.Exec(ctx, `UPDATE file_share_retrievals SET state=$3,bytes_sent=$4,bytes_total=$4,finished_event_id=$5,finished_at=clock_timestamp() WHERE share_id=$1 AND retrieval_id=$2`, id, onTime, state, sent, event)
			return err
		}
	}
	accepted("an interruption one byte short", attempt(owner, finishRaw("interrupted", file.Size-1)))
	refused("a completion one byte short", "23514", attempt(owner, finishRaw("completed", file.Size-1)))
}
