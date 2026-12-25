package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"golang.org/x/text/unicode/norm"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// Secure forms. An owner publishes a form bound to an approved workflow
// version, an existing inbox folder, typed questions and file limits. Anyone
// holding the form's link may submit answers and one file. Each submission is
// received (answers and the file's declared name, size and SHA-256), then
// accepted (the exact bytes are stored, in the inbox or held by intake
// checks with their place in it reserved), then started (the form's workflow
// runs on those bytes, once released), every step under the owner's own
// current credential. Migrations 92 and 193 enforce each transition.
var (
	ErrFormInput    = errors.New("invalid secure form command")
	ErrFormNotFound = errors.New("secure form not found")
	ErrFormClosed   = errors.New("this form is closed or has expired")
	ErrFormFull     = errors.New("this form has received its maximum number of submissions")
	ErrFormAnswers  = errors.New("the form's answers are not valid")
	ErrFormFile     = errors.New("the file does not meet the form's limits")
	// ErrFormMaxBytesOverServer: a form may not promise a larger file than
	// the server it runs on stores (serve --max-file-bytes).
	ErrFormMaxBytesOverServer = errors.New("the form's largest file is more than this server stores")
	// ErrFormFileTooLarge: the declared file is larger than the server
	// stores, so it is refused before a submission is recorded.
	ErrFormFileTooLarge   = errors.New("the file is larger than this server stores")
	ErrFormWorkflow       = errors.New("the form's workflow is not an approved version you hold")
	ErrSubmissionNotFound = errors.New("form submission not found")
	ErrSubmissionState    = errors.New("this submission is not in the state that step needs")
	ErrSubmissionConflict = errors.New("that submission key was already used for different answers or a different file")
	// ErrSubmissionHeld: its file waits for intake checks and their release,
	// which then starts the workflow by itself.
	ErrSubmissionHeld  = errors.New("this submission's file is still held by intake checks; run them and release it, and its workflow starts")
	ErrFormUnavailable = errors.New("this form no longer has its owner's authority")
	ErrFormPasscode    = errors.New("the form's passcode was not accepted")
	ErrFormLocked      = errors.New("this form is locked for 15 minutes after five wrong passcodes in a row")
	ErrFormNotReady    = errors.New("this form's email is not confirmed sent yet")
)

const (
	FormMaxFields      = 24
	FormMaxOptions     = 32
	FormMaxSubmissions = 10000
	FormMaxDays        = 90
	FormMaxBytes       = int64(10) << 30
	FormUploadWindow   = time.Hour
	// Five wrong passcodes in a row lock a passcode form for 15 minutes.
	FormPasscodeFailures = 5
	FormPasscodeLockout  = 15 * time.Minute
	formListLimit        = 200
	formSubmissionPage   = 50
)

var (
	formFieldID   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	formExtension = regexp.MustCompile(`^\.[a-z0-9]{1,10}$`)
	formNumber    = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,14})(\.[0-9]{1,6})?$`)
	formDate      = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	formKinds     = []string{"text", "paragraph", "email", "number", "date", "choice", "checkbox"}
)

// FormField is one question. Text and paragraph answers are bounded by
// max_length characters; choice answers must be one of options.
type FormField struct {
	ID        string   `json:"id"`
	Label     string   `json:"label"`
	Kind      string   `json:"kind"`
	Required  bool     `json:"required"`
	MaxLength int      `json:"max_length,omitempty"`
	Options   []string `json:"options,omitempty"`
}

type FormWorkflow struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Hash    string `json:"hash"`
}

type FormInput struct {
	Title            string       `json:"title"`
	Instructions     string       `json:"instructions"`
	Fields           []FormField  `json:"fields"`
	Inbox            string       `json:"inbox"`
	MaxBytes         int64        `json:"max_bytes"`
	Extensions       []string     `json:"extensions"`
	Workflow         FormWorkflow `json:"workflow"`
	MaxSubmissions   int          `json:"max_submissions"`
	ExpiresInSeconds int64        `json:"expires_in_seconds"`
	// PasscodeRequired adds a passcode on top of the link, shown once at
	// publishing and sent to submitters separately.
	PasscodeRequired bool `json:"passcode_required,omitempty"`
	// MailTo asks freightctl to email the link to this address
	// (PublishMailedForm); the form stays shut until the relay takes it.
	MailTo string `json:"mail_to,omitempty"`
}

// Form is the owner's view. Status is derived: open, full, expired or closed.
type Form struct {
	ID             string       `json:"id"`
	Title          string       `json:"title"`
	Instructions   string       `json:"instructions"`
	Fields         []FormField  `json:"fields"`
	Inbox          string       `json:"inbox"`
	MaxBytes       int64        `json:"max_bytes"`
	Extensions     []string     `json:"extensions"`
	Workflow       FormWorkflow `json:"workflow"`
	MaxSubmissions int          `json:"max_submissions"`
	Submissions    int          `json:"submissions"`
	CreatedAt      time.Time    `json:"created_at"`
	ExpiresAt      time.Time    `json:"expires_at"`
	State          string       `json:"state"`
	Status         string       `json:"status"`
	Revision       int64        `json:"revision"`
	LastOperation  string       `json:"last_operation"`
	Recent         []Submission `json:"recent_submissions,omitempty"`
	// A passcode form counts wrong passcodes in a row; the fifth locks it
	// until LockedUntil.
	PasscodeRequired bool       `json:"passcode_required,omitempty"`
	PasscodeFailures int        `json:"passcode_failures,omitempty"`
	LockedUntil      *time.Time `json:"locked_until,omitempty"`
	// Mail is freightctl's own email of the link, shown only to the owner;
	// absent when the owner sends the link themselves.
	Mail         *ShareMail `json:"mail,omitempty"`
	passcodeHash string
}

// FormIssue is shown once: freightctl keeps only the link secret's digest.
type FormIssue struct {
	Form     Form   `json:"form"`
	Secret   string `json:"link_secret,omitempty"`
	Passcode string `json:"passcode,omitempty"`
	Replayed bool   `json:"replayed"`
	// notification is the Message-ID a mailed form's email carries.
	notification string
}

// MailNotification is the Message-ID recorded for a freshly mailed form,
// empty for one whose owner sends the link.
func (i *FormIssue) MailNotification() string { return i.notification }

type FormResult struct {
	Form     Form `json:"form"`
	Replayed bool `json:"replayed"`
}

// PublicForm is what a submitter sees: the questions and file limits, never
// the inbox, the workflow or the owner.
type PublicForm struct {
	ID           string      `json:"id"`
	Title        string      `json:"title"`
	Instructions string      `json:"instructions"`
	Fields       []FormField `json:"fields"`
	MaxBytes     int64       `json:"max_bytes"`
	Extensions   []string    `json:"extensions"`
	ExpiresAt    time.Time   `json:"expires_at"`
	// PasscodeRequired: the submitter must also give the form's passcode.
	PasscodeRequired bool `json:"passcode_required,omitempty"`
}

// SubmissionInput declares the file before its bytes arrive.
type SubmissionInput struct {
	Answers    json.RawMessage `json:"answers"`
	FileName   string          `json:"file_name"`
	FileSize   int64           `json:"file_size"`
	FileSHA256 string          `json:"file_sha256"`
	Passcode   string          `json:"-"`
}

type Submission struct {
	ID         string          `json:"id"`
	FormID     string          `json:"form_id"`
	Ordinal    int             `json:"ordinal"`
	Answers    json.RawMessage `json:"answers"`
	FileName   string          `json:"file_name"`
	FileSize   int64           `json:"file_size"`
	FileSHA256 string          `json:"file_sha256"`
	FileID     string          `json:"file_id,omitempty"`
	RunID      string          `json:"run_id,omitempty"`
	State      string          `json:"state"`
	ReceivedAt time.Time       `json:"received_at"`
	AcceptedAt *time.Time      `json:"accepted_at,omitempty"`
	StartedAt  *time.Time      `json:"started_at,omitempty"`
	// FileCheck is the state of the intake check that still holds the file:
	// held, running, passed, rejected or failed. Empty when nothing does.
	FileCheck string `json:"file_check,omitempty"`
}

// SubmissionReceipt is the submitter's view of their own submission.
type SubmissionReceipt struct {
	ID         string    `json:"id"`
	Ordinal    int       `json:"ordinal"`
	State      string    `json:"state"`
	FileName   string    `json:"file_name"`
	FileSize   int64     `json:"file_size"`
	FileSHA256 string    `json:"file_sha256"`
	ReceivedAt time.Time `json:"received_at"`
	Replayed   bool      `json:"replayed"`
}

func validFormText(s string, max int, lines bool) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > max || !norm.NFC.IsNormalString(s) {
		return false
	}
	for _, r := range s {
		// Bidirectional overrides and isolates can make text read differently
		// from what it is (the "Trojan Source" trick); refuse them outright.
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0xFEFF {
			return false
		}
		if unicode.IsControl(r) && !(lines && r == '\n') {
			return false
		}
	}
	return true
}

func normalizeFormFields(fields []FormField) ([]FormField, bool) {
	if len(fields) > FormMaxFields {
		return nil, false
	}
	out := make([]FormField, 0, len(fields))
	seen := map[string]bool{}
	for _, f := range fields {
		if !formFieldID.MatchString(f.ID) || seen[f.ID] || f.Label == "" || strings.TrimSpace(f.Label) != f.Label || !validFormText(f.Label, 120, false) || !slices.Contains(formKinds, f.Kind) {
			return nil, false
		}
		seen[f.ID] = true
		switch f.Kind {
		case "text":
			if f.MaxLength == 0 {
				f.MaxLength = 200
			}
			if f.MaxLength < 1 || f.MaxLength > 500 || f.Options != nil {
				return nil, false
			}
		case "paragraph":
			if f.MaxLength == 0 {
				f.MaxLength = 2000
			}
			if f.MaxLength < 1 || f.MaxLength > 5000 || f.Options != nil {
				return nil, false
			}
		case "choice":
			if f.MaxLength != 0 || len(f.Options) < 2 || len(f.Options) > FormMaxOptions {
				return nil, false
			}
			opts := map[string]bool{}
			for _, o := range f.Options {
				if o == "" || strings.TrimSpace(o) != o || !validFormText(o, 120, false) || opts[o] {
					return nil, false
				}
				opts[o] = true
			}
		default:
			if f.MaxLength != 0 || f.Options != nil {
				return nil, false
			}
		}
		out = append(out, f)
	}
	return out, true
}

func normalizeFormInput(in FormInput) (FormInput, bool) {
	fields, ok := normalizeFormFields(in.Fields)
	if !ok || in.Title == "" || strings.TrimSpace(in.Title) != in.Title || !validFormText(in.Title, 120, false) || !validFormText(in.Instructions, 2000, true) ||
		in.MaxBytes < 1 || in.MaxBytes > FormMaxBytes || len(in.Extensions) < 1 || len(in.Extensions) > 16 ||
		!ValidID(in.Workflow.ID) || in.Workflow.Version < 1 || !sha256Pattern.MatchString(in.Workflow.Hash) ||
		in.MaxSubmissions < 1 || in.MaxSubmissions > FormMaxSubmissions || in.ExpiresInSeconds < 3600 || in.ExpiresInSeconds > FormMaxDays*86400 {
		return in, false
	}
	inbox, err := vpath.Canonical(in.Inbox)
	if err != nil || inbox != in.Inbox || inbox == "/" || vpath.ControlPath(inbox) {
		return in, false
	}
	ext := slices.Clone(in.Extensions)
	slices.Sort(ext)
	for i, e := range ext {
		if !formExtension.MatchString(e) || (i > 0 && ext[i-1] == e) {
			return in, false
		}
	}
	in.Fields, in.Extensions = fields, ext
	return in, true
}

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// validateAnswers decodes the answers object strictly (no duplicate or
// unknown keys, no wrong types) against the form's fields and returns its
// canonical encoding. Values are kept as typed text: numbers stay decimal
// strings so no precision or leading zero is lost.
func validateAnswers(fields []FormField, raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > 32768 {
		return nil, ErrFormAnswers
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, ErrFormAnswers
	}
	byID := map[string]FormField{}
	for _, f := range fields {
		byID[f.ID] = f
	}
	out := map[string]any{}
	for dec.More() {
		k, err := dec.Token()
		key, ok := k.(string)
		if err != nil || !ok {
			return nil, ErrFormAnswers
		}
		f, known := byID[key]
		if _, dup := out[key]; !known || dup {
			return nil, ErrFormAnswers
		}
		var v any
		if err = dec.Decode(&v); err != nil {
			return nil, ErrFormAnswers
		}
		switch f.Kind {
		case "checkbox":
			b, ok := v.(bool)
			if !ok {
				return nil, ErrFormAnswers
			}
			out[key] = b
		default:
			s, ok := v.(string)
			if !ok || s == "" {
				return nil, ErrFormAnswers
			}
			switch f.Kind {
			case "text":
				ok = strings.TrimSpace(s) == s && validFormText(s, f.MaxLength, false)
			case "paragraph":
				ok = validFormText(s, f.MaxLength, true)
			case "email":
				a, err := mail.ParseAddress(s)
				ok = err == nil && a.Name == "" && a.Address == s && len(s) <= 254 && validFormText(s, 254, false) && strings.Count(s, "@") == 1 && strings.Contains(s[strings.IndexByte(s, '@'):], ".")
			case "number":
				ok = formNumber.MatchString(s) && s != "-0"
			case "date":
				_, err := time.Parse("2006-01-02", s)
				ok = formDate.MatchString(s) && err == nil
			case "choice":
				ok = slices.Contains(f.Options, s)
			}
			if !ok {
				return nil, ErrFormAnswers
			}
			out[key] = s
		}
	}
	if tok, err = dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, ErrFormAnswers
	}
	if _, err = dec.Token(); err != io.EOF {
		return nil, ErrFormAnswers
	}
	for _, f := range fields {
		if _, ok := out[f.ID]; f.Required && !ok {
			return nil, ErrFormAnswers
		}
		if b, ok := out[f.ID].(bool); f.Required && ok && !b {
			// A required checkbox is a consent: it must be ticked.
			return nil, ErrFormAnswers
		}
	}
	b, err := json.Marshal(out)
	return b, err
}

func validFormFileName(name string, extensions []string) bool {
	if name == "" || name == "." || name == ".." || utf8.RuneCountInString(name) > 255 || strings.ContainsAny(name, `/\`) || !validFormText(name, 255, false) || strings.TrimSpace(name) != name {
		return false
	}
	lower := strings.ToLower(name)
	for _, e := range extensions {
		if strings.HasSuffix(lower, e) && len(lower) > len(e) {
			return true
		}
	}
	return false
}

func formStatus(f *Form, now time.Time) string {
	switch {
	case f.State == "closed":
		return "closed"
	case !f.ExpiresAt.After(now):
		return "expired"
	case f.Submissions >= f.MaxSubmissions:
		return "full"
	}
	return "open"
}

const formColumns = `form_id::text,title,instructions,fields,inbox,max_bytes,extensions,workflow_id::text,workflow_version,workflow_hash,max_submissions,submissions,created_at,expires_at,state,revision,operation,coalesce(passcode_hash,''),passcode_failures,locked_until,clock_timestamp()`

func scanForm(row pgx.Row) (*Form, error) {
	var f Form
	var fields []byte
	var now time.Time
	err := row.Scan(&f.ID, &f.Title, &f.Instructions, &fields, &f.Inbox, &f.MaxBytes, &f.Extensions, &f.Workflow.ID, &f.Workflow.Version, &f.Workflow.Hash,
		&f.MaxSubmissions, &f.Submissions, &f.CreatedAt, &f.ExpiresAt, &f.State, &f.Revision, &f.LastOperation, &f.passcodeHash, &f.PasscodeFailures, &f.LockedUntil, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrFormNotFound
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(fields, &f.Fields) != nil {
		return nil, ErrIsolation
	}
	f.CreatedAt, f.ExpiresAt = f.CreatedAt.UTC(), f.ExpiresAt.UTC()
	f.PasscodeRequired = f.passcodeHash != ""
	if f.LockedUntil != nil {
		u := f.LockedUntil.UTC()
		f.LockedUntil = &u
	}
	f.Status = formStatus(&f, now)
	return &f, nil
}

func (t *Transaction) formEvent(ctx context.Context, f *Form, submission string) (string, error) {
	var fieldsDigest string
	fields, _ := json.Marshal(f.Fields)
	if err := t.Tx.QueryRow(ctx, `SELECT encode(sha256(convert_to($1::text::jsonb::text,'UTF8')),'hex')`, string(fields)).Scan(&fieldsDigest); err != nil {
		return "", err
	}
	payload := map[string]any{"form_id": f.ID, "title": f.Title, "inbox": f.Inbox, "fields_sha256": fieldsDigest, "extensions": f.Extensions, "max_bytes": f.MaxBytes,
		"workflow_id": f.Workflow.ID, "workflow_version": f.Workflow.Version, "workflow_hash": f.Workflow.Hash, "max_submissions": f.MaxSubmissions,
		"submissions": f.Submissions, "expires_at": f.ExpiresAt, "state": f.State, "operation": f.LastOperation, "revision": f.Revision, "submission_id": nil,
		"passcode_required": f.PasscodeRequired, "passcode_failures": f.PasscodeFailures, "locked_until": f.LockedUntil}
	if submission != "" {
		payload["submission_id"] = submission
	}
	return t.Append(ctx, "SecureFormChanged", f.ID, payload)
}

func (t *Transaction) formBegin(ctx context.Context, key string) error {
	if !ValidBrowserOperationKey(key) {
		return ErrFormInput
	}
	_, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":"+t.Actor+":forms")
	return err
}

func (t *Transaction) formReplay(ctx context.Context, key, meaning string, out any) (bool, error) {
	var prior string
	var result []byte
	err := t.Tx.QueryRow(ctx, `SELECT request_hash,result FROM secure_form_commands WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).Scan(&prior, &result)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if prior != meaning {
		return false, ErrConflict
	}
	if json.Unmarshal(result, out) != nil {
		return false, ErrIsolation
	}
	return true, nil
}

func (t *Transaction) formReceipt(ctx context.Context, key, meaning, form, event string, result any) error {
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO secure_form_commands(tenant_id,partner_id,actor_id,request_key,request_hash,form_id,event_id,result) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, form, event, b)
	return err
}

func (t *Transaction) requireFormOwner() error {
	if t.Root != "/" {
		return ErrForbidden
	}
	for _, p := range []string{"read", "write", "workflow_execute"} {
		if err := t.Require(p); err != nil {
			return err
		}
	}
	return nil
}

// PublishForm creates a form and returns its link secret once.
func (s *Store) PublishForm(ctx context.Context, scope Scope, key string, in FormInput) (*FormIssue, error) {
	if in.MailTo != "" {
		return nil, ErrFormInput
	}
	return s.publishForm(ctx, scope, key, in, "")
}

// PublishMailedForm creates a form that freightctl will email to in.MailTo:
// the form and its "sending" attempt commit together, and nobody can read,
// answer or try a passcode on it until SettleFormMail records the relay's
// acceptance. domain names the mail system in the Message-ID.
func (s *Store) PublishMailedForm(ctx context.Context, scope Scope, key string, in FormInput, domain string) (*FormIssue, error) {
	if !ValidMailAddress(in.MailTo) || !ValidMailAddress("links@"+domain) {
		return nil, ErrFormInput
	}
	return s.publishForm(ctx, scope, key, in, domain)
}

func (s *Store) publishForm(ctx context.Context, scope Scope, key string, in FormInput, domain string) (*FormIssue, error) {
	in, ok := normalizeFormInput(in)
	if !ok {
		return nil, ErrFormInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireFormOwner(); err != nil {
		return nil, err
	}
	if err = t.formBegin(ctx, key); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(in)
	meaning := secure.Digest(append([]byte("form-publish.v1\x00"), b...))
	var prior FormIssue
	if replayed, err := t.formReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		f, err := t.ownedForm(ctx, prior.Form.ID, false)
		if err != nil {
			return nil, err
		}
		return &FormIssue{Form: *f, Replayed: true}, t.Tx.Commit(ctx)
	}
	var approved, inbox bool
	if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM workflow_revisions WHERE workflow_id=$1 AND version=$2 AND definition_hash=$3 AND actor_id=$4 AND state='approved'),
		EXISTS(SELECT 1 FROM namespace_entries WHERE path=$5 AND kind='dir' AND NOT deleted)`, in.Workflow.ID, in.Workflow.Version, in.Workflow.Hash, t.Actor, in.Inbox).Scan(&approved, &inbox); err != nil {
		return nil, err
	}
	if !approved {
		return nil, ErrFormWorkflow
	}
	if !inbox {
		return nil, ErrNotFound
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	f := &Form{ID: secure.NewID(), Title: in.Title, Instructions: in.Instructions, Fields: in.Fields, Inbox: in.Inbox, MaxBytes: in.MaxBytes, Extensions: in.Extensions,
		Workflow: in.Workflow, MaxSubmissions: in.MaxSubmissions, CreatedAt: now, ExpiresAt: now.Add(time.Duration(in.ExpiresInSeconds) * time.Second),
		State: "active", Status: "open", Revision: 1, LastOperation: "publish", PasscodeRequired: in.PasscodeRequired}
	secret, secretDigest, passcode, _, err := secure.NewShareSecrets()
	if err != nil {
		return nil, err
	}
	defer secret.Close()
	passcode.Close()
	// The passcode is drawn only for a form that asks for one; freightctl
	// keeps its digest and shows it once.
	var formPasscode string
	var passcodeDigest *string
	if in.PasscodeRequired {
		code, digest, err := secure.NewFormPasscode()
		if err != nil {
			return nil, err
		}
		formPasscode = string(code.Bytes)
		code.Close()
		passcodeDigest = &digest
	}
	event, err := t.formEvent(ctx, f, "")
	if err != nil {
		return nil, err
	}
	fields, _ := json.Marshal(f.Fields)
	if _, err = t.Tx.Exec(ctx, `INSERT INTO secure_forms(tenant_id,partner_id,form_id,actor_id,credential_hash,authority_revision,title,instructions,fields,inbox,max_bytes,extensions,workflow_id,workflow_version,workflow_hash,passcode_hash,secret_hash,max_submissions,submissions,created_at,expires_at,state,operation,revision,changed_event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,0,$19,$20,'active','publish',1,$21)`,
		t.Scope.Tenant, t.Scope.Partner, f.ID, t.Actor, t.Scope.TokenHash, t.AuthorityRevision, f.Title, f.Instructions, fields, f.Inbox, f.MaxBytes, f.Extensions,
		f.Workflow.ID, f.Workflow.Version, f.Workflow.Hash, passcodeDigest, secretDigest, f.MaxSubmissions, f.CreatedAt, f.ExpiresAt, event); err != nil {
		return nil, err
	}
	if err = t.formReceipt(ctx, key, meaning, f.ID, event, FormIssue{Form: Form{ID: f.ID}}); err != nil {
		return nil, err
	}
	notification := ""
	if in.MailTo != "" {
		notification = "<" + secure.NewID() + "@" + domain + ">"
		started, err := t.Append(ctx, "SecureFormMailStarted", f.ID, map[string]string{"form_id": f.ID, "address": in.MailTo, "notification_id": notification})
		if err != nil {
			return nil, err
		}
		if _, err = t.Tx.Exec(ctx, `INSERT INTO secure_form_mails(tenant_id,partner_id,form_id,actor_id,address,notification_id,state,outcome,started_event_id)
			VALUES($1,$2,$3,$4,$5,$6,'sending','',$7)`, t.Scope.Tenant, t.Scope.Partner, f.ID, t.Actor, in.MailTo, notification, started); err != nil {
			return nil, err
		}
		f.Mail = &ShareMail{Address: in.MailTo, State: "sending"}
	}
	return &FormIssue{Form: *f, Secret: string(secret.Bytes), Passcode: formPasscode, notification: notification}, t.Tx.Commit(ctx)
}

func (t *Transaction) ownedForm(ctx context.Context, id string, lock bool) (*Form, error) {
	if !ValidID(id) {
		return nil, ErrFormNotFound
	}
	q := `SELECT ` + formColumns + ` FROM secure_forms WHERE form_id=$1 AND actor_id=$2`
	if lock {
		q += ` FOR UPDATE`
	}
	f, err := scanForm(t.Tx.QueryRow(ctx, q, id, t.Actor))
	if err != nil {
		return nil, err
	}
	if f.Mail, err = t.formMail(ctx, f.ID); err != nil {
		return nil, err
	}
	return f, nil
}

// formMail is the form's own email attempt, or nil when its owner sends the
// link themselves. Rows are visible only under the owner's own credential.
func (t *Transaction) formMail(ctx context.Context, id string) (*ShareMail, error) {
	m := &ShareMail{}
	err := t.Tx.QueryRow(ctx, `SELECT address,state,outcome FROM secure_form_mails WHERE form_id=$1`, id).Scan(&m.Address, &m.State, &m.Outcome)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return m, nil
}

// SettleFormMail records how the relay answered a form's email: "sent" with
// the relay's 250, or "recalled" (relay_refused, relay_unavailable,
// relay_ambiguous) after the form itself was closed. An attempt settles once.
func (s *Store) SettleFormMail(ctx context.Context, scope Scope, id, state, outcome string) error {
	if !ValidID(id) || state != "sent" && state != "recalled" {
		return ErrFormInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	settled, err := t.Append(ctx, "SecureFormMailSettled", id, map[string]string{"form_id": id, "state": state, "outcome": outcome})
	if err != nil {
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE secure_form_mails SET state=$2,outcome=$3,settled_event_id=$4 WHERE form_id=$1 AND state='sending'`, id, state, outcome, settled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrFormNotFound
	}
	return t.Tx.Commit(ctx)
}

// Forms lists the caller's forms, newest first.
func (s *Store) Forms(ctx context.Context, scope Scope) ([]Form, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	rows, err := t.Tx.Query(ctx, `SELECT `+formColumns+` FROM secure_forms WHERE actor_id=$1 ORDER BY created_at DESC,form_id LIMIT $2`, t.Actor, formListLimit)
	if err != nil {
		return nil, err
	}
	out := []Form{}
	for rows.Next() {
		f, err := scanForm(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, *f)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	// Each form's own email attempt, read in one query for the whole page.
	ids := make([]string, len(out))
	for i := range out {
		ids[i] = out[i].ID
	}
	mails, err := t.Tx.Query(ctx, `SELECT form_id::text,address,state,outcome FROM secure_form_mails WHERE form_id=ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, err
	}
	byForm := map[string]*ShareMail{}
	for mails.Next() {
		var id string
		m := &ShareMail{}
		if err = mails.Scan(&id, &m.Address, &m.State, &m.Outcome); err != nil {
			mails.Close()
			return nil, err
		}
		byForm[id] = m
	}
	mails.Close()
	if err = mails.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Mail = byForm[out[i].ID]
	}
	return out, t.Tx.Commit(ctx)
}

const submissionColumns = `submission_id::text,form_id::text,ordinal,answers,file_name,file_size,file_sha256,coalesce(file_id::text,''),coalesce(run_id::text,''),state,received_at,accepted_at,started_at,
	CASE WHEN state='accepted' THEN coalesce((SELECT c.state FROM file_checks c WHERE c.file_id=secure_form_submissions.file_id AND c.state<>'released'),'') ELSE '' END`

func scanSubmission(row pgx.Row) (*Submission, error) {
	var s Submission
	var answers []byte
	err := row.Scan(&s.ID, &s.FormID, &s.Ordinal, &answers, &s.FileName, &s.FileSize, &s.FileSHA256, &s.FileID, &s.RunID, &s.State, &s.ReceivedAt, &s.AcceptedAt, &s.StartedAt, &s.FileCheck)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrSubmissionNotFound
	}
	if err != nil {
		return nil, err
	}
	s.Answers = answers
	s.ReceivedAt = s.ReceivedAt.UTC()
	for _, p := range []*time.Time{s.AcceptedAt, s.StartedAt} {
		if p != nil {
			*p = p.UTC()
		}
	}
	return &s, nil
}

// FormStatus reads one form with its most recent submissions.
func (s *Store) FormStatus(ctx context.Context, scope Scope, id string) (*Form, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	f, err := t.ownedForm(ctx, id, false)
	if err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+submissionColumns+` FROM secure_form_submissions WHERE form_id=$1 ORDER BY ordinal DESC LIMIT $2`, id, formSubmissionPage)
	if err != nil {
		return nil, err
	}
	f.Recent = []Submission{}
	for rows.Next() {
		sub, err := scanSubmission(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		f.Recent = append(f.Recent, *sub)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return f, t.Tx.Commit(ctx)
}

// FormSubmissions pages through a form's submissions in ordinal order after
// the given ordinal, for export.
func (s *Store) FormSubmissions(ctx context.Context, scope Scope, id string, after, limit int) (*Form, []Submission, error) {
	if after < 0 || limit < 1 || limit > 500 {
		return nil, nil, ErrFormInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, nil, err
	}
	defer t.Tx.Rollback(ctx)
	f, err := t.ownedForm(ctx, id, false)
	if err != nil {
		return nil, nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+submissionColumns+` FROM secure_form_submissions WHERE form_id=$1 AND ordinal>$2 ORDER BY ordinal LIMIT $3`, id, after, limit)
	if err != nil {
		return nil, nil, err
	}
	out := []Submission{}
	for rows.Next() {
		sub, err := scanSubmission(rows)
		if err != nil {
			rows.Close()
			return nil, nil, err
		}
		out = append(out, *sub)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, nil, err
	}
	return f, out, t.Tx.Commit(ctx)
}

// CloseForm stops a form from accepting anything new. Submissions already
// started keep their runs; a received submission can no longer be accepted.
func (s *Store) CloseForm(ctx context.Context, scope Scope, key, id string) (*FormResult, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.formBegin(ctx, key); err != nil {
		return nil, err
	}
	meaning := secure.Digest([]byte("form-close.v1\x00" + id))
	var prior FormResult
	if replayed, err := t.formReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		f, err := t.ownedForm(ctx, id, false)
		if err != nil {
			return nil, err
		}
		return &FormResult{Form: *f, Replayed: true}, t.Tx.Commit(ctx)
	}
	f, err := t.ownedForm(ctx, id, true)
	if err != nil {
		return nil, err
	}
	if f.State != "active" {
		return nil, ErrFormClosed
	}
	f.State, f.LastOperation, f.Revision = "closed", "close", f.Revision+1
	event, err := t.formEvent(ctx, f, "")
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE secure_forms SET state='closed',operation='close',revision=$2,changed_event_id=$3 WHERE form_id=$1`, id, f.Revision, event); err != nil {
		return nil, err
	}
	if err = t.formReceipt(ctx, key, meaning, id, event, FormResult{Form: Form{ID: id}}); err != nil {
		return nil, err
	}
	f, err = t.ownedForm(ctx, id, false)
	if err != nil {
		return nil, err
	}
	return &FormResult{Form: *f}, t.Tx.Commit(ctx)
}

// FormScope resolves a form link to its owner's credential, so the
// submitter's requests run under the owner's own current authority. A changed
// authority then fails authentication, and so does a changed credential that
// the partner's link rule does not cover (link_grace.go).
func (s *Store) FormScope(ctx context.Context, tenant, partner, id, secretDigest string) (Scope, error) {
	if !ValidID(tenant) || !ValidID(partner) || !ValidID(id) || len(secretDigest) != 64 {
		return Scope{}, ErrFormNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	scope := Scope{Tenant: tenant, Partner: partner, ShareSecretHash: secretDigest}
	tx, err := s.scopedTransaction(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return Scope{}, err
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `SELECT credential_hash,authority_revision,actor_id::text FROM secure_forms WHERE form_id=$1 AND secret_hash=$2`, id, secretDigest).Scan(&scope.TokenHash, &scope.AuthorityRevision, &scope.Creator)
	if errors.Is(err, pgx.ErrNoRows) {
		return Scope{}, ErrFormNotFound
	}
	if err != nil {
		return Scope{}, err
	}
	return scope, tx.Commit(ctx)
}

// openForm reads a form for a submitter (already authenticated as the owner
// through FormScope) and refuses one that is closed, expired or full, or
// whose email freightctl has not yet handed to the relay.
func (t *Transaction) openForm(ctx context.Context, id string, lock bool) (*Form, error) {
	f, err := t.ownedForm(ctx, id, lock)
	if err != nil {
		return nil, err
	}
	if err = t.requireFormOwner(); err != nil {
		return nil, err
	}
	switch f.Status {
	case "closed", "expired":
		return nil, ErrFormClosed
	case "full":
		return nil, ErrFormFull
	}
	if f.Mail != nil && f.Mail.State == "sending" {
		return nil, ErrFormNotReady
	}
	return f, nil
}

func (t *Transaction) PublicForm(ctx context.Context, id string) (*PublicForm, error) {
	f, err := t.openForm(ctx, id, false)
	if err != nil {
		return nil, err
	}
	return &PublicForm{ID: f.ID, Title: f.Title, Instructions: f.Instructions, Fields: f.Fields, MaxBytes: f.MaxBytes, Extensions: f.Extensions, ExpiresAt: f.ExpiresAt,
		PasscodeRequired: f.PasscodeRequired}, nil
}

func submissionRequestHash(form, key string) string {
	return secure.Digest([]byte("form-submission.v1\x00" + form + "\x00" + key))
}

// ReceiveSubmission validates the answers and the declared file and records
// the submission, counting it against the form in the same transaction. The
// same key with the same answers and declaration returns the original
// submission; with anything different it is a conflict. A passcode form
// first checks the passcode like a combination lock under the link's key: a
// wrong one is counted and committed (ErrFormPasscode), the fifth in a row
// locks the form for FormPasscodeLockout (ErrFormLocked), and while it is
// locked even the right passcode is refused.
func (t *Transaction) ReceiveSubmission(ctx context.Context, formID, key string, in SubmissionInput) (*SubmissionReceipt, error) {
	if !ValidBrowserOperationKey(key) {
		return nil, ErrFormInput
	}
	f, err := t.ownedForm(ctx, formID, true)
	if err != nil {
		return nil, err
	}
	if err = t.requireFormOwner(); err != nil {
		return nil, err
	}
	// A form freightctl was asked to email opens only once the relay took
	// the email; until then not even a passcode is judged or counted.
	if f.Mail != nil && f.Mail.State == "sending" {
		if f.Status == "closed" || f.Status == "expired" {
			return nil, ErrFormClosed
		}
		return nil, ErrFormNotReady
	}
	if f.PasscodeRequired {
		now, err := t.DatabaseTime(ctx)
		if err != nil {
			return nil, err
		}
		if f.LockedUntil != nil && now.Before(*f.LockedUntil) {
			return nil, ErrFormLocked
		}
		digest, ok := secure.FormPasscodeDigest(in.Passcode)
		if !ok || !secure.EqualDigest(digest, f.passcodeHash) {
			if f.State != "active" {
				return nil, ErrFormPasscode
			}
			return nil, t.countFormPasscodeFailure(ctx, f, now)
		}
	}
	answers, err := validateAnswers(f.Fields, in.Answers)
	if err != nil {
		return nil, err
	}
	if !sha256Pattern.MatchString(in.FileSHA256) || in.FileSize < 0 || !validFormFileName(in.FileName, f.Extensions) {
		return nil, ErrFormFile
	}
	if in.FileSize > f.MaxBytes {
		return nil, ErrFormFile
	}
	request := submissionRequestHash(formID, key)
	prior, err := scanSubmission(t.Tx.QueryRow(ctx, `SELECT `+submissionColumns+` FROM secure_form_submissions WHERE form_id=$1 AND request_hash=$2`, formID, request))
	if err == nil {
		if !jsonEqual(prior.Answers, answers) || prior.FileName != in.FileName || prior.FileSize != in.FileSize || prior.FileSHA256 != in.FileSHA256 {
			return nil, ErrSubmissionConflict
		}
		return &SubmissionReceipt{ID: prior.ID, Ordinal: prior.Ordinal, State: prior.State, FileName: prior.FileName, FileSize: prior.FileSize, FileSHA256: prior.FileSHA256, ReceivedAt: prior.ReceivedAt, Replayed: true}, nil
	}
	if !errors.Is(err, ErrSubmissionNotFound) {
		return nil, err
	}
	switch f.Status {
	case "closed", "expired":
		return nil, ErrFormClosed
	case "full":
		return nil, ErrFormFull
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	id := secure.NewID()
	// A counted submission clears any count of wrong passcodes.
	f.Submissions, f.LastOperation, f.Revision, f.PasscodeFailures, f.LockedUntil = f.Submissions+1, "submit", f.Revision+1, 0, nil
	event, err := t.formEvent(ctx, f, id)
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE secure_forms SET submissions=$2,operation='submit',revision=$3,changed_event_id=$4,passcode_failures=0,locked_until=NULL WHERE form_id=$1`, formID, f.Submissions, f.Revision, event); err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO secure_form_submissions(tenant_id,partner_id,submission_id,form_id,ordinal,request_hash,answers,file_name,file_size,file_sha256,state,received_event_id,received_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'received',$11,$12)`, t.Scope.Tenant, t.Scope.Partner, id, formID, f.Submissions, request, answers, in.FileName, in.FileSize, in.FileSHA256, event, now); err != nil {
		return nil, err
	}
	return &SubmissionReceipt{ID: id, Ordinal: f.Submissions, State: "received", FileName: in.FileName, FileSize: in.FileSize, FileSHA256: in.FileSHA256, ReceivedAt: now}, nil
}

// countFormPasscodeFailure records one wrong passcode with its exact event
// and commits it, so guessing is counted even though the request fails. The
// fifth in a row locks the form; a count that reached five starts again once
// the lock has passed.
func (t *Transaction) countFormPasscodeFailure(ctx context.Context, f *Form, now time.Time) error {
	f.PasscodeFailures++
	if f.PasscodeFailures > FormPasscodeFailures {
		f.PasscodeFailures = 1
	}
	f.LockedUntil = nil
	if f.PasscodeFailures == FormPasscodeFailures {
		until := now.UTC().Add(FormPasscodeLockout).Truncate(time.Microsecond)
		f.LockedUntil = &until
	}
	f.LastOperation, f.Revision = "fail", f.Revision+1
	event, err := t.formEvent(ctx, f, "")
	if err != nil {
		return err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE secure_forms SET passcode_failures=$2,locked_until=$3,operation='fail',revision=$4,changed_event_id=$5 WHERE form_id=$1`,
		f.ID, f.PasscodeFailures, f.LockedUntil, f.Revision, event); err != nil {
		return err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return err
	}
	if f.LockedUntil != nil {
		return ErrFormLocked
	}
	return ErrFormPasscode
}

func jsonEqual(a, b json.RawMessage) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	ab, _ := json.Marshal(x)
	bb, _ := json.Marshal(y)
	return bytes.Equal(ab, bb)
}

// FormSubmission reads one submission of a form for its submitter's next
// step (already authenticated as the owner through FormScope).
func (t *Transaction) FormSubmission(ctx context.Context, formID, id string, lock bool) (*Form, *Submission, error) {
	if !ValidID(id) {
		return nil, nil, ErrSubmissionNotFound
	}
	f, err := t.ownedForm(ctx, formID, lock)
	if err != nil {
		return nil, nil, err
	}
	q := `SELECT ` + submissionColumns + ` FROM secure_form_submissions WHERE form_id=$1 AND submission_id=$2`
	if lock {
		q += ` FOR UPDATE`
	}
	sub, err := scanSubmission(t.Tx.QueryRow(ctx, q, formID, id))
	return f, sub, err
}

// SubmissionPath is where an accepted submission's bytes are published: a
// new name inside the form's inbox that cannot collide with another
// submission's.
func SubmissionPath(f *Form, s *Submission) string {
	return f.Inbox + "/" + strconv.Itoa(s.Ordinal) + "-" + s.ID[:8] + "-" + s.FileName
}

// AcceptedSubmission finds the submission that waits for its workflow with
// this file: accepted, not started. Both answers are empty when there is none.
func (t *Transaction) AcceptedSubmission(ctx context.Context, file string) (form, id string, err error) {
	if !ValidID(file) {
		return "", "", ErrNotFound
	}
	err = t.Tx.QueryRow(ctx, `SELECT form_id::text,submission_id::text FROM secure_form_submissions WHERE file_id=$1 AND state='accepted' LIMIT 1`, file).Scan(&form, &id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil
	}
	return form, id, err
}

// SubmissionPatience is how long a submission waits for its file (migration
// 196 enforces it too).
const SubmissionPatience = 24 * time.Hour

// FileDue is when the submission stops waiting for its file.
func (s *Submission) FileDue() time.Time { return s.ReceivedAt.Add(SubmissionPatience) }

// SubmissionAcceptable says whether a submission may still get its file: it
// has none yet, its form is open and its time to send it is not over.
func (t *Transaction) SubmissionAcceptable(ctx context.Context, f *Form, sub *Submission) error {
	if sub.State != "received" {
		return ErrSubmissionState
	}
	if f.State != "active" || f.Status == "expired" {
		return ErrFormClosed
	}
	var late bool
	if err := t.Tx.QueryRow(ctx, `SELECT $1::timestamptz<=clock_timestamp()`, sub.FileDue()).Scan(&late); err != nil {
		return err
	}
	if late {
		return ErrSubmissionState
	}
	return nil
}

// AcceptSubmission records that the submission's exact declared bytes are
// stored, at path or held by intake checks until a release puts them there,
// inside the caller's transaction.
func (t *Transaction) AcceptSubmission(ctx context.Context, formID, id, fileID, path string) error {
	f, sub, err := t.FormSubmission(ctx, formID, id, true)
	if err != nil {
		return err
	}
	if err = t.SubmissionAcceptable(ctx, f, sub); err != nil {
		return err
	}
	event, err := t.Append(ctx, "SecureFormSubmissionAccepted", formID, map[string]any{"submission_id": id, "file_id": fileID, "path": path})
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `UPDATE secure_form_submissions SET state='accepted',file_id=$2,accepted_event_id=$3,accepted_at=clock_timestamp() WHERE submission_id=$1`, id, fileID, event)
	return err
}

// StartSubmission records the workflow run started for an accepted
// submission, inside the caller's transaction.
func (t *Transaction) StartSubmission(ctx context.Context, formID, id, runID string) error {
	_, sub, err := t.FormSubmission(ctx, formID, id, true)
	if err != nil {
		return err
	}
	if sub.State == "started" && sub.RunID == runID {
		return nil
	}
	if sub.State != "accepted" {
		return ErrSubmissionState
	}
	event, err := t.Append(ctx, "SecureFormSubmissionStarted", formID, map[string]any{"submission_id": id, "run_id": runID})
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `UPDATE secure_form_submissions SET state='started',run_id=$2,started_event_id=$3,started_at=clock_timestamp() WHERE submission_id=$1`, id, runID, event)
	return err
}
