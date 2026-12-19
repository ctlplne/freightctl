package store

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/namespaceprops"
	"github.com/ctlplne/freightctl/internal/vpath"
	"github.com/jackc/pgx/v5"
)

type PathEntry struct {
	ID       string    `json:"id"`
	Path     string    `json:"path"`
	Parent   string    `json:"parent"`
	Kind     string    `json:"kind"`
	FileID   string    `json:"file_id,omitempty"`
	Owner    string    `json:"owner_actor_id"`
	Mode     uint32    `json:"mode"`
	Modified time.Time `json:"modified_at"`
	Revision int64     `json:"revision"`
	Deleted  bool      `json:"deleted"`
	EventID  string    `json:"changed_event_id"`
	Size     int64     `json:"size_bytes"`
	// Group is the account group the entry names, or "" for none. With a
	// group, its group bits apply only to the group's members and its other
	// bits to every other account.
	Group string `json:"group_id,omitempty"`
}

const entryColumns = `n.entry_id::text,n.path,n.parent_path,n.kind,coalesce(n.file_id::text,''),n.owner_actor_id::text,n.mode,n.modified_at,n.revision,n.deleted,n.changed_event_id::text,coalesce(f.size_bytes,0),coalesce(n.group_id::text,'')`
const entryJoin = ` FROM namespace_entries n LEFT JOIN files f ON (f.tenant_id,f.partner_id,f.file_id)=(n.tenant_id,n.partner_id,n.file_id) `

var operationKey = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func scanEntry(row pgx.Row) (*PathEntry, error) {
	e := &PathEntry{}
	err := row.Scan(&e.ID, &e.Path, &e.Parent, &e.Kind, &e.FileID, &e.Owner, &e.Mode, &e.Modified, &e.Revision, &e.Deleted, &e.EventID, &e.Size, &e.Group)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return e, err
}
func (t *Transaction) NamespaceLock(ctx context.Context) error {
	_, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":namespace-v1")
	return err
}
func (t *Transaction) Entry(ctx context.Context, actual string) (*PathEntry, error) {
	if !vpath.Within(t.Root, actual) {
		return nil, ErrNotFound
	}
	if actual == "/" {
		return &PathEntry{Path: "/", Parent: "/", Kind: "dir", Owner: t.Actor, Mode: 0770, Revision: 1, Modified: time.Unix(0, 0).UTC()}, nil
	}
	return scanEntry(t.Tx.QueryRow(ctx, "SELECT "+entryColumns+entryJoin+` WHERE n.path=$1 AND NOT n.deleted`, actual))
}

// EntryMode checks an entry's Unix-style mode: owner bits for its creator;
// for every other account the group bits, except that an entry naming an
// account group gives its group bits only to that group's members and its
// other bits to everyone else.
func (t *Transaction) EntryMode(e *PathEntry, mask uint32) error {
	if t.Has("admin") {
		return nil
	}
	bits := (e.Mode >> 3) & 7
	switch {
	case e.Owner == t.Actor:
		bits = (e.Mode >> 6) & 7
	case e.Group != "" && !t.groups[e.Group]:
		bits = e.Mode & 7
	}
	if bits&mask != mask {
		return ErrForbidden
	}
	return nil
}
func (t *Transaction) CheckAncestors(ctx context.Context, actual string) error {
	if !vpath.Within(t.Root, actual) {
		return ErrNotFound
	}
	parent := vpath.Parent(actual)
	if actual == t.Root {
		parent = t.Root
	}
	if !vpath.Within(t.Root, parent) {
		parent = t.Root
	}
	for {
		e, err := t.Entry(ctx, parent)
		if err != nil {
			return err
		}
		if e.Kind != "dir" {
			return ErrState
		}
		if err = t.EntryMode(e, 1); err != nil {
			return err
		}
		if parent == t.Root || parent == "/" {
			return nil
		}
		parent = vpath.Parent(parent)
	}
}
func (t *Transaction) ParentWritable(ctx context.Context, actual string) error {
	if err := t.CheckAncestors(ctx, actual); err != nil {
		return err
	}
	e, err := t.Entry(ctx, vpath.Parent(actual))
	if err != nil {
		return err
	}
	if e.Kind != "dir" {
		return ErrState
	}
	return t.EntryMode(e, 3)
}
func (t *Transaction) SaveEntry(ctx context.Context, old *PathEntry, next *PathEntry, kind, commandID string) error {
	return t.saveEntryProperties(ctx, old, next, kind, commandID, nil)
}

func (t *Transaction) saveEntryProperties(ctx context.Context, old *PathEntry, next *PathEntry, kind, commandID string, properties map[string]string) error {
	p, err := vpath.Canonical(next.Path)
	if err != nil || p != next.Path || p == "/" {
		return vpath.ErrPath
	}
	next.Parent = vpath.Parent(next.Path)
	next.Modified = next.Modified.UTC().Truncate(time.Microsecond)
	previous := int64(0)
	if old != nil {
		previous = old.Revision
	} else {
		// A new entry takes its folder's group, so files dropped into a
		// group's folder stay with that group (the database checks this).
		next.Group = ""
		if next.Parent != "/" {
			if err = t.Tx.QueryRow(ctx, `SELECT coalesce(group_id::text,'') FROM namespace_entries WHERE path=$1 AND NOT deleted`, next.Parent).Scan(&next.Group); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
	}
	payload := map[string]any{"group_id": next.Group, "path": next.Path, "kind": next.Kind, "file_id": next.FileID, "owner_actor_id": next.Owner, "mode": next.Mode, "revision": next.Revision, "previous_revision": previous, "deleted": next.Deleted, "modified_unix_us": next.Modified.UnixMicro(), "command_id": commandID, "protocol_session_id": t.Scope.SessionID}
	var encoded []byte
	if properties != nil {
		if err = propertyError(namespaceprops.Validate(properties)); err != nil {
			return err
		}
		encoded, err = json.Marshal(properties)
		if err != nil {
			return err
		}
		payload["namespace_properties"] = properties
	}
	id, err := t.Append(ctx, kind, next.ID, payload)
	if err != nil {
		return err
	}
	next.EventID = id
	if old == nil {
		_, err = t.Tx.Exec(ctx, `INSERT INTO namespace_entries(tenant_id,partner_id,entry_id,path,parent_path,kind,file_id,owner_actor_id,mode,modified_at,revision,deleted,changed_event_id,namespace_properties,group_id) VALUES($1,$2,$3,$4,$5,$6,nullif($7,'')::uuid,$8,$9,$10,$11,$12,$13,coalesce($14::jsonb,'{}'::jsonb),nullif($15,'')::uuid)`, t.Scope.Tenant, t.Scope.Partner, next.ID, next.Path, next.Parent, next.Kind, next.FileID, next.Owner, next.Mode, next.Modified, next.Revision, next.Deleted, next.EventID, encoded, next.Group)
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE namespace_entries SET path=$1,parent_path=$2,kind=$3,file_id=nullif($4,'')::uuid,mode=$5,modified_at=$6,revision=$7,deleted=$8,changed_event_id=$9,namespace_properties=coalesce($12::jsonb,namespace_properties),group_id=nullif($13,'')::uuid,owner_actor_id=$14 WHERE entry_id=$10 AND revision=$11`, next.Path, next.Parent, next.Kind, next.FileID, next.Mode, next.Modified, next.Revision, next.Deleted, next.EventID, old.ID, old.Revision, encoded, next.Group, next.Owner)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrRevision
	}
	return nil
}

type PathCommand struct {
	Operation        string                  `json:"operation"`
	Path             string                  `json:"path"`
	Target           string                  `json:"target,omitempty"`
	FileID           string                  `json:"file_id,omitempty"`
	ExpectedRevision *int64                  `json:"expected_revision,omitempty"`
	ExpectedFileID   string                  `json:"expected_file_id,omitempty"`
	Replace          bool                    `json:"replace,omitempty"`
	TargetRevision   *int64                  `json:"target_revision,omitempty"`
	Mode             *uint32                 `json:"mode,omitempty"`
	Modified         *time.Time              `json:"modified_at,omitempty"`
	ExpectedEntryID  string                  `json:"expected_entry_id,omitempty"`
	TargetEntryID    string                  `json:"target_entry_id,omitempty"`
	PropertyChanges  []namespaceprops.Change `json:"property_changes,omitempty"`
	// Group, with setstat only, names the account group the entry gives its
	// group bits to ("" for none, so every other account gets them).
	Group *string `json:"group_id,omitempty"`
	// Owner, with setstat only, gives the entry to another current account
	// of this partner, whose owner bits then apply. Like chown, only an
	// administrator may (migration 177 checks it again in PostgreSQL).
	Owner *string `json:"owner_id,omitempty"`
}
type PathResult struct {
	Entry    PathEntry `json:"entry"`
	Changed  int       `json:"changed"`
	Replayed bool      `json:"replayed"`
}

func (t *Transaction) ApplyPathCommand(ctx context.Context, key string, command PathCommand, maxEntries int) (*PathResult, error) {
	if !operationKey.MatchString(key) {
		return nil, ErrState
	}
	var permission string
	switch command.Operation {
	case "mkdir", "publish", "copy", "copy_tree", "copy_dir":
		permission = "write"
	case "rename", "remove", "rmdir", "setstat", "properties", "move_tree", "remove_tree":
		permission = "manage_paths"
	default:
		return nil, ErrState
	}
	if err := t.Require(permission); err != nil {
		return nil, err
	}
	if command.Operation == "properties" {
		if !ValidID(command.ExpectedEntryID) || command.ExpectedRevision == nil || *command.ExpectedRevision < 1 || command.Target != "" || command.FileID != "" || command.ExpectedFileID != "" || command.Replace || command.TargetRevision != nil || command.TargetEntryID != "" || command.Mode != nil || command.Modified != nil {
			return nil, ErrState
		}
		if err := propertyError(namespaceprops.ValidateChanges(command.PropertyChanges)); err != nil {
			return nil, err
		}
	} else if command.Operation == "move_tree" || command.Operation == "remove_tree" {
		for _, permission := range []string{"read", "list"} {
			if err := t.Require(permission); err != nil {
				return nil, err
			}
		}
		validate := validateTreeMove
		if command.Operation == "remove_tree" {
			validate = validateTreeRemoval
		}
		if err := validate(command); err != nil {
			return nil, err
		}
	} else if command.Operation == "copy_tree" || command.Operation == "copy_dir" {
		for _, permission := range []string{"read", "list"} {
			if err := t.Require(permission); err != nil {
				return nil, err
			}
		}
		if err := validateTreeMove(command); err != nil {
			return nil, err
		}
		if command.Replace {
			if err := t.Require("manage_paths"); err != nil {
				return nil, err
			}
		}
	} else if command.ExpectedEntryID != "" || command.TargetEntryID != "" || len(command.PropertyChanges) != 0 {
		return nil, ErrState
	}
	if command.ExpectedFileID != "" {
		if command.Operation != "publish" || !command.Replace || command.ExpectedRevision == nil || !ValidID(command.ExpectedFileID) {
			return nil, ErrState
		}
		if err := t.Require("read"); err != nil {
			return nil, err
		}
	}
	if command.Operation == "copy" {
		if err := t.Require("read"); err != nil {
			return nil, err
		}
		if !ValidID(command.FileID) || !command.Replace && command.TargetRevision != nil || command.Mode != nil || command.Modified != nil {
			return nil, ErrState
		}
		if command.Replace {
			if err := t.Require("manage_paths"); err != nil {
				return nil, err
			}
		}
	}
	command, actual, meaning, err := t.pathCommandMeaning(command)
	if err != nil {
		return nil, err
	}
	if err = t.NamespaceLock(ctx); err != nil {
		return nil, err
	}
	if command.Operation == "properties" {
		// Recovering a private old receipt still needs current path authority,
		// the same resource identity and current file availability.
		if _, err = t.propertyTarget(ctx, actual, command); err != nil {
			return nil, err
		}
	}
	var preparedTree []PathEntry
	if command.Operation == "move_tree" || command.Operation == "remove_tree" {
		preparedTree, err = t.prepareTreeMutation(ctx, actual, command)
		if err != nil {
			return nil, err
		}
	} else if command.Operation == "copy_tree" || command.Operation == "copy_dir" {
		preparedTree, err = t.PrepareTreeCopy(ctx, command)
		if err != nil {
			return nil, err
		}
	}
	var priorHash string
	var prior []byte
	err = t.Tx.QueryRow(ctx, `SELECT request_hash,result FROM namespace_commands WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).Scan(&priorHash, &prior)
	if err == nil {
		if priorHash != meaning {
			return nil, ErrConflict
		}
		var result PathResult
		if err = json.Unmarshal(prior, &result); err != nil {
			return nil, err
		}
		if err = t.Reauthorize(ctx); err != nil {
			return nil, err
		}
		result.Replayed = true
		return &result, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	old, lookupErr := t.Entry(ctx, actual)
	if lookupErr != nil && !errors.Is(lookupErr, ErrNotFound) {
		return nil, lookupErr
	}
	if command.ExpectedFileID != "" {
		if old == nil {
			return nil, ErrRevision
		}
		if err = t.CheckAncestors(ctx, actual); err != nil {
			return nil, err
		}
		if err = t.EntryMode(old, 6); err != nil {
			return nil, err
		}
		if old.Kind != "file" || old.FileID != command.ExpectedFileID {
			return nil, ErrRevision
		}
		if err = t.FileAccessible(ctx, old.FileID); err != nil {
			return nil, err
		}
	}
	// A copy reads the declared source. Check its actual path and modes before
	// comparing revision conditions,even when another mapping exposes the file.
	if command.Operation == "copy" && old != nil {
		if err = t.CheckAncestors(ctx, actual); err != nil {
			return nil, err
		}
		mask := uint32(4)
		if old.Kind == "dir" {
			mask = 5
		}
		if err = t.EntryMode(old, mask); err != nil {
			return nil, err
		}
		if old.Kind != "file" {
			return nil, ErrState
		}
		if err = t.FileAccessible(ctx, old.FileID); err != nil {
			return nil, err
		}
	}
	commandID := secure.NewID()
	changed := 1
	var next PathEntry
	if command.Operation == "mkdir" || command.Operation == "publish" {
		if err = t.ParentWritable(ctx, actual); err != nil {
			return nil, err
		}
		if old != nil {
			if command.Operation == "mkdir" || !command.Replace {
				return nil, ErrExists
			}
			if old.Kind != "file" || command.ExpectedRevision == nil || *command.ExpectedRevision != old.Revision {
				return nil, ErrRevision
			}
			if err = t.EntryMode(old, 2); err != nil {
				return nil, err
			}
			next = *old
			next.Revision++
		} else {
			if command.ExpectedRevision != nil {
				return nil, ErrRevision
			}
			if maxEntries < 1 {
				maxEntries = 10000
			}
			var total int
			if err = t.Tx.QueryRow(ctx, `SELECT count(*) FROM namespace_entries WHERE NOT deleted`).Scan(&total); err != nil {
				return nil, err
			}
			if total >= maxEntries {
				return nil, ErrLimit
			}
			next = PathEntry{ID: secure.NewID(), Path: actual, Owner: t.Actor, Revision: 1, Modified: time.Now().UTC(), Kind: "dir", Mode: 0750}
		}
		kind := "PathCreated"
		if command.Operation == "publish" {
			if !ValidID(command.FileID) {
				return nil, ErrNotFound
			}
			file, err := t.File(ctx, command.FileID)
			if err != nil {
				return nil, err
			}
			if !t.PendingFiles[file.ID] {
				if err = t.Require("read"); err != nil {
					return nil, err
				}
				if err = t.FileAccessible(ctx, file.ID); err != nil {
					return nil, err
				}
			}
			next.Kind = "file"
			next.FileID = file.ID
			next.Size = file.Size
			if old == nil {
				next.Mode = 0640
			}
			kind = "PathPublished"
		}
		if command.Mode != nil {
			if old != nil && !t.Has("admin") && old.Owner != t.Actor {
				return nil, ErrForbidden
			}
			next.Mode = *command.Mode
		}
		if command.Modified != nil {
			next.Modified = *command.Modified
		}
		if err = t.SaveEntry(ctx, old, &next, kind, commandID); err != nil {
			return nil, err
		}
	} else {
		if old == nil {
			return nil, ErrNotFound
		}
		if command.ExpectedRevision == nil || *command.ExpectedRevision != old.Revision {
			return nil, ErrRevision
		}
		// Optional immutable source identity is part of the existing command
		// meaning. A changed file cannot reuse a rename/remove key for another revision.
		if (command.Operation == "rename" || command.Operation == "remove" || command.Operation == "copy") && command.FileID != "" && (old.Kind != "file" || old.FileID != command.FileID) {
			return nil, ErrRevision
		}
		if err = t.CheckAncestors(ctx, actual); err != nil {
			return nil, err
		}
		next = *old
		next.Revision++
		var replacement []PathEntry
		if command.Replace && (command.Operation == "move_tree" || command.Operation == "copy_tree" || command.Operation == "copy_dir") {
			replacement, err = t.prepareTreeReplacement(ctx, command)
			if err != nil {
				return nil, err
			}
			if len(preparedTree)+len(replacement) > 1000 {
				return nil, ErrLimit
			}
			if command.Operation != "move_tree" {
				if err = t.treeCopyCapacity(ctx, maxEntries, len(preparedTree), len(replacement)); err != nil {
					return nil, err
				}
			}
		}
		switch command.Operation {
		case "copy_tree", "copy_dir":
			if len(replacement) > 0 {
				if _, err = t.removePreparedTree(ctx, replacement, commandID); err != nil {
					return nil, err
				}
			}
			copied, err := t.copyPreparedTree(ctx, actual, command, preparedTree, commandID, maxEntries)
			if err != nil {
				return nil, err
			}
			next = *copied
			changed = len(preparedTree) + len(replacement)
		case "copy":
			if command.Target == "" || command.Target == "/" || old.Kind != "file" {
				return nil, ErrState
			}
			target, err := vpath.Resolve(t.Root, command.Target)
			if err != nil {
				return nil, err
			}
			if err = t.ParentWritable(ctx, target); err != nil {
				return nil, err
			}
			existing, err := t.Entry(ctx, target)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return nil, err
			}
			if existing != nil {
				if !command.Replace {
					return nil, ErrExists
				}
				if err = t.EntryMode(existing, 2); err != nil {
					return nil, err
				}
				if existing.Kind != "file" || command.TargetRevision == nil || *command.TargetRevision != existing.Revision {
					return nil, ErrRevision
				}
				if err = t.FileAvailable(ctx, existing.FileID); err != nil {
					return nil, err
				}
				removed := *existing
				removed.Revision++
				removed.Deleted = true
				if err = t.SaveEntry(ctx, existing, &removed, "PathRemoved", commandID); err != nil {
					return nil, err
				}
				changed++
			} else if command.TargetRevision != nil {
				return nil, ErrRevision
			}
			if maxEntries < 1 {
				maxEntries = 10000
			}
			var total int
			if err = t.Tx.QueryRow(ctx, `SELECT count(*) FROM namespace_entries WHERE NOT deleted`).Scan(&total); err != nil {
				return nil, err
			}
			if total >= maxEntries {
				return nil, ErrLimit
			}
			next = PathEntry{ID: secure.NewID(), Path: target, Owner: t.Actor, Revision: 1, Modified: time.Now().UTC(), Kind: "file", Mode: 0640, FileID: old.FileID, Size: old.Size}
			properties, err := t.EntryProperties(ctx, old)
			if err != nil {
				return nil, err
			}
			if len(properties) == 0 {
				properties = nil
			}
			if err = t.saveEntryProperties(ctx, nil, &next, "PathPublished", commandID, properties); err != nil {
				return nil, err
			}
		case "properties":
			properties, err := t.EntryProperties(ctx, old)
			if err != nil {
				return nil, err
			}
			properties, err = namespaceprops.Apply(properties, command.PropertyChanges)
			if err != nil {
				return nil, propertyError(err)
			}
			if err = t.saveEntryProperties(ctx, old, &next, "PathAttrsChanged", commandID, properties); err != nil {
				return nil, err
			}
		case "setstat":
			if !t.Has("admin") && old.Owner != t.Actor {
				return nil, ErrForbidden
			}
			if command.Mode == nil && command.Modified == nil && command.Group == nil && command.Owner == nil {
				return nil, ErrState
			}
			if command.Owner != nil && *command.Owner != old.Owner {
				// Like chown: only an administrator gives an entry away,
				// and only to an account that may sign in here now.
				if !t.Has("admin") {
					return nil, ErrForbidden
				}
				var current bool
				if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM credentials WHERE actor_id=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp()))`, *command.Owner).Scan(&current); err != nil {
					return nil, err
				}
				if !current {
					return nil, ErrNotFound
				}
				next.Owner = *command.Owner
			}
			if command.Group != nil {
				// Like chgrp: an administrator may name any active group;
				// the entry's owner only a group it belongs to.
				if g := *command.Group; g != "" {
					if !t.Has("admin") && !t.InGroup(g) {
						return nil, ErrForbidden
					}
					var active bool
					if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_groups WHERE group_id=$1 AND state='active')`, g).Scan(&active); err != nil {
						return nil, err
					}
					if !active {
						return nil, ErrNotFound
					}
				}
				next.Group = *command.Group
			}
			if command.Mode != nil {
				next.Mode = *command.Mode
			}
			if command.Modified != nil {
				next.Modified = *command.Modified
			}
			if err = t.SaveEntry(ctx, old, &next, "PathAttrsChanged", commandID); err != nil {
				return nil, err
			}
		case "remove_tree":
			// Full preflight above precedes the receipt lookup and every write.
			// Remove leaves first so no intermediate row or committed state can
			// retain an active child below a removed parent. Custody is untouched.
			changed = len(preparedTree)
			removed, err := t.removePreparedTree(ctx, preparedTree, commandID)
			if err != nil {
				return nil, err
			}
			next = *removed
		case "remove", "rmdir":
			if err = t.ParentWritable(ctx, actual); err != nil {
				return nil, err
			}
			if (command.Operation == "rmdir") != (old.Kind == "dir") {
				return nil, ErrState
			}
			if old.Kind == "dir" {
				var exists bool
				if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM namespace_entries WHERE parent_path=$1 AND NOT deleted)`, actual).Scan(&exists); err != nil {
					return nil, err
				}
				if exists {
					return nil, ErrState
				}
			}
			next.Deleted = true
			if err = t.SaveEntry(ctx, old, &next, "PathRemoved", commandID); err != nil {
				return nil, err
			}
		case "rename", "move_tree":
			if command.Target == "" || command.Target == "/" {
				return nil, ErrForbidden
			}
			target, err := vpath.Resolve(t.Root, command.Target)
			if err != nil {
				return nil, err
			}
			if actual == target {
				next = *old
				changed = 0
				break
			}
			if vpath.Within(actual, target) {
				return nil, ErrState
			}
			if err = t.ParentWritable(ctx, actual); err != nil {
				return nil, err
			}
			if err = t.ParentWritable(ctx, target); err != nil {
				if command.Operation == "move_tree" && errors.Is(err, ErrNotFound) {
					return nil, ErrState
				}
				return nil, err
			}
			if len(replacement) > 0 {
				if _, err = t.removePreparedTree(ctx, replacement, commandID); err != nil {
					return nil, err
				}
				changed += len(replacement)
			}
			existing, err := t.Entry(ctx, target)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return nil, err
			}
			if existing != nil {
				if !command.Replace {
					return nil, ErrExists
				}
				if command.TargetRevision == nil || *command.TargetRevision != existing.Revision || existing.Kind != old.Kind {
					return nil, ErrRevision
				}
				if existing.Kind == "dir" {
					var full bool
					if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM namespace_entries WHERE parent_path=$1 AND NOT deleted)`, target).Scan(&full); err != nil {
						return nil, err
					}
					if full {
						return nil, ErrState
					}
				}
				removed := *existing
				removed.Revision++
				removed.Deleted = true
				if err = t.SaveEntry(ctx, existing, &removed, "PathRemoved", commandID); err != nil {
					return nil, err
				}
				changed++
			}
			tree := preparedTree
			if command.Operation != "move_tree" {
				rows, err := t.Tx.Query(ctx, "SELECT "+entryColumns+entryJoin+` WHERE NOT n.deleted AND (n.path=$1 OR left(n.path,length($1)+1)=$1||'/') ORDER BY length(n.path),n.path LIMIT 1001`, actual)
				if err != nil {
					return nil, err
				}
				tree = make([]PathEntry, 0)
				for rows.Next() {
					e, err := scanEntry(rows)
					if err != nil {
						rows.Close()
						return nil, err
					}
					tree = append(tree, *e)
				}
				rows.Close()
				if err = rows.Err(); err != nil {
					return nil, err
				}
				if len(tree) > 1000 {
					return nil, ErrLimit
				}
			}
			changed += len(tree) - 1
			for _, entry := range tree {
				moved := entry
				moved.Path = target + strings.TrimPrefix(entry.Path, actual)
				moved.Revision++
				if err = t.SaveEntry(ctx, &entry, &moved, "PathMoved", commandID); err != nil {
					return nil, err
				}
				if entry.ID == old.ID {
					next = moved
				}
			}
			if command.Operation == "move_tree" {
				for _, entry := range tree {
					if entry.Kind == "file" {
						if err = t.FileAccessible(ctx, entry.FileID); err != nil {
							return nil, err
						}
					}
				}
			}
		}
	}
	view, err := t.EntryView(next)
	if err != nil {
		return nil, err
	}
	result := &PathResult{Entry: view, Changed: changed}
	resultBytes, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	event, err := t.Append(ctx, "NamespaceCommandCompleted", next.ID, map[string]any{"command_id": commandID, "request_key": key, "request_hash": meaning, "result": result, "protocol_session_id": t.Scope.SessionID})
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO namespace_commands(tenant_id,partner_id,actor_id,request_key,request_hash,result,completed_event_id) VALUES($1,$2,$3,$4,$5,$6,$7)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, resultBytes, event); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

func (t *Transaction) EntryView(e PathEntry) (PathEntry, error) {
	var err error
	e.Path, err = vpath.Relative(t.Root, e.Path)
	if err != nil {
		return e, err
	}
	e.Parent = vpath.Parent(e.Path)
	// Use the same timestamp representation as the saved command result.
	e.Modified = e.Modified.UTC()
	return e, nil
}

func (t *Transaction) FileAccessible(ctx context.Context, id string) error {
	return t.FileAccessibleMode(ctx, id, 4)
}

func (t *Transaction) FileAccessibleMode(ctx context.Context, id string, mask uint32) error {
	if err := t.fileAccessibleMode(ctx, id, mask); err != nil {
		return err
	}
	if mask&4 != 0 {
		return t.FileAvailable(ctx, id)
	}
	return nil
}

func (t *Transaction) fileAccessibleMode(ctx context.Context, id string, mask uint32) error {
	if t.Has("admin") && t.Root == "/" {
		return nil
	}
	var ownRaw bool
	if t.Root == "/" {
		err := t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM files f JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(f.tenant_id,f.partner_id,f.accepted_event_id) WHERE f.file_id=$1 AND e.actor_id=$2 AND NOT EXISTS(SELECT 1 FROM namespace_revisions v WHERE v.file_id=f.file_id))`, id, t.Actor).Scan(&ownRaw)
		if err != nil {
			return err
		}
		if ownRaw {
			return nil
		}
	}
	rows, err := t.Tx.Query(ctx, "SELECT "+entryColumns+entryJoin+` WHERE NOT n.deleted AND EXISTS(SELECT 1 FROM namespace_revisions v WHERE v.entry_id=n.entry_id AND v.file_id=$1) ORDER BY n.path LIMIT 1001`, id)
	if err != nil {
		return err
	}
	entries := make([]PathEntry, 0)
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			rows.Close()
			return err
		}
		entries = append(entries, *e)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	if len(entries) > 1000 {
		return ErrLimit
	}
	for _, e := range entries {
		if !vpath.Within(t.Root, e.Path) {
			continue
		}
		if err = t.CheckAncestors(ctx, e.Path); err != nil {
			if errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotFound) {
				continue
			}
			return err
		}
		if err = t.EntryMode(&e, mask); err == nil {
			return nil
		}
	}
	return ErrNotFound
}

func (t *Transaction) ListEntries(ctx context.Context, actual, after string, limit int) ([]PathEntry, bool, error) {
	if err := t.Require("list"); err != nil {
		return nil, false, err
	}
	if limit < 1 || limit > 1000 {
		return nil, false, ErrLimit
	}
	if err := t.CheckAncestors(ctx, actual); err != nil {
		return nil, false, err
	}
	dir, err := t.Entry(ctx, actual)
	if err != nil {
		return nil, false, err
	}
	if dir.Kind != "dir" {
		return nil, false, ErrState
	}
	if err = t.EntryMode(dir, 5); err != nil {
		return nil, false, err
	}
	if after != "" && vpath.Parent(after) != actual {
		return nil, false, vpath.ErrPath
	}
	rows, err := t.Tx.Query(ctx, "SELECT "+entryColumns+entryJoin+` WHERE n.parent_path=$1 AND n.path>$2 AND NOT n.deleted ORDER BY n.path LIMIT $3`, actual, after, limit+1)
	if err != nil {
		return nil, false, err
	}
	result := make([]PathEntry, 0)
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			rows.Close()
			return nil, false, err
		}
		result = append(result, *e)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(result) > limit
	if more {
		result = result[:limit]
	}
	return result, more, nil
}
