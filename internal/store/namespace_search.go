package store

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ctlplne/freightctl/internal/vpath"
	"golang.org/x/text/unicode/norm"
)

// Finding files by name. ELI5: asking the librarian for every book whose
// title contains a word, in the rooms you may enter. The librarian walks
// the shelves in path order and shows a book only if you could have seen it
// by opening its own shelf yourself: the same ancestor and folder-mode
// checks as listing that folder, so a search never reveals a name a listing
// would hide.

var ErrSearchQuery = errors.New("a file search needs 2 to 100 characters of plain text")

const (
	SearchMaxResults = 100
	// searchWindow is how many candidate names one pass reads, and
	// searchWindows how many passes one request makes before handing back a
	// cursor, so a search over a large estate stays bounded per request.
	searchWindow  = 500
	searchWindows = 5
)

// SearchQuery normalizes a typed query: trimmed, NFC, 2 to 100 characters,
// no control characters.
func SearchQuery(q string) (string, error) {
	q = norm.NFC.String(strings.TrimSpace(q))
	if !utf8.ValidString(q) || utf8.RuneCountInString(q) < 2 || utf8.RuneCountInString(q) > 100 || strings.IndexFunc(q, unicode.IsControl) >= 0 {
		return "", ErrSearchQuery
	}
	return q, nil
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// SearchEntries returns entries strictly below the folder actual whose own
// name contains query, case-insensitively, in path order after the actual
// path after. It returns a cursor when more remain (possibly with fewer
// than limit entries, when hidden candidates filled its passes).
func (t *Transaction) SearchEntries(ctx context.Context, actual, query, after string, limit int) ([]PathEntry, string, error) {
	if err := t.Require("list"); err != nil {
		return nil, "", err
	}
	if limit < 1 || limit > SearchMaxResults {
		return nil, "", ErrLimit
	}
	query, err := SearchQuery(query)
	if err != nil {
		return nil, "", err
	}
	if err = t.CheckAncestors(ctx, actual); err != nil {
		return nil, "", err
	}
	dir, err := t.Entry(ctx, actual)
	if err != nil {
		return nil, "", err
	}
	if dir.Kind != "dir" {
		return nil, "", ErrState
	}
	if err = t.EntryMode(dir, 5); err != nil {
		return nil, "", err
	}
	if after != "" && (!vpath.Within(actual, after) || after == actual) {
		return nil, "", vpath.ErrPath
	}
	prefix := escapeLike(actual) + "/%"
	if actual == "/" {
		prefix = "/%"
	}
	pattern := "%" + escapeLike(query) + "%"
	visible := map[string]bool{}
	seen := func(parent string) (bool, error) {
		if ok, known := visible[parent]; known {
			return ok, nil
		}
		ok := false
		if err := t.CheckAncestors(ctx, parent); err == nil {
			if e, err := t.Entry(ctx, parent); err == nil && e.Kind == "dir" && t.EntryMode(e, 5) == nil {
				ok = true
			} else if err != nil && !errors.Is(err, ErrNotFound) {
				return false, err
			}
		} else if !errors.Is(err, ErrForbidden) && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrState) {
			return false, err
		}
		visible[parent] = ok
		return ok, nil
	}
	out := []PathEntry{}
	cursor := after
	for pass := 0; pass < searchWindows; pass++ {
		rows, err := t.Tx.Query(ctx, "SELECT "+entryColumns+entryJoin+` WHERE NOT n.deleted AND n.path>$1 AND n.path LIKE $2 ESCAPE '\'
			AND (CASE WHEN n.parent_path='/' THEN substr(n.path,2) ELSE substr(n.path,length(n.parent_path)+2) END) ILIKE $3 ESCAPE '\'
			ORDER BY n.path LIMIT $4`, cursor, prefix, pattern, searchWindow)
		if err != nil {
			return nil, "", err
		}
		candidates := []PathEntry{}
		for rows.Next() {
			e, err := scanEntry(rows)
			if err != nil {
				rows.Close()
				return nil, "", err
			}
			candidates = append(candidates, *e)
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return nil, "", err
		}
		for _, e := range candidates {
			ok, err := seen(e.Parent)
			if err != nil {
				return nil, "", err
			}
			if !ok {
				cursor = e.Path
				continue
			}
			if len(out) == limit {
				return out, out[len(out)-1].Path, nil
			}
			out = append(out, e)
			cursor = e.Path
		}
		if len(candidates) < searchWindow {
			return out, "", nil
		}
	}
	return out, cursor, nil
}
