package store

import (
	"bytes"
	"fmt"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"golang.org/x/text/unicode/norm"
)

// Importing a list of people as accounts made from one template. The CLI
// and the browser (web/src/account-import-plan.ts) read a list the same
// way, number its rows the same way and derive the same account ID and
// request key for each label, so a repeated list finds the accounts it
// already made instead of making duplicates.
const (
	MaxImportRows  = 1000
	MaxImportBytes = 64 << 10
)

// ImportRow is one person to import: the list's row number, the label and
// the folder the account will open.
type ImportRow struct {
	Row    int    `json:"row"`
	Label  string `json:"label"`
	Folder string `json:"folder"`
}

// CSVRows reads RFC 4180 records: quoted fields may hold commas, doubled
// quotes and line breaks. A quote inside an unquoted field, text after a
// closing quote or an unclosed quote makes the whole list unreadable.
func CSVRows(text string) ([][]string, bool) {
	var rows [][]string
	var row []string
	var field strings.Builder
	quoted, closed := false, false
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case quoted:
			if c == '"' {
				if i+1 < len(text) && text[i+1] == '"' {
					field.WriteByte('"')
					i += 2
					continue
				}
				quoted, closed = false, true
				i++
				continue
			}
			field.WriteByte(c)
			i++
		case c == ',':
			row = append(row, field.String())
			field.Reset()
			closed = false
			i++
		case c == '\r' || c == '\n':
			row = append(row, field.String())
			rows = append(rows, row)
			row, closed = nil, false
			field.Reset()
			if c == '\r' && i+1 < len(text) && text[i+1] == '\n' {
				i += 2
			} else {
				i++
			}
		case closed:
			return nil, false
		case c == '"':
			if field.Len() > 0 {
				return nil, false
			}
			quoted = true
			i++
		default:
			field.WriteByte(c)
			i++
		}
	}
	if quoted {
		return nil, false
	}
	if field.Len() > 0 || closed || len(row) > 0 {
		rows = append(rows, append(row, field.String()))
	}
	return rows, true
}

// ImportFolder is the folder an account made from t for label opens, or ""
// when a home-folder template cannot name a folder from the label.
func ImportFolder(t AccountTemplate, label string) string {
	if !t.HomeFolders {
		return t.Root
	}
	name, ok := HomeFolderName(label)
	if !ok {
		return ""
	}
	if t.Root == "/" {
		return "/" + name
	}
	return t.Root + "/" + name
}

// PlanAccountImport reads a list: one label per line, or a CSV whose header
// row names a "label" column. Blank rows are skipped. Every other problem is
// reported with its row number, and nothing should be imported until there
// are none.
func PlanAccountImport(source []byte, t AccountTemplate, limit int) ([]ImportRow, []string) {
	if len(source) > MaxImportBytes {
		return nil, []string{"The list is larger than 64 KiB. Split it into smaller lists."}
	}
	table, ok := CSVRows(string(bytes.TrimPrefix(source, []byte("\xef\xbb\xbf"))))
	if !ok {
		return nil, []string{"The list is not valid CSV: a quote is not closed, or a quoted name has text after its closing quote."}
	}
	column, start := 0, 0
	if len(table) > 0 {
		for i, h := range table[0] {
			if strings.ToLower(strings.TrimSpace(h)) == "label" {
				column, start = i, 1
				break
			}
		}
		if start == 0 && len(table[0]) > 1 {
			return nil, []string{`A list with several columns needs a header row with a "label" column.`}
		}
	}
	var rows []ImportRow
	var problems []string
	labels, folders := map[string]int{}, map[string]int{}
	for i := start; i < len(table); i++ {
		blank := true
		for _, c := range table[i] {
			if strings.TrimSpace(c) != "" {
				blank = false
			}
		}
		if blank {
			continue
		}
		n, label := i+1, ""
		if column < len(table[i]) {
			label = norm.NFC.String(strings.TrimSpace(table[i][column]))
		}
		if !validGuestLabel(label) {
			problems = append(problems, fmt.Sprintf("Row %d: a label must be 1 to 128 bytes of text without control characters.", n))
			continue
		}
		folder := ImportFolder(t, label)
		if folder == "" {
			problems = append(problems, fmt.Sprintf(`Row %d: "%s" cannot name a folder; use letters or digits, and not the reserved name freightctl.`, n, label))
			continue
		}
		if prior, ok := labels[label]; ok {
			problems = append(problems, fmt.Sprintf(`Row %d: "%s" repeats row %d.`, n, label, prior))
			continue
		}
		if prior, ok := folders[folder]; ok && t.HomeFolders {
			problems = append(problems, fmt.Sprintf(`Row %d: "%s" would get the same folder %s as row %d.`, n, label, folder, prior))
			continue
		}
		labels[label], folders[folder] = n, n
		rows = append(rows, ImportRow{Row: n, Label: label, Folder: folder})
	}
	if len(rows) == 0 && len(problems) == 0 {
		problems = append(problems, "The list has no names.")
	}
	if len(rows) > limit {
		problems = append(problems, fmt.Sprintf("The list has %d names; import at most %d at once. Split it into smaller lists.", len(rows), limit))
	}
	return rows, problems
}

// ImportAccountID is the account an import makes for label from a template.
func ImportAccountID(tenant, partner, templateID, label string) string {
	return AccountIDFor("account-import:" + strings.ToLower(tenant) + "/" + strings.ToLower(partner) + "/" + strings.ToLower(templateID) + "/" + label)
}

// ImportRequestKey is the Idempotency-Key an import sends for label.
func ImportRequestKey(templateID, label string) string {
	return "account-import-" + secure.Digest([]byte("account-import\x00" + strings.ToLower(templateID) + "\x00" + label))[:48]
}
