package store

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"time"
)

// FormExportPage is how many submissions one export read holds in memory.
const FormExportPage = 200

// plainNumber is a value a spreadsheet reads as a number, never a formula.
var plainNumber = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)

// SpreadsheetCell keeps a submitted value from running as a spreadsheet
// formula. A cell starting with =, +, -, @, tab or carriage return gets a
// leading apostrophe, so spreadsheet programs show it as text. Plain numbers
// such as -12.5 are left as they are.
func SpreadsheetCell(v string) string {
	if v == "" || plainNumber.MatchString(v) {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

func formAnswerCell(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	return string(raw)
}

// ExportFormSubmissions writes every submission of one of the caller's forms
// as CSV, one row each in ordinal order with one column per question, reading
// FormExportPage rows at a time so a full form never sits in memory. ready
// runs once, after the first read succeeds and before the first byte. Every
// submitted value passes through SpreadsheetCell. The last row of a complete
// export is "# end,<count>" padded to full width; an export cut short by an
// error has no such row, so a reader can tell.
func (s *Store) ExportFormSubmissions(ctx context.Context, scope Scope, id string, w io.Writer, ready func(*Form)) (int, error) {
	f, page, err := s.FormSubmissions(ctx, scope, id, 0, FormExportPage)
	if err != nil {
		return 0, err
	}
	if ready != nil {
		ready(f)
	}
	out := csv.NewWriter(w)
	header := []string{"ordinal", "submission_id", "state", "received_at", "accepted_at", "started_at", "file_name", "file_size", "file_sha256", "file_id", "run_id"}
	for _, field := range f.Fields {
		header = append(header, SpreadsheetCell(field.ID))
	}
	if err = out.Write(header); err != nil {
		return 0, err
	}
	at := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.UTC().Format(time.RFC3339Nano)
	}
	count := 0
	for {
		for _, sub := range page {
			var answers map[string]json.RawMessage
			if err = json.Unmarshal(sub.Answers, &answers); err != nil {
				return count, ErrIsolation
			}
			row := []string{strconv.Itoa(sub.Ordinal), sub.ID, sub.State, sub.ReceivedAt.UTC().Format(time.RFC3339Nano), at(sub.AcceptedAt), at(sub.StartedAt),
				SpreadsheetCell(sub.FileName), strconv.FormatInt(sub.FileSize, 10), sub.FileSHA256, sub.FileID, sub.RunID}
			for _, field := range f.Fields {
				row = append(row, SpreadsheetCell(formAnswerCell(answers[field.ID])))
			}
			if err = out.Write(row); err != nil {
				return count, err
			}
			count++
		}
		if len(page) < FormExportPage {
			break
		}
		if _, page, err = s.FormSubmissions(ctx, scope, id, page[len(page)-1].Ordinal, FormExportPage); err != nil {
			out.Flush()
			return count, err
		}
	}
	end := make([]string, len(header))
	end[0], end[1] = "# end", strconv.Itoa(count)
	if err = out.Write(end); err != nil {
		return count, err
	}
	out.Flush()
	return count, out.Error()
}
