package store

import "testing"

// TestSpreadsheetCellNeutralizesFormulas checks each formula trigger a
// spreadsheet program honors, beside plain values that must stay unchanged.
func TestSpreadsheetCellNeutralizesFormulas(t *testing.T) {
	for in, want := range map[string]string{
		"":                    "",
		"Acme":                "Acme",
		"12":                  "12",
		"-12.50":              "-12.50",
		"0.5":                 "0.5",
		"=1+1":                "'=1+1",
		"+1+1":                "'+1+1",
		"-1+1":                "'-1+1",
		"@SUM(A1)":            "'@SUM(A1)",
		"\t=1":                "'\t=1",
		"\r=1":                "'\r=1",
		"=HYPERLINK(\"x\")":   "'=HYPERLINK(\"x\")",
		"-":                   "'-",
		"a=1":                 "a=1",
		"invoice-2026-12.csv": "invoice-2026-12.csv",
		"--12":                "'--12",
		"-12e3":               "'-12e3",
	} {
		if got := SpreadsheetCell(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}
