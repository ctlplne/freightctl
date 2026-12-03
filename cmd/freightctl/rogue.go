package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"

	"github.com/ctlplne/freightctl/internal/rogue"
)

var (
	errRogueFindings   = errors.New("unsanctioned transfers found; see findings")
	errRogueIncomplete = errors.New("telemetry incomplete: unreadable or unread records mean the result is not clean")
)

// runRogueEvaluate checks exported flow telemetry against a sanctioned
// transfer rule and prints the report. Exit status is zero only for "clean".
func runRogueEvaluate(args []string, stdout io.Writer) error {
	f := flag.NewFlagSet("rogue-evaluate", flag.ContinueOnError)
	rulePath := f.String("rule", "", "rogue transfer rule (JSON)")
	telemetryPath := f.String("telemetry", "", "Zeek conn.log JSON lines; - reads stdin")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *rulePath == "" || *telemetryPath == "" {
		return errors.New("rogue-evaluate needs --rule and --telemetry")
	}
	ruleFile, err := os.Open(*rulePath)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(ruleFile, 256<<10+1))
	ruleFile.Close()
	if err != nil {
		return err
	}
	rule, err := rogue.ParseRule(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	var input io.Reader = os.Stdin
	if *telemetryPath != "-" {
		file, err := os.Open(*telemetryPath)
		if err != nil {
			return err
		}
		defer file.Close()
		input = file
	}
	report, err := rogue.Evaluate(rule, raw, input)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return err
	}
	switch report.Result {
	case "findings":
		return errRogueFindings
	case "incomplete":
		return errRogueIncomplete
	}
	return nil
}
