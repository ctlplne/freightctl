package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"

	"github.com/ctlplne/freightctl/internal/isolation"
)

var errScriptNotCompleted = errors.New("approved script did not complete; no output was written (see state)")

// runScriptRun runs one operator-approved script over one input file in an
// isolated container and prints the report. The output file is written only
// when the run completes; the exit status is zero only then.
func runScriptRun(args []string, stdout io.Writer) error {
	f := flag.NewFlagSet("script-run", flag.ContinueOnError)
	approvalPath := f.String("approval", "", "operator approval for one exact script (JSON)")
	scriptPath := f.String("script", "", "script file; its SHA-256 must equal the approval")
	inputPath := f.String("input", "", "input file, mounted read-only at /in/input")
	outputPath := f.String("output", "", "output file to create from the script's standard output")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *approvalPath == "" || *scriptPath == "" || *inputPath == "" || *outputPath == "" {
		return errors.New("script-run needs --approval, --script, --input and --output")
	}
	file, err := os.Open(*approvalPath)
	if err != nil {
		return err
	}
	approval, raw, err := isolation.ParseApproval(file)
	file.Close()
	if err != nil {
		return err
	}
	report, err := isolation.Runner{}.Run(context.Background(), approval, raw, *scriptPath, *inputPath, *outputPath)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return err
	}
	if report.State != "completed" {
		return errScriptNotCompleted
	}
	return nil
}
