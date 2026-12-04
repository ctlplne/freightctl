package main

import (
	"errors"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// A check-in carries the last error, and the server refuses a report whose
// error text is over 256 bytes or holds control characters. A long network
// error must not turn every later check-in into a refusal.
func TestAgentErrorTextFitsTheReport(t *testing.T) {
	long := errors.New("Post \"https://agents.example/" + strings.Repeat("é", 300) + "\":\n\tdial tcp: connection refused")
	for _, err := range []error{long, errors.New("short"), errors.New("tab\there")} {
		text := agentErrorText(err)
		if len(text) > 256 || !utf8.ValidString(text) || strings.IndexFunc(text, unicode.IsControl) >= 0 || text == "" {
			t.Fatalf("%q", text)
		}
	}
	if agentErrorText(errors.New("short")) != "short" {
		t.Fatal("a short error was changed")
	}
}
