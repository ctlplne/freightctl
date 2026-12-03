package main

import (
	"bytes"
	"errors"
	"testing"
)

func TestLoadPercentilesAreLatenciesATransferActuallyHad(t *testing.T) {
	s := []float64{5, 1, 4, 2, 3, 9, 8, 7, 6, 10}
	got := summarize(s)
	if got.Count != 10 || got.P50 != 5 || got.P95 != 10 || got.P99 != 10 || got.Max != 10 {
		t.Fatalf("%+v", got)
	}
	if one := summarize([]float64{0.25}); one.P50 != 0.25 || one.P99 != 0.25 {
		t.Fatalf("%+v", one)
	}
}

func TestLoadRefusesUnboundedWorkloads(t *testing.T) {
	for _, args := range [][]string{
		{"--files", "0"}, {"--files", "10001"}, {"--concurrency", "0"}, {"--concurrency", "65"},
		{"--timeout", "31m"}, {"--size-bytes", "16777217"}, {"extra"},
	} {
		base := []string{"--url", "https://127.0.0.1:1", "--tenant", "00000000-0000-4000-8000-000000000001", "--partner", "00000000-0000-4000-8000-000000000002"}
		var out bytes.Buffer
		err := runTransferLoad(append(base, args...), &out)
		if err == nil || out.Len() != 0 || !(errors.Is(err, errLoadInput) || errors.Is(err, errCanaryInput)) {
			t.Errorf("%v: %v", args, err)
		}
	}
}
