package store

import (
	"strings"
	"testing"
)

func TestAgentJobAndReportBounds(t *testing.T) {
	id := "6f1c9a52-6d8a-4f3e-9a64-1d2b3c4d5e6f"
	good := AgentJobRequest{AgentID: id, Kind: "collect", Folder: "outbox", RemotePath: "/in"}
	r, err := normalizeAgentJob(good)
	if err != nil || r.MaxFiles != 100 || r.LeaseSeconds != 120 || r.MaxAttempts != 3 {
		t.Fatal(r, err)
	}
	d, err := normalizeAgentJob(AgentJobRequest{AgentID: id, Kind: "deliver", Folder: "inbox", RemotePath: "/out/a.csv"})
	if err != nil || d.MaxFiles != 1 {
		t.Fatal(d, err)
	}
	u, err := normalizeAgentJob(AgentJobRequest{AgentID: id, Kind: "update", RemotePath: "/releases/2/release.json"})
	if err != nil || u.MaxFiles != 1 || u.Folder != "self" {
		t.Fatal(u, err)
	}
	for _, bad := range []AgentJobRequest{
		{AgentID: id, Kind: "run", Folder: "outbox", RemotePath: "/in"},
		{AgentID: id, Kind: "collect", Folder: "Out", RemotePath: "/in"},
		{AgentID: id, Kind: "collect", Folder: "outbox", RemotePath: "in"},
		{AgentID: id, Kind: "collect", Folder: "outbox", RemotePath: "/in/../x"},
		{AgentID: id, Kind: "collect", Folder: "outbox", RemotePath: "/in", MaxFiles: 101},
		{AgentID: id, Kind: "collect", Folder: "outbox", RemotePath: "/in", LeaseSeconds: 29},
		{AgentID: id, Kind: "deliver", Folder: "inbox", RemotePath: "/"},
		{AgentID: id, Kind: "deliver", Folder: "inbox", RemotePath: "/a", MaxFiles: 2},
		{AgentID: id, Kind: "update", Folder: "outbox", RemotePath: "/r.json"},
		{AgentID: id, Kind: "update", RemotePath: "/"},
		{AgentID: id, Kind: "update", RemotePath: "/r.json", MaxFiles: 2},
	} {
		if _, err := normalizeAgentJob(bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	file := AgentJobFile{Name: "a.csv", Size: 1, SHA256: strings.Repeat("a", 64), Outcome: "stored"}
	if _, _, err := normalizeJobReport("collect", AgentJobReport{Fence: 1, Files: []AgentJobFile{file}}); err != nil {
		t.Fatal(err)
	}
	many := make([]AgentJobFile, 101)
	for i := range many {
		many[i] = file
		many[i].Name = strings.Repeat("n", 250) + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	if _, _, err := normalizeJobReport("collect", AgentJobReport{Fence: 1, Files: many[:100]}); err != nil {
		t.Fatal("100 long names must fit the stored bound", err)
	}
	for _, bad := range []AgentJobReport{
		{Fence: 0},
		{Fence: 1, Files: many},
		{Fence: 1, Files: []AgentJobFile{file, file}},
		{Fence: 1, Files: []AgentJobFile{{Name: "../a", Size: 1, SHA256: file.SHA256, Outcome: "stored"}}},
		{Fence: 1, Files: []AgentJobFile{{Name: "a", Size: 1, SHA256: file.SHA256, Outcome: "written"}}},
		{Fence: 1, Error: "line\nbreak"},
	} {
		if _, _, err := normalizeJobReport("collect", bad); err == nil {
			t.Fatal("accepted", bad.Fence, len(bad.Files), bad.Error)
		}
	}
}
