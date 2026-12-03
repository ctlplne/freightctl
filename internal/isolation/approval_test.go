package isolation

import (
	"errors"
	"strings"
	"testing"
)

const goodApproval = `{"schema_version":1,"name":"upper-case","script_sha256":"` + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + `",
"image":"alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf","interpreter":"/bin/sh",
"approved_by":"ops lead","reason":"normalize partner codes","capabilities":{"network":"none"},
"limits":{"memory_mib":32,"cpus":0.5,"processes":16,"timeout_seconds":10,"scratch_mib":4,"max_input_bytes":1048576,"max_output_bytes":1048576}}`

func TestParseApprovalGrantsNothingImplicitly(t *testing.T) {
	a, raw, err := ParseApproval(strings.NewReader(goodApproval))
	if err != nil || a.Limits.MemoryMiB != 32 || len(raw) != len(goodApproval) {
		t.Fatal(a, err)
	}
	refused := map[string][2]string{
		"image by tag":          {`alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf`, `alpine:latest`},
		"network capability":    {`"network":"none"`, `"network":"bridge"`},
		"no network field":      {`{"network":"none"}`, `{}`},
		"extra capability":      {`{"network":"none"}`, `{"network":"none","writable_paths":["/data"]}`},
		"unknown field":         {`"schema_version":1,`, `"schema_version":1,"privileged":true,`},
		"relative interpreter":  {`"/bin/sh"`, `"sh"`},
		"interpreter traversal": {`"/bin/sh"`, `"/bin/../../sh"`},
		"short digest":          {`0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`, `0123`},
		"memory above bound":    {`"memory_mib":32`, `"memory_mib":4096`},
		"no timeout":            {`"timeout_seconds":10`, `"timeout_seconds":0`},
		"too few processes":     {`"processes":16`, `"processes":1`},
		"empty approver":        {`"ops lead"`, `""`},
		"argument with NUL":     {`"interpreter":"/bin/sh",`, `"interpreter":"/bin/sh","arguments":["a\u0000b"],`},
		"trailing document":     {`1048576}}`, `1048576}} {}`},
	}
	for name, e := range refused {
		bad := strings.Replace(goodApproval, e[0], e[1], 1)
		if bad == goodApproval {
			t.Fatal("edit did not apply:", name)
		}
		if _, _, err := ParseApproval(strings.NewReader(bad)); !errors.Is(err, ErrApproval) {
			t.Fatal("accepted:", name)
		}
	}
}

func TestBoundedBufferKeepsTheLimitAndSignalsOnce(t *testing.T) {
	calls := 0
	b := &boundedBuffer{limit: 5, onExceed: func() { calls++ }}
	b.Write([]byte("abc"))
	b.Write([]byte("defg"))
	b.Write([]byte("h"))
	if b.buf.String() != "abcde" || !b.exceeded || calls != 1 {
		t.Fatal(b.buf.String(), b.exceeded, calls)
	}
}
