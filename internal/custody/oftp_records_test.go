package custody

import "testing"

func TestRecordShapeChecksUnpackedRecords(t *testing.T) {
	shape := func(format byte, max int64, parts ...[]byte) bool {
		r := &recordShape{format: format, max: max}
		for _, p := range parts {
			r.Write(p)
		}
		return r.complete()
	}
	v := []byte{0, 2, 'a', 'b', 0, 0, 0, 3, 'x', 'y', 'z'}
	for name, ok := range map[string]bool{
		"V records":                 shape('V', 10, v),
		"V records split anywhere":  shape('V', 10, v[:1], v[1:5], v[5:9], v[9:]),
		"F whole records":           shape('F', 4, []byte("ABCDEFGH")),
		"empty V file":              shape('V', 10),
		"V record over the maximum": !shape('V', 2, v),
		"V record cut short":        !shape('V', 10, v[:len(v)-1]),
		"V length cut in half":      !shape('V', 10, append(v, 0)),
		"F partial record":          !shape('F', 4, []byte("ABCDEF")),
	} {
		if !ok {
			t.Fatal(name)
		}
	}
}
