package api

import "net/http"

// routeMux is the server's ServeMux with a ledger: each pattern is written
// down as it is registered. The route index test compares that ledger with
// docs/api/openapi.json, so a route cannot be added, renamed or removed
// without the published contract changing in the same commit.
type routeMux struct {
	*http.ServeMux
	patterns *[]string
}

func (m routeMux) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	*m.patterns = append(*m.patterns, pattern)
	m.ServeMux.HandleFunc(pattern, handler)
}

func (m routeMux) Handle(pattern string, handler http.Handler) {
	*m.patterns = append(*m.patterns, pattern)
	m.ServeMux.Handle(pattern, handler)
}
