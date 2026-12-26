// Package freightctl holds the texts that belong to every copy of the program: its
// own license, and those of the libraries that are built into it.
package freightctl

import _ "embed"

// License is the license of freightctl.
//
//go:embed LICENSE
var License string

// LibraryNotices are the licenses of the Go libraries in the program. After a
// library has changed, scripts/third_party_notices.py writes them anew.
//
//go:embed THIRD_PARTY_NOTICES.txt
var LibraryNotices string

// BrowserNotices are the licenses of the libraries in the browser pages.
//
//go:embed web/THIRD_PARTY_NOTICES.txt
var BrowserNotices string
