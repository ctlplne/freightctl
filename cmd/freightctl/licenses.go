package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/ctlplne/freightctl"
)

// runLicenses prints what may be done with this copy of the program, and whose
// code is in it. It needs no file, no database and no network, so it works
// wherever the program does.
func runLicenses(args []string, stdout io.Writer) error {
	if len(args) != 0 {
		return errors.New("licenses takes no arguments")
	}
	_, err := fmt.Fprintf(stdout, "%s\n\n%s\n\n%s", freightctl.License, freightctl.LibraryNotices, freightctl.BrowserNotices)
	return err
}
