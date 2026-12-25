// Package pace says how often to ask a question whose answer costs something.
package pace

import (
	"sync"
	"time"
)

// Sparingly asks check, and then trusts a yes for a quarter of a second.
//
// It is for the pieces of a file. Before each piece a sender or receiver asks
// whether it still holds the job and may go on. Behind that is a transaction
// in PostgreSQL and a lease that lasts much longer than a quarter of a second,
// so asking for every piece only slows a fast line down. A process that was
// frozen meanwhile asks before its next piece. A no is never kept.
//
// ELI5: a guard who has just looked at your ticket lets you carry the next ten
// boxes past, and then looks again. But at the door of the vault he looks every
// time: before a step that somebody else can see, or that cannot be taken back,
// call check itself and not this.
func Sparingly(check func() error) func() error {
	var mu sync.Mutex
	var asked time.Time
	return func() error {
		mu.Lock()
		defer mu.Unlock()
		if !asked.IsZero() && time.Since(asked) < 250*time.Millisecond {
			return nil
		}
		if err := check(); err != nil {
			return err
		}
		asked = time.Now()
		return nil
	}
}
