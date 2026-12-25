package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/pkg/sftp"
)

// A file goes to a partner under a temporary name first. If an attempt breaks
// off, the next one goes on with that file, instead of sending everything again
// and leaving the first part behind.
//
// ELI5: when a van breaks down half way, nobody carries the boxes back. The
// next van brings the rest. At the end somebody counts all the boxes, and only
// then the door is opened.
//
// That is safe because every attempt sends the same immutable bytes, and because
// nothing gets its final name before the whole file has been read back and has
// the right SHA-256. If it has not, the next attempt starts from the beginning.
// It does so, too, if the worker of the last attempt disappeared: it may only be
// frozen and still have the file open, and nothing that it writes later may
// reach a file that has its final name by then.

// begunStage is a temporary file that an attempt may have left with the partner.
type begunStage struct {
	// Fence is the number of the attempt. Over SFTP it is part of the name.
	Fence int64 `json:"fence"`
	// Bytes is how much of the file the partner has confirmed, from the first
	// byte on and without a gap. It is nil if the worker disappeared; then the
	// file is not continued.
	Bytes *int64 `json:"bytes,omitempty"`
}

// observationWith is observation, and says which temporary files may still be
// with the partner, the latest first.
func observationWith(code string, stages []begunStage) json.RawMessage {
	b, _ := json.Marshal(struct {
		Code   string       `json:"code"`
		Stages []begunStage `json:"stages,omitempty"`
	}{code, stages})
	return b
}

// stagesOf are the temporary files that an observation names.
func stagesOf(observation json.RawMessage) []begunStage {
	var o struct {
		Stages []begunStage `json:"stages"`
	}
	_ = json.Unmarshal(observation, &o)
	return o.Stages
}

// earlierStages is what the next attempt has to look for. An attempt whose
// worker disappeared said nothing any more, so it counts as well.
func earlierStages(ctx context.Context, t *store.Transaction, d *store.Delivery, spec *Definition) (stages []begunStage, err error) {
	if d.Fence == 0 || spec.Destination.Address == "" && spec.FTPS == nil && spec.DAV == nil {
		return nil, nil // no temporary file, or the protocol finds its own parts
	}
	switch stages = stagesOf(d.Observation); d.State {
	case "staging":
		stages = append([]begunStage{{Fence: d.Fence}}, stages...)
	case "queued":
		// A new round. Its first word says nothing about the last one.
		said, err := t.LastObservationWith(ctx, d.ID, "stages")
		if err != nil {
			return nil, err
		}
		stages = stagesOf(said)
	}
	return stages[:min(len(stages), 4)], nil
}

func stagePath(spec *Definition, id string, fence int64) string {
	return path.Join(spec.Directory, ".freightctl-"+id+"-"+strconv.FormatInt(fence, 10)+".partial")
}

// answered tells a server's "no" from a line that broke before it said anything.
func answered(err error) bool {
	var status *sftp.StatusError
	return errors.As(err, &status) || errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission)
}

// removeStages removes temporary files of this delivery, and returns those that
// may still be there.
func removeStages(client *sftp.Client, spec *Definition, id string, stages []begunStage) (left []begunStage) {
	for _, e := range stages {
		if err := client.Remove(stagePath(spec, id, e.Fence)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			left = append(left, e)
		}
	}
	return left
}

// openStage opens the temporary file of this attempt and says how many bytes of
// it are there already. It goes on with what the last attempt left, under the
// new name, and removes what else earlier attempts left.
//
// stages is kept up to date, so that a line that breaks right here leaves no
// file behind that nobody knows of. The file that it opened comes first there.
func openStage(client *sftp.Client, spec *Definition, id string, fence int64, stages *[]begunStage) (file *sftp.File, kept int64, err error) {
	name, mine := stagePath(spec, id, fence), []begunStage{{Fence: fence}}
	for n, e := range *stages {
		if e.Bytes == nil || *e.Bytes <= 0 {
			continue
		}
		old := stagePath(spec, id, e.Fence)
		st, err := client.Lstat(old)
		if err != nil && !answered(err) {
			return nil, 0, err
		}
		if err != nil || !st.Mode().IsRegular() || st.Size() > spec.Source.Size {
			continue
		}
		rest := slices.Concat((*stages)[:n], (*stages)[n+1:])
		mine[0].Bytes = e.Bytes
		if err = client.Rename(old, name); err != nil && !answered(err) {
			*stages = slices.Concat(mine, *stages) // it has one name or the other
			return nil, 0, err
		}
		if err != nil {
			continue
		}
		*stages = slices.Concat(mine, rest)
		if file, err = client.OpenFile(name, os.O_WRONLY); err != nil && !answered(err) {
			return nil, 0, err
		}
		if err != nil {
			break // this server lets nobody go on with a file
		}
		*stages = slices.Concat(mine, removeStages(client, spec, id, rest))
		kept = min(*e.Bytes, st.Size())
		_, err = file.Seek(kept, io.SeekStart)
		return file, kept, err
	}
	mine[0].Bytes = nil
	rest := removeStages(client, spec, id, *stages)
	*stages = slices.Concat(mine, rest)
	if file, err = client.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL); err != nil && answered(err) {
		*stages = rest
	}
	return file, 0, err
}
