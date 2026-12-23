package dovecotapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"strconv"
)

// MaxProcessRows bounds a processStatus answer: the edge's login services
// (imap-login 12, pop3-login 4) and anvil are far below it.
const MaxProcessRows = 64

// Process is one row of `process status`: the service name and the pid of a
// process of the current configuration generation. After a reload only the
// current generation's processes are listed (pklnx/nuntius#40, measured), so a
// session whose login pid is missing here belongs to an old generation.
type Process struct {
	Service string
	PID     int
}

// processColumns are the stock 2.4.5 columns of `process status`.
var processColumns = []string{"name", "pid", "available_count", "total_count", "idle_start", "last_status_update", "last_kill_sent"}

// ProcessStatus lists the processes of the given services (`doveadm process
// status -s …`, HTTP parameter "service"). Every returned row names one of the
// requested services; anything else is ErrProtocol. More than MaxProcessRows
// rows is ErrTooLarge.
func (c *Client) ProcessStatus(ctx context.Context, services []string) ([]Process, error) {
	if len(services) == 0 || len(services) > 4 {
		return nil, ErrInvalid
	}
	for _, s := range services {
		if s == "" || !printable(s, 32) {
			return nil, ErrInvalid
		}
	}
	data, err := c.Call(ctx, "processStatus", map[string]any{"service": services}, MaxBody)
	if err != nil {
		return nil, err
	}
	return parseProcesses(data, services)
}

func parseProcesses(data json.RawMessage, services []string) ([]Process, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return nil, ErrProtocol
	}
	var out []Process
	for dec.More() {
		if len(out) == MaxProcessRows {
			return nil, ErrTooLarge
		}
		var row map[string]string
		if err := dec.Decode(&row); err != nil {
			return nil, ErrProtocol
		}
		for k := range row {
			if !slices.Contains(processColumns, k) {
				return nil, ErrProtocol
			}
		}
		name := row["name"]
		pid, err := strconv.Atoi(row["pid"])
		if !slices.Contains(services, name) || err != nil || pid <= 0 || strconv.Itoa(pid) != row["pid"] {
			return nil, ErrProtocol
		}
		out = append(out, Process{Service: name, PID: pid})
	}
	if t, err := dec.Token(); err != nil || t != json.Delim(']') {
		return nil, ErrProtocol
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrProtocol
	}
	return out, nil
}
