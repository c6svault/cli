package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/c6svault/cli/internal/releasechannel"
)

const maximumPendingRequests = 32

type requestWork struct {
	request   request
	key       string
	ctx       context.Context
	cancel    context.CancelFunc
	cancelled bool
}

type inputFrame struct {
	line []byte
}

// The reader stays live while one handler runs. Only that handler may invoke the
// CLI; cancellation never releases its slot before the child has been reaped.
func serveWithRunner(stdin io.Reader, stdout, stderr io.Writer, version string, channel releasechannel.Channel, runner cliRunner) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fmt.Fprintln(stderr, "c6s MCP stdio server ready")
	frames := make(chan inputFrame)
	readerDone := make(chan struct{})
	var readErr error
	go func() {
		defer close(readerDone)
		scanner := bufio.NewScanner(stdin)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			frame := inputFrame{line: append([]byte(nil), line...)}
			select {
			case frames <- frame:
			case <-ctx.Done():
				return
			}
		}
		readErr = scanner.Err()
		// Cancel here, before queuing an EOF event: a simultaneous completion
		// must not dispatch another queued mutation after input has closed.
		cancel()
	}()

	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	pending := make(map[string]*requestWork)
	queue := make([]*requestWork, 0, maximumPendingRequests)
	var active *requestWork
	completed := make(chan response, 1)
	defer func() {
		cancel()
		// Closing a pipe unblocks a read on an early output failure. An arbitrary
		// non-closable Reader must arrange for its own Read to return in that case.
		if closer, ok := stdin.(io.Closer); ok {
			_ = closer.Close()
			<-readerDone
		}
		for _, work := range pending {
			work.cancel()
		}
		if active != nil {
			<-completed
		}
	}()

	for {
		if active == nil && len(queue) > 0 && ctx.Err() == nil {
			active = queue[0]
			queue[0] = nil
			queue = queue[1:]
			if active.cancelled {
				delete(pending, active.key)
				active.cancel()
				active = nil
				continue
			}
			work := active
			go func() { completed <- handle(work.ctx, work.request, version, channel, runner) }()
		}
		select {
		case resp := <-completed:
			work := active
			active = nil
			delete(pending, work.key)
			work.cancel()
			if !work.cancelled && ctx.Err() == nil {
				if err := encoder.Encode(resp); err != nil {
					return err
				}
			}
		case <-readerDone:
			if readErr != nil {
				return fmt.Errorf("read MCP request: %w", readErr)
			}
			fmt.Fprintln(stderr, "c6s MCP stdio server closed")
			return nil
		case frame := <-frames:
			var req request
			if err := json.Unmarshal(frame.line, &req); err != nil {
				if err := encoder.Encode(errorResponse(json.RawMessage("null"), -32700, "Parse error")); err != nil {
					return err
				}
				continue
			}
			if len(req.ID) == 0 {
				if req.JSONRPC == "2.0" && req.Method == "notifications/cancelled" {
					var params struct {
						RequestID json.RawMessage `json:"requestId"`
						Reason    string          `json:"reason,omitempty"`
						Meta      map[string]any  `json:"_meta,omitempty"`
					}
					if decodeStrict(req.Params, &params) == nil {
						if key, ok := requestKey(params.RequestID); ok {
							if work := pending[key]; work != nil && work.request.Method != "initialize" {
								work.cancelled = true
								work.cancel()
							}
						}
					}
				}
				continue
			}
			key, valid := requestKey(req.ID)
			if !valid || req.JSONRPC != "2.0" || req.Method == "" || pending[key] != nil {
				if err := encoder.Encode(errorResponse(json.RawMessage("null"), -32600, "Invalid Request")); err != nil {
					return err
				}
				continue
			}
			if len(queue) >= maximumPendingRequests {
				if err := encoder.Encode(errorResponse(req.ID, -32000, "Too many pending requests")); err != nil {
					return err
				}
				continue
			}
			requestContext, requestCancel := context.WithCancel(ctx)
			work := &requestWork{request: req, key: key, ctx: requestContext, cancel: requestCancel}
			pending[key] = work
			queue = append(queue, work)
		}
	}
}

// MCP IDs are strings or integers. Normalize escaped strings and negative zero
// without a float conversion, which could cancel a different large integer ID.
func requestKey(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return "", false
	}
	if raw[0] == '"' {
		var value string
		if json.Unmarshal(raw, &value) != nil {
			return "", false
		}
		return "s:" + value, true
	}
	digits := raw
	if digits[0] == '-' {
		digits = digits[1:]
	}
	if len(digits) == 0 {
		return "", false
	}
	for _, digit := range digits {
		if digit < '0' || digit > '9' {
			return "", false
		}
	}
	if bytes.Equal(digits, []byte("0")) {
		return "n:0", true
	}
	return "n:" + string(raw), true
}
