package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/releasechannel"
)

func TestServeEOFStopsRunningTool(t *testing.T) {
	input, client := io.Pipe()
	defer input.Close()
	defer client.Close()
	started, stopped := make(chan struct{}), make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	runner := func(ctx context.Context, _ []string) ([]byte, error) {
		close(started)
		select {
		case <-ctx.Done():
		case <-release:
		}
		close(stopped)
		return nil, ctx.Err()
	}
	var output bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- serveWithRunner(input, &output, io.Discard, "test", releasechannel.Stable, runner) }()
	if _, err := io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"c6s_list_requests","arguments":{}}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("tool did not start")
	}
	client.Close()
	select {
	case <-stopped:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("closing stdin did not cancel the running tool")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not stop")
	}
}

type frameWriter chan []byte

func (writer frameWriter) Write(value []byte) (int, error) {
	writer <- append([]byte(nil), value...)
	return len(value), nil
}

type testSession struct {
	client *io.PipeWriter
	frames frameWriter
	done   chan error
}

func startTestSession(t *testing.T, runner cliRunner) *testSession {
	t.Helper()
	input, client := io.Pipe()
	session := &testSession{client: client, frames: make(frameWriter, 128), done: make(chan error, 1)}
	go func() {
		session.done <- serveWithRunner(input, session.frames, io.Discard, "test", releasechannel.Stable, runner)
	}()
	t.Cleanup(func() { client.Close() })
	return session
}

func (session *testSession) send(t *testing.T, frame string) {
	t.Helper()
	if _, err := io.WriteString(session.client, frame+"\n"); err != nil {
		t.Fatal(err)
	}
}

func (session *testSession) receive(t *testing.T) map[string]any {
	t.Helper()
	select {
	case frame := <-session.frames:
		var result map[string]any
		if err := json.Unmarshal(frame, &result); err != nil {
			t.Fatal(err)
		}
		return result
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for response")
		return nil
	}
}

func (session *testSession) close(t *testing.T) error {
	t.Helper()
	session.client.Close()
	select {
	case err := <-session.done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("server did not stop")
		return nil
	}
}

// Finite transcript fixtures wait for their responses before closing input: EOF
// is session cancellation, not a promise to execute unread/queued mutations.
func serveTranscript(t *testing.T, input string, stdout, stderr io.Writer, runner cliRunner) error {
	t.Helper()
	reader, client := io.Pipe()
	frames := make(frameWriter, 1)
	done := make(chan error, 1)
	go func() { done <- serveWithRunner(reader, frames, stderr, "test", releasechannel.Stable, runner) }()
	defer client.Close()
	for _, line := range strings.Split(strings.TrimSpace(input), "\n") {
		if _, err := io.WriteString(client, line+"\n"); err != nil {
			return err
		}
		var req request
		if json.Unmarshal([]byte(line), &req) == nil && len(req.ID) == 0 {
			continue
		}
		select {
		case frame := <-frames:
			if _, err := stdout.Write(frame); err != nil {
				return err
			}
		case <-time.After(3 * time.Second):
			t.Fatal("transcript response timed out")
		}
	}
	client.Close()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("transcript did not stop")
		return nil
	}
}

func requestFrame(id string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"c6s_execute_approved_request","arguments":{"requestId":"req_00000000000000000000000000"}}}`
}

func cancelFrame(id string) string {
	return `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":` + id + `}}`
}

func pingFrame(id string) string { return `{"jsonrpc":"2.0","id":` + id + `,"method":"ping"}` }

func awaitSignal(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(3 * time.Second):
		t.Fatal("signal timed out")
	}
}

func TestServeCancellationMatchesIDAndSuppressesLateResult(t *testing.T) {
	for _, id := range []string{`1`, `"1"`, `9007199254740993`, `"escaped\\id"`} {
		t.Run(id, func(t *testing.T) {
			started, stopped := make(chan struct{}), make(chan struct{})
			runner := func(ctx context.Context, _ []string) ([]byte, error) {
				close(started)
				<-ctx.Done()
				close(stopped)
				return []byte(`{"late":"synthetic-private-output"}`), nil
			}
			session := startTestSession(t, runner)
			session.send(t, requestFrame(id))
			awaitSignal(t, started)
			session.send(t, cancelFrame(id))
			session.send(t, cancelFrame(id))
			session.send(t, pingFrame(`"barrier"`))
			awaitSignal(t, stopped)
			if got := session.receive(t); got["id"] != "barrier" {
				t.Fatalf("cancelled request produced a response: %v", got)
			}
			// Late cancellation must not interfere with another request.
			session.send(t, cancelFrame(id))
			session.send(t, pingFrame(`"after"`))
			if got := session.receive(t); got["id"] != "after" {
				t.Fatalf("late cancellation response: %v", got)
			}
			if err := session.close(t); err != nil {
				t.Fatal(err)
			}
			if len(session.frames) != 0 {
				t.Fatal("unexpected duplicate response")
			}
		})
	}
}

func TestServeIgnoresUnrelatedAndMalformedCancellation(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})
	release := make(chan struct{})
	runner := func(ctx context.Context, _ []string) ([]byte, error) {
		close(started)
		select {
		case <-ctx.Done():
			close(cancelled)
			return nil, ctx.Err()
		case <-release:
			return []byte(`{}`), nil
		}
	}
	session := startTestSession(t, runner)
	session.send(t, requestFrame(`1`))
	awaitSignal(t, started)
	for _, frame := range []string{
		cancelFrame(`"1"`), cancelFrame(`2`), cancelFrame(`null`), cancelFrame(`true`), cancelFrame(`1.0`),
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":3}}`,
		`{"jsonrpc":"1.0","method":"notifications/cancelled","params":{"requestId":1}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}`,
	} {
		session.send(t, frame)
	}
	// The parse error responds immediately, proving every preceding notification
	// was processed before the runner is released.
	session.send(t, `invalid-json`)
	if got := session.receive(t); got["error"].(map[string]any)["code"] != float64(-32700) {
		t.Fatalf("response: %v", got)
	}
	select {
	case <-cancelled:
		t.Fatal("malformed/unrelated cancellation stopped the tool")
	default:
	}
	close(release)
	if got := session.receive(t); got["id"] != float64(1) {
		t.Fatalf("response: %v", got)
	}
	if err := session.close(t); err != nil {
		t.Fatal(err)
	}
}

func TestServeKeepsMutationsSerialAndCancelsQueuedWork(t *testing.T) {
	started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	runner := func(ctx context.Context, _ []string) ([]byte, error) {
		number := calls.Add(1)
		if number == 1 {
			close(started)
			<-ctx.Done()
			close(cancelled)
			<-release
		}
		return []byte(`{}`), nil
	}
	session := startTestSession(t, runner)
	session.send(t, requestFrame(`1`))
	awaitSignal(t, started)
	session.send(t, requestFrame(`2`))
	session.send(t, requestFrame(`3`))
	session.send(t, cancelFrame(`2`))
	session.send(t, cancelFrame(`1`))
	awaitSignal(t, cancelled)
	// Runner 1 is still cleaning up: cancellation must not start runner 3 yet.
	session.send(t, `invalid-json`)
	session.receive(t)
	if calls.Load() != 1 {
		t.Fatal("mutations overlapped")
	}
	close(release)
	if got := session.receive(t); got["id"] != float64(3) {
		t.Fatalf("response: %v", got)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
	if err := session.close(t); err != nil {
		t.Fatal(err)
	}
}

func TestServeRejectsPendingDuplicateAndBoundsQueue(t *testing.T) {
	started := make(chan struct{})
	var calls atomic.Int32
	runner := func(ctx context.Context, _ []string) ([]byte, error) {
		calls.Add(1)
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	session := startTestSession(t, runner)
	session.send(t, requestFrame(`"same"`))
	awaitSignal(t, started)
	session.send(t, requestFrame(`"\u0073ame"`))
	if got := session.receive(t); got["error"].(map[string]any)["code"] != float64(-32600) || got["id"] != nil {
		t.Fatalf("duplicate response: %v", got)
	}
	for i := 0; i < maximumPendingRequests; i++ {
		session.send(t, pingFrame(fmt.Sprint(i)))
	}
	session.send(t, pingFrame(`"overflow"`))
	if got := session.receive(t); got["error"].(map[string]any)["code"] != float64(-32000) {
		t.Fatalf("queue response: %v", got)
	}
	session.send(t, cancelFrame(`"same"`))
	for i := 0; i < maximumPendingRequests; i++ {
		if got := session.receive(t); got["id"] != float64(i) {
			t.Fatalf("out-of-order response: %v", got)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("duplicate execution: %d", calls.Load())
	}
	if err := session.close(t); err != nil {
		t.Fatal(err)
	}
}

func TestServeEOFAbandonsQueuedMutations(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	runner := func(ctx context.Context, _ []string) ([]byte, error) {
		calls.Add(1)
		close(started)
		<-ctx.Done()
		close(stopped)
		return nil, ctx.Err()
	}
	session := startTestSession(t, runner)
	session.send(t, requestFrame(`1`))
	awaitSignal(t, started)
	session.send(t, requestFrame(`2`))
	session.send(t, requestFrame(`3`))
	if err := session.close(t); err != nil {
		t.Fatal(err)
	}
	awaitSignal(t, stopped)
	if calls.Load() != 1 {
		t.Fatalf("EOF executed queued mutation: %d", calls.Load())
	}
	if len(session.frames) != 0 {
		t.Fatal("response emitted after EOF")
	}
}

func TestServeReadErrorCancelsTool(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	session := startTestSession(t, func(ctx context.Context, _ []string) ([]byte, error) {
		close(started)
		<-ctx.Done()
		close(stopped)
		return nil, ctx.Err()
	})
	session.send(t, requestFrame(`1`))
	awaitSignal(t, started)
	session.client.CloseWithError(errors.New("synthetic read failure"))
	select {
	case err := <-session.done:
		if err == nil || !strings.Contains(err.Error(), "read MCP request") {
			t.Fatalf("error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("read error did not stop server")
	}
	awaitSignal(t, stopped)
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, errors.New("synthetic write failure") }

type observedReader struct {
	*io.PipeReader
	stopped chan struct{}
}

func (reader observedReader) Read(value []byte) (int, error) {
	n, err := reader.PipeReader.Read(value)
	if err != nil {
		select {
		case <-reader.stopped:
		default:
			close(reader.stopped)
		}
	}
	return n, err
}

func TestServeOutputFailureUnblocksReaderAndStopsWorker(t *testing.T) {
	for iteration := 0; iteration < 20; iteration++ {
		input, client := io.Pipe()
		readStopped := make(chan struct{})
		started, stopped := make(chan struct{}), make(chan struct{})
		runner := func(ctx context.Context, _ []string) ([]byte, error) {
			close(started)
			<-ctx.Done()
			close(stopped)
			return nil, ctx.Err()
		}
		done := make(chan error, 1)
		go func() {
			done <- serveWithRunner(observedReader{input, readStopped}, failedWriter{}, io.Discard, "test", releasechannel.Stable, runner)
		}()
		if _, err := io.WriteString(client, requestFrame(`1`)+"\n"); err != nil {
			t.Fatal(err)
		}
		awaitSignal(t, started)
		if _, err := io.WriteString(client, "invalid-json\n"); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("missing write error")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("output failure leaked server")
		}
		awaitSignal(t, stopped)
		// Either the reader was blocked in Read and interrupted, or observed the
		// session cancellation before issuing another Read. Its Close is verified.
		if _, err := client.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("input not closed: %v", err)
		}
		client.Close()
	}
}

func TestRequestToolDoesNotStartWithCancelledParent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	runRequestTool(ctx, json.RawMessage(`1`), func(context.Context, []string) ([]byte, error) { called = true; return []byte(`{}`), nil }, nil, "failed")
	if called {
		t.Fatal("cancelled request invoked runner")
	}
}

type gatedWriter struct{ entered, release chan struct{} }

func (writer gatedWriter) Write(value []byte) (int, error) {
	close(writer.entered)
	<-writer.release
	return len(value), nil
}

func TestServeObservedEOFPreventsDispatchAfterSimultaneousCompletion(t *testing.T) {
	for iteration := 0; iteration < 30; iteration++ {
		input, client := io.Pipe()
		writer := gatedWriter{make(chan struct{}), make(chan struct{})}
		started, stopped := make(chan struct{}), make(chan struct{})
		var calls atomic.Int32
		runner := func(ctx context.Context, _ []string) ([]byte, error) {
			if calls.Add(1) == 1 {
				close(started)
				<-ctx.Done()
				close(stopped)
			}
			return []byte(`{}`), nil
		}
		done := make(chan error, 1)
		go func() { done <- serveWithRunner(input, writer, io.Discard, "test", releasechannel.Stable, runner) }()
		io.WriteString(client, requestFrame(`1`)+"\n")
		awaitSignal(t, started)
		io.WriteString(client, requestFrame(`2`)+"\n")
		io.WriteString(client, "invalid-json\n")
		awaitSignal(t, writer.entered)
		client.Close()
		// EOF cancellation must reach the runner even while the event loop cannot
		// consume another frame. Completion and EOF are both ready after release.
		awaitSignal(t, stopped)
		close(writer.release)
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("EOF/completion race did not stop")
		}
		if calls.Load() != 1 {
			t.Fatalf("queued mutation dispatched after EOF: %d", calls.Load())
		}
	}
}

func TestServeDoesNotCancelInitialization(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	session := startTestSession(t, func(ctx context.Context, _ []string) ([]byte, error) {
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return []byte(`{}`), nil
	})
	session.send(t, requestFrame(`1`))
	awaitSignal(t, started)
	session.send(t, `{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`)
	session.send(t, cancelFrame(`"init"`))
	session.send(t, `invalid-json`)
	session.receive(t)
	close(release)
	session.receive(t)
	if got := session.receive(t); got["id"] != "init" || got["result"] == nil {
		t.Fatalf("initialization was cancelled: %v", got)
	}
	if err := session.close(t); err != nil {
		t.Fatal(err)
	}
}

func TestServeOversizedFrameCancelsTool(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	session := startTestSession(t, func(ctx context.Context, _ []string) ([]byte, error) {
		close(started)
		<-ctx.Done()
		close(stopped)
		return nil, ctx.Err()
	})
	session.send(t, requestFrame(`1`))
	awaitSignal(t, started)
	_, _ = io.WriteString(session.client, strings.Repeat("x", 1024*1024+1)+"\n")
	select {
	case err := <-session.done:
		if err == nil || !strings.Contains(err.Error(), "read MCP request") {
			t.Fatalf("error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("oversized frame leaked server")
	}
	awaitSignal(t, stopped)
}

func TestRequestToolInheritsEarlierParentDeadline(t *testing.T) {
	deadline := time.Now().Add(time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	runRequestTool(ctx, json.RawMessage(`1`), func(ctx context.Context, _ []string) ([]byte, error) {
		got, ok := ctx.Deadline()
		if !ok || !got.Equal(deadline) {
			t.Fatalf("deadline: %v, %v", got, ok)
		}
		return []byte(`{}`), nil
	}, nil, "failed")
}
