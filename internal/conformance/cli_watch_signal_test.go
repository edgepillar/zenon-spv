package conformance_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// A reader that stops reading blocks the event write, so the first signal
// cannot end the loop. A later signal must still terminate the process and
// release the state lock without SIGKILL.
func TestCompiledWatchStopsWhileOutputIsBlocked(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("native SIGTERM delivery is selected only on Linux and macOS")
	}
	binary := buildQueryCLIs(t, "zenon-spv")["zenon-spv"]
	c, bundle := contractBatchBundle(t)
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	anchor := writeCLIJSON(t, dir, "anchor.json", c.Chain.Anchor)
	checkProcessReport(t, runQueryCLI(t, binary, "verify-headers", "--json", "--genesis-config", anchor,
		"--state", statePath, writeCLIJSON(t, dir, "bundle.json", bundle)), 0, "ACCEPT")
	// Only watch creates it again, after it installs its signal handling.
	if err := os.Remove(statePath + ".lock"); err != nil {
		t.Fatal(err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close(); _ = writer.Close() }()
	// Fill the pipe first. The startup event then blocks without any RPC.
	if err := writer.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	for block := make([]byte, 4096); err == nil; {
		_, err = writer.Write(block)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	watch := exec.CommandContext(ctx, binary, "watch", "--json", "--rpc", "http://127.0.0.1:1", "--state", statePath,
		"--genesis-config", anchor, "--interval", "1h")
	var diagnostics bytes.Buffer
	watch.Env, watch.Stdout, watch.Stderr = queryCLIEnvironment(), writer, &diagnostics
	if err := watch.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = watch.Wait(); close(exited) }() // ProcessState holds the result.
	for {
		if _, err := os.Stat(statePath + ".lock"); err == nil {
			break
		}
		select {
		case <-exited:
			t.Fatalf("watch stopped before taking the lock: %v: %s", watch.ProcessState, diagnostics.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for deadline := time.After(5 * time.Second); ; {
		select {
		case <-exited:
			status, ok := watch.ProcessState.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
				t.Fatalf("watch ended without the second SIGTERM: %v", watch.ProcessState)
			}
			return
		case <-deadline:
			_ = watch.Process.Kill()
			<-exited
			t.Fatal("repeated SIGTERM did not stop a watch with a blocked reader")
		case <-tick.C:
			if err := watch.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
				t.Fatal(err)
			}
		}
	}
}
