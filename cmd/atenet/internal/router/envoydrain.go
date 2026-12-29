// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package router

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// envoyDrainPollInterval is how often the drainer re-reads Envoy's active
// downstream connection count while waiting for the drain to complete.
const envoyDrainPollInterval = 250 * time.Millisecond

// envoyDrainer drives the Envoy sidecar's graceful drain over its admin
// interface (same-pod loopback). The drain sequence in router.go invokes it
// after the readiness flip has propagated (no new connections arrive) and
// before the ext_proc server stops (Envoy still needs ext_proc for any
// request it accepts while draining — the filter is failClosed).
//
// Every error path degrades instead of wedging: an unreachable admin
// interface means Envoy is already gone (its own SIGTERM raced us), which is
// itself a completed drain.
type envoyDrainer struct {
	adminAddr    string
	client       *http.Client
	pollInterval time.Duration
}

func newEnvoyDrainer(adminAddr string) *envoyDrainer {
	return &envoyDrainer{
		adminAddr:    adminAddr,
		client:       &http.Client{Transport: newLoopbackTransport(), Timeout: 2 * time.Second},
		pollInterval: envoyDrainPollInterval,
	}
}

// Drain triggers Envoy's graceful listener drain via the admin interface and
// polls active downstream connections until zero or ctx expires. Returns nil
// when drained or if Envoy has already exited.
func (d *envoyDrainer) Drain(ctx context.Context) error {
	if !d.post(ctx, "/healthcheck/fail") {
		return d.adminGone(ctx) // unreachable: Envoy already exited (or the window expired mid-call)
	}
	if !d.post(ctx, "/drain_listeners?graceful&skip_exit") {
		return d.adminGone(ctx)
	}

	ticker := time.NewTicker(d.pollInterval)
	defer ticker.Stop()
	for {
		active, ok := d.activeConnections(ctx)
		if !ok {
			return d.adminGone(ctx)
		}
		if active == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%d downstream connections still active at the drain deadline: %w", active, ctx.Err())
		case <-ticker.C:
		}
	}
}

// restartIfDraining stops an Envoy that an earlier run of this container left
// draining, so that the kubelet starts a fresh one. The kubelet can restart
// the router's container alone, for a failed liveness probe, and it sends the
// same SIGTERM as for the end of the pod. The drain sequence then runs, but
// Envoy lives on: its listeners are closed and /ready answers 503. No admin
// call undoes that, so without this the pod never becomes ready again.
//
// Call it at startup, with a ctx that ends when this process begins its own
// drain. It retries until Envoy says which state it is in, since the restart
// often comes from a node under load. A refused connection means that Envoy is
// not running, and an Envoy that starts later is not draining.
func (d *envoyDrainer) restartIfDraining(ctx context.Context) {
	ticker := time.NewTicker(d.pollInterval)
	defer ticker.Stop()
	for {
		draining, err := d.draining(ctx)
		if err == nil && !draining {
			return
		}
		if err == nil {
			err = d.quit(ctx)
			if err == nil {
				slog.WarnContext(ctx, "Envoy was still draining after a restart of the router; told it to quit so that it starts fresh")
				return
			}
			if errors.Is(err, errQuitRefused) {
				slog.ErrorContext(ctx, "Envoy is draining and refuses to quit; the pod stays unready until it is replaced", slog.Any("err", err))
				return
			}
		}
		if errors.Is(err, syscall.ECONNREFUSED) || ctx.Err() != nil {
			return
		}
		slog.WarnContext(ctx, "Could not check Envoy for an earlier drain; trying again", slog.Any("err", err))
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// draining reports whether Envoy's /ready names the DRAINING state. Any other
// state, such as INITIALIZING, also answers 503, so the status is not enough.
func (d *envoyDrainer) draining(ctx context.Context) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+d.adminAddr+"/ready", nil)
	if err != nil {
		return false, err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(body)) == "DRAINING", nil
}

// errQuitRefused reports an admin interface that answered /quitquitquit with
// an error, such as the egress gateway's, whose allow_paths leaves it out.
var errQuitRefused = errors.New("admin interface refused /quitquitquit")

func (d *envoyDrainer) quit(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+d.adminAddr+"/quitquitquit", nil)
	if err != nil {
		return err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%w: status %d", errQuitRefused, resp.StatusCode)
	}
	return nil
}

// adminGone disambiguates an admin-call failure: a request failing because
// the drain window expired mid-call is a deadline, not evidence that Envoy
// exited — misreporting it as "drained" would hide an incomplete drain from
// the shutdown logs.
func (d *envoyDrainer) adminGone(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("drain window expired while querying the Envoy admin interface: %w", err)
	}
	return nil // genuinely unreachable: Envoy already exited, drain moot
}

// post issues an admin POST and reports whether Envoy answered at all.
// Non-2xx answers are logged and treated as answered — the drain continues.
func (d *envoyDrainer) post(ctx context.Context, path string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+d.adminAddr+path, nil)
	if err != nil {
		slog.WarnContext(ctx, "Building Envoy admin request failed", slog.String("path", path), slog.Any("err", err))
		return true
	}
	resp, err := d.client.Do(req)
	if err != nil {
		slog.InfoContext(ctx, "Envoy admin unreachable; treating the sidecar as already stopped", slog.String("path", path), slog.Any("err", err))
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		slog.WarnContext(ctx, "Envoy admin call failed", slog.String("path", path), slog.Int("status", resp.StatusCode))
	}
	return true
}

// activeConnections sums Envoy's non-admin downstream_cx_active gauges. The
// admin listener's own connections (including this poll) are excluded, else
// the count could never reach zero.
func (d *envoyDrainer) activeConnections(ctx context.Context) (int, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+d.adminAddr+"/stats?filter=downstream_cx_active", nil)
	if err != nil {
		return 0, true
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()

	total := 0
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		name, value, found := strings.Cut(scanner.Text(), ":")
		if !found || strings.Contains(name, "admin") {
			continue
		}
		if !strings.HasSuffix(strings.TrimSpace(name), "downstream_cx_active") {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			continue
		}
		total += n
	}
	return total, true
}
