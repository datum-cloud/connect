package binding

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"time"
)

const (
	// placementWatchBackoff and placementWatchMaxBackoff bound the wait
	// before WatchPlacements opens its stream again after it ended.
	placementWatchBackoff    = time.Second
	placementWatchMaxBackoff = 5 * time.Minute
)

// WatchPlacements calls changed each time a ConnectGatewayPlacement of the
// gateway is reported Ready, until ctx ends. It returns nil then.
//
// It holds one watch stream open and waits on it: nothing is polled. The
// stream starts with a report of each placement that exists, so changed is
// called at once for one already Ready. A stream that ends, or cannot be
// opened, is opened again after a wait that doubles from one second up to
// five minutes and starts over once a stream has delivered an event. Events
// that arrive faster than changed returns are not queued: changed is called
// from this goroutine and should return quickly, for example by nudging a
// worker.
func (w *Writer) WatchPlacements(ctx context.Context, gateway string, changed func()) error {
	if !validName(gateway) {
		return errors.New("binding: the gateway name is not a valid resource name")
	}
	delay := w.watchBackoff
	for ctx.Err() == nil {
		delivered, err := w.streamPlacements(ctx, gateway, changed)
		if ctx.Err() != nil {
			return nil
		}
		if delivered {
			delay = w.watchBackoff
		}
		w.log.Info("the watch on the gateway's locations ended; opening it again",
			"gateway", gateway, "retry_in", delay, "err", err, "stage", "placement_watch")
		if err := sleep(ctx, delay); err != nil {
			return nil
		}
		delay = min(2*delay, w.watchMaxBackoff)
	}
	return nil
}

// placementEvent is one line of a placement watch stream.
type placementEvent struct {
	Type   string `json:"type"`
	Object struct {
		Metadata struct {
			Name   string            `json:"name"`
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
		Spec struct {
			GatewayRef string `json:"gatewayRef"`
		} `json:"spec"`
		Status struct {
			Conditions []condition `json:"conditions"`
		} `json:"status"`
		// Message and Reason are those of an ERROR event's Status.
		Message string `json:"message"`
		Reason  string `json:"reason"`
	} `json:"object"`
}

// streamPlacements opens one watch stream and reads it until it ends. It
// reports whether any event arrived.
func (w *Writer) streamPlacements(ctx context.Context, gateway string, changed func()) (bool, error) {
	query := url.Values{"watch": {"true"}, "labelSelector": {gatewayLabel + "=" + gateway}}
	body, err := w.api.stream(ctx, resource("connectgatewayplacements", "")+"?"+query.Encode())
	if err != nil {
		return false, err
	}
	defer body.Close()
	dec := json.NewDecoder(body)
	delivered := false
	for {
		var ev placementEvent
		if err := dec.Decode(&ev); err != nil {
			if errors.Is(err, io.EOF) {
				return delivered, errors.New("the stream was closed")
			}
			return delivered, fmt.Errorf("read the stream: %w", err)
		}
		delivered = true
		switch ev.Type {
		case "ADDED", "MODIFIED":
			owner := ev.Object.Spec.GatewayRef
			if owner == "" {
				owner = ev.Object.Metadata.Labels[gatewayLabel]
			}
			if ready := find(ev.Object.Status.Conditions, "Ready"); owner == gateway && ready != nil && ready.Status == "True" {
				changed()
			}
		case "ERROR":
			// An expired or refused watch: open a new one. The status's
			// text is its reason only, as with other refusals.
			return delivered, fmt.Errorf("the control plane ended the watch (%s)", orUnknown(ev.Object.Reason))
		}
	}
}

// stream opens a watch at path and returns its body, which the caller
// closes. The request has no timeout beyond ctx: a watch is meant to last.
// A 401 invalidates the token and the request is sent once more.
func (c *client) stream(ctx context.Context, path string) (io.ReadCloser, error) {
	long := *c.http
	long.Timeout = 0
	for attempt := range 2 {
		token, err := c.tokens.Token(ctx)
		if err != nil {
			return nil, fmt.Errorf("binding: get a Datum API token: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
		if err != nil {
			return nil, fmt.Errorf("binding: build the request for %s: %w", path, err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "Datum Connect Daemon ("+runtime.GOOS+"; "+runtime.GOARCH+")")
		resp, err := long.Do(req)
		if err != nil {
			return nil, fmt.Errorf("binding: request %s: %w", path, err)
		}
		switch {
		case resp.StatusCode == http.StatusUnauthorized && attempt == 0:
			resp.Body.Close()
			c.tokens.Invalidate()
			continue
		case resp.StatusCode < 200 || resp.StatusCode > 299:
			resp.Body.Close()
			return nil, &APIError{Status: resp.StatusCode, Resource: path}
		}
		return resp.Body, nil
	}
	panic("unreachable: the second attempt always returns")
}
