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
	// placementWatchStable is how long a stream must stay open before the
	// wait before the next one starts over, as client-go does. A server that
	// answers with its first events and closes the stream does not reset it.
	placementWatchStable = 30 * time.Second
)

// WatchPlacements calls changed each time a ConnectGatewayPlacement of the
// gateway becomes Ready, until ctx ends. It returns nil then.
//
// It holds one watch stream open and waits on it: nothing is polled. Each
// placement's last reported state is kept, so changed is called when a
// placement goes from not Ready, or from unknown, to Ready, and not for a
// later report of one that stays Ready. The stream starts with a report of
// each placement that exists, so changed is called once for one already
// Ready, and not again when the stream is opened anew and reports it
// again. A stream that ends, or cannot be opened, is opened again after a
// wait that doubles from one second up to five minutes and starts over only
// once a stream has stayed open for 30 seconds. Events that arrive faster
// than changed returns are not queued: changed is called from this
// goroutine and should return quickly, for example by nudging a worker.
func (w *Writer) WatchPlacements(ctx context.Context, gateway string, changed func()) error {
	if !validName(gateway) {
		return errors.New("binding: the gateway name is not a valid resource name")
	}
	delay := w.watchBackoff
	ready := map[string]bool{}
	for ctx.Err() == nil {
		opened := time.Now()
		err := w.streamPlacements(ctx, gateway, ready, changed)
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(opened) >= w.watchStable {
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

// streamPlacements opens one watch stream and reads it until it ends. ready
// holds each placement's last reported state and is updated.
func (w *Writer) streamPlacements(ctx context.Context, gateway string, ready map[string]bool, changed func()) error {
	query := url.Values{"watch": {"true"}, "labelSelector": {gatewayLabel + "=" + gateway}}
	body, err := w.api.stream(ctx, resource("connectgatewayplacements", "")+"?"+query.Encode())
	if err != nil {
		return err
	}
	defer body.Close()
	dec := json.NewDecoder(body)
	for {
		var ev placementEvent
		if err := dec.Decode(&ev); err != nil {
			if errors.Is(err, io.EOF) {
				return errors.New("the stream was closed")
			}
			return fmt.Errorf("read the stream: %w", err)
		}
		name := ev.Object.Metadata.Name
		switch ev.Type {
		case "ADDED", "MODIFIED":
			owner := ev.Object.Spec.GatewayRef
			if owner == "" {
				owner = ev.Object.Metadata.Labels[gatewayLabel]
			}
			if owner != gateway {
				continue
			}
			cond := find(ev.Object.Status.Conditions, "Ready")
			now := cond != nil && cond.Status == "True"
			was := ready[name]
			ready[name] = now
			if now && !was {
				changed()
			}
		case "DELETED":
			delete(ready, name)
		case "ERROR":
			// An expired or refused watch: open a new one. The status's
			// text is its reason only, as with other refusals.
			return fmt.Errorf("the control plane ended the watch (%s)", orUnknown(ev.Object.Reason))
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
