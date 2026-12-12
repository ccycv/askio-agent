package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/askio-cloud/askio-monitor/internal/vulnerability"
)

func TestInventoryDedicatedBoundedProtocol(t *testing.T) {
	paths := []string{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer synthetic" {
			t.Error("missing authentication")
		}
		fmt.Fprint(w, `{"status":"waiting","request":null,"nextPollAt":"2026-10-25T12:00:00Z"}`)
	}))
	defer s.Close()
	c, e := New(Options{BaseURL: s.URL + "/functions/v1", Token: "synthetic"})
	if e != nil {
		t.Fatal(e)
	}
	response, e := c.ClaimInventory(context.Background(), vulnerability.ClaimCapabilities())
	if e != nil || response.Status != "waiting" {
		t.Fatalf("%+v %v", response, e)
	}
	if len(paths) != 1 || paths[0] != "/functions/v1/monitor-agent-inventory-claim" {
		t.Fatal(paths)
	}
}

func TestProvenanceCompletionHasSeparateBoundWithoutExpandingPagesOrResponses(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, e := io.ReadAll(io.LimitReader(r.Body, vulnerability.MaxProvenanceCompletionBytes+1))
		if e != nil || len(body) > vulnerability.MaxProvenanceCompletionBytes {
			t.Error("completion wire bound exceeded")
		}
		fmt.Fprint(w, `{}`)
	}))
	defer server.Close()
	c, e := New(Options{BaseURL: server.URL, Token: "synthetic"})
	if e != nil {
		t.Fatal(e)
	}
	completion := vulnerability.Completion{Capture: vulnerability.Capture{Collector: vulnerability.CollectorIdentity{Name: "askio-dpkg-passive", Version: vulnerability.ProvenanceCollectorVersion}, Provenance: &vulnerability.ProvenanceReport{Sources: []vulnerability.ProvenanceSource{{Codename: strings.Repeat("x", 300000)}}}}}
	if e = c.CompleteInventory(context.Background(), completion); e != nil {
		t.Fatal(e)
	}
	completion.Capture.Collector.Version = vulnerability.CollectorVersion
	if e = c.CompleteInventory(context.Background(), completion); e == nil {
		t.Fatal("v1 completion limit widened")
	}
	completion.Capture.Collector.Version = vulnerability.ProvenanceCollectorVersion
	if e = c.inventoryJSON(context.Background(), "monitor-agent-inventory-page", completion, nil); e == nil {
		t.Fatal("page limit widened")
	}
	completion.Capture.Provenance.Sources[0].Codename = strings.Repeat("x", vulnerability.MaxProvenanceCompletionBytes)
	if e = c.CompleteInventory(context.Background(), completion); e == nil {
		t.Fatal("oversized completion sent")
	}
	if calls != 1 {
		t.Fatalf("refused bodies reached transport: %d", calls)
	}
}
func TestInventoryRefusesRedirectUnknownOversizeAndRawErrors(t *testing.T) {
	for _, mode := range []string{"redirect", "unknown", "oversize", "status", "trailing"} {
		t.Run(mode, func(t *testing.T) {
			followed := false
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed = true }))
			defer target.Close()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch mode {
				case "redirect":
					http.Redirect(w, r, target.URL, 307)
				case "unknown":
					fmt.Fprint(w, `{"status":"waiting","request":null,"nextPollAt":"2026-10-25T12:00:00Z","command":"bad"}`)
				case "oversize":
					fmt.Fprint(w, strings.Repeat("x", vulnerability.MaxPageBytes+1))
				case "status":
					w.WriteHeader(403)
					fmt.Fprint(w, "private-upstream-body")
				case "trailing":
					fmt.Fprint(w, `{"status":"waiting","request":null,"nextPollAt":"2026-10-25T12:00:00Z"}{}`)
				}
			}))
			defer server.Close()
			c, e := New(Options{BaseURL: server.URL, Token: "synthetic"})
			if e != nil {
				t.Fatal(e)
			}
			_, e = c.ClaimInventory(context.Background(), vulnerability.ClaimCapabilities())
			if e == nil || strings.Contains(e.Error(), "private-upstream-body") || followed {
				t.Fatalf("unsafe response: %v followed=%v", e, followed)
			}
		})
	}
}

func TestOnlyExplicitTerminalCompletionsRequireRecapture(t *testing.T) {
	for _, c := range []struct {
		status  int
		body    string
		retired bool
	}{
		{400, `{"error":"INVENTORY_CAPTURE_MISMATCH","recovery":"recapture"}`, true},
		{400, `{"error":"INVENTORY_CAPTURE_LIMIT","recovery":"recapture"}`, true},
		{400, `{"error":"INVALID_INVENTORY_BODY","recovery":"recapture"}`, true},
		{400, `{"error":"INVENTORY_CAPTURE_MISMATCH"}`, false},
		{400, `{"error":"INVENTORY_FUTURE_CAPTURE","recovery":"recapture"}`, false},
		{400, "proxy private error", false},
		{409, `{"error":"INVENTORY_REQUEST_INCOMPLETE"}`, false},
		{409, `{"error":"INVENTORY_REQUEST_CONFLICT"}`, true},
		{409, `{"error":"INVENTORY_REQUEST_EXPIRED"}`, true},
		{409, `{"error":"INVENTORY_STALE_CAPTURE","recovery":"recapture"}`, true},
		{429, `{"error":"INVENTORY_CAPTURE_LIMIT","recovery":"recapture"}`, false},
		{503, `{"error":"INVENTORY_CAPTURE_MISMATCH","recovery":"recapture"}`, false},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Askio-Inventory-Recovery") != "recapture-v1" {
				t.Error("missing opt in")
			}
			w.WriteHeader(c.status)
			fmt.Fprint(w, c.body)
		}))
		client, err := New(Options{BaseURL: server.URL, Token: "synthetic"})
		if err != nil {
			t.Fatal(err)
		}
		err = client.CompleteInventory(context.Background(), vulnerability.Completion{})
		server.Close()
		if err == nil || (err == vulnerability.ErrCaptureRejected) != c.retired || strings.Contains(err.Error(), c.body) {
			t.Errorf("%d %s: %v", c.status, c.body, err)
		}
	}
}
