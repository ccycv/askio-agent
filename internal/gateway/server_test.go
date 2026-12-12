package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestGatewayProxy_ForwardsWithForwardedServerID(t *testing.T) {
	// Fake cloud endpoint.
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-Server-Id") != "srv" {
			t.Errorf("missing/incorrect X-Forwarded-Server-Id: %q", r.Header.Get("X-Forwarded-Server-Id"))
		}
		if r.URL.Path != "/monitor-agent-heartbeat" || r.Header.Get("X-Askio-Inventory-Recovery") != "" {
			t.Errorf("unexpected forwarded request or recovery header on %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer cloud.Close()

	key := []byte("secret")
	tok := makeToken("srv", time.Now().Add(10*time.Minute), key)

	gs := &Server{
		cloudBase: mustParseURL(t, cloud.URL), cloudToken: "cloudtok", key: key,
		httpClient: &http.Client{Timeout: 5 * time.Second},
	}
	gatewaySrv := httptest.NewTLSServer(gs.routes())
	defer gatewaySrv.Close()

	for _, tc := range []struct {
		path string
		want int
	}{
		{"/monitor-agent-heartbeat", http.StatusOK},
		{"/monitor-agent-inventory-claim", http.StatusNotFound},
		{"/monitor-agent-inventory-page", http.StatusNotFound},
		{"/monitor-agent-inventory-complete", http.StatusNotFound},
	} {
		t.Run(tc.path, func(t *testing.T) {
			// Even an authenticated host with a valid server_id cannot proxy inventory.
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, gatewaySrv.URL+tc.path, mustJSONReader(map[string]any{"server_id": "srv"}))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Askio-Inventory-Recovery", "recapture-v1")
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := gatewaySrv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("got %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func mustParseURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func mustJSONReader(v any) *bytes.Reader {
	b, _ := json.Marshal(v)
	return bytes.NewReader(b)
}
