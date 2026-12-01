package azure

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestListSubscriptionsFollowsSameOriginNextLink(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "2" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []Subscription{
					{SubscriptionID: "sub-2", DisplayName: "Second", State: "Enabled"},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"value": []Subscription{
				{SubscriptionID: "sub-1", DisplayName: "First", State: "Enabled"},
			},
			"nextLink": srv.URL + "/subscriptions?api-version=2022-12-01&page=2",
		})
	}))
	defer srv.Close()

	arm := &ARMClient{
		BaseURL:        srv.URL,
		HTTP:           srv.Client(),
		RequestTimeout: 5 * time.Second,
		MaxRetries:     1,
	}

	subs, err := arm.ListSubscriptions(context.Background(), "secret-arm-token")
	if err != nil {
		t.Fatalf("expected same-origin pagination to succeed, got: %v", err)
	}
	if len(subs) != 2 || subs[0].SubscriptionID != "sub-1" || subs[1].SubscriptionID != "sub-2" {
		t.Fatalf("unexpected subscriptions: %+v", subs)
	}
}

func TestListSubscriptionsRejectsCrossOriginNextLink(t *testing.T) {
	var foreignHits int32
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&foreignHits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer foreign.Close()

	armSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"value": []Subscription{
				{SubscriptionID: "sub-1", DisplayName: "First", State: "Enabled"},
			},
			"nextLink": foreign.URL + "/steal-token",
		})
	}))
	defer armSrv.Close()

	arm := &ARMClient{
		BaseURL:        armSrv.URL,
		HTTP:           armSrv.Client(),
		RequestTimeout: 5 * time.Second,
		MaxRetries:     1,
	}

	_, err := arm.ListSubscriptions(context.Background(), "secret-arm-token")
	if err == nil || !strings.Contains(err.Error(), "cross-origin") {
		t.Fatalf("expected cross-origin nextLink error, got: %v", err)
	}
	if atomic.LoadInt32(&foreignHits) != 0 {
		t.Fatalf("expected zero requests to foreign host, got %d", foreignHits)
	}
}
