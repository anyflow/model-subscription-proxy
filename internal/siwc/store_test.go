package siwc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func testState(now time.Time) state {
	return state{Version: stateVersion, HostID: newHostID(), Registration: &registration{
		ClientID: "oaiapp_fixture", Subject: "fixture-owner", AuthorizedAt: now.Add(-time.Hour),
		Grant: &grant{AccessToken: "fixture.access", RefreshToken: "fixture.refresh", IDToken: "fixture.id", Scopes: []string{planScope},
			SavedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Second)},
	}}
}

func TestRotationSurvivesCancellationAndSerializesReaders(t *testing.T) {
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "chatgpt.json")
	if err := writeState(path, testState(now)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started, proceed := make(chan struct{}, 1), make(chan struct{})
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Method != http.MethodPost || r.Form.Get("client_id") != "oaiapp_fixture" ||
			r.Form.Get("refresh_token") != "fixture.refresh" || r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("resource") != resource || r.Form.Has("scope") {
			t.Error("incorrect refresh request")
		}
		calls.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
		case <-proceed:
			fmt.Fprint(w, `{"access_token":"next.access","refresh_token":"next.refresh","token_type":"Bearer","expires_in":3600}`)
		}
	}))
	defer server.Close()
	s1, s2 := NewStore(path), NewStore(path)
	s1.oauth.tokenURL, s2.oauth.tokenURL = server.URL, server.URL
	requestCtx, cancelRequest := context.WithCancel(ctx)
	defer cancelRequest()
	first, peer := make(chan error, 1), make(chan error, 1)
	go func() { _, err := s1.AccessToken(requestCtx); first <- err }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("refresh did not start")
	}
	go func() {
		token, err := s2.AccessToken(ctx)
		if err == nil && token != "next.access" {
			err = errors.New("peer used the old access token")
		}
		peer <- err
	}()
	cancelRequest()
	close(proceed)
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled request returned %v", err)
	}
	if err := <-peer; err != nil {
		t.Fatal(err)
	}
	saved, err := readState(path)
	if err != nil || calls.Load() != 1 || saved.Registration.Grant.RefreshToken != "next.refresh" {
		t.Fatalf("rotation was not saved exactly once, calls %d, read error %v", calls.Load(), err)
	}
}

func TestImportPreservesHostAndNewerGrant(t *testing.T) {
	now := time.Now().UTC()
	ctx := context.Background()
	s := NewStore(filepath.Join(t.TempDir(), "chatgpt.json"))
	local := testState(now)
	local.Registration.Grant.SavedAt = now.Add(-2 * time.Minute)
	local.Registration.Grant.ExpiresAt = now.Add(30 * time.Minute)
	importFile := func(source state) error {
		data, err := json.Marshal(source)
		if err != nil {
			t.Fatal(err)
		}
		return s.importState(ctx, "", bytes.NewReader(data))
	}
	if err := importFile(local); err != nil {
		t.Fatal(err)
	}
	pod, err := readState(s.path)
	if err != nil || pod.HostID == local.HostID {
		t.Fatalf("import did not preserve a distinct destination host, read error %v", err)
	}
	rotated := *pod.Registration.Grant
	rotated.AccessToken, rotated.RefreshToken, rotated.SavedAt = "rotated.access", "rotated.refresh", now
	pod.Registration.Grant = &rotated
	if err := writeState(s.path, pod); err != nil {
		t.Fatal(err)
	}
	if err := importFile(local); err == nil {
		t.Fatal("stale import overwrote a rotated grant")
	}
	// A new authorization beats a refresh of the old session even if the laptop
	// authorized it shortly before that refresh completed in the Pod.
	local.Registration.AuthorizedAt = now.Add(-time.Minute)
	local.Registration.Grant.SavedAt = now.Add(-time.Minute)
	local.Registration.Grant.AccessToken = "reauthorized.access"
	if err := importFile(local); err != nil {
		t.Fatal(err)
	}
	updated, err := readState(s.path)
	if err != nil || updated.HostID != pod.HostID || updated.Registration.Grant.AccessToken != "reauthorized.access" {
		t.Fatalf("reauthorization did not preserve host and replace the old grant, read error %v", err)
	}
	if err := s.RejectToken(ctx, "rotated.access"); err != nil {
		t.Fatal(err)
	}
	if token, err := s.AccessToken(ctx); err != nil || token != "reauthorized.access" {
		t.Fatalf("a delayed response for the old token changed the active credential: %v", err)
	}
	local.Registration.Subject = "other-owner"
	if err := importFile(local); err == nil {
		t.Fatal("different account replaced the owner's registration")
	}
	for _, path := range []string{s.path, s.path + ".lock"} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("credential or lock mode is not 0600, stat error %v", err)
		}
	}
}

func TestRefreshWaitAndRevocation(t *testing.T) {
	now := time.Now().UTC()
	s := NewStore(filepath.Join(t.TempDir(), "chatgpt.json"))
	saved := testState(now)
	saved.Registration.Grant.EarliestRefresh = now.Add(time.Minute)
	if err := writeState(s.path, saved); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s.now = func() time.Time { return now }
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	s.oauth.tokenURL = server.URL
	if _, err := s.AccessToken(ctx); !errors.Is(err, ErrRefreshUnavailable) {
		t.Fatalf("before earliest refresh, got %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("refresh attempted before the provider's window")
	}
	invalid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant","error_description":"fixture secret"}`)
	}))
	defer invalid.Close()
	s.oauth.tokenURL = invalid.URL
	s.now = func() time.Time { return now.Add(2 * time.Minute) }
	if _, err := s.AccessToken(ctx); !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("revoked grant returned %v", err)
	}
	updated, err := readState(s.path)
	if err != nil || updated.Registration.Grant != nil || updated.Registration.ClientID != saved.Registration.ClientID || updated.HostID != saved.HostID {
		t.Fatalf("revocation did not clear credentials and retain the issued registration, read error %v", err)
	}
}
