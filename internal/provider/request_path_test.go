// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// Test_apiClient_refusesEmptyPathSegment: an ID that is empty or blank,
// interpolated into a path, leaves an empty segment such as
// /api/networks//resources, which NetBird's router redirects to another
// endpoint (here the account-wide list). The client refuses such a request
// before it sends anything.
func Test_apiClient_refusesEmptyPathSegment(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(srv.Close)
	c := testAPIClient(http.DefaultClient, time.Second, 0)
	for name, tc := range map[string]struct {
		base, path string
		wantErr    bool
	}{
		"empty ID":                         {srv.URL, "/api/networks//resources", true},
		"blank ID":                         {srv.URL, "/api/networks/%20/resources", true},
		"empty last segment":               {srv.URL, "/api/groups/", true},
		"an ID":                            {srv.URL, "/api/networks/n1/resources", false},
		"a list":                           {srv.URL, "/api/groups", false},
		"management_url with a slash":      {srv.URL + "/", "/api/groups", false},
		"management_url with a path":       {srv.URL + "/netbird", "/api/groups/g1", false},
		"management_url with a path and /": {srv.URL + "/netbird/", "/api/groups/g1", false},
	} {
		t.Run(name, func(t *testing.T) {
			hits.Store(0)
			client := netbird.NewWithOptions(netbird.WithManagementURL(tc.base), netbird.WithPAT("t"), netbird.WithHttpClient(c))
			resp, err := client.NewRequest(context.Background(), http.MethodGet, tc.path, nil, nil)
			if err == nil {
				_ = resp.Body.Close()
			}
			if tc.wantErr {
				if !errors.Is(err, errEmptyPathSegment) {
					t.Fatalf("expected the request refused, found %v", err)
				}
				if hits.Load() != 0 {
					t.Error("the request was sent")
				}
				return
			}
			if err != nil || hits.Load() != 1 {
				t.Fatalf("expected the request sent once, found %v after %d", err, hits.Load())
			}
		})
	}
}
