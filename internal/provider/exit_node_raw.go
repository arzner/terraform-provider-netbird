// Copyright (c) HashiCorp, Inc.

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// exitNodesAPI sends the exit node requests. NetBird's client library has the
// types but no methods for them (v0.86.0), so they go through its NewRequest,
// with the timeouts, retries and error handling of every other request.
type exitNodesAPI struct {
	client *netbird.Client
}

const exitNodesPath = "/api/exit-nodes"

func exitNodePath(id string) string { return exitNodesPath + "/" + url.PathEscape(id) }

// errNoExitNodes is the answer of a server without the exit nodes API. A
// server before v0.86 has no such route and answers with its router's plain
// 404 page. NetBird's own 404, for an exit node that is gone, is an
// *netbird.APIError, so the two are never mixed up and a refresh against an
// older server keeps the resource in the state.
var errNoExitNodes = providerError("exit nodes need NetBird 0.86 or newer: the management server has no exit nodes API " +
	"(it answered HTTP 404 Not Found, in a form that is not NetBird's). If the server is 0.86 or newer, check that " +
	"whatever is in front of it, such as a reverse proxy, passes " + exitNodesPath + " on")

func (a exitNodesAPI) List(ctx context.Context) ([]api.ExitNode, error) {
	return exitNodeRequest[[]api.ExitNode](ctx, a.client, http.MethodGet, exitNodesPath, nil)
}

func (a exitNodesAPI) Get(ctx context.Context, id string) (*api.ExitNode, error) {
	return oneExitNode(exitNodeRequest[api.ExitNode](ctx, a.client, http.MethodGet, exitNodePath(id), nil))
}

func (a exitNodesAPI) Create(ctx context.Context, req api.ExitNodeRequest) (*api.ExitNode, error) {
	return oneExitNode(exitNodeRequest[api.ExitNode](ctx, a.client, http.MethodPost, exitNodesPath, &req))
}

func (a exitNodesAPI) Update(ctx context.Context, id string, req api.ExitNodeRequest) (*api.ExitNode, error) {
	return oneExitNode(exitNodeRequest[api.ExitNode](ctx, a.client, http.MethodPut, exitNodePath(id), &req))
}

// oneExitNode refuses an answer without an ID, such as an empty object,
// which would put an exit node that does not exist into the state.
func oneExitNode(node api.ExitNode, err error) (*api.ExitNode, error) {
	if err != nil {
		return nil, err
	}
	if node.Id == "" {
		return nil, providerError("the management API answered without an exit node")
	}
	return &node, nil
}

// exitNodeDeleteAttempts bounds how often Delete starts over.
const exitNodeDeleteAttempts = 10

// Delete deletes an exit node and returns nil once it is gone. NetBird first
// deletes the policies that target it, one by one and outside a transaction
// (DeleteExitNode, v0.86.0). When another request deletes one of them in
// between, as a destroy of both without a reference between them does, it
// answers 404 for that policy and keeps the exit node. So a 404 counts as
// gone only when the exit node's own lookup says so; otherwise the delete is
// sent again.
func (a exitNodesAPI) Delete(ctx context.Context, id string) error {
	for range exitNodeDeleteAttempts {
		_, err := exitNodeRequest[json.RawMessage](ctx, a.client, http.MethodDelete, exitNodePath(id), nil)
		if !netbird.IsNotFound(err) {
			return err
		}
		if _, err := a.Get(ctx, id); err != nil {
			return deleteError(err)
		}
	}
	return providerErrorf("NetBird answered the delete with HTTP 404 Not Found %d times, but still has the exit node: "+
		"policies that target it are being deleted at the same time. Apply again", exitNodeDeleteAttempts)
}

func exitNodeRequest[T any](ctx context.Context, client *netbird.Client, method, path string, req *api.ExitNodeRequest) (T, error) {
	var out T
	var body io.Reader
	if req != nil {
		raw, err := json.Marshal(req)
		if err != nil {
			return out, err
		}
		body = bytes.NewReader(raw)
	}
	resp, err := client.NewRequest(ctx, method, path, body, nil)
	if err != nil {
		var foreign foreignAnswer
		if errors.As(err, &foreign) && foreign.status == http.StatusNotFound {
			return out, errNoExitNodes
		}
		return out, err
	}
	raw, err := readBody(resp)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, withPrefix("decoding the exit nodes answer", err)
	}
	return out, nil
}
