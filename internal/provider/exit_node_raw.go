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
	"slices"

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

// errNoExitNodes is a 404 for the collection of exit nodes: the server has no
// exit nodes API, or did not accept the request at all. A server that has the
// API answers the list with 200, however many exit nodes there are.
var errNoExitNodes = providerError("exit nodes need NetBird 0.86 or newer: the management server answered HTTP 404 Not Found for " +
	exitNodesPath + ", as a server without them does. A newer server answers so too when the token was revoked " +
	"in the meantime, or when whatever is in front of it, such as a reverse proxy, does not pass the path on")

// errExitNodeGone is what Get returns for an exit node NetBird does not have.
var errExitNodeGone = providerError("NetBird has no exit node with this ID")

// answered404 reports an answer with status 404, in NetBird's form or not.
func answered404(err error) bool {
	var foreign foreignAnswer
	return netbird.IsNotFound(err) || errors.As(err, &foreign) && foreign.status == http.StatusNotFound
}

func (a exitNodesAPI) List(ctx context.Context) ([]api.ExitNode, error) {
	nodes, err := exitNodeRequest[[]api.ExitNode](ctx, a.client, http.MethodGet, exitNodesPath, nil)
	if answered404(err) {
		return nil, errNoExitNodes
	}
	if err != nil {
		return nil, err
	}
	if nodes == nil || slices.ContainsFunc(nodes, func(n api.ExitNode) bool { return n.Id == "" }) {
		return nil, providerError("the management API answered without a list of exit nodes")
	}
	return nodes, nil
}

// Get returns an exit node, or errExitNodeGone when NetBird's list of exit
// nodes was read and does not hold it. The 404 for the exit node itself does
// not tell: a server without the API or a proxy in front of it can answer in
// NetBird's form, and NetBird answers every request of a revoked token with
// 404 (#122). No caller may take another error for an exit node that is gone.
func (a exitNodesAPI) Get(ctx context.Context, id string) (*api.ExitNode, error) {
	node, err := oneExitNode(id)(exitNodeRequest[api.ExitNode](ctx, a.client, http.MethodGet, exitNodePath(id), nil))
	if !answered404(err) {
		return node, err
	}
	nodes, err := a.List(ctx)
	if err != nil {
		return nil, withPrefix("NetBird answered HTTP 404 Not Found for the exit node, and its list of exit nodes, which tells whether it is gone, could not be read", err)
	}
	for i := range nodes {
		if nodes[i].Id == id {
			return &nodes[i], nil
		}
	}
	return nil, errExitNodeGone
}

func (a exitNodesAPI) Create(ctx context.Context, req api.ExitNodeRequest) (*api.ExitNode, error) {
	node, err := oneExitNode("")(exitNodeRequest[api.ExitNode](ctx, a.client, http.MethodPost, exitNodesPath, &req))
	if answered404(err) {
		return nil, errNoExitNodes
	}
	return node, err
}

func (a exitNodesAPI) Update(ctx context.Context, id string, req api.ExitNodeRequest) (*api.ExitNode, error) {
	return oneExitNode(id)(exitNodeRequest[api.ExitNode](ctx, a.client, http.MethodPut, exitNodePath(id), &req))
}

// oneExitNode refuses an answer without an ID, such as an empty object, which
// would put an exit node that does not exist into the state, and one with
// another ID than the one asked for, if any.
func oneExitNode(asked string) func(api.ExitNode, error) (*api.ExitNode, error) {
	return func(node api.ExitNode, err error) (*api.ExitNode, error) {
		switch {
		case err != nil:
			return nil, err
		case node.Id == "":
			return nil, providerError("the management API answered without an exit node")
		case asked != "" && node.Id != asked:
			return nil, providerError("the management API answered with another exit node than the one asked for")
		}
		return &node, nil
	}
}

// exitNodeDeleteAttempts bounds how often Delete starts over.
const exitNodeDeleteAttempts = 10

// Delete deletes an exit node and returns nil once it is gone. NetBird first
// deletes the policies that target it, one by one and outside a transaction
// (DeleteExitNode, v0.86.0). When another request deletes one of them in
// between, as a destroy of both without a reference between them does, it
// answers 404 for that policy and keeps the exit node. So a 404 counts as
// gone only when Get says so; while the exit node is there the delete is sent
// again.
func (a exitNodesAPI) Delete(ctx context.Context, id string) error {
	for range exitNodeDeleteAttempts {
		_, err := exitNodeRequest[json.RawMessage](ctx, a.client, http.MethodDelete, exitNodePath(id), nil)
		if !answered404(err) {
			return err
		}
		if _, err := a.Get(ctx, id); errors.Is(err, errExitNodeGone) {
			return nil
		} else if err != nil {
			return err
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
