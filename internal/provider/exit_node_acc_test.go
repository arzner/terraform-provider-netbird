//go:build e2e

// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func testExitNodesAPI() exitNodesAPI { return exitNodesAPI{testClient()} }

// testExitPeer registers a peer of the test's own through the temporary
// access API of client's user, without a device behind it, and returns its
// ID. A peer belongs to one exit node only, so no test uses a fixture peer.
func testExitPeer(t *testing.T, client *netbird.Client, name string) string {
	t.Helper()
	target := testPeerID(t, "peer1")
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := client.Peers.CreateTemporaryAccess(context.Background(), target, api.PeerTemporaryAccessRequest{
		Name: name, WgPubKey: base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), Rules: []string{},
	})
	if err != nil {
		t.Fatalf("register the peer %s: %v", name, err)
	}
	t.Cleanup(func() {
		if err := testClient().Peers.Delete(context.Background(), p.Id); err != nil && !netbird.IsNotFound(err) {
			t.Errorf("delete the peer %s: %v", name, err)
		}
	})
	return p.Id
}

func testExitPeers(t *testing.T, name string, n int) []string {
	t.Helper()
	ids := make([]string, n)
	for i := range ids {
		ids[i] = testExitPeer(t, testClient(), fmt.Sprintf("%s-%d", name, i))
	}
	return ids
}

// testExitNodeConfig is an exit node with the peers, each an ID or an HCL
// expression, at metrics 100, 200 and so on, and further attributes.
func testExitNodeConfig(rName, name, attributes string, peers ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "resource \"netbird_exit_node\" %q {\n  name = %q\n%s\n  peers = [\n", rName, name, attributes)
	for i, p := range peers {
		fmt.Fprintf(&b, "    { peer_id = %q, metric = %d, enabled = true },\n", p, 100*(i+1))
	}
	b.WriteString("  ]\n}\n")
	return b.String()
}

// testExitPolicyConfig is a policy from the "NotAll" group to an exit node,
// whose ID is an HCL expression.
func testExitPolicyConfig(rName, exitNodeID string) string {
	return testDestinationPolicyConfig(rName, fmt.Sprintf(`destination_resource = { id = %s, type = "exit_node" }`, exitNodeID))
}

func testDestinationPolicyConfig(rName, destination string) string {
	return fmt.Sprintf(`resource "netbird_policy" %[1]q {
  name = %[1]q
  rule {
    name          = "use the exit node"
    bidirectional = false
    sources       = [%[2]q]
    %[3]s
  }
}
`, rName, e2eGroupNotAllID(), destination)
}

// testExitNodeIs checks the exit node NetBird holds.
func testExitNodeIs(id *string, want api.ExitNode) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, err := testExitNodesAPI().Get(context.Background(), *id)
		if err != nil {
			return err
		}
		if got.Name != want.Name || valOr(got.Description, "") != valOr(want.Description, "") || got.Enabled != want.Enabled ||
			got.AutoApply != want.AutoApply || !slices.Equal(got.Peers, want.Peers) {
			return fmt.Errorf("expected the exit node %+v on the server, found %+v", want, got)
		}
		return nil
	}
}

// testPolicyTargets checks that NetBird holds the policy with the
// destination.
func testPolicyTargets(id, exitNodeID *string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		p, err := testClient().Policies.Get(context.Background(), *id)
		if err != nil {
			return fmt.Errorf("get the policy: %w", err)
		}
		if len(p.Rules) != 1 || p.Rules[0].DestinationResource == nil || p.Rules[0].DestinationResource.Id != *exitNodeID ||
			p.Rules[0].DestinationResource.Type != api.ResourceTypeExitNode {
			return fmt.Errorf("expected the policy to target the exit node %s, found %+v", *exitNodeID, p.Rules)
		}
		return nil
	}
}

// testAfter runs checks after resource.Test. CheckDestroy does not run when
// the state ends empty, so a test whose last apply fails, or whose objects are
// gone before the destroy, checks the server here.
func testAfter(t *testing.T, checks ...func(*terraform.State) error) {
	t.Helper()
	for _, check := range checks {
		if err := check(nil); err != nil {
			t.Error(err)
		}
	}
}

// testPolicyNamed returns the ID of the policy with the name, "" for none. It
// lists every policy, so a test that calls it is serial (#258).
func testPolicyNamed(t *testing.T, name string) string {
	t.Helper()
	policies, err := testClient().Policies.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range policies {
		if p.Name == name {
			return valOr(p.Id, "")
		}
	}
	return ""
}

func testExitNodeGone(id *string) func(*terraform.State) error {
	return func(*terraform.State) error {
		if *id == "" {
			return errors.New("the destroy check has no exit node ID to look up; the test never recorded one")
		}
		_, err := testExitNodesAPI().Get(context.Background(), *id)
		if err == nil {
			return fmt.Errorf("the exit node %s is still on the server", *id)
		}
		if !errors.Is(err, errExitNodeGone) {
			return fmt.Errorf("checking that the exit node %s was deleted: %w", *id, err)
		}
		return nil
	}
}

func Test_ExitNode_Create(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	rName := "e" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_exit_node." + rName
	peers := testExitPeers(t, rName, 2)
	var id string
	const full = "  description = \"egress\"\n  enabled     = false\n  auto_apply  = false"
	swapped := fmt.Sprintf(`resource "netbird_exit_node" %[1]q {
  name        = "%[1]s é"
  description = "egress"
  enabled     = false
  auto_apply  = false
  peers = [
    { peer_id = %[3]q, metric = 200, enabled = true },
    { peer_id = %[2]q, metric = 100, enabled = true },
  ]
}`, rName, peers[0], peers[1])
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testExitNodeGone(&id),
		Steps: []resource.TestStep{
			{
				Config: testExitNodeConfig(rName, rName, "", peers[0]),
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID(address, &id),
					resource.TestCheckResourceAttr(address, "description", ""),
					resource.TestCheckResourceAttr(address, "enabled", "true"),
					resource.TestCheckResourceAttr(address, "auto_apply", "true"),
					resource.TestCheckResourceAttr(address, "peers.#", "1"),
					testExitNodeIs(&id, api.ExitNode{Name: rName, Enabled: true, AutoApply: true,
						Peers: []api.ExitNodePeer{{PeerId: peers[0], Metric: 100, Enabled: true}}}),
				),
			},
			{ResourceName: address, ImportState: true, ImportStateVerify: true},
			{
				Config:           testExitNodeConfig(rName, rName+" é", full, peers...),
				ConfigPlanChecks: updatesInPlace(address),
				Check: testExitNodeIs(&id, api.ExitNode{Name: rName + " é", Description: ptr("egress"), Peers: []api.ExitNodePeer{
					{PeerId: peers[0], Metric: 100, Enabled: true}, {PeerId: peers[1], Metric: 200, Enabled: true}}}),
			},
			// The order of the peers says nothing.
			{Config: swapped, PlanOnly: true},
			{ResourceName: address, ImportState: true, ImportStateVerify: true},
			// Moving the metrics is a change of the peers.
			{
				Config:           testExitNodeConfig(rName, rName+" é", full, peers[1], peers[0]),
				ConfigPlanChecks: updatesInPlace(address),
				Check: testExitNodeIs(&id, api.ExitNode{Name: rName + " é", Description: ptr("egress"), Peers: []api.ExitNodePeer{
					{PeerId: peers[1], Metric: 100, Enabled: true}, {PeerId: peers[0], Metric: 200, Enabled: true}}}),
			},
			// The attributes left out keep what NetBird has.
			{
				Config:           testExitNodeConfig(rName, rName, "", peers[1]),
				ConfigPlanChecks: updatesInPlace(address),
				Check: testExitNodeIs(&id, api.ExitNode{Name: rName, Description: ptr("egress"),
					Peers: []api.ExitNodePeer{{PeerId: peers[1], Metric: 100, Enabled: true}}}),
			},
		},
	})
}

// Test_ExitNode_RefusedByServer: what only NetBird can check, a name or a
// peer another exit node has and a peer that does not exist, fails with its
// message, and nothing is created.
func Test_ExitNode_RefusedByServer(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	rName := "e" + strings.ToLower(acctest.RandStringFromCharSet(10, acctest.CharSetAlpha))
	peers := testExitPeers(t, rName, 2)
	first := testExitNodeConfig(rName, rName, "", peers[0])
	second := func(name, peer string) string {
		return first + testExitNodeConfig(rName+"b", name, fmt.Sprintf("  depends_on = [netbird_exit_node.%s]", rName), peer)
	}
	// ownNodes counts the test's exit nodes on the server.
	ownNodes := func(want int) func() {
		return func() {
			nodes, err := testExitNodesAPI().List(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			got := 0
			for _, n := range nodes {
				if strings.HasPrefix(strings.ToLower(n.Name), rName) {
					got++
				}
			}
			if got != want {
				t.Fatalf("expected %d exit nodes of the test on the server, found %d", want, got)
			}
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: second(strings.ToUpper(rName), peers[1]), ExpectError: regexp.MustCompile(`(?s)exit\s+node\s+with\s+name\s+\S+\s+already\s+exists`)},
			{PreConfig: ownNodes(1), Config: second(rName+"-b", peers[0]), ExpectError: regexp.MustCompile(`(?s)already\s+belongs\s+to\s+exit\s+node`)},
			{PreConfig: ownNodes(1), Config: second(rName+"-b", "nosuchpeer"), ExpectError: regexp.MustCompile(`(?s)peer\s+nosuchpeer\s+not\s+found`)},
			{PreConfig: ownNodes(1), Config: second(rName+"-b", peers[1]), Check: resource.TestCheckResourceAttrSet("netbird_exit_node."+rName+"b", "id")},
		},
	})
	ownNodes(0)()
}

// Test_ExitNode_WithPolicy: a policy that targets the exit node is created
// after it, imports, keeps the destination through an update, and a destroy
// removes both.
func Test_ExitNode_WithPolicy(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	rName := "e" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	node, policy := "netbird_exit_node."+rName, "netbird_policy."+rName
	peers := testExitPeers(t, rName, 1)
	var nodeID, policyID string
	config := testExitNodeConfig(rName, rName, "", peers...) + testExitPolicyConfig(rName, node+".id")
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             resource.ComposeTestCheckFunc(testExitNodeGone(&nodeID), testCheckGone(testClient().Policies.Get, &policyID)),
		Steps: []resource.TestStep{
			{Config: config, Check: resource.ComposeTestCheckFunc(testRecordID(node, &nodeID), testRecordID(policy, &policyID), testPolicyTargets(&policyID, &nodeID))},
			{ResourceName: policy, ImportState: true, ImportStateVerify: true},
			{
				Config:           strings.Replace(config, "bidirectional = false", "bidirectional = false\n    protocol = \"tcp\"", 1),
				ConfigPlanChecks: updatesInPlace(policy),
				Check:            testPolicyTargets(&policyID, &nodeID),
			},
			// NetBird deletes the policy with the exit node: the next plan
			// creates both again.
			{
				PreConfig: func() {
					if err := testExitNodesAPI().Delete(context.Background(), nodeID); err != nil {
						t.Fatal(err)
					}
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(node, plancheck.ResourceActionCreate),
					plancheck.ExpectResourceAction(policy, plancheck.ResourceActionCreate),
				}},
				Check: resource.ComposeTestCheckFunc(testRecordID(node, &nodeID), testRecordID(policy, &policyID), testPolicyTargets(&policyID, &nodeID)),
			},
			// Both gone before the destroy.
			{
				PreConfig: func() {
					if err := testExitNodesAPI().Delete(context.Background(), nodeID); err != nil {
						t.Fatal(err)
					}
				},
				Config: config, Destroy: true,
			},
		},
	})
	testAfter(t, testExitNodeGone(&nodeID), testCheckGone(testClient().Policies.Get, &policyID))
}

// Test_ExitNode_DestroyUnordered: policies that name the exit node's ID as a
// literal are destroyed at the same time as the exit node, which deletes them
// on the server too. Whoever gets to a policy first, the destroy succeeds and
// leaves nothing, also a policy Terraform does not manage.
func Test_ExitNode_DestroyUnordered(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	ctx := context.Background()
	rName := "e" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	peers := testExitPeers(t, rName, 1)
	node, err := testExitNodesAPI().Create(ctx, api.ExitNodeRequest{Name: rName, Enabled: true,
		Peers: []api.ExitNodePeer{{PeerId: peers[0], Metric: 100, Enabled: true}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = testExitNodesAPI().Delete(ctx, node.Id) })
	unmanaged, err := testClient().Policies.Create(ctx, api.PostApiPoliciesJSONRequestBody{Name: rName + "-unmanaged", Enabled: true,
		Rules: []api.PolicyRuleUpdate{{Name: "r", Enabled: true, Action: api.PolicyRuleUpdateActionAccept, Protocol: api.PolicyRuleUpdateProtocolAll,
			Sources: &[]string{e2eGroupNotAllID()}, DestinationResource: &api.Resource{Id: node.Id, Type: api.ResourceTypeExitNode}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = testClient().Policies.Delete(ctx, *unmanaged.Id) })

	config := fmt.Sprintf("import {\n  to = netbird_exit_node.%s\n  id = %q\n}\n", rName, node.Id) + testExitNodeConfig(rName, rName, "", peers...)
	const policies = 6
	policyIDs := make([]string, policies)
	var checks, gone []resource.TestCheckFunc
	for i := range policies {
		name := fmt.Sprintf("%s%d", rName, i)
		config += testExitPolicyConfig(name, fmt.Sprintf("%q", node.Id))
		checks = append(checks, testRecordID("netbird_policy."+name, &policyIDs[i]))
		gone = append(gone, testCheckGone(testClient().Policies.Get, &policyIDs[i]))
	}
	gone = append(gone, testExitNodeGone(&node.Id), testCheckGone(testClient().Policies.Get, unmanaged.Id))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             resource.ComposeAggregateTestCheckFunc(gone...),
		Steps:                    []resource.TestStep{{Config: config, Check: resource.ComposeTestCheckFunc(checks...)}},
	})
}

// Test_ExitNode_DeletedPeer: NetBird deletes a user's peers with the user,
// also one an exit node has, which then keeps the ID. Such an exit node reads
// and plans as before and can be updated, with the deleted peer and to drop
// it; it cannot be added again.
func Test_ExitNode_DeletedPeer(t *testing.T) {
	testRequireNetBird(t, "0.86")
	testE2E(t)
	rName := "e" + strings.ToLower(acctest.RandStringFromCharSet(10, acctest.CharSetAlpha))
	address := "netbird_exit_node." + rName
	var nodeID string
	userID, userClient := testLoggedInUser(t, rName)
	kept := testExitPeers(t, rName, 1)[0]
	deleted := testExitPeer(t, userClient, rName+"-user")
	both := func(description string) string {
		return testExitNodeConfig(rName, rName, fmt.Sprintf("  description = %q", description), deleted, kept)
	}
	peersAre := func(ids ...string) resource.TestCheckFunc {
		return func(s *terraform.State) error {
			node, err := testExitNodesAPI().Get(context.Background(), s.RootModule().Resources[address].Primary.ID)
			if err != nil {
				return err
			}
			var got []string
			for _, p := range node.Peers {
				got = append(got, p.PeerId)
			}
			if !slices.Equal(got, ids) {
				return fmt.Errorf("expected the peers %v on the server, found %v", ids, got)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: both("one"), Check: peersAre(deleted, kept)},
			{
				PreConfig: func() {
					ctx := context.Background()
					// Refused for the peer alone, not with its user.
					if err := testClient().Peers.Delete(ctx, deleted); !isStatus(err, http.StatusPreconditionFailed) {
						t.Fatalf("expected NetBird to refuse the delete of the peer, found %v", err)
					}
					if err := testClient().Users.Delete(ctx, userID); err != nil {
						t.Fatal(err)
					}
					if _, err := testClient().Peers.Get(ctx, deleted); !netbird.IsNotFound(err) {
						t.Fatalf("expected the peer gone with its user, found %v", err)
					}
				},
				Config: both("one"), PlanOnly: true,
			},
			{Config: both("two"), ConfigPlanChecks: updatesInPlace(address), Check: peersAre(deleted, kept)},
			{ResourceName: address, ImportState: true, ImportStateVerify: true},
			{Config: testExitNodeConfig(rName, rName, "", kept), ConfigPlanChecks: updatesInPlace(address), Check: peersAre(kept)},
			{Config: both("two"), ExpectError: regexp.MustCompile(`(?s)peer\s+` + deleted + `\s+not\s+found`)},
			{Config: testExitNodeConfig(rName, rName, "", kept), PlanOnly: true},
			{Config: testExitNodeConfig(rName, rName, "", kept), Check: resource.ComposeTestCheckFunc(testRecordID(address, &nodeID), peersAre(kept))},
		},
	})
	testAfter(t, testExitNodeGone(&nodeID))
}

// testLoggedInUser invites a user, accepts the invitation, logs in at the
// embedded identity provider as the user's device does, and returns the
// user's ID and a client with the user's token. Peers the client registers
// belong to the user.
func testLoggedInUser(t *testing.T, name string) (string, *netbird.Client) {
	t.Helper()
	ctx := context.Background()
	const password = "Passw0rd!x"
	email := name + "@example.com"
	inv, err := testClient().Users.CreateInvite(ctx, api.PostApiUsersInvitesJSONRequestBody{Name: name, Email: email, Role: "admin", AutoGroups: []string{}})
	if err != nil {
		t.Fatalf("create the invite: %v", err)
	}
	// Whatever fails below, neither the user nor a pending invitation stays. A
	// test may have deleted the user itself.
	accepted := false
	t.Cleanup(func() {
		if id := invitedUserID(t, email); id != "" {
			if err := testClient().Users.Delete(ctx, id); err != nil {
				t.Errorf("delete the invited user: %v", err)
			}
			return
		}
		if err := testClient().Users.DeleteInvite(ctx, inv.Id); err != nil && !accepted {
			t.Errorf("delete the invitation: %v", err)
		}
	})
	if inv.InviteToken == nil {
		t.Fatal("the invite came back without a token")
	}
	if _, err := testClient().Users.AcceptInvite(ctx, *inv.InviteToken, api.PostApiUsersInvitesTokenAcceptJSONRequestBody{Password: password}); err != nil {
		t.Fatalf("accept the invite: %s", strings.ReplaceAll(err.Error(), *inv.InviteToken, "<token>"))
	}
	accepted = true
	id := invitedUserID(t, email)
	if id == "" {
		t.Fatalf("the accepted invite for %s is not listed", email)
	}
	return id, netbird.NewWithBearerToken(mustE2E().ManagementURL, testLoginToken(t, email, password))
}

var (
	loginFormAction = regexp.MustCompile(`<form[^>]*\saction="([^"]*)"`)
	loginLocalLink  = regexp.MustCompile(`href="([^"]*/auth/local[^"]*)"`)
)

// testLoginToken logs a user in at the embedded identity provider with the
// NetBird client's authorization code flow, whose redirect it catches, and
// returns the access token.
func testLoginToken(t *testing.T, email, password string) string {
	t.Helper()
	const callback = "localhost:53000"
	srv := mustE2E().srv
	browser, err := srv.Browser()
	if err != nil {
		t.Fatal(err)
	}
	browser.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Host == callback {
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	fetch := func(resp *http.Response, err error) (*http.Response, string) {
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, string(body)
	}
	idp := srv.PublicURL() + "/oauth2"
	verifier := rand.Text() + rand.Text()
	challenge := sha256.Sum256([]byte(verifier))
	resp, body := fetch(browser.Get(idp + "/auth?" + url.Values{
		"response_type": {"code"}, "client_id": {"netbird-cli"}, "redirect_uri": {"http://" + callback + "/"}, "scope": {"openid email profile"},
		"state": {"s"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}.Encode()))
	for range 5 {
		if loc, err := resp.Location(); err == nil && loc.Host == callback {
			_, body = fetch(browser.PostForm(idp+"/token", url.Values{
				"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {"http://" + callback + "/"},
				"client_id": {"netbird-cli"}, "code_verifier": {verifier},
			}))
			var tokens struct {
				AccessToken string `json:"access_token"`
			}
			if err := json.Unmarshal([]byte(body), &tokens); err != nil || tokens.AccessToken == "" {
				t.Fatalf("the identity provider answered HTTP %d without an access token", resp.StatusCode)
			}
			return tokens.AccessToken
		}
		link := func(m []string) string {
			if m == nil {
				t.Fatalf("no login page at %s (HTTP %d)", resp.Request.URL.Path, resp.StatusCode)
			}
			u, err := resp.Request.URL.Parse(html.UnescapeString(m[1]))
			if err != nil {
				t.Fatal(err)
			}
			return u.String()
		}
		if strings.Contains(body, `name="password"`) {
			resp, body = fetch(browser.PostForm(link(loginFormAction.FindStringSubmatch(body)), url.Values{"login": {email}, "password": {password}}))
		} else {
			resp, body = fetch(browser.Get(link(loginLocalLink.FindStringSubmatch(body))))
		}
	}
	t.Fatal("the login did not finish")
	return ""
}

// Test_ExitNode_NotThere runs on both supported lines: an exit node that is not
// there, and a server that has none. Each operation says which of the two it
// is, and a policy that targets such an exit node, which every server stores
// unchecked, is not written.
func Test_ExitNode_NotThere(t *testing.T) {
	testE2E(t)
	rName := "e" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	// Why the provider stops the policy itself: the server stores it, on
	// either line.
	stored, err := testClient().Policies.Create(context.Background(), api.PostApiPoliciesJSONRequestBody{Name: rName + "-api", Enabled: true,
		Rules: []api.PolicyRuleUpdate{{Name: "r", Enabled: true, Action: api.PolicyRuleUpdateActionAccept, Protocol: api.PolicyRuleUpdateProtocolAll,
			Sources: &[]string{e2eGroupNotAllID()}, DestinationResource: &api.Resource{Id: "e1", Type: api.ResourceTypeExitNode}}}})
	if err != nil {
		t.Fatalf("expected the server to store a policy with an exit node destination, found %v", err)
	}
	t.Cleanup(func() {
		if err := testClient().Policies.Delete(context.Background(), *stored.Id); err != nil {
			t.Errorf("delete the policy created through the API: %v", err)
		}
	})
	// want is the error on a server with exit nodes; an older one names the
	// version every time.
	has := testNetBirdHas(t, "0.86")
	want := func(newer string) *regexp.Regexp {
		if has {
			return regexp.MustCompile(newer)
		}
		return regexp.MustCompile(`(?s)exit\s+nodes\s+need\s+NetBird\s+0\.86\s+or\s+newer`)
	}
	noNode := want(`(?s)Exit\s+node\s+not\s+found`)
	node := testExitNodeConfig(rName, rName, "", "p1")
	groups := testDestinationPolicyConfig(rName+"g", fmt.Sprintf("destinations  = [%q]", e2eGroupAllID()))
	var groupPolicy string
	// notWritten runs right after the refused create: the next step would
	// delete a policy the failed apply left in the state.
	notWritten := func() {
		if id := testPolicyNamed(t, rName); id != "" {
			_ = testClient().Policies.Delete(context.Background(), id)
			t.Fatalf("the refused apply wrote the policy %s", id)
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: node, ExpectError: want(`(?s)peer\s+p1\s+not\s+found`)},
			{Config: node, ResourceName: "netbird_exit_node." + rName, ImportState: true, ImportStateId: "e1", ExpectError: want(gone.String())},
			{Config: fmt.Sprintf("data \"netbird_exit_node\" %q {\n  id = \"e1\"\n}", rName), ExpectError: want(noMatch.String())},
			{Config: fmt.Sprintf("data \"netbird_exit_node\" %q {\n  name = \"e1\"\n}", rName), ExpectError: want(noMatch.String())},
			{Config: testExitPolicyConfig(rName, `"e1"`), ExpectError: noNode},
			// A policy that is there stays as it is.
			{PreConfig: notWritten, Config: groups, Check: testRecordID("netbird_policy."+rName+"g", &groupPolicy)},
			{Config: testExitPolicyConfig(rName+"g", `"e1"`), ExpectError: noNode},
			{PreConfig: func() {
				p, err := testClient().Policies.Get(context.Background(), groupPolicy)
				if err != nil {
					t.Fatal(err)
				}
				if p.Rules[0].DestinationResource != nil || !sameIDSet(*p.Rules[0].Destinations, e2eGroupAllID()) {
					t.Fatalf("the refused update changed the policy: %+v", p.Rules[0])
				}
			}, Config: groups, PlanOnly: true},
		},
	})
	testAfter(t, testCheckGone(testClient().Policies.Get, &groupPolicy))
}
