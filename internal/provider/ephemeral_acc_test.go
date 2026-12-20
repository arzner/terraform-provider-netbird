// Copyright (c) HashiCorp, Inc.

//go:build e2e

package provider

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/echoprovider"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/netbirdio/netbird/e2e/harness"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// testEphemeralFactories adds the echo provider, which holds what a
// configuration passes it from an ephemeral resource, so a check can see it.
func testEphemeralFactories() map[string]func() (tfprotov6.ProviderServer, error) {
	f := map[string]func() (tfprotov6.ProviderServer, error){"echo": echoprovider.NewProviderServer()}
	for k, v := range testAccProtoV6ProviderFactories {
		f[k] = v
	}
	return f
}

// testOnlyEcho checks that the state holds nothing but the echo resource:
// the ephemeral resource itself is never stored.
func testOnlyEcho(s *terraform.State) error {
	for addr := range s.RootModule().Resources {
		if addr != "echo.run" {
			return fmt.Errorf("unexpected %s in the state", addr)
		}
	}
	return nil
}

// testEchoed reads an attribute the configuration passed to the echo
// provider.
func testEchoed(key string, into *string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources["echo.run"]
		if !ok {
			return fmt.Errorf("no echo.run in the state")
		}
		v, ok := rs.Primary.Attributes["data."+key]
		if !ok || v == "" {
			return fmt.Errorf("echo.run holds no %s", key)
		}
		*into = v
		return nil
	}
}

// testNoSetupKeyNamed checks that no setup key of that name is left: every
// key a plan or an apply opened has been closed.
func testNoSetupKeyNamed(name string) func(*terraform.State) error {
	return func(*terraform.State) error {
		keys, err := testClient().SetupKeys.List(context.Background())
		if err != nil {
			return err
		}
		for _, k := range keys {
			if k.Name == name {
				return fmt.Errorf("setup key %s (%s) outlived the run: revoked %v", k.Id, k.Name, k.Revoked)
			}
		}
		return nil
	}
}

// testNoTokenNamed checks that the user has no token of that name left.
func testNoTokenNamed(userID, name string) func(*terraform.State) error {
	return func(*terraform.State) error {
		tokens, err := testClient().Tokens.List(context.Background(), userID)
		if err != nil {
			return err
		}
		for _, tk := range tokens {
			if tk.Name == name {
				return fmt.Errorf("token %s (%s) outlived the run", tk.Id, tk.Name)
			}
		}
		return nil
	}
}

// Test_SetupKeyEphemeral_Lifecycle opens an ephemeral setup key in a plan
// and an apply. The key's attributes reach the echo provider, nothing of the
// key reaches the state, and after the runs no key of that name is left:
// the one the apply created and every one a plan created are deleted.
func Test_SetupKeyEphemeral_Lifecycle(t *testing.T) {
	testE2E(t)
	rName := "ek" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	var id, keyLength, expires string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testEphemeralFactories(),
		CheckDestroy:             testNoSetupKeyNamed(rName),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`ephemeral "netbird_setup_key" "run" {
  name        = %[1]q
  expires_in  = 3600
  usage_limit = 2
  ephemeral   = true
  auto_groups = [%[2]q]
}

provider "echo" {
  data = {
    id         = ephemeral.netbird_setup_key.run.id
    key_length = length(ephemeral.netbird_setup_key.run.key)
    expires    = ephemeral.netbird_setup_key.run.expires
  }
}

resource "echo" "run" {}
`, rName, e2eGroupNotAllID()),
				Check: resource.ComposeAggregateTestCheckFunc(
					testOnlyEcho,
					testEchoed("id", &id),
					testEchoed("key_length", &keyLength),
					testEchoed("expires", &expires),
					func(*terraform.State) error {
						if keyLength != "36" {
							return fmt.Errorf("expected a 36-character key, found %s characters", keyLength)
						}
						exp, err := time.Parse(time.RFC3339, expires)
						if err != nil {
							return err
						}
						if d := time.Until(exp); d < 50*time.Minute || d > 70*time.Minute {
							return fmt.Errorf("expected the key to expire in an hour, found %s", d)
						}
						// The apply's key is closed by now.
						return testCheckGone(testClient().SetupKeys.Get, &id)(nil)
					},
					testNoSetupKeyNamed(rName),
				),
			},
		},
	})
}

// Test_SetupKeyEphemeral_RegistersPeer creates a key the way Open does,
// registers an agent with it, and closes it the way Close does: the key
// works, its options apply to the peer, and after the close the key is gone
// while the peer stays.
func Test_SetupKeyEphemeral_RegistersPeer(t *testing.T) {
	env := testE2E(t)
	ctx := context.Background()
	client := testClient()
	r := &SetupKeyEphemeral{client: client}
	rName := "ek" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	data := SetupKeyEphemeralModel{
		Name: types.StringValue(rName), ExpiresIn: types.Int64Value(600), UsageLimit: types.Int64Null(),
		Ephemeral: types.BoolNull(), AutoGroups: testStringList(e2eGroupNotAllID()), AllowExtraDnsLabels: types.BoolNull(),
	}
	var diags diag.Diagnostics
	private, ok := r.create(ctx, &data, &diags)
	if !ok {
		t.Fatalf("create: %s", diagText(diags))
	}
	t.Cleanup(func() { r.revokeAndDelete(ctx, private, &diags) })

	hostname := "ek-" + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)
	agent, err := harness.StartClient(ctx, env.srv, data.Key.ValueString(), harness.WithClientName(hostname))
	if err != nil {
		t.Fatalf("start an agent with the key: %v", err)
	}
	t.Cleanup(func() { _ = agent.Terminate(ctx) })

	var peer *api.Peer
	deadline := time.Now().Add(2 * time.Minute)
	for peer == nil {
		peers, err := client.Peers.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for i := range peers {
			if peers[i].Hostname == hostname {
				peer = &peers[i]
			}
		}
		if peer == nil {
			if time.Now().After(deadline) {
				t.Fatalf("no peer %s registered with the key", hostname)
			}
			time.Sleep(3 * time.Second)
		}
	}
	t.Cleanup(func() { _ = client.Peers.Delete(ctx, peer.Id) })
	if !slices.ContainsFunc(peer.Groups, func(g api.GroupMinimum) bool { return g.Id == e2eGroupNotAllID() }) {
		t.Errorf("expected the peer in the key's auto group %s, found %v", e2eGroupNotAllID(), peer.Groups)
	}
	key, err := client.SetupKeys.Get(ctx, private.ID)
	if err != nil {
		t.Fatal(err)
	}
	if key.UsedTimes != 1 {
		t.Errorf("expected the key used once, found %d", key.UsedTimes)
	}

	var closeDiags diag.Diagnostics
	r.revokeAndDelete(ctx, private, &closeDiags)
	if len(closeDiags) != 0 {
		t.Fatalf("close: %s", diagText(closeDiags))
	}
	if _, err := client.SetupKeys.Get(ctx, private.ID); !netbird.IsNotFound(err) {
		t.Errorf("expected the key deleted, found %v", err)
	}
	if _, err := client.Peers.Get(ctx, peer.Id); err != nil {
		t.Errorf("expected the peer to stay after the key is deleted: %v", err)
	}
}

// Test_TokenEphemeral_Lifecycle opens an ephemeral token, configures a
// second provider with it and reads a data source through that provider, so
// the token works during the run. Nothing of it reaches the state, and after
// the runs the user has no token of that name left.
func Test_TokenEphemeral_Lifecycle(t *testing.T) {
	env := testE2E(t)
	rName := "et" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	var id string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testEphemeralFactories(),
		CheckDestroy:             testNoTokenNamed(env.UserID, rName),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`ephemeral "netbird_token" "run" {
  user_id         = %[1]q
  name            = %[2]q
  expiration_days = 1
}

provider "netbird" {
  alias          = "minted"
  management_url = %[3]q
  token          = ephemeral.netbird_token.run.token
}

data "netbird_group" "all" {
  provider = netbird.minted
  name     = "All"
}

provider "echo" {
  data = {
    id              = ephemeral.netbird_token.run.id
    expiration_date = ephemeral.netbird_token.run.expiration_date
  }
}

resource "echo" "run" {}
`, env.UserID, rName, env.ManagementURL),
				Check: resource.ComposeAggregateTestCheckFunc(
					// Read with the ephemeral token.
					resource.TestCheckResourceAttrSet("data.netbird_group.all", "id"),
					testEchoed("id", &id),
					func(s *terraform.State) error {
						for addr := range s.RootModule().Resources {
							if addr != "echo.run" && addr != "data.netbird_group.all" {
								return fmt.Errorf("unexpected %s in the state", addr)
							}
						}
						_, err := testClient().Tokens.Get(context.Background(), env.UserID, id)
						if !netbird.IsNotFound(err) {
							return fmt.Errorf("expected the token %s deleted after the run, found %v", id, err)
						}
						return nil
					},
					testNoTokenNamed(env.UserID, rName),
				),
			},
		},
	})
}
