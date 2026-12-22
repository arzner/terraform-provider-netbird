//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Test_Group_KeepsResourceTypes: NetBird accepts a group that holds one
// network resource ID twice with different types. An update that keeps
// the ID as NetBird holds it sends the typed entries NetBird holds, rather
// than one type for the ID; an edit that would have to choose a type for
// it is refused before anything is written; removing the ID is not a
// choice (#239).
func Test_Group_KeepsResourceTypes(t *testing.T) {
	testE2E(t)
	ctx := context.Background()
	rName := "g" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	res := e2eResourceHostID()
	group, err := testClient().Groups.Create(ctx, api.GroupRequest{Name: rName, Peers: &[]string{},
		Resources: &[]api.Resource{{Id: res, Type: api.ResourceTypeHost}, {Id: res, Type: api.ResourceTypeDomain}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = testClient().Groups.Delete(context.Background(), group.Id) })
	// NetBird holds the entries in the order it was given them.
	const want = "host,domain"
	if got := typesOf(group.Resources); got != want {
		t.Fatalf("NetBird stored the group's resources as %s", got)
	}
	groupID := group.Id
	config := func(name, resources string) string {
		return fmt.Sprintf(`
import {
  to = netbird_group.g
  id = %[1]q
}

resource "netbird_group" "g" {
  name = %[2]q
  %[3]s
}
`, group.Id, name, resources)
	}
	heldNow := func(name, want string) error {
		g, err := testClient().Groups.Get(context.Background(), group.Id)
		if err != nil {
			return err
		}
		if g.Name != name || typesOf(g.Resources) != want {
			return fmt.Errorf("expected %q holding %s, found %q holding %s", name, want, g.Name, typesOf(g.Resources))
		}
		return nil
	}
	held := func(name, want string) resource.TestCheckFunc {
		return func(*terraform.State) error { return heldNow(name, want) }
	}
	both := fmt.Sprintf(`resources = [%q, %q]`, res, res)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Groups.Get, &groupID),
		Steps: []resource.TestStep{
			{Config: config(rName, ""), Check: held(rName, want)},
			// Only the name changes: the types stay as NetBird holds them.
			{Config: config(rName+"-renamed", ""), Check: held(rName+"-renamed", want)},
			{Config: config(rName+"-both", both), Check: held(rName+"-both", want)},
			{ResourceName: "netbird_group.g", ImportState: true, ImportStateVerify: true},
			// Once, the ID would need a type: refused, nothing written.
			{
				Config:      config(rName+"-once", fmt.Sprintf(`resources = [%q]`, res)),
				ExpectError: regexp.MustCompile(`Ambiguous network resource type`),
			},
			{
				PreConfig: func() {
					if err := heldNow(rName+"-both", want); err != nil {
						t.Error(err)
					}
				},
				Config:   config(rName+"-both", both),
				PlanOnly: true,
			},
			// Removed: no type to choose.
			{Config: config(rName+"-none", "resources = []"), Check: held(rName+"-none", "")},
		},
	})
}

// typesOf are the types of a group's resources, in NetBird's order.
func typesOf(resources []api.Resource) string {
	var out []string
	for _, r := range resources {
		out = append(out, string(r.Type))
	}
	return strings.Join(out, ",")
}
