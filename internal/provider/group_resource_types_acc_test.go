//go:build e2e

package provider

import (
	"context"
	"fmt"
	"regexp"
	"slices"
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
	if got := typesOf(group.Resources); got != "domain,host" {
		t.Fatalf("NetBird stored the group's resources as %s", got)
	}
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
	held := func(name, want string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			g, err := testClient().Groups.Get(context.Background(), group.Id)
			if err != nil {
				return err
			}
			if g.Name != name || typesOf(g.Resources) != want {
				return fmt.Errorf("expected %q holding %s, found %q holding %s", name, want, g.Name, typesOf(g.Resources))
			}
			return nil
		}
	}
	both := fmt.Sprintf(`resources = [%q, %q]`, res, res)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(rName, ""), Check: held(rName, "domain,host")},
			// Only the name changes: the types stay as NetBird holds them.
			{Config: config(rName+"-renamed", ""), Check: held(rName+"-renamed", "domain,host")},
			{Config: config(rName+"-both", both), Check: held(rName+"-both", "domain,host")},
			// Once, the ID would need a type: refused, nothing written.
			{
				Config:      config(rName+"-once", fmt.Sprintf(`resources = [%q]`, res)),
				ExpectError: regexp.MustCompile(`Ambiguous network resource type`),
			},
			{Config: config(rName+"-both", both), Check: held(rName+"-both", "domain,host"), PlanOnly: true},
			// Removed: no type to choose.
			{Config: config(rName+"-none", "resources = []"), Check: held(rName+"-none", "")},
		},
	})
}

// typesOf are the types of a group's resources, sorted.
func typesOf(resources []api.Resource) string {
	var out []string
	for _, r := range resources {
		out = append(out, string(r.Type))
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}
