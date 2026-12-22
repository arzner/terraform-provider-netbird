//go:build e2e

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-plugin"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6/tf6server"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/querycheck"
	"github.com/hashicorp/terraform-plugin-testing/querycheck/queryfilter"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// terraformCLI is the CLI the acceptance tests run, as terraform-plugin-testing
// picks it.
func terraformCLI(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("TF_ACC_TERRAFORM_PATH"); p != "" {
		return p
	}
	p, err := exec.LookPath("terraform")
	if err != nil {
		t.Skip("no Terraform CLI on PATH")
	}
	return p
}

// testSkipWithoutListResources skips a test on a CLI without list resources:
// OpenTofu (opentofu#3787), and Terraform before 1.14.
func testSkipWithoutListResources(t *testing.T) {
	t.Helper()
	out, err := exec.Command(terraformCLI(t), "version").Output()
	if err != nil {
		t.Fatalf("terraform version: %v", err)
	}
	first, _, _ := strings.Cut(string(out), "\n")
	if strings.HasPrefix(first, "OpenTofu") {
		t.Skip("OpenTofu has no list resources (opentofu#3787); the plural data sources cover it")
	}
	m := regexp.MustCompile(`^Terraform v(\d+)\.(\d+)\.`).FindStringSubmatch(first)
	if m == nil {
		t.Fatalf("unexpected terraform version output %q", first)
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major == 1 && minor < 14 {
		t.Skipf("Terraform %s.%s has no list resources", m[1], m[2])
	}
}

// idCheck is a known value check of an ID recorded in an earlier step.
type idCheck struct{ id *string }

func (c idCheck) CheckValue(v any) error {
	if s, ok := v.(string); !ok || s != *c.id {
		return fmt.Errorf("expected %q, found %v", *c.id, v)
	}
	return nil
}

func (c idCheck) String() string { return *c.id }

// withoutValue is a known value check of a list that does not hold a value.
type withoutValue struct{ value string }

func (c withoutValue) CheckValue(v any) error {
	list, ok := v.([]any)
	if !ok {
		return fmt.Errorf("expected a list, found %T", v)
	}
	for _, e := range list {
		if e == c.value {
			return fmt.Errorf("the list holds %q", c.value)
		}
	}
	return nil
}

func (c withoutValue) String() string { return "without " + c.value }

// Test_ListResources_Query lists what a configuration created with each list
// resource (#210), and checks that the configuration `terraform query
// -generate-config-out` writes for the listed objects imports them with no
// changes planned.
func Test_ListResources_Query(t *testing.T) {
	testE2E(t)
	testSkipWithoutListResources(t)
	peerID := testPeerID(t, "peer1")
	ctx := context.Background()
	peer, err := testClient().Peers.Get(ctx, peerID)
	if err != nil {
		t.Fatal(err)
	}
	all, err := testClient().Groups.GetByName(ctx, "All")
	if err != nil {
		t.Fatal(err)
	}
	rName := "l" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	// Objects the provider cannot list safely, made through the API, as
	// NetBird holds them: they are left out of the results with a warning
	// that names them. A setup key whose name, which forces replacement, is
	// JSON (Terraform's generator would write "null " as jsonencode(null)),
	// and a policy whose port the resource's validation refuses (left out of
	// the generated configuration, the port restriction would be cleared).
	leftOutKey := func(name string) *api.SetupKeyClear {
		t.Helper()
		k, err := testClient().SetupKeys.Create(ctx, api.CreateSetupKeyRequest{Name: name, Type: "reusable", ExpiresIn: 86400, UsageLimit: 10, AutoGroups: []string{}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = testClient().SetupKeys.Delete(context.Background(), k.Id) })
		if k.Name != name {
			t.Fatalf("NetBird stored the setup key name %q as %q", name, k.Name)
		}
		return k
	}
	jsonKey, nullKey := leftOutKey(`["api", "prod"]`), leftOutKey("null ")
	emptyGroup, err := testClient().Groups.Create(ctx, api.GroupRequest{Name: rName + "-empty"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = testClient().Groups.Delete(context.Background(), emptyGroup.Id) })
	// Policies, disabled and between empty groups, so no peer is affected.
	newPolicy := func(suffix string, rule api.PolicyRuleUpdate) *api.Policy {
		t.Helper()
		rule.Name, rule.Action = rName+suffix, api.PolicyRuleUpdateActionAccept
		rule.Sources, rule.Destinations = &[]string{emptyGroup.Id}, &[]string{emptyGroup.Id}
		p, err := testClient().Policies.Create(ctx, api.PostApiPoliciesJSONRequestBody{Name: rName + suffix, Enabled: false, Rules: []api.PolicyRuleUpdate{rule}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = testClient().Policies.Delete(context.Background(), *p.Id) })
		return p
	}
	portPolicy := newPolicy("-port", api.PolicyRuleUpdate{Protocol: api.PolicyRuleUpdateProtocolTcp, Ports: &[]string{"00080"}})
	// A local user name with a Kelvin sign: Terraform would hold it as
	// "Kate", and the next update would make it another login.
	kelvin := "\u212Aate"
	kelvinPolicy := newPolicy("-kelvin", api.PolicyRuleUpdate{Protocol: api.PolicyRuleUpdateProtocolNetbirdSsh,
		AuthorizedGroups: &map[string][]string{emptyGroup.Id: {kelvin}}})
	if got := (*kelvinPolicy.Rules[0].AuthorizedGroups)[emptyGroup.Id]; len(got) != 1 || got[0] != kelvin {
		t.Fatalf("NetBird stored the local user name as %q", got)
	}
	// A rule description that is JSON: the warning's assignment, in the
	// rule's block, plans the import unchanged.
	descPolicy := newPolicy("-desc", api.PolicyRuleUpdate{Protocol: api.PolicyRuleUpdateProtocolTcp, Ports: &[]string{"80"},
		Description: ptr(fmt.Sprintf(`["api", %q]`, rName))})
	// Groups whose names are JSON, which the generator writes as
	// jsonencode(...) of another string: each is listed with a warning of
	// its own (Terraform merges warnings that share a summary), and the
	// literal it gives plans the import unchanged.
	jsonGroup := func(name string) *api.Group {
		t.Helper()
		g, err := testClient().Groups.Create(ctx, api.GroupRequest{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = testClient().Groups.Delete(context.Background(), g.Id) })
		return g
	}
	arrayGroup := jsonGroup(fmt.Sprintf(`["api", %q]`, rName))
	objectGroup := jsonGroup(fmt.Sprintf(`{"b": 1, %q: [1, 2]}`, rName))
	warnings := []string{
		fmt.Sprintf(`Listed netbird_setup_key "[\"api\", \"prod\"]" (%s) left out: name is JSON, and a changed name replaces the object`, jsonKey.Id),
		fmt.Sprintf(`Listed netbird_setup_key "null " (%s) left out: name is JSON, and a changed name replaces the object`, nullKey.Id),
		fmt.Sprintf(`Listed netbird_policy %q (%s) left out: NetBird holds a value in rule[0].ports the resource refuses`, portPolicy.Name, *portPolicy.Id),
		fmt.Sprintf(`Generated configuration of netbird_group %q (%s): write name as a string`, arrayGroup.Name, arrayGroup.Id),
		fmt.Sprintf(`Generated configuration of netbird_group %q (%s): write name as a string`, objectGroup.Name, objectGroup.Id),
		fmt.Sprintf(`Listed netbird_policy %q (%s) left out: string not in Unicode normal form C in rules[0].authorized_groups.%s[0]`, kelvinPolicy.Name, *kelvinPolicy.Id, emptyGroup.Id),
		fmt.Sprintf(`Generated configuration of netbird_policy %q (%s): write rule[0].description as a string`, descPolicy.Name, *descPolicy.Id),
	}
	leftOutIDs := []string{jsonKey.Id, nullKey.Id, *portPolicy.Id, *kelvinPolicy.Id}
	var groupID, keyID, policyID, userID string
	config := fmt.Sprintf(`
resource "netbird_group" "g" {
  name = %[1]q
}

resource "netbird_setup_key" "k" {
  name        = %[1]q
  type        = "reusable"
  auto_groups = [netbird_group.g.id]
}

resource "netbird_policy" "p" {
  name    = %[1]q
  enabled = true
  rule {
    name          = %[1]q
    action        = "accept"
    bidirectional = true
    enabled       = true
    protocol      = "tcp"
    ports         = ["443"]
    sources       = [netbird_group.g.id]
    destinations  = [netbird_group.g.id]
  }
}

resource "netbird_user" "u" {
  name            = %[1]q
  is_service_user = true
  role            = "user"
  auto_groups     = [netbird_group.g.id]
}
`, rName)
	query := fmt.Sprintf(`
list "netbird_group" "g" {
  provider = netbird
  config {
    name = %[1]q
  }
}

list "netbird_setup_key" "k" {
  provider         = netbird
  include_resource = true
}

list "netbird_policy" "p" {
  provider         = netbird
  include_resource = true
}

list "netbird_user" "u" {
  provider         = netbird
  include_resource = true
  config {
    is_service_user = true
  }
}

list "netbird_peer" "all" {
  provider = netbird
}

list "netbird_peer" "ip" {
  provider = netbird
  config {
    ip = %[2]q
  }
}

list "netbird_group" "api" {
  provider = netbird
  config {
    issued = "api"
  }
}
`, rName, peer.Ip)
	// NetBird matches a MAC filter in each interface's whole record, address
	// included; the provider matches the MAC exactly.
	macQuery := fmt.Sprintf(`
list "netbird_peer" "mac" {
  provider = netbird
  config {
    mac = "20"
  }
}

list "netbird_peer" "ref" {
  provider         = netbird
  include_resource = true
  config {
    ip = %q
  }
}
`, peer.Ip)
	// A group that refers to the peer as a resource only: NetBird's list of
	// peers names it in the peer's groups, a read of the peer does not, and
	// the listed peer is what a read gives.
	refGroup, err := testClient().Groups.Create(ctx, api.GroupRequest{Name: rName + "-ref", Resources: &[]api.Resource{{Id: peerID, Type: api.ResourceTypePeer}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = testClient().Groups.Delete(context.Background(), refGroup.Id) })
	byName := queryfilter.ByDisplayName(knownvalue.StringExact(rName))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_14_0)},
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					testRecordID("netbird_group.g", &groupID),
					testRecordID("netbird_setup_key.k", &keyID),
					testRecordID("netbird_policy.p", &policyID),
					testRecordID("netbird_user.u", &userID),
					// The objects listed, by the same filters, generate a
					// configuration that imports them unchanged.
					func(*terraform.State) error {
						return testGeneratedConfigPlansClean(t, query, warnings, leftOutIDs,
							"netbird_group", "netbird_setup_key", "netbird_policy", "netbird_user", "netbird_peer")
					},
				),
			},
			{
				Query:  true,
				Config: `provider "netbird" {}` + query + macQuery,
				QueryResultChecks: []querycheck.QueryResultCheck{
					querycheck.ExpectLength("netbird_group.g", 1),
					querycheck.ExpectIdentity("netbird_group.g", map[string]knownvalue.Check{"id": idCheck{&groupID}}),
					querycheck.ExpectResourceDisplayName("netbird_group.g", queryfilter.ByResourceIdentity(map[string]knownvalue.Check{"id": idCheck{&groupID}}), knownvalue.StringExact(rName)),
					querycheck.ExpectIdentity("netbird_setup_key.k", map[string]knownvalue.Check{"id": idCheck{&keyID}}),
					querycheck.ExpectResourceKnownValues("netbird_setup_key.k", byName, []querycheck.KnownValueCheck{
						{Path: tfjsonpath.New("type"), KnownValue: knownvalue.StringExact("reusable")},
						{Path: tfjsonpath.New("auto_groups"), KnownValue: knownvalue.ListExact([]knownvalue.Check{idCheck{&groupID}})},
						{Path: tfjsonpath.New("key"), KnownValue: knownvalue.Null()},
					}),
					querycheck.ExpectIdentity("netbird_policy.p", map[string]knownvalue.Check{"id": idCheck{&policyID}}),
					querycheck.ExpectResourceKnownValues("netbird_policy.p", byName, []querycheck.KnownValueCheck{
						{Path: tfjsonpath.New("enabled"), KnownValue: knownvalue.Bool(true)},
						{Path: tfjsonpath.New("rule").AtSliceIndex(0).AtMapKey("ports"), KnownValue: knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("443")})},
					}),
					querycheck.ExpectIdentity("netbird_user.u", map[string]knownvalue.Check{"id": idCheck{&userID}}),
					querycheck.ExpectResourceKnownValues("netbird_user.u", byName, []querycheck.KnownValueCheck{
						{Path: tfjsonpath.New("is_service_user"), KnownValue: knownvalue.Bool(true)},
						{Path: tfjsonpath.New("role"), KnownValue: knownvalue.StringExact("user")},
					}),
					querycheck.ExpectIdentity("netbird_peer.all", map[string]knownvalue.Check{"id": idCheck{&peerID}}),
					querycheck.ExpectLength("netbird_peer.ip", 1),
					querycheck.ExpectIdentity("netbird_peer.ip", map[string]knownvalue.Check{"id": idCheck{&peerID}}),
					querycheck.ExpectLength("netbird_peer.mac", 0),
					querycheck.ExpectResourceKnownValues("netbird_peer.ref", queryfilter.ByResourceIdentity(map[string]knownvalue.Check{"id": idCheck{&peerID}}), []querycheck.KnownValueCheck{
						{Path: tfjsonpath.New("groups"), KnownValue: withoutValue{refGroup.Id}},
					}),
					querycheck.ExpectNoIdentity("netbird_group.api", map[string]knownvalue.Check{"id": knownvalue.StringExact(all.Id)}),
					querycheck.ExpectIdentity("netbird_group.api", map[string]knownvalue.Check{"id": idCheck{&groupID}}),
					querycheck.ExpectNoIdentity("netbird_setup_key.k", map[string]knownvalue.Check{"id": knownvalue.StringExact(jsonKey.Id)}),
					querycheck.ExpectNoIdentity("netbird_setup_key.k", map[string]knownvalue.Check{"id": knownvalue.StringExact(nullKey.Id)}),
					querycheck.ExpectNoIdentity("netbird_policy.p", map[string]knownvalue.Check{"id": knownvalue.StringExact(*portPolicy.Id)}),
					querycheck.ExpectNoIdentity("netbird_policy.p", map[string]knownvalue.Check{"id": knownvalue.StringExact(*kelvinPolicy.Id)}),
					querycheck.ExpectIdentity("netbird_policy.p", map[string]knownvalue.Check{"id": knownvalue.StringExact(*descPolicy.Id)}),
					querycheck.ExpectIdentity("netbird_group.api", map[string]knownvalue.Check{"id": knownvalue.StringExact(arrayGroup.Id)}),
					querycheck.ExpectIdentity("netbird_group.api", map[string]knownvalue.Check{"id": knownvalue.StringExact(objectGroup.Id)}),
				},
			},
		},
	})
}

// testGeneratedConfigPlansClean runs `terraform query -generate-config-out`
// with the list blocks of query against the provider served in this
// process, then plans the generated configuration, after the assignments
// the provider's warnings give are made: every generated import has to plan
// no change, and each of types has one at least. The query has to warn with
// each of warnings, and generate nothing of the objects leftOut names by ID.
func testGeneratedConfigPlansClean(t *testing.T, query string, warnings, leftOut []string, types ...string) error {
	t.Helper()
	dir := t.TempDir()
	const addr = "registry.terraform.io/hashicorp/netbird"
	main := `terraform {
  required_providers {
    netbird = { source = "hashicorp/netbird" }
  }
}

provider "netbird" {}
`
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(main), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "query.tfquery.hcl"), []byte(query), 0o600); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reattach := make(chan *plugin.ReattachConfig)
	closed := make(chan struct{})
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- tf6server.Serve(addr, NewProtocol6Server(New("test")),
			tf6server.WithDebug(ctx, reattach, closed),
			tf6server.WithGoPluginLogger(hclog.NewNullLogger()),
			tf6server.WithoutLogStderrOverride())
	}()
	var cfg *plugin.ReattachConfig
	select {
	case cfg = <-reattach:
	case err := <-serveErr:
		return fmt.Errorf("serving the provider: %w", err)
	}
	defer func() {
		cancel()
		<-closed
	}()
	providers, err := json.Marshal(map[string]any{addr: map[string]any{
		"Protocol": string(cfg.Protocol), "ProtocolVersion": cfg.ProtocolVersion, "Pid": cfg.Pid, "Test": true,
		"Addr": map[string]string{"Network": cfg.Addr.Network(), "String": cfg.Addr.String()},
	}})
	if err != nil {
		return err
	}
	run := func(args ...string) (string, error) {
		cmd := exec.Command(terraformCLI(t), args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "TF_REATTACH_PROVIDERS="+string(providers), "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1")
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		if err != nil {
			return out.String(), fmt.Errorf("terraform %s: %w\n%s", args[0], err, out.String())
		}
		return out.String(), nil
	}
	if _, err := run("init", "-input=false", "-no-color"); err != nil {
		return err
	}
	queried, err := run("query", "-no-color", "-json", "-generate-config-out=generated.tf")
	if err != nil {
		return err
	}
	var diags []struct{ Summary, Detail string }
	for _, line := range strings.Split(queried, "\n") {
		var msg struct {
			Type       string `json:"type"`
			Diagnostic struct {
				Summary string `json:"summary"`
				Detail  string `json:"detail"`
			} `json:"diagnostic"`
		}
		if json.Unmarshal([]byte(line), &msg) == nil && msg.Type == "diagnostic" {
			diags = append(diags, struct{ Summary, Detail string }{msg.Diagnostic.Summary, msg.Diagnostic.Detail})
		}
	}
	for _, w := range warnings {
		found := false
		for _, d := range diags {
			found = found || strings.Contains(d.Summary, w)
		}
		if !found {
			return fmt.Errorf("expected the query to warn %q:\n%s", w, queried)
		}
	}
	generated, err := os.ReadFile(filepath.Join(dir, "generated.tf"))
	if err != nil {
		return err
	}
	for _, id := range leftOut {
		if strings.Contains(string(generated), id) {
			return fmt.Errorf("%s left out, and generated:\n%s", id, generated)
		}
	}
	fixed := string(generated)
	for _, d := range diags {
		m := suggestedAssignment.FindStringSubmatch(d.Detail)
		if m == nil {
			continue
		}
		var ok bool
		if fixed, ok = applyAssignment(fixed, m[1], m[2]); !ok {
			return fmt.Errorf("the assignment %s = %s the warning %q gives matches no expression generated:\n%s", m[1], m[2], d.Summary, generated)
		}
	}
	if fixed == string(generated) {
		return fmt.Errorf("nothing to fix in the generated configuration:\n%s", generated)
	}
	if err := os.WriteFile(filepath.Join(dir, "generated.tf"), []byte(fixed), 0o600); err != nil {
		return err
	}
	imports := len(regexp.MustCompile(`(?m)^import\s*\{`).FindAll(generated, -1))
	for _, typ := range types {
		if !strings.Contains(string(generated), "resource \""+typ+"\"") {
			return fmt.Errorf("no %s generated:\n%s", typ, generated)
		}
	}
	if _, err := run("plan", "-input=false", "-no-color", "-out=plan.bin"); err != nil {
		return err
	}
	show, err := run("show", "-json", "plan.bin")
	if err != nil {
		return err
	}
	var plan struct {
		ResourceChanges []struct {
			Address string `json:"address"`
			Change  struct {
				Actions   []string        `json:"actions"`
				Importing json.RawMessage `json:"importing"`
				Before    json.RawMessage `json:"before"`
				After     json.RawMessage `json:"after"`
			} `json:"change"`
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal([]byte(show), &plan); err != nil {
		return fmt.Errorf("reading the plan: %w", err)
	}
	if len(plan.ResourceChanges) != imports {
		return fmt.Errorf("expected %d imports planned, found %d", imports, len(plan.ResourceChanges))
	}
	var changed []string
	for _, rc := range plan.ResourceChanges {
		if len(rc.Change.Importing) == 0 || len(rc.Change.Actions) != 1 || rc.Change.Actions[0] != "no-op" {
			changed = append(changed, fmt.Sprintf("%s %v\n  before: %s\n  after:  %s", rc.Address, rc.Change.Actions, rc.Change.Before, rc.Change.After))
		}
	}
	if len(changed) > 0 {
		return fmt.Errorf("the generated configuration plans changes:\n%s\n\ngenerated:\n%s", strings.Join(changed, "\n"), generated)
	}
	return nil
}

// suggestedAssignment is the assignment a warning of a JSON string gives,
// at the end of its detail.
var suggestedAssignment = regexp.MustCompile(`In the generated resource block, (?:in the block \S+, )?set (\w+) = ("(?:[^"\\]|\\.)*")$`)

// applyAssignment replaces the generated `name = jsonencode(...)` that
// encodes the same JSON value as literal, a quoted string, with literal.
func applyAssignment(generated, name, literal string) (string, bool) {
	want, ok := evaluated([]byte(literal))
	if !ok {
		return generated, false
	}
	var wantJSON any
	if json.Unmarshal([]byte(want.AsString()), &wantJSON) != nil {
		return generated, false
	}
	start := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(name) + `\s*=\s*jsonencode\(`)
	for _, loc := range start.FindAllStringIndex(generated, -1) {
		end, depth, quoted := -1, 1, false
		for i := loc[1]; i < len(generated) && end < 0; i++ {
			switch c := generated[i]; {
			case quoted && c == '\\':
				i++
			case c == '"':
				quoted = !quoted
			case !quoted && c == '(':
				depth++
			case !quoted && c == ')':
				if depth--; depth == 0 {
					end = i + 1
				}
			}
		}
		if end < 0 {
			continue
		}
		expr := generated[strings.Index(generated[loc[0]:loc[1]], "jsonencode")+loc[0] : end]
		got, ok := evaluated([]byte(expr))
		var gotJSON any
		if !ok || json.Unmarshal([]byte(got.AsString()), &gotJSON) != nil || !reflect.DeepEqual(gotJSON, wantJSON) {
			continue
		}
		eq := strings.Index(generated[loc[0]:loc[1]], "=") + loc[0]
		return generated[:eq] + "= " + literal + generated[end:], true
	}
	return generated, false
}
