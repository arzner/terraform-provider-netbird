// Copyright (c) HashiCorp, Inc.

//go:build e2e

package provider

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The acceptance tests share one deployment, and most of their time is spent
// in Terraform rather than in NetBird, so they run in parallel: testE2E calls
// t.Parallel for every top-level test except those listed here. `go test`
// runs the serial ones first, one at a time and in source order, and starts
// the parallel ones only once every serial one has finished, so a serial test
// never runs next to another acceptance test.
//
// A test is serial when it
//
//   - sets an environment variable (t.Setenv panics in a parallel test, and
//     the provider under test reads its connection settings from there);
//   - writes an account-wide singleton: netbird_account_settings,
//     netbird_dns_settings, netbird_agent_network_settings;
//   - changes or removes a fixture peer, since the "All" group and the peer
//     lists change with it;
//   - asserts on every object of a kind (a list, a count, a query, or a
//     generated configuration) rather than on the objects it created;
//   - lists every policy, as the netbird_policy and netbird_policies data
//     sources do: NetBird loads the policies and their rules in separate
//     queries, so a policy another test deletes in between comes back
//     without rules, and the whole list fails ("no rules in the policy",
//     #258);
//   - changes the deployment itself (stops or reconfigures a container).
//
// A test that creates its own objects, under random names, and reads them
// back is parallel; that is nearly all of them, and it is the default, so a
// new test needs nothing. It isolates every value NetBird keeps unique in
// the account (a route's domains, a zone's domain, a listen port below
// e2eProxyPortMin), and a device it registers joins a group of its own
// (testDeviceGroup). A test that only reads a singleton is parallel too:
// every writer has finished by the time it runs.
//
// An entry is a test name, or a prefix ending in "*" for a family of tests
// that all touch the same singleton. NB_E2E_SERIAL=1 runs every test serially,
// which is how a failure that might be an interaction is told from one that
// is not.
var e2eSerialTests = map[string]string{
	// Environment.
	"Test_Provider_RevokedToken":                          "sets NB_PAT",
	"Test_Provider_UnknownManagementURL":                  "sets NB_MANAGEMENT_URL",
	"Test_Provider_AccountID":                             "sets NB_ACCOUNT_ID",
	"Test_User_ServiceUserReadsItself":                    "sets NB_PAT to a service user's token",
	"Test_ReverseProxyService_LegacyDisabledHeaderValues": "sets TF_CLI_CONFIG_FILE",
	"Test_ReverseProxyService_LegacyReentry":              "sets TF_CLI_CONFIG_FILE",
	"Test_ReverseProxyService_LegacyHeaderValues":         "sets TF_CLI_CONFIG_FILE",
	"Test_PostureCheck_ListOrderOldState":                 "sets TF_CLI_CONFIG_FILE",
	"Test_Policy_LocalUsersIndexOldState":                 "sets TF_CLI_CONFIG_FILE",
	"Test_Policy_ListOrderOldState":                       "sets TF_CLI_CONFIG_FILE",
	"Test_IDListOrder_OldStateReorderedOutside":           "sets TF_CLI_CONFIG_FILE",
	"Test_Policy_LocalUsersCLISwitch":                     "sets TF_ACC_TERRAFORM_PATH to switch the CLI",

	// Account-wide singletons.
	"Test_Account_*":                                "writes the account settings",
	"Test_AccountSettings_*":                        "writes the account settings (the data source tests declare the resource)",
	"Test_DNSSettings_*":                            "writes the DNS settings (the data source test declares the resource)",
	"Test_Import_AccountSettingsChecksTheID":        "writes the account settings",
	"Test_Destroy_AccountSettings_KeepsTheSettings": "writes the account settings",
	"Test_ChangedAfterPlan_ObjectAppears":           "writes the account settings",
	"Test_ChangedAfterPlan_NullBaseline":            "writes the account settings",
	"Test_Destroy_DNSSettings_KeepsTheSettings":     "writes the DNS settings",
	"Test_IDListOrder_DNSSettingsReorderAfterPlan":  "writes the DNS settings",
	"Test_AgentNetworkSettings_*":                   "writes the Agent Network settings",

	// Fixture peers.
	"Test_Peer_*":       "changes or removes a fixture peer; Test_Peer_IPv6 also writes the account settings",
	"Test_Drift_Peer":   "renames a fixture peer and deregisters it",
	"Test_Peers_Create": "compares the data source with every peer of an OS",

	// Every object of a kind.
	"Test_ListResources_*":     "lists every object of each kind and plans the generated configuration",
	"Test_Groups_DataSource":   "compares the data source with every group of an issuer",
	"Test_Users_DataSource":    "compares the data source with every user",
	"Test_Users_InvitedStatus": "compares the data source with every user",

	// Every policy (#258).
	"Test_DataSource_SelectsByName":                        "reads netbird_policy, which lists every policy",
	"Test_DataSource_RejectsDisagreeingSelectorsOnTheRest": "reads netbird_policy, which lists every policy",
	"Test_Policies_DataSource":                             "reads netbird_policies, which lists every policy",
	"Test_Policy_AuthorizedGroups":                         "reads netbird_policy, which lists every policy",
	"Test_Policy_EmptyGroupLists":                          "reads netbird_policy, which lists every policy",
	"Test_Policy_EmptyPorts":                               "reads netbird_policy, which lists every policy",
	"Test_Policy_ImportKeepsIDOrder":                       "reads netbird_policy, which lists every policy",
	"Test_Policy_ImportKeepsPortOrder":                     "reads netbird_policy, which lists every policy",
	"Test_Policy_ImportKeepsPortRangeOrder":                "reads netbird_policy, which lists every policy",
	"Test_Policy_LocalUsersReviewDataOrder":                "reads netbird_policy and netbird_policies, which list every policy",
	"Test_ExitNode_NotThere":                               "checks by the list of every policy that none was written",
	"Test_Policy_MissingRestriction":                       "checks by the list of every policy that none was written",
	"Test_Policy_MissingIDs":                               "checks by the list of every policy how many it wrote",
	"Test_Policy_ResourceType":                             "checks by the list of every policy that none was written",
	"Test_ListOrder_PolicyRuleGroups":                      "reads netbird_policy, which lists every policy",
}

// e2eParallel holds the tests testParallelUnlessSerial has made parallel:
// testE2E runs more than once in a test (in the test and in PreCheck), and a
// second t.Parallel panics.
var e2eParallel sync.Map

// testParallelUnlessSerial makes t parallel unless it is a serial test (see
// e2eSerialTests). A subtest stays as it is: its parent is the test that
// shares the deployment, and a parent that calls testE2E itself, before
// t.Run, is the one made parallel.
func testParallelUnlessSerial(t *testing.T) {
	t.Helper()
	if strings.Contains(t.Name(), "/") || os.Getenv("NB_E2E_SERIAL") == "1" {
		return
	}
	if e2eSerial(t.Name()) {
		return
	}
	if _, done := e2eParallel.LoadOrStore(t, struct{}{}); done {
		return
	}
	t.Parallel()
}

// e2eSerial is whether the test named name is serial.
func e2eSerial(name string) bool {
	if _, ok := e2eSerialTests[name]; ok {
		return true
	}
	for pattern := range e2eSerialTests {
		if prefix, ok := strings.CutSuffix(pattern, "*"); ok && strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// policyListingDataSource matches a configuration that declares a data
// source listing every policy: netbird_policy, which looks a policy up in
// the list, or netbird_policies.
var policyListingDataSource = regexp.MustCompile(`data\s+\\?"netbird_polic(y|ies)\\?"`)

// Test_e2eSerialTests keeps the serial list honest without a deployment: each
// entry names a test that exists, so a rename does not quietly make a serial
// test parallel; a test that calls Setenv (or testLegacyProvider, which does)
// is on the list, since it would otherwise panic when it is made parallel;
// and so is a test whose configuration reads a data source that lists every
// policy (#258). It reads the test sources and follows the helpers a test
// calls by name one level deep, so a test that reaches testE2E, or builds
// its configuration, through a deeper helper is not seen.
func Test_e2eSerialTests(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	// What a function does itself, and the functions it calls by name: a
	// test counts with what the helpers it calls do, one level deep.
	type facts struct {
		file                               string
		setsEnv, acceptance, listsPolicies bool
		calls                              []string
	}
	funcs := map[string]*facts{}
	var tests []string
	for _, f := range files {
		file, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Body == nil {
				continue
			}
			if strings.HasPrefix(fn.Name.Name, "Test") {
				tests = append(tests, fn.Name.Name)
			}
			fc := &facts{file: f}
			funcs[fn.Name.Name] = fc
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					fc.setsEnv = fc.setsEnv || n.Sel.Name == "Setenv"
				case *ast.Ident:
					fc.acceptance = fc.acceptance || n.Name == "testE2E" || n.Name == "testEnsureManagementRunning"
					fc.setsEnv = fc.setsEnv || n.Name == "testLegacyProvider"
					fc.calls = append(fc.calls, n.Name)
				case *ast.BasicLit:
					fc.listsPolicies = fc.listsPolicies || n.Kind == token.STRING && policyListingDataSource.MatchString(n.Value)
				}
				return true
			})
		}
	}
	for _, name := range tests {
		fc := funcs[name]
		setsEnv, acceptance, listsPolicies := fc.setsEnv, fc.acceptance, fc.listsPolicies
		for _, called := range fc.calls {
			if h, ok := funcs[called]; ok && !strings.HasPrefix(called, "Test") {
				setsEnv, acceptance, listsPolicies = setsEnv || h.setsEnv, acceptance || h.acceptance, listsPolicies || h.listsPolicies
			}
		}
		// Only a test that reaches testE2E is made parallel; a unit test
		// may set what it likes.
		if setsEnv && acceptance && !e2eSerial(name) {
			t.Errorf("%s (%s) sets an environment variable but is not in e2eSerialTests", name, fc.file)
		}
		if listsPolicies && acceptance && !e2eSerial(name) {
			t.Errorf("%s (%s) reads a data source that lists every policy but is not in e2eSerialTests (#258)", name, fc.file)
		}
	}
	for pattern := range e2eSerialTests {
		prefix, isPrefix := strings.CutSuffix(pattern, "*")
		if !slices.ContainsFunc(tests, func(name string) bool {
			return name == pattern || isPrefix && strings.HasPrefix(name, prefix)
		}) {
			t.Errorf("e2eSerialTests entry %q matches no test", pattern)
		}
	}
}

// Test_e2eFixedPortsBelowAutoAssign keeps the listen ports the tests fix below
// the range NetBird auto-assigns from in the test deployment
// (e2eProxyPortMin, up to 49151), so that a port one test's service is
// assigned is never one another test fixes. It reads the lines of the
// acceptance tests that name a port; a port computed at run time is not seen.
func Test_e2eFixedPortsBelowAutoAssign(t *testing.T) {
	files, err := filepath.Glob("*_acc_test.go")
	if err != nil {
		t.Fatal(err)
	}
	number := regexp.MustCompile(`(?:^|[^\w.])(\d{5})(?:[^\w.]|$)`)
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if !strings.Contains(strings.ToLower(line), "port") {
				continue
			}
			for _, m := range number.FindAllStringSubmatch(line, -1) {
				if p, _ := strconv.Atoi(m[1]); p >= e2eProxyPortMin && p <= 49151 {
					t.Errorf("%s:%d: port %d is in the range NetBird auto-assigns from (%d-49151); fix one below %d", f, i+1, p, e2eProxyPortMin, e2eProxyPortMin)
				}
			}
		}
	}
}
