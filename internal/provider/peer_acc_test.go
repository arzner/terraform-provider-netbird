//go:build e2e

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func Test_Peer_Create(t *testing.T) {
	testE2E(t)
	rName := "p" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_peer." + rName
	peerID := testPeerID(t, "peer3")
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		// Destroying the resource deletes the peer.
		CheckDestroy: testCheckGone(testClient().Peers.Get, &peerID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testPeerResource(rName, peerID, rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					testPeerCreatedEphemeralOnServer(rNameFull),
					testPeerReportedOnServer(rNameFull),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						peer, err := testClient().Peers.Get(context.Background(), pID)
						if err != nil {
							return err
						}

						if peer.Name != rName {
							return fmt.Errorf("Peer name mismatch, expected %s, found %s on management server", rName, peer.Name)
						}

						// Every attribute the provider maps from the API, compared
						// against what the API says. 19 of the peer schema's 25
						// attributes are computed from the response and only two
						// were asserted anywhere, so a field mapped to the wrong
						// source — or not mapped at all — produced a state Terraform
						// was happy with and no test could see.
						attrs := s.RootModule().Resources[rNameFull].Primary.Attributes
						return matchPairs(map[string][]any{
							"os":                            {attrs["os"], peer.Os},
							"ip":                            {attrs["ip"], peer.Ip},
							"hostname":                      {attrs["hostname"], peer.Hostname},
							"dns_label":                     {attrs["dns_label"], peer.DnsLabel},
							"connection_ip":                 {attrs["connection_ip"], peer.ConnectionIp},
							"kernel_version":                {attrs["kernel_version"], peer.KernelVersion},
							"serial_number":                 {attrs["serial_number"], peer.SerialNumber},
							"ui_version":                    {attrs["ui_version"], peer.UiVersion},
							"version":                       {attrs["version"], peer.Version},
							"user_id":                       {attrs["user_id"], peer.UserId},
							"city_name":                     {attrs["city_name"], peer.CityName},
							"country_code":                  {attrs["country_code"], peer.CountryCode},
							"geoname_id":                    {attrs["geoname_id"], fmt.Sprint(peer.GeonameId)},
							"connected":                     {attrs["connected"], fmt.Sprint(peer.Connected)},
							"login_expired":                 {attrs["login_expired"], fmt.Sprint(peer.LoginExpired)},
							"ssh_enabled":                   {attrs["ssh_enabled"], fmt.Sprint(peer.SshEnabled)},
							"approval_required":             {attrs["approval_required"], fmt.Sprint(peer.ApprovalRequired)},
							"login_expiration_enabled":      {attrs["login_expiration_enabled"], fmt.Sprint(peer.LoginExpirationEnabled)},
							"inactivity_expiration_enabled": {attrs["inactivity_expiration_enabled"], fmt.Sprint(peer.InactivityExpirationEnabled)},
							"groups.#":                      {attrs["groups.#"], fmt.Sprint(len(peer.Groups))},
							"extra_dns_labels.#":            {attrs["extra_dns_labels.#"], fmt.Sprint(len(peer.ExtraDnsLabels))},
						})
					},
				),
			},
			{
				ResourceName:      rNameFull,
				ImportState:       true,
				ImportStateVerify: true,
				// The agent keeps reporting in, so last_seen can move on
				// between the apply and the import, and a fixture peer may
				// still be connecting when the serial tests start.
				ImportStateVerifyIgnore: []string{"last_seen", "connected"},
			},
			// Import by identity (#209).
			{ResourceName: rNameFull, ImportState: true, ImportStateKind: resource.ImportBlockWithResourceIdentity},
			{
				// An update keeps them as the server reports them: created_at
				// and ephemeral are planned from the state, what the agent
				// reports and the server decides is known after apply.
				Config: testPeerResource(rName, peerID, rName+"x"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(rNameFull),
					plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("created_at"), knownvalue.NotNull()),
					plancheck.ExpectKnownValue(rNameFull, tfjsonpath.New("ephemeral"), knownvalue.NotNull()),
					plancheck.ExpectUnknownValue(rNameFull, tfjsonpath.New("disapproval_reason")),
					plancheck.ExpectUnknownValue(rNameFull, tfjsonpath.New("local_flags")),
					plancheck.ExpectUnknownValue(rNameFull, tfjsonpath.New("network_addresses")),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "name", rName+"x"),
					testPeerCreatedEphemeralOnServer(rNameFull),
					testPeerReportedOnServer(rNameFull),
				),
			},
		},
	})
}

// testPeerReportedOnServer compares disapproval_reason, local_flags and
// network_addresses in state with the server. The harness agents report their
// settings and at least one interface, so a missing value fails.
func testPeerReportedOnServer(name string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("not found: %s", name)
		}
		attrs := rs.Primary.Attributes
		peer, err := testClient().Peers.Get(context.Background(), rs.Primary.ID)
		if err != nil {
			return err
		}
		if peer.LocalFlags == nil || peer.NetworkAddresses == nil || len(*peer.NetworkAddresses) == 0 {
			return fmt.Errorf("peer %s: the server reports no local flags or no interfaces", peer.Id)
		}
		value := func(key string) any {
			if v, ok := attrs[key]; ok {
				return v
			}
			return nil
		}
		pairs := map[string][]any{
			"disapproval_reason":  {value("disapproval_reason"), peer.DisapprovalReason},
			"network_addresses.#": {attrs["network_addresses.#"], strconv.Itoa(len(*peer.NetworkAddresses))},
		}
		// The flags as the API object encodes them, independent of the
		// provider's own list: each one the server reports must be in
		// state with its value, and state may hold no other flag.
		raw, err := json.Marshal(peer.LocalFlags)
		if err != nil {
			return err
		}
		var flags map[string]bool
		if err := json.Unmarshal(raw, &flags); err != nil {
			return err
		}
		for flag, v := range flags {
			key := "local_flags." + flag
			pairs[key] = []any{value(key), strconv.FormatBool(v)}
		}
		for key, v := range attrs {
			if flag, ok := strings.CutPrefix(key, "local_flags."); ok && flag != "%" && v != "" {
				if _, reported := flags[flag]; !reported {
					return fmt.Errorf("%s is %s in state, but the server does not report it", key, v)
				}
			}
		}
		for i, a := range *peer.NetworkAddresses {
			pairs[fmt.Sprintf("network_addresses.%d.net_ip", i)] = []any{attrs[fmt.Sprintf("network_addresses.%d.net_ip", i)], a.NetIp}
			pairs[fmt.Sprintf("network_addresses.%d.mac", i)] = []any{attrs[fmt.Sprintf("network_addresses.%d.mac", i)], a.Mac}
		}
		return matchPairs(pairs)
	}
}

// testPeerCreatedEphemeralOnServer compares created_at and ephemeral in
// state with the server.
func testPeerCreatedEphemeralOnServer(name string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("not found: %s", name)
		}
		peer, err := testClient().Peers.Get(context.Background(), rs.Primary.ID)
		if err != nil {
			return err
		}
		want := map[string]string{
			"created_at": peer.CreatedAt.UTC().Format(time.RFC3339Nano),
			"ephemeral":  strconv.FormatBool(peer.Ephemeral),
		}
		for k, v := range want {
			if rs.Primary.Attributes[k] != v {
				return fmt.Errorf("%s: expected %q from the server, found %q", k, v, rs.Primary.Attributes[k])
			}
		}
		return nil
	}
}

func Test_Peer_Update(t *testing.T) {
	testE2E(t)
	rName := "p" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_peer." + rName
	peerID := testPeerID(t, "peer4")
	original, err := testClient().Peers.Get(context.Background(), peerID)
	if err != nil {
		t.Fatalf("read the peer: %v", err)
	}
	// The harness runs the self-hosted Community server, which treats every
	// peer as approved, and no NetBird server revokes an approval through
	// approval_required = true. The apply reads the live peer, sees it
	// approved, and refuses true before it sends anything, instead of ending
	// in an inconsistent result.
	refused := regexp.MustCompile(`approval_required\s+=\s+true\s+cannot\s+be\s+applied`)
	approvalOnServer := func(name string) error {
		p, err := testClient().Peers.Get(context.Background(), peerID)
		if err != nil {
			return err
		}
		if p.ApprovalRequired || p.Name != name {
			return fmt.Errorf("on the server: expected %q approved, found %q with approval_required %t", name, p.Name, p.ApprovalRequired)
		}
		return nil
	}
	onServerBefore := func(name string) func() {
		return func() {
			if err := approvalOnServer(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		// Destroying the resource deletes the peer.
		CheckDestroy: testCheckGone(testClient().Peers.Get, &peerID),
		Steps: []resource.TestStep{
			// Adopting with true fails, sends nothing (the rename planned
			// with it neither) and saves nothing.
			{Config: testPeerApprovalResource(rName, peerID, "meow", "true"), ExpectError: refused},
			{
				PreConfig: onServerBefore(original.Name),
				Config:    testPeerResource(rName, peerID, "meow"),
				// Nothing was saved, so this adopts the peer again.
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(rNameFull, plancheck.ResourceActionCreate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "approval_required", "false"),
				),
			},
			{
				Config: testPeerResource(rName, peerID, rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(rNameFull, "id"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
					func(s *terraform.State) error {
						pID := s.RootModule().Resources[rNameFull].Primary.Attributes["id"]
						peer, err := testClient().Peers.Get(context.Background(), pID)
						if err != nil {
							return err
						}
						if peer.Name != rName {
							return fmt.Errorf("Peer name mismatch, expected %s, found %s on management server", rName, peer.Name)
						}
						return nil
					},
				),
			},
			// The same on the managed peer: the plan shows the change, the
			// apply refuses it before the rename is sent.
			{Config: testPeerApprovalResource(rName, peerID, rName+"a", "true"), ExpectError: refused},
			{
				PreConfig: onServerBefore(rName),
				Config:    testPeerApprovalResource(rName, peerID, rName+"a", "false"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{testExpectUpdateInPlace(rNameFull)},
					// Planned without a refresh after this successful update:
					// the state itself holds what the server reported. A
					// failed partial update is covered by the unit tests
					// (Test_Peer_Update_approval).
					PostApplyPreRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "approval_required", "false"),
					resource.TestCheckResourceAttr(rNameFull, "name", rName+"a"),
					func(*terraform.State) error { return approvalOnServer(rName + "a") },
				),
			},
			{
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"last_seen", "connected"},
			},
		},
	})
}

func testPeerApprovalResource(rName, id, name, approval string) string {
	return fmt.Sprintf(`resource "netbird_peer" %q {
  id                = %q
  name              = %q
  approval_required = %s
}`, rName, id, name, approval)
}

// Test_Peer_Delete asserts that destroying a netbird_peer deregisters the device.
//
// This FAILS on the current provider, deliberately: Peer.Delete skips the API
// call whenever TF_ACC is set in the environment, so under the acceptance suite
// the one path this test exists to cover is switched off. The peer survives the
// destroy and the assertion below reports it as still present.
//
// The switch is in shipped code rather than in a test, so it is not only a
// coverage gap: any user with TF_ACC in their environment gets a provider whose
// terraform destroy reports success while the peer stays registered. Removing
// that branch is what makes this test pass.
//
// It consumes peer5, one of the fixtures reserved for tests that manage a peer
// through its own lifecycle: deleting a peer deregisters the device, and the
// shared fixtures are addressed by name elsewhere in the suite.
func Test_Peer_Delete(t *testing.T) {
	testE2E(t)
	rName := "p" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_peer." + rName
	peerID := testPeerID(t, "peer5")
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Peers.Get, &peerID),
		Steps: []resource.TestStep{
			{
				ResourceName: rName,
				Config:       testPeerResource(rName, peerID, rName),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "id", peerID),
					resource.TestCheckResourceAttr(rNameFull, "name", rName),
				),
			},
		},
	})
}

func testPeerResource(rName, id, name string) string {
	return fmt.Sprintf(`resource "netbird_peer" "%s" {
	id = "%s"
	name = "%s"
}`, rName, id, name)
}

// Test_Peer_IPv6 reads the peer's IPv6 overlay address, moves the peer to an
// unused address in the same /64, imports it, and moves it back. The account
// gives every peer an IPv6 address (ipv6_enabled_groups defaults to All), so a
// missing address fails the test rather than skipping it. It consumes peer7:
// the destroy at the end deregisters the device.
func Test_Peer_IPv6(t *testing.T) {
	env := testE2E(t)
	rName := "p" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_peer." + rName
	peerID := testPeerID(t, "peer7")
	peer, err := testClient().Peers.Get(context.Background(), peerID)
	if err != nil {
		t.Fatalf("read the peer: %v", err)
	}
	if peer.Ipv6 == nil || *peer.Ipv6 == "" {
		t.Fatal("the fixture peer has no IPv6 address; IPv6 should be enabled for All")
	}
	original := *peer.Ipv6
	moved := testUnusedPeerIPv6(t, original)
	movedAgain := testUnusedPeerIPv6(t, original, moved)
	outside := testOutsideAccountIPv6(t)
	settings, err := testAccountSettings(env.AccountID)
	if err != nil || settings.NetworkRangeV6 == nil {
		t.Fatalf("read the account IPv6 range: %v", err)
	}
	originalRange := *settings.NetworkRangeV6
	t.Cleanup(func() {
		if err := setAccountSettingsRaw(env.AccountID, api.AccountSettings{NetworkRangeV6: &originalRange}); err != nil {
			t.Errorf("restore the account IPv6 range: %v", err)
		}
	})
	// A disjoint range of the same size, and a fixed address in it.
	otherRange, fixed := testOtherIPv6Range(t, originalRange)
	other := testPeerID(t, "peer1")
	otherPeer, err := testClient().Peers.Get(context.Background(), other)
	if err != nil {
		t.Fatalf("read peer1: %v", err)
	}
	otherUnchanged := func() {
		p, err := testClient().Peers.Get(context.Background(), other)
		if err != nil {
			t.Fatal(err)
		}
		if p.Name != otherPeer.Name || !reflect.DeepEqual(p.Ipv6, otherPeer.Ipv6) {
			t.Fatalf("peer1 changed: %q at %v, was %q at %v", p.Name, p.Ipv6, otherPeer.Name, otherPeer.Ipv6)
		}
	}
	named := func(name, ipv6 string) string {
		if ipv6 == "" {
			return fmt.Sprintf(`resource "netbird_peer" %q {
  id   = %q
  name = %q
}`, rName, peerID, name)
		}
		return fmt.Sprintf(`resource "netbird_peer" %q {
  id   = %q
  name = %q
  ipv6 = %q
}`, rName, peerID, name, ipv6)
	}
	config := func(ipv6 string) string { return named(peer.Name, ipv6) }
	// The peer's address set in the same apply as the account range, after it.
	withRange := func(v6Range, ipv6 string) string {
		return fmt.Sprintf(`resource "netbird_account_settings" "range" {
  network_range_v6 = %q
}
resource "netbird_peer" %q {
  id         = %q
  name       = %q
  ipv6       = %q
  depends_on = [netbird_account_settings.range]
}`, v6Range, rName, peerID, peer.Name, ipv6)
	}
	retargeted := func(id, ipv6 string) string {
		return fmt.Sprintf(`resource "netbird_peer" %q {
  id   = %q
  name = %q
  ipv6 = %q
}`, rName, id, peer.Name, ipv6)
	}
	withExpiry := func(ipv6 string, loginExpiration bool) string {
		return fmt.Sprintf(`resource "netbird_peer" %q {
  id                       = %q
  name                     = %q
  ipv6                     = %q
  login_expiration_enabled = %t
}`, rName, peerID, peer.Name, ipv6, loginExpiration)
	}
	// Checked in the next step's PreConfig, before its apply could repair a
	// partial write.
	onServerBefore := func(name, ipv6 string) func() {
		return func() {
			p, err := testClient().Peers.Get(context.Background(), peerID)
			if err != nil {
				t.Fatal(err)
			}
			if p.Name != name || p.Ipv6 == nil || *p.Ipv6 != ipv6 {
				t.Fatalf("on the server: expected %q at %s, found %q at %v", name, ipv6, p.Name, p.Ipv6)
			}
		}
	}
	onServer := func(want string) resource.TestCheckFunc {
		return func(s *terraform.State) error {
			p, err := testClient().Peers.Get(context.Background(), peerID)
			if err != nil {
				return err
			}
			if p.Ipv6 == nil || *p.Ipv6 != want {
				return fmt.Errorf("IPv6 on the server: expected %s, found %v", want, p.Ipv6)
			}
			return nil
		}
	}
	gone := peerID
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Peers.Get, &gone),
		Steps: []resource.TestStep{
			// Adopting with a move and an expiration change, which the server
			// refuses for a peer added with a setup key (as the fixtures are):
			// refused before anything is sent, so the address stays.
			{Config: withExpiry(moved, !peer.LoginExpirationEnabled), ExpectError: regexp.MustCompile(`added with SSO login`)},
			// Adopting with a move.
			{PreConfig: onServerBefore(peer.Name, original), Config: config(moved), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(rNameFull, "ipv6", moved), onServer(moved))},
			// Moving the address makes the agent reconnect, so its connection
			// status and last-seen time move on between the apply and the import.
			{ResourceName: rNameFull, ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"connected", "last_seen"}},
			// Left out, the address is kept, also by updates that change
			// something else.
			{Config: named(peer.Name+"-k", ""), ConfigPlanChecks: updatesInPlace(rNameFull), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(rNameFull, "ipv6", moved), onServer(moved),
				resource.TestCheckResourceAttr(rNameFull, "name", peer.Name+"-k"))},
			{Config: config(""), ConfigPlanChecks: updatesInPlace(rNameFull), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(rNameFull, "ipv6", moved), onServer(moved))},
			{Config: config(strings.ToUpper(moved)), ExpectError: regexp.MustCompile(`not in canonical form`)},
			// A rename together with an address the server refuses: the server
			// checks the address first, so the refusal leaves the name as it was.
			{Config: named(peer.Name+"-x", outside), ExpectError: regexp.MustCompile(`(?i)not within the account IPv6 range`)},
			// Adopting another peer fails: it is asked for this peer's address,
			// which only the other peer collides with. The state keeps managing
			// this peer (the next step plans nothing), and the other peer is
			// untouched.
			{PreConfig: onServerBefore(peer.Name, moved), Config: retargeted(other, moved),
				// The other peer's read-only values are not promised from
				// this one's state.
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectUnknownValue(rNameFull, tfjsonpath.New("created_at")),
					plancheck.ExpectUnknownValue(rNameFull, tfjsonpath.New("ephemeral")),
				}},
				ExpectError: regexp.MustCompile(`(?i)is already assigned to peer`)},
			{PreConfig: func() { otherUnchanged(); onServerBefore(peer.Name, moved)() }, Config: config(moved),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}},
			// Renamed outside Terraform between plan and apply while the plan
			// keeps the name and moves the address: the apply stops before
			// writing anything, and the outside change survives.
			{PreConfig: onServerBefore(peer.Name, moved), Config: config(movedAgain),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					testExpectUpdateInPlace(rNameFull), testPeerRenamedOutside(peerID, peer.Name+"-o")}},
				ExpectError: regexp.MustCompile(`Peer changed after the plan`)},
			{PreConfig: onServerBefore(peer.Name+"-o", moved), Config: config(original), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(rNameFull, "ipv6", original), onServer(original))},
			// A new account range and a fixed address in it, in one apply: the
			// new range moves the peer to an address the server picks, which
			// is neither the one the plan was made from nor the planned one,
			// so the peer's update stops; the range is applied.
			{Config: withRange(otherRange, fixed), ExpectError: regexp.MustCompile(`(?s)Peer changed after the plan.*NetBird\s+moved\s+the\s+peer's\s+address`)},
			// The next plan starts from the moved peer and sets the address.
			{Config: withRange(otherRange, fixed), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(rNameFull, "ipv6", fixed), onServer(fixed))},
			// Back to the original range, set beforehand, so the plan starts
			// from the peer the range change moved.
			{
				PreConfig: func() {
					if err := setAccountSettingsRaw(env.AccountID, api.AccountSettings{NetworkRangeV6: &originalRange}); err != nil {
						t.Fatalf("restore the account IPv6 range: %v", err)
					}
				},
				Config: withRange(originalRange, original), Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(rNameFull, "ipv6", original), onServer(original)),
			},
		},
	})
}

// testOutsideAccountIPv6 returns a canonical IPv6 address just outside the
// account's IPv6 range.
func testOutsideAccountIPv6(t *testing.T) string {
	t.Helper()
	accounts, err := testClient().Accounts.List(context.Background())
	if err != nil || len(accounts) != 1 || accounts[0].Settings.NetworkRangeV6 == nil {
		t.Fatalf("read the account IPv6 range: %v (%d accounts)", err, len(accounts))
	}
	prefix, err := netip.ParsePrefix(*accounts[0].Settings.NetworkRangeV6)
	if err != nil || prefix.Bits() == 0 {
		t.Fatalf("parse the account IPv6 range %q: %v", *accounts[0].Settings.NetworkRangeV6, err)
	}
	b := prefix.Masked().Addr().As16()
	bit := prefix.Bits() - 1 // the last bit of the prefix: flipped, the address is outside
	b[bit/8] ^= 0x80 >> (bit % 8)
	b[15] = 1
	return netip.AddrFrom16(b).String()
}

// testOtherIPv6Range returns a range of the same size next to v6Range (its
// last prefix bit flipped) and an address in it.
func testOtherIPv6Range(t *testing.T, v6Range string) (string, string) {
	t.Helper()
	prefix, err := netip.ParsePrefix(v6Range)
	if err != nil || prefix.Bits() == 0 {
		t.Fatalf("parse the account IPv6 range %q: %v", v6Range, err)
	}
	b := prefix.Masked().Addr().As16()
	bit := prefix.Bits() - 1
	b[bit/8] ^= 0x80 >> (bit % 8)
	other := netip.PrefixFrom(netip.AddrFrom16(b), prefix.Bits())
	b[15] = 0x42
	return other.String(), netip.AddrFrom16(b).String()
}

// testPeerRenamedOutside is a plan check that renames the peer through the API
// after the plan and before the apply, the way someone working outside
// Terraform would.
func testPeerRenamedOutside(peerID, name string) plancheck.PlanCheck {
	return peerRenamedOutside{peerID: peerID, name: name}
}

type peerRenamedOutside struct{ peerID, name string }

func (c peerRenamedOutside) CheckPlan(ctx context.Context, _ plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	p, err := testClient().Peers.Get(ctx, c.peerID)
	if err != nil {
		resp.Error = err
		return
	}
	approval := p.ApprovalRequired
	_, resp.Error = testClient().Peers.Update(ctx, c.peerID, api.PeerRequest{
		Name: c.name, SshEnabled: p.SshEnabled, ApprovalRequired: &approval,
		LoginExpirationEnabled: p.LoginExpirationEnabled, InactivityExpirationEnabled: p.InactivityExpirationEnabled,
	})
}

// testUnusedPeerIPv6 returns an address in the /64 of addr that no peer of
// the account uses and that is not one of except.
func testUnusedPeerIPv6(t *testing.T, addr string, except ...string) string {
	t.Helper()
	peers, err := testClient().Peers.List(context.Background())
	if err != nil {
		t.Fatalf("list peers: %v", err)
	}
	used := map[string]bool{}
	for _, e := range except {
		used[e] = true
	}
	for _, p := range peers {
		if p.Ipv6 != nil {
			used[*p.Ipv6] = true
		}
	}
	base, err := netip.ParseAddr(addr)
	if err != nil {
		t.Fatalf("parse %s: %v", addr, err)
	}
	b := base.As16()
	for i := 0x42; i < 0x142; i++ {
		b[12], b[13], b[14], b[15] = 0xfe, 0xed, byte(i>>8), byte(i)
		if candidate := netip.AddrFrom16(b).String(); !used[candidate] {
			return candidate
		}
	}
	t.Fatal("no unused IPv6 address found")
	return ""
}

// Test_Peer_Retarget adopts peer8, then changes only the id to peer9 with every
// optional attribute left out: the peers differ in name and IPv6 address, and
// the new peer's values are adopted (planned as known after apply) instead of
// keeping the old peer's. With ignore_changes on name, or on the interfaces and
// created_at the server decides, the plan keeps peer8's values, so the apply
// refuses before it writes anything. The destroy deletes
// peer9; peer8 stays registered as it was.
func Test_Peer_Retarget(t *testing.T) {
	testE2E(t)
	rName := "p" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	rNameFull := "netbird_peer." + rName
	ids := []string{testPeerID(t, "peer8"), testPeerID(t, "peer9")}
	var before []*api.Peer
	for _, id := range ids {
		p, err := testClient().Peers.Get(context.Background(), id)
		if err != nil {
			t.Fatalf("read peer %s: %v", id, err)
		}
		before = append(before, p)
	}
	if before[0].Name == before[1].Name {
		t.Fatal("peer8 and peer9 have the same name; the test needs peers that differ")
	}
	config := func(id, lifecycle string) string {
		return fmt.Sprintf(`resource "netbird_peer" %q {
  id = %q
%s}`, rName, id, lifecycle)
	}
	inState := func(p *api.Peer) resource.TestCheckFunc {
		ipv6 := resource.TestCheckNoResourceAttr(rNameFull, "ipv6")
		if p.Ipv6 != nil {
			ipv6 = resource.TestCheckResourceAttr(rNameFull, "ipv6", *p.Ipv6)
		}
		return resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr(rNameFull, "id", p.Id),
			resource.TestCheckResourceAttr(rNameFull, "name", p.Name),
			ipv6,
			resource.TestCheckResourceAttr(rNameFull, "ssh_enabled", strconv.FormatBool(p.SshEnabled)),
			resource.TestCheckResourceAttr(rNameFull, "login_expiration_enabled", strconv.FormatBool(p.LoginExpirationEnabled)),
			resource.TestCheckResourceAttr(rNameFull, "inactivity_expiration_enabled", strconv.FormatBool(p.InactivityExpirationEnabled)),
			resource.TestCheckResourceAttr(rNameFull, "approval_required", strconv.FormatBool(p.ApprovalRequired)),
		)
	}
	unchanged := func(i int) error {
		p, err := testClient().Peers.Get(context.Background(), ids[i])
		if err != nil {
			return fmt.Errorf("peer %s: %w", ids[i], err)
		}
		b := before[i]
		if p.Name != b.Name || !reflect.DeepEqual(p.Ipv6, b.Ipv6) || p.SshEnabled != b.SshEnabled ||
			p.LoginExpirationEnabled != b.LoginExpirationEnabled || p.InactivityExpirationEnabled != b.InactivityExpirationEnabled {
			return fmt.Errorf("peer %s changed: %+v, was %+v", ids[i], p, b)
		}
		return nil
	}
	bothUnchanged := func(*terraform.State) error {
		if err := unchanged(0); err != nil {
			return err
		}
		return unchanged(1)
	}
	unknown := []plancheck.PlanCheck{testExpectUpdateInPlace(rNameFull)}
	for _, attr := range []string{"name", "ipv6", "ssh_enabled", "login_expiration_enabled", "inactivity_expiration_enabled", "approval_required"} {
		unknown = append(unknown, plancheck.ExpectUnknownValue(rNameFull, tfjsonpath.New(attr)))
	}
	gone := ids[1]
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		// The destroy deletes the adopted peer9; peer8 is released untouched.
		CheckDestroy: func(s *terraform.State) error {
			if err := unchanged(0); err != nil {
				return err
			}
			return testCheckGone(testClient().Peers.Get, &gone)(s)
		},
		Steps: []resource.TestStep{
			{Config: config(ids[0], ""), Check: resource.ComposeAggregateTestCheckFunc(inState(before[0]), bothUnchanged)},
			// ignore_changes plans peer8's name for peer9: refused before
			// anything is written, and the state keeps managing peer8.
			{
				Config:      config(ids[1], "  lifecycle {\n    ignore_changes = [name]\n  }\n"),
				ExpectError: regexp.MustCompile(`Adopting the peer would carry over the previous peer's values`),
			},
			// ignore_changes keeps a read-only attribute the server decides
			// too: peer8's interfaces and created_at are refused for peer9
			// before anything is written.
			{
				Config:      config(ids[1], "  lifecycle {\n    ignore_changes = [network_addresses, created_at]\n  }\n"),
				ExpectError: regexp.MustCompile(`Plan holds values the server decides`),
			},
			{
				PreConfig: func() {
					if err := bothUnchanged(nil); err != nil {
						t.Fatal(err)
					}
				},
				Config:           config(ids[1], ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: unknown},
				Check:            resource.ComposeAggregateTestCheckFunc(inState(before[1]), bothUnchanged),
			},
			{
				ResourceName:            rNameFull,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"last_seen", "connected"},
			},
		},
	})
}

// Test_Peer_IPv4 adopts peer10 as it is, then, in place: refuses an address
// outside the account range (the rename planned with it is not applied
// either), moves the peer to a free address in the range, imports it, moves
// it again together with an IPv6 address NetBird refuses (the IPv4 move is a
// request of its own, so it applies and the state records it), and keeps the
// address when the configuration leaves it out. The destroy deletes peer10.
func Test_Peer_IPv4(t *testing.T) {
	testE2E(t)
	rName := "p" + acctest.RandStringFromCharSet(10, acctest.CharSetAlpha)
	address := "netbird_peer." + rName
	peerID := testPeerID(t, "peer10")
	peer, err := testClient().Peers.Get(context.Background(), peerID)
	if err != nil {
		t.Fatalf("read the peer: %v", err)
	}
	moved := testUnusedPeerIPv4(t)
	movedAgain := testUnusedPeerIPv4(t, moved)
	outside := "192.0.2.10"
	outsideV6 := testOutsideAccountIPv6(t)
	config := func(name, ip, ipv6 string) string {
		attrs := fmt.Sprintf("  id   = %q\n  name = %q\n", peerID, name)
		if ip != "" {
			attrs += fmt.Sprintf("  ip   = %q\n", ip)
		}
		if ipv6 != "" {
			attrs += fmt.Sprintf("  ipv6 = %q\n", ipv6)
		}
		return fmt.Sprintf("resource \"netbird_peer\" %q {\n%s}", rName, attrs)
	}
	onServer := func(name, ip string) error {
		p, err := testClient().Peers.Get(context.Background(), peerID)
		if err != nil {
			return err
		}
		if p.Name != name || p.Ip != ip {
			return fmt.Errorf("on the server: expected %q at %s, found %q at %s", name, ip, p.Name, p.Ip)
		}
		return nil
	}
	before := func(name, ip string) func() {
		return func() {
			if err := onServer(name, ip); err != nil {
				t.Fatal(err)
			}
		}
	}
	inPlace := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{testExpectUpdateInPlace(address)}}
	gone := peerID
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testEnsureManagementRunning(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testCheckGone(testClient().Peers.Get, &gone),
		Steps: []resource.TestStep{
			{Config: config(peer.Name, "100.64.0.010", ""), ExpectError: regexp.MustCompile(`Invalid address`)},
			{
				Config: config(peer.Name, "", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "ip", peer.Ip),
					func(*terraform.State) error { return onServer(peer.Name, peer.Ip) },
				),
			},
			{
				Config:           config(peer.Name+"-x", outside, ""),
				ConfigPlanChecks: inPlace,
				ExpectError:      regexp.MustCompile(`(?i)not\s+within\s+the\s+account\s+network\s+range`),
			},
			{
				PreConfig:        before(peer.Name, peer.Ip),
				Config:           config(peer.Name, moved, ""),
				ConfigPlanChecks: inPlace,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "ip", moved),
					func(*terraform.State) error { return onServer(peer.Name, moved) },
				),
			},
			// Moving the address makes the agent reconnect.
			{ResourceName: address, ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"connected", "last_seen"}},
			{
				PreConfig:        before(peer.Name, moved),
				Config:           config(peer.Name+"-y", movedAgain, outsideV6),
				ConfigPlanChecks: inPlace,
				ExpectError:      regexp.MustCompile(`(?i)not\s+within\s+the\s+account\s+IPv6\s+range`),
			},
			// The move applied and is in state: the configuration with it and
			// the old name plans nothing.
			{
				PreConfig:        before(peer.Name, movedAgain),
				Config:           config(peer.Name, movedAgain, ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			// Left out, the address is kept.
			{
				Config:           config(peer.Name, "", ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(address, "ip", movedAgain),
					func(*terraform.State) error { return onServer(peer.Name, movedAgain) },
				),
			},
		},
	})
}

// testUnusedPeerIPv4 returns an address in the account's IPv4 range that no
// peer uses and that is not one of except, away from the reserved network,
// broadcast and DNS addresses.
func testUnusedPeerIPv4(t *testing.T, except ...string) string {
	t.Helper()
	accounts, err := testClient().Accounts.List(context.Background())
	if err != nil || len(accounts) != 1 || accounts[0].Settings.NetworkRange == nil {
		t.Fatalf("read the account IPv4 range: %v (%d accounts)", err, len(accounts))
	}
	prefix, err := netip.ParsePrefix(*accounts[0].Settings.NetworkRange)
	if err != nil || !prefix.Addr().Is4() {
		t.Fatalf("parse the account IPv4 range %q: %v", *accounts[0].Settings.NetworkRange, err)
	}
	peers, err := testClient().Peers.List(context.Background())
	if err != nil {
		t.Fatalf("list peers: %v", err)
	}
	used := map[string]bool{}
	for _, e := range except {
		used[e] = true
	}
	for _, p := range peers {
		used[p.Ip] = true
	}
	addr := prefix.Masked().Addr()
	for i := 0; i < 0x40; i++ {
		addr = addr.Next()
	}
	for i := 0; i < 0x100 && prefix.Contains(addr); i++ {
		if !used[addr.String()] {
			return addr.String()
		}
		addr = addr.Next()
	}
	t.Fatal("no unused IPv4 address found")
	return ""
}
