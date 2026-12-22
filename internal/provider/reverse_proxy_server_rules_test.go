package provider

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// serverRule is one refusal of NetBird's create of a reverse proxy service
// (v0.85.2: the API handler, Service.FromAPIRequest, Service.Validate and
// what it calls, Manager.CreateService). A destroy-before-create replacement
// deletes the current service before the create, so every rule that depends
// on the configuration alone must stop the plan: probe is a new service that
// breaks only this rule, and the validation or the plan of it must fail.
// A rule that depends on what the server holds has no probe and says why.
type serverRule struct {
	rule, source, check string
	probe               func(p hostPlanner) tftypes.Value
	outOfScope          string
}

// withAuth sets one attribute of auth on a configuration.
func (p hostPlanner) withAuth(service tftypes.Value, name string, value tftypes.Value) tftypes.Value {
	var values, auth map[string]tftypes.Value
	if err := service.As(&values); err != nil {
		p.t.Fatal(err)
	}
	if err := values["auth"].As(&auth); err != nil {
		p.t.Fatal(err)
	}
	auth[name] = value
	values["auth"] = tftypes.NewValue(p.authType, auth)
	return tftypes.NewValue(p.typ, values)
}

func (p hostPlanner) headerAuth(header, value string) tftypes.Value {
	listType, _ := p.authType.AttributeTypes["header_auths"].(tftypes.List)
	objType, _ := listType.ElementType.(tftypes.Object)
	return tftypes.NewValue(listType, []tftypes.Value{tftypes.NewValue(objType, map[string]tftypes.Value{
		"enabled":          tftypes.NewValue(tftypes.Bool, true),
		"header":           tftypes.NewValue(tftypes.String, header),
		"value":            tftypes.NewValue(tftypes.String, value),
		"value_wo":         tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, nil),
	})})
}

// headerAuthWo is headerAuth with a write-only value.
func (p hostPlanner) headerAuthWo(header, value string) tftypes.Value {
	listType, _ := p.authType.AttributeTypes["header_auths"].(tftypes.List)
	objType, _ := listType.ElementType.(tftypes.Object)
	return tftypes.NewValue(listType, []tftypes.Value{tftypes.NewValue(objType, map[string]tftypes.Value{
		"enabled":          tftypes.NewValue(tftypes.Bool, true),
		"header":           tftypes.NewValue(tftypes.String, header),
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo":         tftypes.NewValue(tftypes.String, value),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 1),
	})})
}

func (p hostPlanner) passwordAuth() tftypes.Value {
	objType, _ := p.authType.AttributeTypes["password_auth"].(tftypes.Object)
	return tftypes.NewValue(objType, map[string]tftypes.Value{
		"enabled":             tftypes.NewValue(tftypes.Bool, true),
		"password":            tftypes.NewValue(tftypes.String, "s3cr3t-pass"),
		"password_wo":         tftypes.NewValue(tftypes.String, nil),
		"password_wo_version": tftypes.NewValue(tftypes.Number, nil),
	})
}

// withRestriction sets one list of access_restrictions.
func (p hostPlanner) withRestriction(service tftypes.Value, name string, values ...string) tftypes.Value {
	objType, _ := p.typ.AttributeTypes["access_restrictions"].(tftypes.Object)
	attrs := map[string]tftypes.Value{}
	for n, at := range objType.AttributeTypes {
		attrs[n] = tftypes.NewValue(at, nil)
	}
	list := make([]tftypes.Value, len(values))
	for i, v := range values {
		list[i] = tftypes.NewValue(tftypes.String, v)
	}
	attrs[name] = tftypes.NewValue(objType.AttributeTypes[name], list)
	return p.set(service, "access_restrictions", tftypes.NewValue(objType, attrs))
}

func repeated(value string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = value
	}
	return out
}

func serverRules() []serverRule {
	peer := hostTarget{id: "peer1", targetType: "peer"}
	svc := func(p hostPlanner, mode string, targets ...hostTarget) tftypes.Value {
		if len(targets) == 0 {
			targets = []hostTarget{peer}
		}
		v := p.public(p.service(mode, false, targets...))
		if mode == "tls" {
			v = p.set(v, "listen_port", tftypes.NewValue(tftypes.Number, 15500))
		}
		return v
	}
	with := func(change func(*hostTarget)) hostTarget {
		t := peer
		change(&t)
		return t
	}
	return []serverRule{
		{rule: "name required", source: "service.go:869", check: "schema: name Required, LengthBetween(1, 255)",
			probe: func(p hostPlanner) tftypes.Value {
				return p.set(svc(p, "http"), "name", tftypes.NewValue(tftypes.String, ""))
			}},
		{rule: "name at most 255 bytes", source: "service.go:872", check: "schema: name LengthBetween(1, 255)",
			probe: func(p hostPlanner) tftypes.Value {
				return p.set(svc(p, "http"), "name", tftypes.NewValue(tftypes.String, strings.Repeat("n", 256)))
			}},
		{rule: "at least one target", source: "service.go:876", check: "schema: targets SizeAtLeast(1)",
			probe: func(p hostPlanner) tftypes.Value {
				return p.set(svc(p, "http"), "targets", tftypes.NewValue(p.typ.AttributeTypes["targets"], []tftypes.Value{}))
			}},
		{rule: "header auth name refused", source: "service.go:1290 validateHeaderAuths", check: "ValidateConfig: headerAuthProblems",
			probe: func(p hostPlanner) tftypes.Value {
				return p.withAuth(svc(p, "http"), "header_auths", p.headerAuth("X-Forwarded-For", "v"))
			}},
		{rule: "header auth value at most 4096 bytes", source: "service.go:1316", check: "ValidateConfig: headerAuthProblems",
			probe: func(p hostPlanner) tftypes.Value {
				return p.withAuth(svc(p, "http"), "header_auths", p.headerAuth("X-Token", strings.Repeat("v", 4097)))
			}},
		{rule: "header auth value_wo at most 4096 bytes", source: "service.go:1316", check: "ValidateConfig: headerAuthProblems",
			probe: func(p hostPlanner) tftypes.Value {
				return p.withAuth(svc(p, "http"), "header_auths", p.headerAuthWo("X-Token", strings.Repeat("v", 4097)))
			}},
		{rule: "header auth value required on create", source: "manager/manager.go:311", check: "schema: value LengthAtLeast(1)",
			probe: func(p hostPlanner) tftypes.Value {
				return p.withAuth(svc(p, "http"), "header_auths", p.headerAuth("X-Token", ""))
			}},
		{rule: "crowdsec_mode known", source: "service.go:801 restrictionsFromAPI, service.go:1325", check: "schema: crowdsec_mode OneOf",
			probe: func(p hostPlanner) tftypes.Value {
				objType, _ := p.typ.AttributeTypes["access_restrictions"].(tftypes.Object)
				attrs := map[string]tftypes.Value{}
				for n, at := range objType.AttributeTypes {
					attrs[n] = tftypes.NewValue(at, nil)
				}
				attrs["crowdsec_mode"] = tftypes.NewValue(tftypes.String, "strict")
				return p.set(svc(p, "http"), "access_restrictions", tftypes.NewValue(objType, attrs))
			}},
		{rule: "at most 200 CIDRs per list", source: "service.go:1339", check: "schema: SizeAtMost(200)",
			probe: func(p hostPlanner) tftypes.Value {
				return p.withRestriction(svc(p, "http"), "allowed_cidrs", repeated("10.0.0.0/8", 201)...)
			}},
		{rule: "CIDR parses", source: "service.go:1364 validateCIDRList", check: "schema: maskedPrefix",
			probe: func(p hostPlanner) tftypes.Value {
				return p.withRestriction(svc(p, "http"), "blocked_cidrs", "10.0.0.0")
			}},
		{rule: "CIDR without host bits", source: "service.go:1370", check: "schema: maskedPrefix",
			probe: func(p hostPlanner) tftypes.Value {
				return p.withRestriction(svc(p, "http"), "allowed_cidrs", "10.0.0.1/8")
			}},
		{rule: "at most 50 countries per list", source: "service.go:1345", check: "schema: SizeAtMost(50)",
			probe: func(p hostPlanner) tftypes.Value {
				return p.withRestriction(svc(p, "http"), "allowed_countries", repeated("DE", 51)...)
			}},
		{rule: "country codes of 2 letters", source: "service.go:1377 normalizeCountryList", check: "schema: LengthBetween(2, 2)",
			probe: func(p hostPlanner) tftypes.Value {
				return p.withRestriction(svc(p, "http"), "blocked_countries", "DEU")
			}},
		{rule: "country code of 2 bytes once upper-cased", source: "service.go:1377 normalizeCountryList, manager/manager.go:778",
			check: "schema: countryCode",
			// "ı" is 2 bytes, its upper case "I" one; NetBird upper-cases
			// the codes and validates them again.
			probe: func(p hostPlanner) tftypes.Value { return p.withRestriction(svc(p, "http"), "allowed_countries", "ı") }},
		{rule: "domain required", source: "service.go:924, service.go:934, service.go:950", check: "schema: domain LengthAtLeast(1)",
			probe: func(p hostPlanner) tftypes.Value {
				return p.set(svc(p, "http"), "domain", tftypes.NewValue(tftypes.String, ""))
			}},
		{rule: "access_action known when sent", source: "target_access.go:71 validatedTargetAccessAction", check: "schema: access_action OneOf",
			probe: func(p hostPlanner) tftypes.Value {
				// access_action = "": sent, but not one NetBird knows.
				var values map[string]tftypes.Value
				if err := p.target(peer, false).As(&values); err != nil {
					p.t.Fatal(err)
				}
				values["access_action"] = tftypes.NewValue(tftypes.String, "")
				targetsType, _ := p.typ.AttributeTypes["targets"].(tftypes.List)
				return p.set(svc(p, "http"), "targets", tftypes.NewValue(targetsType, []tftypes.Value{tftypes.NewValue(p.targetType, values)}))
			}},
		{rule: "private service without bearer auth", source: "service.go:917", check: "ValidateConfig: privateServiceProblems",
			probe: func(p hostPlanner) tftypes.Value {
				bearerType, _ := p.authType.AttributeTypes["bearer_auth"].(tftypes.Object)
				return p.withAuth(p.private(p.service("http", false, peer)), "bearer_auth", tftypes.NewValue(bearerType, map[string]tftypes.Value{
					"enabled":             tftypes.NewValue(tftypes.Bool, true),
					"distribution_groups": tftypes.NewValue(bearerType.AttributeTypes["distribution_groups"], nil),
				}))
			}},
		{rule: "private service is HTTP", source: "service.go:911 validatePrivateRequirements", check: "ValidateConfig, modeChecks.privateService",
			probe: func(p hostPlanner) tftypes.Value { return p.private(p.service("tcp", false, peer)) }},
		{rule: "private service has access groups", source: "service.go:914", check: "ValidateConfig, ModifyPlan",
			probe: func(p hostPlanner) tftypes.Value { return p.noGroups(p.private(p.service("http", false, peer))) }},
		{rule: "mode known", source: "service.go:899", check: "schema: mode OneOf",
			probe: func(p hostPlanner) tftypes.Value {
				return p.set(svc(p, "http"), "mode", tftypes.NewValue(tftypes.String, "quic"))
			}},
		{rule: "HTTP: no listen port", source: "service.go:927 validateHTTPMode", check: "modeChecks.listenPort",
			probe: func(p hostPlanner) tftypes.Value {
				return p.set(svc(p, "http"), "listen_port", tftypes.NewValue(tftypes.Number, 15500))
			}},
		{rule: "HTTP target: access action needs a canonical path", source: "target_access.go:91", check: "modeChecks.targetActions",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "http", with(func(t *hostTarget) { t.action, t.path = "block", hostOf("/a//b") }))
			}},
		{rule: "HTTP target: no bypass on a private service", source: "target_access.go:56", check: "modeChecks.targetActions",
			probe: func(p hostPlanner) tftypes.Value {
				return p.private(p.service("http", false, with(func(t *hostTarget) { t.action = "bypass" })))
			}},
		{rule: "HTTP: enabled targets on one path once one controls access", source: "service.go:965 validateHTTPTargets", check: "modeChecks.targetActions",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "http", with(func(t *hostTarget) { t.action = "block" }), hostTarget{id: "peer2", targetType: "peer"})
			}},
		// It applies to peer, host and domain targets only, which take no
		// configured host at all (#51).
		{rule: "direct upstream host refused", source: "service.go:1078 validateDirectUpstreamHost",
			check: "ValidateConfig: lookedUpHostProblems",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "tcp", with(func(t *hostTarget) { t.host, t.direct = hostOf("127.0.0.1"), directOf(true) }))
			}},
		{rule: "HTTP subnet target: no loopback direct upstream", source: "service.go:1051 validateSubnetTarget", check: "modeChecks.hosts",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "http", hostTarget{id: "res1", targetType: "subnet", host: hostOf("127.0.0.1"), direct: directOf(true)})
			}},
		{rule: "subnet target host refused", source: "service.go:1030 validateSubnetTarget", check: "modeChecks.hosts",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "http", hostTarget{id: "res1", targetType: "subnet", host: hostOf("fe80::1%eth0")})
			}},
		// Not a refusal: NetBird replaces the host with the address it looks
		// up and never uses a configured one, so the configuration cannot
		// set one (#51).
		{rule: "no host on a peer, host or domain target", source: "manager/manager.go:187 replaceHostByLookup",
			check: "ValidateConfig: lookedUpHostProblems",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "http", with(func(t *hostTarget) { t.host = hostOf("10.0.0.5") }))
			}},
		// On an HTTP service a subnet or cluster target needs a host and
		// the other types take none, so a type known only at apply cannot
		// make "" work.
		{rule: "host no target type takes, type not known yet", source: "service.go:1031 validateSubnetTarget, service.go:1059 validateClusterTarget, manager/manager.go:187",
			check: "modeChecks.hosts (a host on an unknown type is a subnet or cluster target's)",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "http", hostTarget{id: "res1", unknownType: true, host: hostOf("")})
			}},
		{rule: "cluster target: direct_upstream", source: "manager/manager.go:975 validateTargetReferences",
			check: "ValidateConfig: clusterDirectUpstreamProblems",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "tcp", hostTarget{id: "eu.proxy.example", targetType: "cluster", host: hostOf("10.0.0.5"), protocol: "tcp"})
			}},
		{rule: "HTTP cluster target: host", source: "service.go:1059 validateClusterTarget", check: "modeChecks.hosts",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "http", hostTarget{id: "eu.proxy.example", targetType: "cluster", direct: directOf(true)})
			}},
		{rule: "target type known", source: "service.go:1018, service.go:1142", check: "schema: target_type OneOf",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "http", hostTarget{id: "res1", targetType: "network"})
			}},
		{rule: "target_id required", source: "service.go:1021, service.go:1120", check: "schema: target_id LengthAtLeast(1)",
			probe: func(p hostPlanner) tftypes.Value { return svc(p, "http", hostTarget{id: "", targetType: "peer"}) }},
		{rule: "HTTP: no PROXY protocol", source: "service.go:1024", check: "modeChecks.settings",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "http", with(func(t *hostTarget) { t.proxyProtocol = directOf(true) }))
			}},
		{rule: "path_rewrite known", source: "service.go:1231", check: "schema: path_rewrite OneOf",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "http", with(func(t *hostTarget) { t.pathRewrite = "strip" }))
			}},
		{rule: "request_timeout parses", source: "service.go:651 targetOptionsFromAPI", check: "schema: nonNegativeDuration",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "http", with(func(t *hostTarget) { t.requestTimeout = "soon" }))
			}},
		{rule: "request_timeout not negative", source: "service.go:1235, service.go:1151", check: "schema: nonNegativeDuration",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "tcp", with(func(t *hostTarget) { t.requestTimeout = "-1s" }))
			}},
		{rule: "session_idle_timeout parses", source: "service.go:658", check: "schema: nonNegativeDuration",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "udp", with(func(t *hostTarget) { t.sessionIdle = "later"; t.protocol = "udp" }))
			}},
		{rule: "session_idle_timeout not negative", source: "service.go:1239, service.go:1148", check: "schema: nonNegativeDuration",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "udp", with(func(t *hostTarget) { t.sessionIdle = "-5m"; t.protocol = "udp" }))
			}},
		{rule: "HTTP: custom headers NetBird accepts", source: "service.go:1250 validateCustomHeaders", check: "schema: customHeadersValidator",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "http", with(func(t *hostTarget) { t.headers = map[string]string{"Host": "backend.example"} }))
			}},
		{rule: "TCP/UDP: no auth", source: "service.go:937", check: "modeChecks.settings",
			probe: func(p hostPlanner) tftypes.Value { return p.withAuth(svc(p, "tcp"), "password_auth", p.passwordAuth()) }},
		{rule: "TCP/UDP: one target", source: "service.go:940", check: "modeChecks.settings",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "udp", peer, hostTarget{id: "peer2", targetType: "peer"})
			}},
		{rule: "UDP: no PROXY protocol", source: "service.go:943", check: "modeChecks.settings",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "udp", with(func(t *hostTarget) { t.proxyProtocol = directOf(true) }))
			}},
		{rule: "TLS: listen port", source: "service.go:956 validateTLSMode", check: "modeChecks.listenPort",
			probe: func(p hostPlanner) tftypes.Value { return p.public(p.service("tls", false, peer)) }},
		{rule: "TLS: no auth", source: "service.go:953", check: "modeChecks.settings",
			probe: func(p hostPlanner) tftypes.Value { return p.withAuth(svc(p, "tls"), "password_auth", p.passwordAuth()) }},
		{rule: "TLS: one target", source: "service.go:959", check: "modeChecks.settings",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "tls", peer, hostTarget{id: "peer2", targetType: "peer"})
			}},
		{rule: "L4 target: inherit only", source: "service.go:1116 validateL4Target", check: "modeChecks.targetActions",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "tcp", with(func(t *hostTarget) { t.action = "block" }))
			}},
		{rule: "L4 target: port", source: "service.go:1127", check: "modeChecks.settings",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "tcp", with(func(t *hostTarget) { t.zeroPort = true }))
			}},
		{rule: "L4 subnet target: host", source: "service.go:1136", check: "modeChecks.hosts",
			probe: func(p hostPlanner) tftypes.Value { return svc(p, "tcp", hostTarget{id: "res1", targetType: "subnet"}) }},
		{rule: "L4 target: no path", source: "service.go:1145", check: "modeChecks.settings",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "tcp", with(func(t *hostTarget) { t.path = hostOf("/api") }))
			}},
		{rule: "L4 target: no skip_tls_verify", source: "service.go:1154", check: "modeChecks.settings",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "tls", with(func(t *hostTarget) { t.skipTLSVerify = true }))
			}},
		{rule: "L4 target: no path_rewrite", source: "service.go:1157", check: "modeChecks.settings",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "tcp", with(func(t *hostTarget) { t.pathRewrite = "preserve" }))
			}},
		{rule: "L4 target: no custom headers", source: "service.go:1160", check: "modeChecks.settings",
			probe: func(p hostPlanner) tftypes.Value {
				return svc(p, "udp", with(func(t *hostTarget) { t.headers = map[string]string{"X-Env": "test"}; t.protocol = "udp" }))
			}},

		{rule: "no bypass on an Agent Network target", source: "target_access.go:61",
			outOfScope: "the API does not take the agent network option; the server sets it itself"},
		{rule: "domain not taken", source: "manager/manager.go:588 checkDomainAvailable", outOfScope: "depends on the other services"},
		{rule: "listen port not in use", source: "manager/manager.go:458 checkPortConflict", outOfScope: "depends on the other services"},
		{rule: "free port to assign", source: "manager/manager.go:512", outOfScope: "depends on the ports in use"},
		{rule: "cluster derived from the domain", source: "manager/manager.go:293", outOfScope: "depends on the clusters and custom domains"},
		{rule: "subdomain on a bare cluster domain", source: "manager/manager.go:334", outOfScope: "depends on the cluster's capabilities"},
		{rule: "custom listen ports", source: "manager/manager.go:439", outOfScope: "depends on the cluster's capabilities"},
		{rule: "direct upstream or a cluster target needs a private cluster", source: "manager/manager.go:410",
			outOfScope: "depends on the cluster's capabilities"},
		{rule: "resource target exists with this type", source: "manager/manager.go:1018", outOfScope: "depends on the account's network resources"},
	}
}

// Test_reverseProxyService_serverRulesRefusedAtPlan lists NetBird's create
// refusals and the provider check that covers each, and plans a probe for
// every rule that depends on the configuration alone: its validation or
// plan must fail, so a replacement stops before the current service is
// deleted.
func Test_reverseProxyService_serverRulesRefusedAtPlan(t *testing.T) {
	p := newHostPlanner(t)
	none := tftypes.NewValue(p.typ, nil)
	for _, r := range serverRules() {
		t.Run(r.rule, func(t *testing.T) {
			p.t = t
			if r.probe == nil {
				if r.outOfScope == "" {
					t.Fatalf("%s (%s): no probe and no reason it is out of scope", r.rule, r.source)
				}
				return
			}
			config := r.probe(p)
			refused := false
			for _, d := range p.validatedPlan(none, config, config) {
				refused = refused || d.Severity == tfprotov6.DiagnosticSeverityError
			}
			if testing.Verbose() {
				for _, d := range p.validatedPlan(none, config, config) {
					if d.Severity == tfprotov6.DiagnosticSeverityError {
						t.Logf("refused: %s", diagnosticAt(d))
					}
				}
			}
			if !refused {
				t.Errorf("%s (%s, covered by %s): the plan of a new service that breaks it passes", r.rule, r.source, r.check)
			}
		})
	}
}

// checkWriteOnlyNull fails when a planned value holds a write-only
// attribute (a name ending in _wo) that is not null: Terraform refuses such a
// plan.
func checkWriteOnlyNull(t *testing.T, v tftypes.Value) {
	t.Helper()
	for _, p := range writeOnlyHeld(v) {
		t.Errorf("the plan holds the write-only %s", p)
	}
}

// writeOnlyHeld returns the paths of the write-only attributes (names
// ending in _wo) of v that are not null.
func writeOnlyHeld(v tftypes.Value) []string {
	var held []string
	_ = tftypes.Walk(v, func(p *tftypes.AttributePath, v tftypes.Value) (bool, error) {
		steps := p.Steps()
		if len(steps) == 0 {
			return true, nil
		}
		if name, ok := steps[len(steps)-1].(tftypes.AttributeName); ok && strings.HasSuffix(string(name), "_wo") && !v.IsNull() {
			held = append(held, p.String())
		}
		return true, nil
	})
	return held
}

// Test_reverseProxyService_planNullsWriteOnly plans a new service whose
// password and header auth value are write-only, with the proposal holding
// them as Terraform sends it: the plan passes and returns them as null
// (checkWriteOnlyNull, which plan runs on every planned state).
func Test_reverseProxyService_planNullsWriteOnly(t *testing.T) {
	p := newHostPlanner(t)
	config := p.public(p.service("http", false, hostTarget{id: "peer1", targetType: "peer"}))
	config = p.withAuth(config, "header_auths", p.headerAuthWo("X-Token", "a-header-value"))
	objType, _ := p.authType.AttributeTypes["password_auth"].(tftypes.Object)
	config = p.withAuth(config, "password_auth", tftypes.NewValue(objType, map[string]tftypes.Value{
		"enabled":             tftypes.NewValue(tftypes.Bool, true),
		"password":            tftypes.NewValue(tftypes.String, nil),
		"password_wo":         tftypes.NewValue(tftypes.String, "a-password"),
		"password_wo_version": tftypes.NewValue(tftypes.Number, 1),
	}))
	for _, d := range p.validatedPlan(tftypes.NewValue(p.typ, nil), config, config) {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Errorf("unexpected error %s: %s (%s)", d.Summary, d.Detail, d.Attribute)
		}
	}
	// The check itself finds the write-only values of the proposal.
	if held := writeOnlyHeld(config); len(held) != 2 {
		t.Errorf("expected the two write-only values of the proposal, found %v", held)
	}
}
