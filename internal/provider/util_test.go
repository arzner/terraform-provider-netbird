package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

func stringList(vals ...string) types.List {
	elems := make([]attr.Value, len(vals))
	for i, v := range vals {
		elems[i] = types.StringValue(v)
	}
	return types.ListValueMust(types.StringType, elems)
}

func Test_sortedStringList(t *testing.T) {
	cases := []struct {
		name     string
		prior    types.List
		values   []string
		expected types.List
	}{
		{
			name:     "no prior sorts",
			prior:    types.ListNull(types.StringType),
			values:   []string{"c", "a", "b"},
			expected: stringList("a", "b", "c"),
		},
		{
			name:     "unknown prior sorts",
			prior:    types.ListUnknown(types.StringType),
			values:   []string{"b", "a"},
			expected: stringList("a", "b"),
		},
		{
			name:     "zero value prior sorts",
			prior:    types.List{},
			values:   []string{"b", "a"},
			expected: stringList("a", "b"),
		},
		{
			name:     "prior with same elements keeps prior order",
			prior:    stringList("c", "a", "b"),
			values:   []string{"a", "b", "c"},
			expected: stringList("c", "a", "b"),
		},
		{
			name:     "prior with different elements sorts",
			prior:    stringList("c", "a"),
			values:   []string{"c", "b", "a"},
			expected: stringList("a", "b", "c"),
		},
		{
			name:     "duplicates must match in count",
			prior:    stringList("b", "a", "a"),
			values:   []string{"b", "b", "a"},
			expected: stringList("a", "b", "b"),
		},
		{
			name:     "empty prior and empty values keep prior",
			prior:    stringList(),
			values:   []string{},
			expected: stringList(),
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, d := sortedStringList(context.Background(), c.prior, c.values)
			if d.HasError() {
				t.Fatalf("unexpected diagnostics: %v", d)
			}
			if !out.Equal(c.expected) {
				t.Errorf("expected %s, got %s", c.expected, out)
			}
		})
	}
}

func Test_sortedStringList_nilMatchesListValueFrom(t *testing.T) {
	var values []string
	expected, _ := types.ListValueFrom(context.Background(), types.StringType, values)
	out, d := sortedStringList(context.Background(), types.ListNull(types.StringType), values)
	if d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	if !out.Equal(expected) {
		t.Errorf("nil slice should map like types.ListValueFrom: expected %s, got %s", expected, out)
	}
}

func Test_sortedStringListPointer(t *testing.T) {
	out, d := sortedStringListPointer(context.Background(), types.ListNull(types.StringType), nil)
	if d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	if !out.IsNull() {
		t.Errorf("nil pointer should map to a null list, got %s", out)
	}

	out, d = sortedStringListPointer(context.Background(), types.ListNull(types.StringType), &[]string{"b", "a"})
	if d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	if !out.Equal(stringList("a", "b")) {
		t.Errorf("expected sorted list, got %s", out)
	}
}

func Test_sortedList_objectsCompareNumerically(t *testing.T) {
	ctx := context.Background()
	rangeType := PolicyRulePortRangeModel{}.TFType()
	current, d := types.ListValueFrom(ctx, rangeType, []PolicyRulePortRangeModel{
		{Start: types.Int32Value(10), End: types.Int32Value(20)},
		{Start: types.Int32Value(9), End: types.Int32Value(15)},
		{Start: types.Int32Value(9), End: types.Int32Value(12)},
	})
	if d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	expected, _ := types.ListValueFrom(ctx, rangeType, []PolicyRulePortRangeModel{
		{Start: types.Int32Value(9), End: types.Int32Value(12)},
		{Start: types.Int32Value(9), End: types.Int32Value(15)},
		{Start: types.Int32Value(10), End: types.Int32Value(20)},
	})

	out, d := sortedList(ctx, types.ListNull(rangeType), current)
	if d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	if !out.Equal(expected) {
		t.Errorf("port ranges should sort by start then end: expected %s, got %s", expected, out)
	}
}

func Test_sortedList_nullCurrentStaysNull(t *testing.T) {
	out, d := sortedList(context.Background(), stringList("a"), types.ListNull(types.StringType))
	if d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	if !out.IsNull() {
		t.Errorf("null API value should stay null, got %s", out)
	}
}

func Test_objectListAttr(t *testing.T) {
	inner := types.ObjectValueMust(
		map[string]attr.Type{"groups": types.ListType{ElemType: types.StringType}},
		map[string]attr.Value{"groups": stringList("x")},
	)
	outer := types.ObjectValueMust(
		map[string]attr.Type{"auth": inner.Type(context.Background())},
		map[string]attr.Value{"auth": inner},
	)

	if got := objectListAttr(outer, "auth", "groups"); !got.Equal(stringList("x")) {
		t.Errorf("expected nested list, got %s", got)
	}
	if got := objectListAttr(outer, "auth", "missing"); !got.IsNull() {
		t.Errorf("missing attribute should give a null list, got %s", got)
	}
	if got := objectListAttr(types.ObjectNull(outer.AttributeTypes(context.Background())), "auth", "groups"); !got.IsNull() {
		t.Errorf("null object should give a null list, got %s", got)
	}
	if got := objectListAttr(outer, "auth"); !got.IsNull() {
		t.Errorf("non-list attribute should give a null list, got %s", got)
	}
}

func Test_groupAPIToTerraform_listOrder(t *testing.T) {
	group := &api.Group{
		Id:        "g1",
		Name:      "g",
		Peers:     []api.PeerMinimum{{Id: "p3"}, {Id: "p1"}, {Id: "p2"}},
		Resources: []api.Resource{},
	}

	// Without prior state (import, or computed), the API order is replaced by a sorted one
	var imported GroupModel
	if d := groupAPIToTerraform(context.Background(), group, &imported); d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	if !imported.Peers.Equal(stringList("p1", "p2", "p3")) {
		t.Errorf("peers should be sorted without prior state, got %s", imported.Peers)
	}

	// A configured order with the same members survives the round trip
	configured := GroupModel{Peers: stringList("p2", "p3", "p1")}
	if d := groupAPIToTerraform(context.Background(), group, &configured); d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	if !configured.Peers.Equal(stringList("p2", "p3", "p1")) {
		t.Errorf("configured peer order should be kept, got %s", configured.Peers)
	}

	// NetBird keeps the order of a group's resources (Group.Resources, JSON,
	// v0.85.2): an import reads it, and the data sources sort them.
	group.Resources = []api.Resource{{Id: "r2", Type: api.ResourceTypeHost}, {Id: "r1", Type: api.ResourceTypeHost}}
	var withResources GroupModel
	if d := groupAPIToTerraform(context.Background(), group, &withResources); d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	if !withResources.Resources.Equal(stringList("r2", "r1")) {
		t.Errorf("resources should keep the server's order, got %s", withResources.Resources)
	}
	var read GroupModel
	if d := groupDataSourceAPIToTerraform(context.Background(), group, &read); d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	if !read.Resources.Equal(stringList("r1", "r2")) || !read.Peers.Equal(stringList("p1", "p2", "p3")) {
		t.Errorf("the data source should sort, got %s and %s", read.Resources, read.Peers)
	}
}

func Test_policyAPIToTerraform_listOrder(t *testing.T) {
	ruleID, policyID := "r1", "p1"
	policy := &api.Policy{
		Id:      &policyID,
		Name:    "p",
		Enabled: true,
		Rules: []api.PolicyRule{{
			Id:           &ruleID,
			Name:         "r",
			Action:       api.PolicyRuleActionAccept,
			Protocol:     api.PolicyRuleProtocolTcp,
			Enabled:      true,
			Sources:      &[]api.GroupMinimum{{Id: "s2"}, {Id: "s1"}},
			Destinations: &[]api.GroupMinimum{{Id: "d2"}, {Id: "d1"}},
			Ports:        &[]string{"80", "443"},
		}},
		SourcePostureChecks: []string{"pc2", "pc1"},
	}

	// Without prior state (import) the resource reads the order NetBird
	// stores the IDs and the ports in (#243).
	var imported PolicyModel
	if d := policyAPIToTerraform(context.Background(), policy, &imported); d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	if !imported.SourcePostureChecks.Equal(stringList("pc2", "pc1")) {
		t.Errorf("posture checks should keep the server's order, got %s", imported.SourcePostureChecks)
	}
	rule := listElementObject(imported.Rules, 0)
	if got := objectListAttr(rule, "sources"); !got.Equal(stringList("s2", "s1")) {
		t.Errorf("rule sources should keep the server's order, got %s", got)
	}
	if got := objectListAttr(rule, "ports"); !got.Equal(stringList("80", "443")) {
		t.Errorf("rule ports should keep the server's order, got %s", got)
	}

	// The data sources sort them.
	var read PolicyModel
	if d := policyDataSourceAPIToTerraform(context.Background(), policy, &read); d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	readRule := listElementObject(read.Rules, 0)
	if !read.SourcePostureChecks.Equal(stringList("pc1", "pc2")) || !objectListAttr(readRule, "sources").Equal(stringList("s1", "s2")) ||
		!objectListAttr(readRule, "destinations").Equal(stringList("d1", "d2")) || !objectListAttr(readRule, "ports").Equal(stringList("443", "80")) {
		t.Errorf("the data source should sort the IDs, got %s and %s", read.SourcePostureChecks, readRule)
	}

	// Mapping again with the state as prior must keep the destinations order a user configured
	priorRule := rule.Attributes()
	priorRule["destinations"] = stringList("d2", "d1")
	ruleObj := types.ObjectValueMust(PolicyRuleModel{}.TFType().AttrTypes, priorRule)
	imported.Rules = types.ListValueMust(PolicyRuleModel{}.TFType(), []attr.Value{ruleObj})
	if d := policyAPIToTerraform(context.Background(), policy, &imported); d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
	if got := objectListAttr(listElementObject(imported.Rules, 0), "destinations"); !got.Equal(stringList("d2", "d1")) {
		t.Errorf("configured destination order should be kept, got %s", got)
	}
}

func Test_emptyAsPrior(t *testing.T) {
	empty, set := "", "x"
	for name, tc := range map[string]struct {
		prior types.String
		v     *string
		want  types.String
	}{
		"empty, planned empty":   {types.StringValue(""), &empty, types.StringValue("")},
		"empty, left out":        {types.StringNull(), &empty, types.StringNull()},
		"absent, left out":       {types.StringNull(), nil, types.StringNull()},
		"empty, not known yet":   {types.StringUnknown(), &empty, types.StringNull()},
		"set":                    {types.StringNull(), &set, types.StringValue("x")},
		"set over planned empty": {types.StringValue(""), &set, types.StringValue("x")},
		"cleared outside":        {types.StringValue("x"), &empty, types.StringNull()},
	} {
		if got := emptyAsPrior(tc.prior, tc.v); !got.Equal(tc.want) {
			t.Errorf("%s: expected %v, found %v", name, tc.want, got)
		}
	}
}

// Test_errorSummary: a failed request is described without the server's
// message, which can quote the credential.
func Test_errorSummary(t *testing.T) {
	secret := "nbp_SecretTokenValue"
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"api error": {fmt.Errorf("get current user: %w", &netbird.APIError{StatusCode: 401, Message: "PAT " + secret + " not found"}), "NetBird answered HTTP 401"},
		"timeout":   {fmt.Errorf("Get %q: %w", "https://nb/api?token="+secret, context.DeadlineExceeded), "the request timed out"},
		"other":     {errors.New("dial tcp: " + secret), "the request failed"},
	} {
		got := errorSummary(c.err)
		if got != c.want || strings.Contains(got, secret) {
			t.Errorf("%s: expected %q, found %q", name, c.want, got)
		}
	}
}

// Test_apiOrderStringList: a list the server keeps in the order it was given
// is read in that order when there is no prior list, as after an import, and
// a prior list with the same elements, sorted by an older version or in the
// configured order, is kept as it is.
func Test_apiOrderStringList(t *testing.T) {
	ctx := context.Background()
	list := func(v ...string) types.List {
		l, _ := types.ListValueFrom(ctx, types.StringType, v)
		return l
	}
	for name, tc := range map[string]struct {
		prior types.List
		api   []string
		want  types.List
	}{
		"no prior list":         {types.ListNull(types.StringType), []string{"g2", "g1"}, list("g2", "g1")},
		"unknown prior":         {types.ListUnknown(types.StringType), []string{"g2", "g1"}, list("g2", "g1")},
		"sorted state kept":     {list("g1", "g2"), []string{"g2", "g1"}, list("g1", "g2")},
		"configured order kept": {list("g2", "g1"), []string{"g1", "g2"}, list("g2", "g1")},
		"changed elements":      {list("g1", "g3"), []string{"g2", "g1"}, list("g2", "g1")},
		"null from the server":  {list("g1"), nil, types.ListNull(types.StringType)},
		"empty from the server": {list("g1"), []string{}, types.ListValueMust(types.StringType, []attr.Value{})},
		// NetBird holds a value in another normal form than the configured
		// one: the configured order stays and the server's spelling shows.
		"other normal form": {list("x\u00e9", "a"), []string{"a", "xe\u0301"}, list("xe\u0301", "a")},
		"same bytes first":  {list("\u00e9", "e\u0301"), []string{"e\u0301", "\u00e9"}, list("\u00e9", "e\u0301")},
	} {
		t.Run(name, func(t *testing.T) {
			got, d := apiOrderStringList(ctx, tc.prior, tc.api)
			if d.HasError() || !got.Equal(tc.want) {
				t.Errorf("expected %v, found %v (%v)", tc.want, got, d)
			}
		})
	}
	if got, _ := apiOrderStringListPointer(ctx, list("g1"), nil); !got.IsNull() {
		t.Errorf("expected a nil slice to map to null, found %v", got)
	}
}

// Test_sortedList_otherNormalForm: a sorted list NetBird holds in another
// normal form keeps the prior order with the server's spelling, so a plan
// shows the spelling and not a reorder.
func Test_sortedList_otherNormalForm(t *testing.T) {
	ctx := context.Background()
	prior := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("z"), types.StringValue("\u00e9")})
	current := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("e\u0301"), types.StringValue("z")})
	want := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("z"), types.StringValue("e\u0301")})
	if got, d := sortedList(ctx, prior, current); d.HasError() || !got.Equal(want) {
		t.Errorf("expected %v, found %v (%v)", want, got, d)
	}
	other := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("y"), types.StringValue("z")})
	if got, _ := sortedList(ctx, prior, other); !got.Equal(other) {
		t.Errorf("expected changed elements to sort, found %v", got)
	}
}

// Test_keepSortedIn: the data sources sort lists nested in objects and in
// lists of objects, and leave the other attributes and null values alone.
func Test_keepSortedIn(t *testing.T) {
	ctx := context.Background()
	strs := func(v ...string) types.List {
		l, _ := types.ListValueFrom(ctx, types.StringType, v)
		return l
	}
	ruleType := map[string]attr.Type{"name": types.StringType, "sources": types.ListType{ElemType: types.StringType}}
	rule := func(name string, sources types.List) attr.Value {
		return types.ObjectValueMust(ruleType, map[string]attr.Value{"name": types.StringValue(name), "sources": sources})
	}
	rules := types.ListValueMust(types.ObjectType{AttrTypes: ruleType}, []attr.Value{
		rule("r2", strs("b", "a")), rule("r1", types.ListNull(types.StringType)),
	})
	got, d := keepSortedIn(ctx, rules, "sources")
	want := types.ListValueMust(types.ObjectType{AttrTypes: ruleType}, []attr.Value{
		rule("r2", strs("a", "b")), rule("r1", types.ListNull(types.StringType)),
	})
	if d.HasError() || !got.Equal(want) {
		t.Errorf("expected %v, found %v (%v)", want, got, d)
	}

	bearerType := map[string]attr.Type{"distribution_groups": types.ListType{ElemType: types.StringType}}
	authType := map[string]attr.Type{"bearer_auth": types.ObjectType{AttrTypes: bearerType}}
	auth := func(groups types.List) types.Object {
		return types.ObjectValueMust(authType, map[string]attr.Value{
			"bearer_auth": types.ObjectValueMust(bearerType, map[string]attr.Value{"distribution_groups": groups}),
		})
	}
	gotAuth, d := keepSortedIn(ctx, auth(strs("g2", "g1")), "bearer_auth", "distribution_groups")
	if d.HasError() || !gotAuth.Equal(auth(strs("g1", "g2"))) {
		t.Errorf("expected the nested list sorted, found %v (%v)", gotAuth, d)
	}
	nullAuth := types.ObjectNull(authType)
	if gotNull, _ := keepSortedIn(ctx, nullAuth, "bearer_auth", "distribution_groups"); !gotNull.Equal(nullAuth) {
		t.Errorf("expected a null object to stay null, found %v", gotNull)
	}
	if gotMissing, _ := keepSortedIn(ctx, auth(strs("g2", "g1")), "other"); !gotMissing.Equal(auth(strs("g2", "g1"))) {
		t.Errorf("expected an unknown attribute to change nothing, found %v", gotMissing)
	}
}
