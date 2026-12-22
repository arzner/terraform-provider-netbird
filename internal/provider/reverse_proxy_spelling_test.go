package provider

import (
	"context"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// spellingTarget is an HTTP target on one shared endpoint (peer a, port 80,
// path /), with the options given and every other option null.
func spellingTarget(t *testing.T, enabled bool, opts map[string]string) ReverseProxyServiceTargetModel {
	t.Helper()
	attrs := map[string]attr.Value{}
	optionTypes := ReverseProxyTargetOptionsModel{}.TFType().AttrTypes
	for name, typ := range optionTypes {
		v, err := typ.ValueFromTerraform(context.Background(), tftypes.NewValue(typ.TerraformType(context.Background()), nil))
		if err != nil {
			t.Fatal(err)
		}
		attrs[name] = v
	}
	for name, v := range opts {
		attrs[name] = types.StringValue(v)
	}
	return ReverseProxyServiceTargetModel{
		TargetId: types.StringValue("a"), TargetType: types.StringValue("peer"), Host: types.StringNull(),
		Port: types.Int64Value(80), Protocol: types.StringValue("http"), Path: types.StringValue("/"),
		Enabled: types.BoolValue(enabled), AccessAction: types.StringValue("inherit"),
		Options: types.ObjectValueMust(ReverseProxyTargetOptionsModel{}.TFType().AttrTypes, attrs),
	}
}

func spellingList(t *testing.T, targets ...ReverseProxyServiceTargetModel) types.List {
	t.Helper()
	l, d := types.ListValueFrom(context.Background(), ReverseProxyServiceTargetModel{}.TFType(), targets)
	if d.HasError() {
		t.Fatal(d)
	}
	return l
}

func optionValues(t *testing.T, l types.List, name string) []string {
	t.Helper()
	var models []ReverseProxyServiceTargetModel
	if d := l.ElementsAs(context.Background(), &models, false); d.HasError() {
		t.Fatal(d)
	}
	var out []string
	for _, m := range models {
		v, _ := m.Options.Attributes()[name].(types.String)
		out = append(out, v.ValueString())
	}
	return out
}

// Test_preserveTargetPlanValues_sharedEndpointSpelling (#137, case 1):
// targets that share their endpoint pair with none, so they used to take the
// server's spelling and show a diff on every plan. A live target that means
// what a stored one says keeps that one's spelling, in NetBird's order
// (#221); any other keeps the server's value.
func Test_preserveTargetPlanValues_sharedEndpointSpelling(t *testing.T) {
	ctx := context.Background()
	tgt := func(enabled bool, timeout string) ReverseProxyServiceTargetModel {
		return spellingTarget(t, enabled, map[string]string{"request_timeout": timeout})
	}
	for name, tc := range map[string]struct {
		stored, live []ReverseProxyServiceTargetModel
		want         []string
	}{
		"same order, Go's spelling on the server": {
			[]ReverseProxyServiceTargetModel{tgt(true, "2m"), tgt(false, "90s")},
			[]ReverseProxyServiceTargetModel{tgt(true, "2m0s"), tgt(false, "1m30s")},
			[]string{"2m", "90s"},
		},
		"reversed on the server": {
			[]ReverseProxyServiceTargetModel{tgt(false, "2m"), tgt(false, "90s")},
			[]ReverseProxyServiceTargetModel{tgt(false, "1m30s"), tgt(false, "2m0s")},
			[]string{"90s", "2m"},
		},
		"a duration changed outside Terraform": {
			[]ReverseProxyServiceTargetModel{tgt(true, "2m"), tgt(false, "90s")},
			[]ReverseProxyServiceTargetModel{tgt(true, "3m0s"), tgt(false, "1m30s")},
			[]string{"3m0s", "90s"}, // the unchanged target keeps its spelling
		},
		// The disabled target was enabled as well: only the other one
		// still means what a stored target says.
		"reversed on the server, one enabled": {
			[]ReverseProxyServiceTargetModel{tgt(true, "2m"), tgt(false, "90s")},
			[]ReverseProxyServiceTargetModel{tgt(true, "1m30s"), tgt(true, "2m0s")},
			[]string{"1m30s", "2m"},
		},
		// Two spellings of one duration: each live target keeps one of
		// them, not both the first.
		"two spellings of one duration": {
			[]ReverseProxyServiceTargetModel{tgt(true, "2m"), tgt(true, "120s")},
			[]ReverseProxyServiceTargetModel{tgt(true, "2m0s"), tgt(true, "2m0s")},
			[]string{"2m", "120s"},
		},
		"reversed on the server, both enabled": {
			[]ReverseProxyServiceTargetModel{tgt(true, "2m"), tgt(true, "90s")},
			[]ReverseProxyServiceTargetModel{tgt(true, "1m30s"), tgt(true, "2m0s")},
			[]string{"90s", "2m"},
		},
	} {
		got, d := preserveTargetPlanValues(ctx, spellingList(t, tc.stored...), spellingList(t, tc.live...))
		if d.HasError() {
			t.Fatalf("%s: %v", name, d)
		}
		if g := optionValues(t, got, "request_timeout"); !slices.Equal(g, tc.want) {
			t.Errorf("%s: expected %v, found %v", name, tc.want, g)
		}
	}
}

// Test_preserveTargetPlanValues_changedTargetSpelling (#221): a target whose
// endpoint occurs once on each side keeps its configured spelling when it
// changed outside Terraform and moved, so the plan shows the change and the
// move only, not the spelling.
func Test_preserveTargetPlanValues_changedTargetSpelling(t *testing.T) {
	at := func(path string, enabled bool, timeout string) ReverseProxyServiceTargetModel {
		tgt := spellingTarget(t, enabled, map[string]string{"request_timeout": timeout})
		tgt.Path = types.StringValue(path)
		return tgt
	}
	got, d := preserveTargetPlanValues(context.Background(),
		spellingList(t, at("/a", true, "2m"), at("/b", true, "90s")),
		spellingList(t, at("/b", true, "1m30s"), at("/a", false, "2m0s")))
	if d.HasError() {
		t.Fatal(d)
	}
	if g, want := optionValues(t, got, "request_timeout"), []string{"90s", "2m"}; !slices.Equal(g, want) {
		t.Errorf("expected %v, found %v", want, g)
	}
}
