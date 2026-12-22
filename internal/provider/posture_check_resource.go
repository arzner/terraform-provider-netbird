// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"github.com/netbirdio/netbird/shared/management/certposture"
	"net/netip"
	"regexp"
	"slices"

	"github.com/hashicorp/go-version"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &PostureCheck{}
var _ resource.ResourceWithImportState = &PostureCheck{}

var _ resource.ResourceWithValidateConfig = &PostureCheck{}
var _ resource.ResourceWithModifyPlan = &PostureCheck{}

func NewPostureCheck() resource.Resource {
	return &PostureCheck{}
}

// PostureCheck defines the resource implementation.
type PostureCheck struct {
	client *netbird.Client
}

// PostureCheckModel describes the resource data model.
type PostureCheckModel struct {
	Id                    types.String `tfsdk:"id"`
	Name                  types.String `tfsdk:"name"`
	Description           types.String `tfsdk:"description"`
	NetbirdVersionCheck   types.Object `tfsdk:"netbird_version_check"`
	OSVersionCheck        types.Object `tfsdk:"os_version_check"`
	GeoLocationCheck      types.Object `tfsdk:"geo_location_check"`
	PeerNetworkRangeCheck types.Object `tfsdk:"peer_network_range_check"`
	CertificateCheck      types.Object `tfsdk:"certificate_check"`
	ProcessCheck          types.List   `tfsdk:"process_check"`
}

func (r *PostureCheck) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_posture_check"
}

func (r *PostureCheck) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Create and Manage Posture Checks",
		MarkdownDescription: "Create and Manage Posture Checks, see [NetBird Docs](https://docs.netbird.io/how-to/manage-posture-checks) for more information. " +
			"A posture check needs at least one check block, and each block the fields NetBird requires in it. " +
			"These rules check the final plan, after `ignore_changes`, so a check or a field left to the state keeps working. " +
			"A plan that breaks them may warn, and the apply stops before writing such a posture check; they never fail the plan, so a replacement or a destroy is not blocked by them. " +
			"An empty process path is the provider's own rule: NetBird accepts it but reports it back as left out, so the provider stops the apply before writing such a posture check. " +
			"For a `-replace` or `replace_triggered_by`, Terraform may show only the diagnostics of the update it plans first, and a replacement whose new posture check breaks them destroys the current one before the create is refused. " +
			"Set `lifecycle { create_before_destroy = true }` on a posture check whose configuration relies on `ignore_changes`: the current one then stays when the create is refused. NetBird refuses two posture checks with one name, so with it a replacement also needs a new `name`. " +
			"`ca_certificates` in `certificate_check` is checked on the configuration as before, so `certificate_check {}` fails every plan, also with `ignore_changes`.",

		Blocks: map[string]schema.Block{
			"netbird_version_check": schema.SingleNestedBlock{
				Attributes: map[string]schema.Attribute{
					"min_version": schema.StringAttribute{
						MarkdownDescription: "Minimum NetBird version, a version NetBird parses (`0.40.0`, `v0.40.0-rc.1`). Required when the block is present: left out, the plan may warn and the apply stops before writing.",
						Optional:            true,
						Validators:          []validator.String{versionLike{}},
					},
				},
			},
			"os_version_check": schema.SingleNestedBlock{
				MarkdownDescription: "Minimum OS versions. Needs at least one OS: without one, the plan may warn and the apply stops before writing.",
				Attributes: map[string]schema.Attribute{
					"android_min_version": schema.StringAttribute{
						MarkdownDescription: "Minimum version for peers on Android. Left out of the configuration, peers on Android fail the check.",
						Optional:            true,
						Validators:          []validator.String{versionLike{}},
					},
					"ios_min_version": schema.StringAttribute{
						MarkdownDescription: "Minimum version for peers on iOS. Left out of the configuration, peers on iOS fail the check.",
						Optional:            true,
						Validators:          []validator.String{versionLike{}},
					},
					"darwin_min_version": schema.StringAttribute{
						MarkdownDescription: "Minimum version for peers on macOS. Left out of the configuration, peers on macOS fail the check.",
						Optional:            true,
						Validators:          []validator.String{versionLike{}},
					},
					"linux_min_kernel_version": schema.StringAttribute{
						MarkdownDescription: "Minimum version for peers on Linux. Left out of the configuration, peers on Linux fail the check.",
						Optional:            true,
						Validators:          []validator.String{versionLike{}},
					},
					"windows_min_kernel_version": schema.StringAttribute{
						MarkdownDescription: "Minimum version for peers on Windows. Left out of the configuration, peers on Windows fail the check.",
						Optional:            true,
						Validators:          []validator.String{versionLike{}},
					},
				},
			},
			"geo_location_check": schema.SingleNestedBlock{
				Attributes: map[string]schema.Attribute{
					"locations": schema.ListNestedAttribute{
						MarkdownDescription: "Locations the check matches. Required when the block is present (at least one): left out, the plan may warn and the apply stops before writing. " +
							"A location that is a whole object not known yet, such as `locations = [terraform_data.x.output]`, fails validation with \"Missing Configuration for Required Attribute\" for `country_code` " +
							"([terraform-plugin-framework#1346](https://github.com/hashicorp/terraform-plugin-framework/issues/1346)). " +
							"Set the location attribute by attribute (`locations = [{ country_code = terraform_data.x.output.country_code }]`), which always works; a `locations` list not known as a whole also passes.",
						NestedObject: schema.NestedAttributeObject{
							Attributes: map[string]schema.Attribute{
								"country_code": schema.StringAttribute{
									Required:   true,
									Validators: []validator.String{postureCountryCode{}},
								},
								"city_name": schema.StringAttribute{
									MarkdownDescription: "Left out of the configuration, the location covers the whole country. `\"\"` is refused before the write (the plan may warn): NetBird reads it back as left out, so leave the city out for the whole country.",
									Optional:            true,
								},
							},
						},
						Optional:   true,
						Validators: []validator.List{listvalidator.NoNullValues(), listvalidator.SizeAtLeast(1)},
					},
					"action": schema.StringAttribute{
						MarkdownDescription: "`allow` or `deny` the peers the check matches. Required when the block is present: left out, the plan may warn and the apply stops before writing.",
						Optional:            true,
						Validators:          []validator.String{oneOfQuiet{"allow", "deny"}},
					},
				},
			},
			"peer_network_range_check": schema.SingleNestedBlock{
				Attributes: map[string]schema.Attribute{
					"ranges": schema.ListAttribute{
						MarkdownDescription: "Network ranges in CIDR format the check matches; an entry that is not a CIDR range is refused the same way. NetBird stores an IPv6 range in its canonical form (`2001:0DB8::/48` as `2001:db8::/48`); the provider keeps the configured spelling of a range the server holds in that form, and an import reads the canonical one. Required when the block is present (at least one): left out, the plan may warn and the apply stops before writing.",
						ElementType:         types.StringType,
						Optional:            true,
						Validators:          []validator.List{listvalidator.NoNullValues(), listvalidator.SizeAtLeast(1)},
					},
					"action": schema.StringAttribute{
						MarkdownDescription: "`allow` or `deny` the peers the check matches. Required when the block is present: left out, the plan may warn and the apply stops before writing.",
						Optional:            true,
						Validators:          []validator.String{oneOfQuiet{"allow", "deny"}},
					},
				},
			},
			"certificate_check": schema.SingleNestedBlock{
				MarkdownDescription: "Requires a certificate held by the peer that chains to one of the given CA certificates. Not supported on iOS and Android, which always fail this check and are denied access.",
				Attributes: map[string]schema.Attribute{
					"ca_certificates": schema.ListAttribute{
						MarkdownDescription: "PEM-encoded CA certificates the peer's certificate must chain to. Required when the block is present (at least one): left out, the plan fails.",
						ElementType:         types.StringType,
						Optional:            true,
						Validators:          []validator.List{listvalidator.SizeAtLeast(1), listvalidator.NoNullValues(), listvalidator.ValueStringsAre(pemCertificate{})},
					},
				},
			},
			"process_check": schema.ListNestedBlock{
				MarkdownDescription: "Processes that must run on the peer. Each needs at least one path: without one, the plan may warn and the apply stops before writing.",
				NestedObject: schema.NestedBlockObject{
					Attributes: map[string]schema.Attribute{
						"linux_path": schema.StringAttribute{
							MarkdownDescription: "Path of the process on Linux. Left out of the configuration, peers on Linux fail the check. `\"\"` is refused before the write (the plan may warn): NetBird reads it back as left out, so leave the path out for no path.",
							Optional:            true,
						},
						"mac_path": schema.StringAttribute{
							MarkdownDescription: "Path of the process on macOS. Left out of the configuration, peers on macOS fail the check. `\"\"` is refused before the write (the plan may warn): NetBird reads it back as left out, so leave the path out for no path.",
							Optional:            true,
						},
						"windows_path": schema.StringAttribute{
							MarkdownDescription: "Path of the process on Windows. Left out of the configuration, peers on Windows fail the check. `\"\"` is refused before the write (the plan may warn): NetBird reads it back as left out, so leave the path out for no path.",
							Optional:            true,
						},
					},
				},
			},
		},

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "PostureCheck ID",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "PostureCheck Name",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "PostureCheck description. Left out of the configuration, a new posture check gets none and an existing one keeps the description it has.",
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{adoptNull(types.StringType)},
			},
		},
	}
}

func (r *PostureCheck) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	// Prevent panic if the provider has not been configured.
	if req.ProviderData == nil {
		return
	}

	client, ok := providerClient(req.ProviderData)

	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *providerData, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)

		return
	}

	r.client = client
}

// postureCheckGuardOptions compares the ranges and CA certificates by index,
// as the guard compares the processes and locations, lists of objects without
// ids, already: NetBird keeps their order, and an index names an element
// (#237).
var postureCheckGuardOptions = changedAfterPlanOptions{orderedStrings: []string{
	"peer_network_range_check.ranges", "certificate_check.ca_certificates",
}, prefixes: []string{"peer_network_range_check.ranges"}}

// keepPrefixSpelling keeps, position by position, the prior spelling of a
// range the server holds in its canonical form: NetBird parses each range
// (netip.ParsePrefix) and returns netip.Prefix.String(), which writes IPv6 in
// lower case and compressed (2001:0DB8::/48 comes back as 2001:db8::/48), so
// a range configured otherwise would read back as another value (#244). Two
// spellings of one prefix are one value on the server. An index whose prior
// value is another prefix, or no prefix, takes the server's.
func keepPrefixSpelling(prior, current types.List) types.List {
	if prior.IsNull() || prior.IsUnknown() || current.IsNull() || current.IsUnknown() {
		return current
	}
	before := prior.Elements()
	elems := slices.Clone(current.Elements())
	changed := false
	for i := range min(len(elems), len(before)) {
		was, ok := before[i].(types.String)
		now, okNow := elems[i].(types.String)
		if !ok || !okNow || was.IsNull() || was.IsUnknown() || now.IsNull() || now.IsUnknown() || was.ValueString() == now.ValueString() {
			continue
		}
		if p, err := netip.ParsePrefix(was.ValueString()); err == nil && p.String() == now.ValueString() {
			elems[i] = was
			changed = true
		}
	}
	if !changed {
		return current
	}
	l, d := types.ListValue(current.ElementType(context.Background()), elems)
	if d.HasError() {
		return current
	}
	return l
}

// postureCheckListOrder orders a list read from the server against its prior
// value: serverOrderList for the resource, sortedList for the data sources.
type postureCheckListOrder func(ctx context.Context, prior, current types.List) (types.List, diag.Diagnostics)

// postureCheckAPIToTerraform maps a posture check as the resource reads it.
// NetBird stores the processes, locations, ranges and CA certificates in the
// order it was given, also a reorder only, and returns them in that order, so
// they are read in that order exactly (#237): an index names the element the
// server holds there, which ignore_changes on that index keeps, and a reorder
// on the server is a change.
func postureCheckAPIToTerraform(ctx context.Context, postureCheck *api.PostureCheck, data *PostureCheckModel) diag.Diagnostics {
	return postureCheckAPIToTerraformOrdered(ctx, postureCheck, data, serverOrderList)
}

func postureCheckAPIToTerraformOrdered(ctx context.Context, postureCheck *api.PostureCheck, data *PostureCheckModel, order postureCheckListOrder) diag.Diagnostics {
	var ret diag.Diagnostics
	var d diag.Diagnostics
	data.Id = types.StringValue(postureCheck.Id)
	data.Name = types.StringValue(postureCheck.Name)
	data.Description = emptyAsPrior(data.Description, postureCheck.Description)
	if postureCheck.Checks.NbVersionCheck != nil {
		data.NetbirdVersionCheck, d = types.ObjectValueFrom(
			ctx,
			map[string]attr.Type{"min_version": types.StringType},
			struct {
				MinVersion string `tfsdk:"min_version"`
			}{
				MinVersion: postureCheck.Checks.NbVersionCheck.MinVersion,
			},
		)
		ret.Append(d...)
	} else {
		data.NetbirdVersionCheck = types.ObjectNull(map[string]attr.Type{"min_version": types.StringType})
	}
	if postureCheck.Checks.OsVersionCheck != nil {
		osValues := struct {
			AndroidMinVersion       *string `tfsdk:"android_min_version"`
			IosMinVersion           *string `tfsdk:"ios_min_version"`
			DarwinMinVersion        *string `tfsdk:"darwin_min_version"`
			LinuxMinKernelVersion   *string `tfsdk:"linux_min_kernel_version"`
			WindowsMinKernelVersion *string `tfsdk:"windows_min_kernel_version"`
		}{
			AndroidMinVersion:       nil,
			IosMinVersion:           nil,
			DarwinMinVersion:        nil,
			LinuxMinKernelVersion:   nil,
			WindowsMinKernelVersion: nil,
		}
		if postureCheck.Checks.OsVersionCheck.Android != nil {
			osValues.AndroidMinVersion = &postureCheck.Checks.OsVersionCheck.Android.MinVersion
		}
		if postureCheck.Checks.OsVersionCheck.Ios != nil {
			osValues.IosMinVersion = &postureCheck.Checks.OsVersionCheck.Ios.MinVersion
		}
		if postureCheck.Checks.OsVersionCheck.Darwin != nil {
			osValues.DarwinMinVersion = &postureCheck.Checks.OsVersionCheck.Darwin.MinVersion
		}
		if postureCheck.Checks.OsVersionCheck.Linux != nil {
			osValues.LinuxMinKernelVersion = &postureCheck.Checks.OsVersionCheck.Linux.MinKernelVersion
		}
		if postureCheck.Checks.OsVersionCheck.Windows != nil {
			osValues.WindowsMinKernelVersion = &postureCheck.Checks.OsVersionCheck.Windows.MinKernelVersion
		}
		data.OSVersionCheck, d = types.ObjectValueFrom(ctx, map[string]attr.Type{
			"android_min_version":        types.StringType,
			"ios_min_version":            types.StringType,
			"darwin_min_version":         types.StringType,
			"linux_min_kernel_version":   types.StringType,
			"windows_min_kernel_version": types.StringType,
		}, osValues)
		ret.Append(d...)
	} else {
		data.OSVersionCheck = types.ObjectNull(map[string]attr.Type{
			"android_min_version":        types.StringType,
			"ios_min_version":            types.StringType,
			"darwin_min_version":         types.StringType,
			"linux_min_kernel_version":   types.StringType,
			"windows_min_kernel_version": types.StringType,
		})
	}

	if postureCheck.Checks.GeoLocationCheck != nil {
		geoValues := struct {
			Action    string     `tfsdk:"action"`
			Locations types.List `tfsdk:"locations"`
		}{
			Action: string(postureCheck.Checks.GeoLocationCheck.Action),
		}
		var locations []struct {
			CountryCode string  `tfsdk:"country_code"`
			CityName    *string `tfsdk:"city_name"`
		}
		for _, v := range postureCheck.Checks.GeoLocationCheck.Locations {
			locations = append(locations, struct {
				CountryCode string  "tfsdk:\"country_code\""
				CityName    *string "tfsdk:\"city_name\""
			}{
				CountryCode: v.CountryCode,
				CityName:    v.CityName,
			})
		}
		locationType := types.ObjectType{AttrTypes: map[string]attr.Type{
			"country_code": types.StringType,
			"city_name":    types.StringType,
		}}
		geoValues.Locations, d = types.ListValueFrom(ctx, locationType, locations)
		ret.Append(d...)
		geoValues.Locations, d = order(ctx, objectListAttr(data.GeoLocationCheck, "locations"), geoValues.Locations)
		ret.Append(d...)
		data.GeoLocationCheck, d = types.ObjectValueFrom(
			ctx,
			map[string]attr.Type{
				"locations": types.ListType{
					ElemType: types.ObjectType{
						AttrTypes: map[string]attr.Type{
							"country_code": types.StringType,
							"city_name":    types.StringType,
						},
					},
				},
				"action": types.StringType,
			},
			geoValues,
		)
		ret.Append(d...)
	} else {
		data.GeoLocationCheck = types.ObjectNull(map[string]attr.Type{
			"locations": types.ListType{
				ElemType: types.ObjectType{
					AttrTypes: map[string]attr.Type{
						"country_code": types.StringType,
						"city_name":    types.StringType,
					},
				},
			},
			"action": types.StringType,
		})
	}

	if postureCheck.Checks.PeerNetworkRangeCheck != nil {
		ranges, rd := types.ListValueFrom(ctx, types.StringType, postureCheck.Checks.PeerNetworkRangeCheck.Ranges)
		ret.Append(rd...)
		prior := objectListAttr(data.PeerNetworkRangeCheck, "ranges")
		ranges, rd = order(ctx, prior, ranges)
		ret.Append(rd...)
		ranges = keepPrefixSpelling(prior, ranges)
		data.PeerNetworkRangeCheck, d = types.ObjectValueFrom(
			ctx,
			map[string]attr.Type{
				"ranges": types.ListType{ElemType: types.StringType},
				"action": types.StringType,
			},
			struct {
				Ranges types.List `tfsdk:"ranges"`
				Action string     `tfsdk:"action"`
			}{
				Ranges: ranges,
				Action: string(postureCheck.Checks.PeerNetworkRangeCheck.Action),
			},
		)
		ret.Append(d...)
	} else {
		data.PeerNetworkRangeCheck = types.ObjectNull(map[string]attr.Type{
			"ranges": types.ListType{ElemType: types.StringType},
			"action": types.StringType,
		})
	}

	if postureCheck.Checks.CertificateCheck != nil {
		cas, cd := types.ListValueFrom(ctx, types.StringType, postureCheck.Checks.CertificateCheck.CaCertificates)
		ret.Append(cd...)
		cas, cd = order(ctx, objectListAttr(data.CertificateCheck, "ca_certificates"), cas)
		ret.Append(cd...)
		data.CertificateCheck, d = types.ObjectValue(certificateCheckTypes, map[string]attr.Value{"ca_certificates": cas})
		ret.Append(d...)
	} else {
		data.CertificateCheck = types.ObjectNull(certificateCheckTypes)
	}

	if postureCheck.Checks.ProcessCheck != nil {
		var processData []struct {
			LinuxPath   *string `tfsdk:"linux_path"`
			MacPath     *string `tfsdk:"mac_path"`
			WindowsPath *string `tfsdk:"windows_path"`
		}
		for _, v := range postureCheck.Checks.ProcessCheck.Processes {
			i := struct {
				LinuxPath   *string "tfsdk:\"linux_path\""
				MacPath     *string "tfsdk:\"mac_path\""
				WindowsPath *string "tfsdk:\"windows_path\""
			}{
				LinuxPath:   v.LinuxPath,
				MacPath:     v.MacPath,
				WindowsPath: v.WindowsPath,
			}
			if i.LinuxPath != nil && *i.LinuxPath == "" {
				i.LinuxPath = nil
			}
			if i.MacPath != nil && *i.MacPath == "" {
				i.MacPath = nil
			}
			if i.WindowsPath != nil && *i.WindowsPath == "" {
				i.WindowsPath = nil
			}
			processData = append(processData, i)
		}
		prior := data.ProcessCheck
		data.ProcessCheck, d = types.ListValueFrom(
			ctx,
			types.ObjectType{
				AttrTypes: map[string]attr.Type{
					"linux_path":   types.StringType,
					"mac_path":     types.StringType,
					"windows_path": types.StringType,
				},
			},
			processData,
		)
		ret.Append(d...)
		data.ProcessCheck, d = order(ctx, prior, data.ProcessCheck)
		ret.Append(d...)
	} else {
		data.ProcessCheck = types.ListNull(types.ObjectType{
			AttrTypes: map[string]attr.Type{
				"linux_path":   types.StringType,
				"mac_path":     types.StringType,
				"windows_path": types.StringType,
			},
		})
	}
	return ret
}

func postureCheckTerraformToAPI(ctx context.Context, data PostureCheckModel) (api.PostureCheckUpdate, diag.Diagnostics) {
	var ret diag.Diagnostics
	postureCheckReq := api.PostureCheckUpdate{
		Name:        data.Name.ValueString(),
		Description: data.Description.ValueString(),
	}

	postureCheckReq.Checks = &api.Checks{}
	if !data.GeoLocationCheck.IsNull() && !data.GeoLocationCheck.IsUnknown() {
		geoLocationAction, ok := data.GeoLocationCheck.Attributes()["action"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.geo_location_check.action expected to be types.String, found %T", data.GeoLocationCheck.Attributes()["action"]))
			return postureCheckReq, ret
		}
		postureCheckReq.Checks.GeoLocationCheck = &api.GeoLocationCheck{
			Action: api.GeoLocationCheckAction(geoLocationAction.ValueString()),
		}
		geoLocations, ok := data.GeoLocationCheck.Attributes()["locations"].(types.List)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.geo_location_check.locations expected to be types.List, found %T", data.GeoLocationCheck.Attributes()["locations"]))
			return postureCheckReq, ret
		}
		for i, v := range geoLocations.Elements() {
			vObj, ok := v.(types.Object)
			if !ok {
				ret.AddError("Unexpected Value", fmt.Sprintf("data.geo_location_check.locations[%d] expected to be types.Object, found %T", i, v))
				return postureCheckReq, ret
			}
			vCountryCode, ok := vObj.Attributes()["country_code"].(types.String)
			if !ok {
				ret.AddError("Unexpected Value", fmt.Sprintf("data.geo_location_check.locations[%d].country_code expected to be types.String, found %T", i, vObj.Attributes()["country_code"]))
				return postureCheckReq, ret
			}
			vCityName, ok := vObj.Attributes()["city_name"].(types.String)
			if !ok {
				ret.AddError("Unexpected Value", fmt.Sprintf("data.geo_location_check.locations[%d].city_name expected to be types.String, found %T", i, vObj.Attributes()["city_name"]))
				return postureCheckReq, ret
			}
			postureCheckReq.Checks.GeoLocationCheck.Locations = append(postureCheckReq.Checks.GeoLocationCheck.Locations, api.Location{
				CountryCode: vCountryCode.ValueString(),
				CityName:    vCityName.ValueStringPointer(),
			})
		}
	}

	if !data.NetbirdVersionCheck.IsNull() && !data.NetbirdVersionCheck.IsUnknown() {
		minVersion, ok := data.NetbirdVersionCheck.Attributes()["min_version"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.netbird_version_check.min_version expected to be types.String, found %T", data.NetbirdVersionCheck.Attributes()["min_version"]))
			return postureCheckReq, ret
		}
		postureCheckReq.Checks.NbVersionCheck = &api.MinVersionCheck{
			MinVersion: minVersion.ValueString(),
		}
	}

	if !data.OSVersionCheck.IsNull() && !data.OSVersionCheck.IsUnknown() {
		postureCheckReq.Checks.OsVersionCheck = &api.OSVersionCheck{}
		androidMinVersion, ok := data.OSVersionCheck.Attributes()["android_min_version"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.os_version_check.android_min_version expected to be types.String, found %T", data.OSVersionCheck.Attributes()["android_min_version"]))
			return postureCheckReq, ret
		}
		iosMinVersion, ok := data.OSVersionCheck.Attributes()["ios_min_version"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.os_version_check.ios_min_version expected to be types.String, found %T", data.OSVersionCheck.Attributes()["ios_min_version"]))
			return postureCheckReq, ret
		}
		darwinMinVersion, ok := data.OSVersionCheck.Attributes()["darwin_min_version"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.os_version_check.darwin_min_version expected to be types.String, found %T", data.OSVersionCheck.Attributes()["darwin_min_version"]))
			return postureCheckReq, ret
		}
		linuxMinKernelVersion, ok := data.OSVersionCheck.Attributes()["linux_min_kernel_version"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.os_version_check.linux_min_kernel_version expected to be types.String, found %T", data.OSVersionCheck.Attributes()["linux_min_kernel_version"]))
			return postureCheckReq, ret
		}
		windowsMinKernelVersion, ok := data.OSVersionCheck.Attributes()["windows_min_kernel_version"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.os_version_check.windows_min_kernel_version expected to be types.String, found %T", data.OSVersionCheck.Attributes()["windows_min_kernel_version"]))
			return postureCheckReq, ret
		}
		if !androidMinVersion.IsNull() && !androidMinVersion.IsUnknown() {
			postureCheckReq.Checks.OsVersionCheck.Android = &api.MinVersionCheck{
				MinVersion: androidMinVersion.ValueString(),
			}
		}
		if !iosMinVersion.IsNull() && !iosMinVersion.IsUnknown() {
			postureCheckReq.Checks.OsVersionCheck.Ios = &api.MinVersionCheck{
				MinVersion: iosMinVersion.ValueString(),
			}
		}
		if !darwinMinVersion.IsNull() && !darwinMinVersion.IsUnknown() {
			postureCheckReq.Checks.OsVersionCheck.Darwin = &api.MinVersionCheck{
				MinVersion: darwinMinVersion.ValueString(),
			}
		}
		if !linuxMinKernelVersion.IsNull() && !linuxMinKernelVersion.IsUnknown() {
			postureCheckReq.Checks.OsVersionCheck.Linux = &api.MinKernelVersionCheck{
				MinKernelVersion: linuxMinKernelVersion.ValueString(),
			}
		}
		if !windowsMinKernelVersion.IsNull() && !windowsMinKernelVersion.IsUnknown() {
			postureCheckReq.Checks.OsVersionCheck.Windows = &api.MinKernelVersionCheck{
				MinKernelVersion: windowsMinKernelVersion.ValueString(),
			}
		}
	}

	if !data.CertificateCheck.IsNull() && !data.CertificateCheck.IsUnknown() {
		cas, ok := data.CertificateCheck.Attributes()["ca_certificates"].(types.List)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.certificate_check.ca_certificates expected to be types.List, found %T", data.CertificateCheck.Attributes()["ca_certificates"]))
			return postureCheckReq, ret
		}
		check := &api.CertificateCheck{CaCertificates: []string{}}
		ret.Append(cas.ElementsAs(ctx, &check.CaCertificates, false)...)
		postureCheckReq.Checks.CertificateCheck = check
	}

	if !data.PeerNetworkRangeCheck.IsNull() && !data.PeerNetworkRangeCheck.IsUnknown() {
		action, ok := data.PeerNetworkRangeCheck.Attributes()["action"].(types.String)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.peer_network_range_check.action expected to be types.String, found %T", data.PeerNetworkRangeCheck.Attributes()["action"]))
			return postureCheckReq, ret
		}
		postureCheckReq.Checks.PeerNetworkRangeCheck = &api.PeerNetworkRangeCheck{
			Action: api.PeerNetworkRangeCheckAction(action.ValueString()),
		}
		ranges, ok := data.PeerNetworkRangeCheck.Attributes()["ranges"].(types.List)
		if !ok {
			ret.AddError("Unexpected Value", fmt.Sprintf("data.peer_network_range_check.ranges expected to be types.List, found %T", data.PeerNetworkRangeCheck.Attributes()["ranges"]))
			return postureCheckReq, ret
		}
		d := ranges.ElementsAs(ctx, &postureCheckReq.Checks.PeerNetworkRangeCheck.Ranges, false)
		ret.Append(d...)
	}

	if !data.ProcessCheck.IsNull() && !data.ProcessCheck.IsUnknown() {
		postureCheckReq.Checks.ProcessCheck = &api.ProcessCheck{}
		for i, v := range data.ProcessCheck.Elements() {
			vObj, ok := v.(types.Object)
			if !ok {
				ret.AddError("Unexpected Value", fmt.Sprintf("data.process_check[%d] expected to be types.Object, found %T", i, v))
				return postureCheckReq, ret
			}
			vLinuxPath, ok := vObj.Attributes()["linux_path"].(types.String)
			if !ok {
				ret.AddError("Unexpected Value", fmt.Sprintf("data.process_check[%d].linux_path expected to be types.String, found %T", i, vObj.Attributes()["linux_path"]))
				return postureCheckReq, ret
			}
			vMacPath, ok := vObj.Attributes()["mac_path"].(types.String)
			if !ok {
				ret.AddError("Unexpected Value", fmt.Sprintf("data.process_check[%d].mac_path expected to be types.String, found %T", i, vObj.Attributes()["mac_path"]))
				return postureCheckReq, ret
			}
			vWindowsPath, ok := vObj.Attributes()["windows_path"].(types.String)
			if !ok {
				ret.AddError("Unexpected Value", fmt.Sprintf("data.process_check[%d].windows_path expected to be types.String, found %T", i, vObj.Attributes()["windows_path"]))
				return postureCheckReq, ret
			}
			postureCheckReq.Checks.ProcessCheck.Processes = append(postureCheckReq.Checks.ProcessCheck.Processes, api.Process{
				LinuxPath:   vLinuxPath.ValueStringPointer(),
				MacPath:     vMacPath.ValueStringPointer(),
				WindowsPath: vWindowsPath.ValueStringPointer(),
			})
		}
	}

	return postureCheckReq, ret
}

func (r *PostureCheck) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data PostureCheckModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// The plan only warned about these (ModifyPlan); nothing is created.
	if resp.Diagnostics.Append(postureCheckPlanProblems(data)...); resp.Diagnostics.HasError() {
		return
	}

	postureCheckReq, d := postureCheckTerraformToAPI(ctx, data)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	postureCheck, err := r.client.PostureChecks.Create(ctx, postureCheckReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error creating postureCheck", err)
		return
	}

	resp.Diagnostics.Append(postureCheckAPIToTerraform(ctx, postureCheck, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *PostureCheck) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data PostureCheckModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	postureCheck, err := r.client.PostureChecks.Get(ctx, data.Id.ValueString())
	if err != nil {
		if netbird.IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		} else {
			addAPIError(&resp.Diagnostics, "Error getting PostureCheck", err)
		}
		return
	}

	resp.Diagnostics.Append(postureCheckAPIToTerraform(ctx, postureCheck, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *PostureCheck) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data PostureCheckModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// The plan only warned about these (ModifyPlan); an in-place update
	// stops before writing anything.
	if resp.Diagnostics.Append(postureCheckPlanProblems(data)...); resp.Diagnostics.HasError() {
		return
	}

	if data.Id.ValueString() == "" {
		r.Create(ctx, resource.CreateRequest{Config: req.Config, Plan: req.Plan, ProviderMeta: req.ProviderMeta}, (*resource.CreateResponse)(resp))
		return
	}

	if guardFromRead(ctx, "netbird_posture_check", "posture check", req, &resp.Diagnostics, postureCheckGuardOptions, func(live *PostureCheckModel) (diag.Diagnostics, error) {
		check, err := r.client.PostureChecks.Get(ctx, live.Id.ValueString())
		if err != nil {
			return nil, err
		}
		return postureCheckAPIToTerraform(ctx, check, live), nil
	}) {
		return
	}

	postureCheckReq, d := postureCheckTerraformToAPI(ctx, data)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}

	postureCheck, err := r.client.PostureChecks.Update(ctx, data.Id.ValueString(), postureCheckReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Error updating PostureCheck", err)
		return
	}

	resp.Diagnostics.Append(postureCheckAPIToTerraform(ctx, postureCheck, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *PostureCheck) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data PostureCheckModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.PostureChecks.Delete(ctx, data.Id.ValueString())
	if err = deleteError(err); err != nil {
		addAPIError(&resp.Diagnostics, "Error deleting PostureCheck", err)
	}
}

func (r *PostureCheck) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPassthrough(ctx, req, resp)
}

// versionRegexp is go-version's pattern, unanchored: a value with a version
// in it passes, and the plan checks what NetBird parses.
var versionRegexp = regexp.MustCompile(version.VersionRegexpRaw)

// versionLike refuses a value without a version in it. Its message, unlike
// stringvalidator.RegexMatches, does not show the value, which may be
// sensitive.
type versionLike struct{}

func (versionLike) Description(context.Context) string { return "must contain a version" }

func (v versionLike) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (versionLike) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() || versionRegexp.MatchString(req.ConfigValue.ValueString()) {
		return
	}
	resp.Diagnostics.AddAttributeError(req.Path, "Invalid NetBird Version",
		fmt.Sprintf("Attribute %s must contain a version.", req.Path))
}

// countryCodeRegexp is two letters, ISO 3166-1 alpha-2.
var countryCodeRegexp = regexp.MustCompile("^[a-zA-Z]{2}$")

// postureCountryCode refuses a country code that is not two letters, like the
// stringvalidator.RegexMatches it replaces, without showing the value, which
// may be sensitive.
type postureCountryCode struct{}

func (postureCountryCode) Description(context.Context) string {
	return "country code must be 2 letters (ISO 3166-1 alpha-2 format)"
}

func (v postureCountryCode) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (postureCountryCode) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() || countryCodeRegexp.MatchString(req.ConfigValue.ValueString()) {
		return
	}
	resp.Diagnostics.AddAttributeError(req.Path, "Invalid country code",
		fmt.Sprintf("Attribute %s must be 2 letters (ISO 3166-1 alpha-2 format).", req.Path))
}

// oneOfQuiet accepts one of the given values, like stringvalidator.OneOf,
// whose message shows the value given; this one names only the attribute
// and the allowed values, as the value may be sensitive.
type oneOfQuiet []string

func (v oneOfQuiet) Description(context.Context) string {
	return fmt.Sprintf("value must be one of: %q", []string(v))
}

func (v oneOfQuiet) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (v oneOfQuiet) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() || slices.Contains(v, req.ConfigValue.ValueString()) {
		return
	}
	resp.Diagnostics.AddAttributeError(req.Path, "Invalid Attribute Value Match",
		fmt.Sprintf("Attribute %s value must be one of: %q.", req.Path, []string(v)))
}

// certificateCheckTypes are the attributes of certificate_check.
var certificateCheckTypes = map[string]attr.Type{"ca_certificates": types.ListType{ElemType: types.StringType}}

// pemCertificate accepts what the management server accepts as one CA entry.
type pemCertificate struct{}

func (pemCertificate) Description(context.Context) string {
	return "must contain PEM-encoded CA certificates"
}

func (v pemCertificate) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (pemCertificate) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	// The management server's own parser: a list entry may hold several
	// CERTIFICATE blocks; blocks with PEM headers or of other types are skipped.
	if _, err := certposture.ParseCAs([]string{req.ConfigValue.ValueString()}); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid CA certificate",
			"Expected PEM-encoded CA certificates (blocks of type CERTIFICATE without headers).")
	}
}

// ValidateConfig requires ca_certificates in a present certificate_check block;
// the server refuses a certificate check without CAs.
func (r *PostureCheck) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var data PostureCheckModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() || data.CertificateCheck.IsNull() || data.CertificateCheck.IsUnknown() {
		return
	}
	if cas, ok := data.CertificateCheck.Attributes()["ca_certificates"].(types.List); ok && cas.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("certificate_check").AtName("ca_certificates"), "CA certificates required",
			"A certificate_check block needs at least one CA certificate in ca_certificates.")
	}
}

// ModifyPlan warns at plan time about what NetBird's validation refuses
// (management/server/posture, Checks.Validate and each check's Validate,
// v0.84.1 and v0.85.2), and Create and Update refuse it before writing
// (#218). It checks the final plan, after ignore_changes, which is what the
// request sends. The plan never fails on these rules: Terraform plans a
// -replace or replace_triggered_by first as an update, and the refresh
// before a destroy may plan a create for a replaced, tainted, missing or
// not yet imported posture check, and the provider cannot tell either from
// a real update or create. A destroy is not checked, and a value known only
// at apply passes; NetBird remains the backstop.
func (r *PostureCheck) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var data PostureCheckModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for _, d := range postureCheckPlanProblems(data) {
		// NetBird accepts an empty path; the provider refuses it, as it
		// does not read back.
		stop := " The apply stops before writing a posture check NetBird would refuse."
		if d.Summary() == emptyProcessPath || d.Summary() == emptyCityName {
			stop = " The provider stops the apply before writing this posture check."
		}
		detail := d.Detail() + stop + " A replacement that creates such a posture check destroys the current one first unless create_before_destroy is set."
		if wp, ok := d.(diag.DiagnosticWithPath); ok {
			resp.Diagnostics.AddAttributeWarning(wp.Path(), d.Summary(), detail)
		} else {
			resp.Diagnostics.AddWarning(d.Summary(), detail)
		}
	}
}

// postureCheckPlanProblems lists what NetBird refuses in a planned posture
// check: no check at all; a present block without a field its check needs
// (min_version, an OS of os_version_check, action and locations or ranges);
// a process without a path, and an empty path or city, which NetBird reads
// back as left out; a version go-version does not parse
// (isVersionValid) and a range netip.ParsePrefix does not
// (toPeerNetworkRangeCheck).
func postureCheckPlanProblems(data PostureCheckModel) diag.Diagnostics {
	var diags diag.Diagnostics
	blocks := []types.Object{data.NetbirdVersionCheck, data.OSVersionCheck, data.GeoLocationCheck, data.PeerNetworkRangeCheck, data.CertificateCheck}
	anyCheck := data.ProcessCheck.IsUnknown() || len(data.ProcessCheck.Elements()) > 0
	for _, b := range blocks {
		anyCheck = anyCheck || !b.IsNull()
	}
	if !anyCheck {
		diags.AddError("Posture check without checks",
			"A posture check needs at least one check: netbird_version_check, os_version_check, geo_location_check, peer_network_range_check, certificate_check or process_check.")
	}
	required := func(block types.Object, name string, attrs ...string) {
		if block.IsNull() || block.IsUnknown() {
			return
		}
		for _, a := range attrs {
			if v, ok := block.Attributes()[a]; ok && v.IsNull() {
				diags.AddAttributeError(path.Root(name).AtName(a), "Required in "+name,
					fmt.Sprintf("%s needs %s: NetBird refuses the posture check without it.", name, a))
			}
		}
	}
	required(data.NetbirdVersionCheck, "netbird_version_check", "min_version")
	required(data.GeoLocationCheck, "geo_location_check", "action", "locations")
	required(data.PeerNetworkRangeCheck, "peer_network_range_check", "action", "ranges")
	if os := data.OSVersionCheck; !os.IsNull() && !os.IsUnknown() && allNull(os.Attributes()) {
		diags.AddAttributeError(path.Root("os_version_check"), "OS required in os_version_check",
			"os_version_check needs at least one OS: android_min_version, ios_min_version, darwin_min_version, linux_min_kernel_version or windows_min_kernel_version.")
	}
	versions := func(block types.Object, name string) {
		if block.IsNull() || block.IsUnknown() {
			return
		}
		for a, v := range block.Attributes() {
			s, ok := v.(types.String)
			if !ok || s.IsNull() || s.IsUnknown() {
				continue
			}
			if _, err := version.NewVersion(s.ValueString()); err != nil {
				diags.AddAttributeError(path.Root(name).AtName(a), "Invalid version",
					fmt.Sprintf("%s.%s is not a version NetBird accepts.", name, a))
			}
		}
	}
	versions(data.NetbirdVersionCheck, "netbird_version_check")
	versions(data.OSVersionCheck, "os_version_check")
	if nr := data.PeerNetworkRangeCheck; !nr.IsNull() && !nr.IsUnknown() {
		if ranges, ok := nr.Attributes()["ranges"].(types.List); ok && !ranges.IsNull() && !ranges.IsUnknown() {
			for i, e := range ranges.Elements() {
				s, ok := e.(types.String)
				if !ok || s.IsNull() || s.IsUnknown() {
					continue
				}
				if _, err := netip.ParsePrefix(s.ValueString()); err != nil {
					diags.AddAttributeError(path.Root("peer_network_range_check").AtName("ranges").AtListIndex(i), "Invalid range",
						fmt.Sprintf("peer_network_range_check.ranges[%d] is not a CIDR range NetBird accepts.", i))
				}
			}
		}
	}
	if geo := data.GeoLocationCheck; !geo.IsNull() && !geo.IsUnknown() {
		if locations, ok := geo.Attributes()["locations"].(types.List); ok && !locations.IsNull() && !locations.IsUnknown() {
			for i, e := range locations.Elements() {
				l, ok := e.(types.Object)
				if !ok || l.IsNull() || l.IsUnknown() {
					continue
				}
				// NetBird stores a city as a string and leaves out an
				// empty one when it answers, so a "" sent reads back null
				// (#244).
				if c, ok := l.Attributes()["city_name"].(types.String); ok && !c.IsNull() && !c.IsUnknown() && c.ValueString() == "" {
					diags.AddAttributeError(path.Root("geo_location_check").AtName("locations").AtListIndex(i).AtName("city_name"), emptyCityName,
						fmt.Sprintf("geo_location_check.locations[%d].city_name is empty: leave the city out for the whole country. NetBird reads an empty city back as left out.", i))
				}
			}
		}
	}
	if data.ProcessCheck.IsUnknown() {
		return diags
	}
	for i, e := range data.ProcessCheck.Elements() {
		p, ok := e.(types.Object)
		if !ok || p.IsNull() || p.IsUnknown() {
			continue
		}
		hasPath := false
		for _, name := range []string{"linux_path", "mac_path", "windows_path"} {
			s, ok := p.Attributes()[name].(types.String)
			hasPath = hasPath || ok && (s.IsUnknown() || !s.IsNull() && s.ValueString() != "")
			// NetBird stores a path as a string and reports "" for a path
			// left out too, so a "" sent reads back null (#227).
			if ok && !s.IsNull() && !s.IsUnknown() && s.ValueString() == "" {
				diags.AddAttributeError(path.Root("process_check").AtListIndex(i).AtName(name), emptyProcessPath,
					fmt.Sprintf("process_check[%d].%s is empty: leave the path out for no path. NetBird reads an empty path back as left out.", i, name))
			}
		}
		if !hasPath {
			diags.AddAttributeError(path.Root("process_check").AtListIndex(i), "Path required in process_check",
				fmt.Sprintf("process_check[%d] needs a path: linux_path, mac_path or windows_path. NetBird refuses a process without one.", i))
		}
	}
	return diags
}

// emptyProcessPath and emptyCityName are the summaries of the provider's own
// rules for an empty process path and an empty city, which NetBird accepts
// but reports back as left out.
const (
	emptyProcessPath = "Empty process path"
	emptyCityName    = "Empty city name"
)

// allNull reports whether every value is null; an unknown one is not.
func allNull(values map[string]attr.Value) bool {
	for _, v := range values {
		if !v.IsNull() {
			return false
		}
	}
	return true
}
