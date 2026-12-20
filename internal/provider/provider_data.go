// Copyright (c) HashiCorp, Inc.

package provider

import (
	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
)

// providerData is what Configure hands to every resource and data source:
// the client, and the redactor for text the server writes into an answer,
// which holds the secrets this provider configuration carries. It lives as
// long as the configured provider; an alias has its own.
type providerData struct {
	client   *netbird.Client
	redactor redactor
}

// redactor makes a text the server wrote into an answer printable before a
// resource shows it, as the API client does for NetBird's error messages.
type redactor struct {
	secrets []string
}

// text is s as serverText makes it printable; ok is false when it is
// withheld.
func (r redactor) text(s string) (string, bool) {
	return serverText(r.secrets, s)
}

// providerClient is the client of the provider data Configure handed over.
func providerClient(v any) (*netbird.Client, bool) {
	pd, ok := v.(*providerData)
	if !ok || pd == nil {
		return nil, false
	}
	return pd.client, true
}
