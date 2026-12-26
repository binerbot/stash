// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/carabiner-dev/stash/pkg/client"
)

func scopeOf(t *testing.T, resources ...string) *client.Scope {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"resources": resources})
	if err != nil {
		t.Fatal(err)
	}
	return client.ParseScope("e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig")
}

func TestPushTargets(t *testing.T) {
	t.Parallel()
	const (
		acme      = "acme"
		nsWidgets = "project:widgets"
		nsGadgets = "project:gadgets"
		nsAny     = "anything"
		widgets   = "stash://" + acme + "/attestations/" + nsWidgets
		gadgets   = "stash://" + acme + "/attestations/" + nsGadgets
		dflt      = "stash://" + acme + "/attestations/_"
	)
	for name, tc := range map[string]struct {
		scope *client.Scope
		org   string
		asked []string
		want  []string
		err   string
	}{
		"one namespace in the token":      {scope: scopeOf(t, widgets), want: []string{nsWidgets}},
		"several, the default among them": {scope: scopeOf(t, widgets, dflt, gadgets), want: []string{"_"}},
		"several without the default":     {scope: scopeOf(t, widgets, gadgets), err: "name where to push"},
		"the whole store":                 {scope: scopeOf(t, "stash://acme"), want: []string{"_"}},
		"the whole store and a namespace": {scope: scopeOf(t, "stash://acme", widgets), want: []string{"_"}},
		"a token that says nothing":       {scope: scopeOf(t), org: acme, want: []string{"_"}},
		"nothing said and no org":         {scope: scopeOf(t), err: "organization ID is required"},
		"several organizations":           {scope: scopeOf(t, widgets, "stash://globex/attestations/_"), err: "name one with --org"},
		"another organization's token":    {scope: scopeOf(t, widgets), org: "globex", want: []string{"_"}},

		"asked for, and in the token":   {scope: scopeOf(t, widgets, gadgets), asked: []string{nsGadgets, nsWidgets, nsGadgets}, want: []string{nsGadgets, nsWidgets}},
		"asked for, not in the token":   {scope: scopeOf(t, widgets), asked: []string{nsWidgets, "project:other"}, err: "does not reach project:other"},
		"the default, not in the token": {scope: scopeOf(t, widgets), asked: []string{""}, err: "does not reach _"},
		"the default, by either name":   {scope: scopeOf(t, widgets, dflt), asked: []string{"", "_"}, want: []string{"_"}},
		"asked for of the whole store":  {scope: scopeOf(t, "stash://acme"), asked: []string{nsAny}, want: []string{nsAny}},
		"asked for of a silent token":   {scope: scopeOf(t), org: acme, asked: []string{nsAny}, want: []string{nsAny}},
	} {
		org, got, err := pushTargets(tc.scope, tc.org, tc.asked)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: error %v, want one saying %q", name, err, tc.err)
			}
			continue
		}
		wantOrg := tc.org
		if wantOrg == "" {
			wantOrg = acme
		}
		if err != nil || org != wantOrg || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %s %v, %v; want %s %v", name, org, got, err, wantOrg, tc.want)
		}
	}
}
