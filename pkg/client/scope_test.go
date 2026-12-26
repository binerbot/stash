// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"testing"
)

// TokenWithResources is an unsigned token whose resources claim is the
// value given: a list, or a string.
func tokenWithResources(t *testing.T, resources any) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"resources": resources})
	if err != nil {
		t.Fatal(err)
	}
	return "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func TestParseScope(t *testing.T) {
	t.Parallel()
	repository := ParseScope(tokenWithResources(t, []string{
		"repository://0f6c", "stash://acme/attestations/project:widgets", "stash://acme/attestations/project:gadgets",
		"stash://acme/attestations/project:widgets", "stash://acme/policies/_", "stash://globex/attestations/_",
	}))
	if got := repository.Orgs(); !slices.Equal(got, []string{"acme", "globex"}) {
		t.Errorf("orgs = %v", got)
	}
	if got := repository.Namespaces("acme"); !slices.Equal(got, []string{"project:widgets", "project:gadgets"}) {
		t.Errorf("acme's namespaces = %v", got)
	}
	if got := repository.Namespaces("globex"); !slices.Equal(got, []string{DefaultNamespace}) {
		t.Errorf("globex's namespaces = %v", got)
	}
	if repository.Whole("acme") {
		t.Error("a token that names namespaces reaches the whole store")
	}

	// A person's token reaches the whole store; the claim may be one string.
	person := ParseScope(tokenWithResources(t, "stash://acme stash://globex"))
	if !person.Whole("acme") || !person.Whole("globex") || len(person.Namespaces("acme")) != 0 {
		t.Errorf("a person's scope = %+v", person)
	}

	for name, token := range map[string]string{
		"not a token": "opaque", "no claim": "e30.e30.sig", "not base64": "a.!!.c",
		"nothing of the store": tokenWithResources(t, []string{"repository://0f6c"}),
	} {
		if scope := ParseScope(token); len(scope.Orgs()) != 0 {
			t.Errorf("%s: scope %+v, want none", name, scope)
		}
	}
}
