// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// DefaultNamespace is the name of the store's default namespace, which an
// empty namespace also means.
const DefaultNamespace = "_"

const (
	resourceScheme        = "stash://"
	attestationsContainer = "attestations"
)

// Scope is what a token says of the store it reaches, read from its
// resources claim: stash://<org> is an organization's whole store, and
// stash://<org>/attestations/<namespace> one namespace of it. It is read
// to choose where to look, never to decide what is allowed: the token is
// not verified here, and the server is what refuses.
type Scope struct {
	// whole are the organizations whose whole store the token reaches.
	whole []string
	// namespaces are the namespaces it names, in the order it names them.
	namespaces []ScopedNamespace
}

// ScopedNamespace is one namespace of an organization's store.
type ScopedNamespace struct {
	Org, Namespace string
}

// NormalizeNamespace is a namespace's one name: the default namespace is
// "_", whether written so or left empty.
func NormalizeNamespace(namespace string) string {
	if namespace == "" {
		return DefaultNamespace
	}
	return namespace
}

// ParseScope reads the scope of a token. A token that is not a JWT, or
// names no resource of the store, has an empty scope: nothing is known of
// where it reaches.
func ParseScope(token string) *Scope {
	scope := &Scope{}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return scope
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return scope
	}
	var claims struct {
		Resources json.RawMessage `json:"resources"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || len(claims.Resources) == 0 {
		return scope
	}
	// The claim is a list, or one string of resources separated by spaces.
	var resources []string
	if err := json.Unmarshal(claims.Resources, &resources); err != nil {
		var joined string
		if err := json.Unmarshal(claims.Resources, &joined); err != nil {
			return scope
		}
		resources = strings.Fields(joined)
	}
	for _, resource := range resources {
		rest, ok := strings.CutPrefix(resource, resourceScheme)
		if !ok || rest == "" {
			continue
		}
		org, path, _ := strings.Cut(rest, "/")
		if org == "" {
			continue
		}
		if path == "" {
			if !slices.Contains(scope.whole, org) {
				scope.whole = append(scope.whole, org)
			}
			continue
		}
		container, namespace, _ := strings.Cut(path, "/")
		if container != attestationsContainer || namespace == "" {
			continue
		}
		if unescaped, err := url.PathUnescape(namespace); err == nil {
			namespace = unescaped
		}
		named := ScopedNamespace{Org: org, Namespace: NormalizeNamespace(namespace)}
		if !slices.Contains(scope.namespaces, named) {
			scope.namespaces = append(scope.namespaces, named)
		}
	}
	return scope
}

// Orgs are the organizations the token reaches, whole or by a namespace,
// in the order it names them.
func (s *Scope) Orgs() []string {
	orgs := slices.Clone(s.whole)
	for _, named := range s.namespaces {
		if !slices.Contains(orgs, named.Org) {
			orgs = append(orgs, named.Org)
		}
	}
	return orgs
}

// Whole reports whether the token reaches an organization's whole store.
func (s *Scope) Whole(org string) bool {
	return slices.Contains(s.whole, org)
}

// Namespaces are the namespaces of an organization the token names.
func (s *Scope) Namespaces(org string) []string {
	var out []string
	for _, named := range s.namespaces {
		if named.Org == org {
			out = append(out, named.Namespace)
		}
	}
	return out
}
