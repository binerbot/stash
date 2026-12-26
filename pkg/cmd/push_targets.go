// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/carabiner-dev/stash/pkg/client"
)

// pushTargets says where a push goes: the organization, and the
// namespaces of its store, each by its one name (the default is "_").
//
// The organization is the one given, or the one the token reaches when it
// reaches one.
//
// Namespaces that are asked for are where it goes. A token that names the
// namespaces it reaches must name every one of them: the push is refused
// here, before anything is sent, and not half done at the server.
//
// With none asked for, a token that names namespaces says where:
//
//   - one namespace: there;
//   - several, the default among them: the default;
//   - several without the default: nowhere, and the caller is asked.
//
// A token that reaches several namespaces is not a wish to write to all of
// them. One that names none (it reaches the whole store, or says nothing)
// goes to the default namespace.
func pushTargets(scope *client.Scope, org string, asked []string) (orgID string, namespaces []string, err error) {
	if org == "" {
		switch orgs := scope.Orgs(); len(orgs) {
		case 0:
			return "", nil, errors.New("organization ID is required (use --org flag or STASH_ORG environment variable)")
		case 1:
			org = orgs[0]
		default:
			return "", nil, fmt.Errorf("the token reaches several organizations (%s): name one with --org", strings.Join(orgs, ", "))
		}
	}
	named := scope.Namespaces(org)
	// A token that also reaches the whole store is held to no list.
	scoped := len(named) > 0 && !scope.Whole(org)

	if len(asked) > 0 {
		var targets, outside []string
		for _, namespace := range asked {
			namespace = client.NormalizeNamespace(namespace)
			if slices.Contains(targets, namespace) {
				continue
			}
			targets = append(targets, namespace)
			if scoped && !slices.Contains(named, namespace) {
				outside = append(outside, namespace)
			}
		}
		if len(outside) > 0 {
			return "", nil, fmt.Errorf("the token does not reach %s of %s: it reaches %s",
				strings.Join(outside, ", "), org, strings.Join(named, ", "))
		}
		return org, targets, nil
	}

	switch {
	case !scoped:
		return org, []string{client.DefaultNamespace}, nil
	case len(named) == 1:
		return org, named, nil
	case slices.Contains(named, client.DefaultNamespace):
		return org, []string{client.DefaultNamespace}, nil
	}
	return "", nil, fmt.Errorf("the token reaches several namespaces of %s (%s): name where to push with --namespace, once for each",
		org, strings.Join(named, ", "))
}
