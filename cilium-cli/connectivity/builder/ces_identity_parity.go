// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package builder

import (
	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	"github.com/cilium/cilium/cilium-cli/connectivity/tests"
	"github.com/cilium/cilium/cilium-cli/utils/features"
)

type cesIdentityParity struct{}

func (t cesIdentityParity) build(ct *check.ConnectivityTest, _ map[string]string) {
	newTest("ces-identity-parity", ct).
		WithFeatureRequirements(features.RequireEnabled(features.IdentityManagementMode)).
		WithScenarios(tests.CESIdentityParity())
}
