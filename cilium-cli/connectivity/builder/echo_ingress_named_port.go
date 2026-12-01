// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package builder

import (
	_ "embed"

	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	"github.com/cilium/cilium/cilium-cli/connectivity/tests"
)

//go:embed manifests/echo-ingress-named-port.yaml
var echoIngressNamedPortPolicyYAML string

type echoIngressNamedPort struct{}

func (t echoIngressNamedPort) build(ct *check.ConnectivityTest, _ map[string]string) {
	// This policy allows ingress to echo on named port http-8080 only from client with label 'other:client'.
	newTest("echo-ingress-named-port", ct).
		WithCiliumPolicy(echoIngressNamedPortPolicyYAML).
		WithScenarios(tests.PodToPod()).
		WithExpectations(func(a *check.Action) (egress, ingress check.Result) {
			if a.Destination().HasLabel("kind", "echo") && !a.Source().HasLabel("other", "client") {
				// TCP handshake fails both in egress and ingress when
				// L3/L4 policy drops at either location.
				return check.ResultDropCurlTimeout, check.ResultDropCurlTimeout
			}
			return check.ResultOK, check.ResultOK
		})
}
