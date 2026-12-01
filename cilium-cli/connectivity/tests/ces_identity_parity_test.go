// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tests

import (
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	ciliumv2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

func testConnectivityPod(name, kind string, ips ...string) check.Pod {
	podIPs := make([]corev1.PodIP, 0, len(ips))
	for _, ip := range ips {
		podIPs = append(podIPs, corev1.PodIP{IP: ip})
	}
	return check.NewPod(nil, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "cilium-test",
			Labels: map[string]string{
				"name":                       name,
				"kind":                       kind,
				check.IgnoredTestPodLabelKey: "true",
			},
		},
		Status: corev1.PodStatus{PodIPs: podIPs},
	}, "http", "/", 8080)
}

func TestValidateCoreEndpoint(t *testing.T) {
	echoPod := testConnectivityPod("echo-same-node-abc", "echo", "10.0.0.2", "fd00::2")

	validCEP := ciliumv2alpha1.CoreCiliumEndpoint{
		Name:       "echo-same-node-abc",
		IdentityID: 1234,
		Networking: &ciliumv2.EndpointNetworking{
			Addressing: ciliumv2.AddressPairList{{IPV4: "10.0.0.2", IPV6: "fd00::2"}},
		},
		NamedPorts: models.NamedPorts{
			{Name: "http-8080", Port: 8080, Protocol: models.PortProtocolTCP},
			{Name: "dns-53", Port: 53, Protocol: models.PortProtocolTCP},
			{Name: "dns-udp-53", Port: 53, Protocol: models.PortProtocolUDP},
		},
	}
	require.NoError(t, validateCoreEndpoint(echoPod, validCEP))

	missingIP := validCEP
	missingIP.Networking = &ciliumv2.EndpointNetworking{
		Addressing: ciliumv2.AddressPairList{{IPV4: "10.0.0.2"}},
	}
	require.ErrorContains(t, validateCoreEndpoint(echoPod, missingIP), "pod IP fd00::2 missing")

	missingPort := validCEP
	missingPort.NamedPorts = models.NamedPorts{
		{Name: "http-8080", Port: 8080, Protocol: models.PortProtocolTCP},
	}
	require.ErrorContains(t, validateCoreEndpoint(echoPod, missingPort), "missing named port")

	zeroID := validCEP
	zeroID.IdentityID = 0
	require.ErrorContains(t, validateCoreEndpoint(echoPod, zeroID), "non-zero identity ID")
}

func TestValidateCiliumIdentity(t *testing.T) {
	echoPod := testConnectivityPod("echo-same-node-abc", "echo", "10.0.0.2")

	cid := &ciliumv2.CiliumIdentity{
		ObjectMeta: metav1.ObjectMeta{Name: "1234"},
		SecurityLabels: map[string]string{
			"k8s:io.kubernetes.pod.namespace": "cilium-test",
			"k8s:kind":                        "echo",
			"k8s:name":                        "echo-same-node-abc",
			"gen:io.cilium.k8s.named-ports":   "dns-53.TCP.53_dns-udp-53.UDP.53_http-8080.TCP.8080",
		},
	}
	require.NoError(t, validateCiliumIdentity(echoPod, cid, true))

	cidWithIgnored := cid.DeepCopy()
	cidWithIgnored.SecurityLabels["k8s:"+check.IgnoredTestPodLabelKey] = "true"
	require.NoError(t, validateCiliumIdentity(echoPod, cidWithIgnored, false))
	require.ErrorContains(t, validateCiliumIdentity(echoPod, cidWithIgnored, true), "expected filtered label")

	cidMissingNamedPorts := cid.DeepCopy()
	delete(cidMissingNamedPorts.SecurityLabels, "gen:io.cilium.k8s.named-ports")
	require.ErrorContains(t, validateCiliumIdentity(echoPod, cidMissingNamedPorts, true), "missing gen:io.cilium.k8s.named-ports")
}
