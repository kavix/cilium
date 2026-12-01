// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tests

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	"github.com/cilium/cilium/cilium-cli/utils/features"
	ciliumio "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	ciliumv2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/labels"
)

// CESIdentityParity validates CiliumIdentity security labels, named-port
// identity labels, identity-label filtering, and CiliumEndpoint /
// CiliumEndpointSlice publication for connectivity test pods.
func CESIdentityParity() check.Scenario {
	return &cesIdentityParity{
		ScenarioBase: check.NewScenarioBase(),
	}
}

type cesIdentityParity struct {
	check.ScenarioBase
}

func (s *cesIdentityParity) Name() string {
	return "ces-identity-parity"
}

func (s *cesIdentityParity) Run(ctx context.Context, t *check.Test) {
	ct := t.Context()
	checkCES := ct.Features[features.CiliumEndpointSlice].Enabled
	checkCEP := !ct.Features[features.DisableEndpointCRD].Enabled
	customLabelFilter := ct.Features[features.IdentityLabelFilter].Enabled

	for _, client := range ct.Clients() {
		pods := collectClusterPods(client.ClusterName(), ct.ClientPods(), ct.EchoPods())
		if len(pods) == 0 {
			continue
		}

		cidList, err := client.ListCiliumIdentities(ctx)
		if err != nil {
			t.Fatalf("[%s] Failed to list CiliumIdentities: %v", client.ClusterName(), err)
		}
		cidByID := indexCiliumIdentities(cidList)

		var cesByPod map[string]ciliumv2alpha1.CoreCiliumEndpoint
		if checkCES {
			cesList, err := client.ListCiliumEndpointSlices(ctx, metav1.ListOptions{})
			if err != nil {
				t.Fatalf("[%s] Failed to list CiliumEndpointSlices: %v", client.ClusterName(), err)
			}
			cesByPod = indexCoreEndpoints(cesList)
		}

		var cepByPod map[string]ciliumv2.CiliumEndpoint
		if checkCEP {
			cepList, err := client.ListCiliumEndpoints(ctx, ct.Params().TestNamespace, metav1.ListOptions{})
			if err != nil {
				t.Fatalf("[%s] Failed to list CiliumEndpoints: %v", client.ClusterName(), err)
			}
			cepByPod = indexCiliumEndpoints(cepList)
		}

		for _, pod := range pods {
			var id int64
			if checkCES {
				cep, ok := cesByPod[pod.Name()]
				if !ok {
					t.Fatalf("[%s] Pod %s not published in any CiliumEndpointSlice", client.ClusterName(), pod.Name())
				}
				if err := validateCoreEndpoint(pod, cep); err != nil {
					t.Fatalf("[%s] Invalid CiliumEndpointSlice entry for %s: %v", client.ClusterName(), pod.Name(), err)
				}
				id = cep.IdentityID
			}

			if checkCEP {
				cep, ok := cepByPod[pod.Name()]
				if !ok {
					t.Fatalf("[%s] Pod %s has no CiliumEndpoint", client.ClusterName(), pod.Name())
				}
				if err := validateCiliumEndpoint(pod, cep); err != nil {
					t.Fatalf("[%s] Invalid CiliumEndpoint for %s: %v", client.ClusterName(), pod.Name(), err)
				}
				if id != 0 && cep.Status.Identity.ID != id {
					t.Fatalf("[%s] Identity mismatch for %s: CES has %d, CEP has %d", client.ClusterName(), pod.Name(), id, cep.Status.Identity.ID)
				}
				id = cep.Status.Identity.ID
			}

			if id <= 0 {
				t.Fatalf("[%s] Pod %s resolved to invalid identity ID %d", client.ClusterName(), pod.Name(), id)
			}

			cid, ok := cidByID[strconv.FormatInt(id, 10)]
			if !ok {
				t.Fatalf("[%s] CiliumIdentity %d referenced by pod %s does not exist", client.ClusterName(), id, pod.Name())
			}

			if err := validateCiliumIdentity(pod, cid, customLabelFilter); err != nil {
				t.Fatalf("[%s] Invalid CiliumIdentity %d for pod %s: %v", client.ClusterName(), id, pod.Name(), err)
			}
		}
	}
}

func collectClusterPods(clusterName string, podMaps ...map[string]check.Pod) []check.Pod {
	var pods []check.Pod
	for _, m := range podMaps {
		for _, pod := range m {
			if pod.Pod.Spec.HostNetwork {
				continue
			}
			if pod.K8sClient != nil && pod.K8sClient.ClusterName() != clusterName {
				continue
			}
			pods = append(pods, pod)
		}
	}
	slices.SortFunc(pods, func(a, b check.Pod) int {
		return strings.Compare(a.Name(), b.Name())
	})
	return pods
}

func indexCiliumIdentities(list *ciliumv2.CiliumIdentityList) map[string]*ciliumv2.CiliumIdentity {
	res := make(map[string]*ciliumv2.CiliumIdentity, len(list.Items))
	for i := range list.Items {
		cid := &list.Items[i]
		res[cid.Name] = cid
	}
	return res
}

func indexCoreEndpoints(list *ciliumv2alpha1.CiliumEndpointSliceList) map[string]ciliumv2alpha1.CoreCiliumEndpoint {
	res := make(map[string]ciliumv2alpha1.CoreCiliumEndpoint)
	for _, ces := range list.Items {
		for _, cep := range ces.Endpoints {
			res[ces.Namespace+"/"+cep.Name] = cep
		}
	}
	return res
}

func indexCiliumEndpoints(list *ciliumv2.CiliumEndpointList) map[string]ciliumv2.CiliumEndpoint {
	res := make(map[string]ciliumv2.CiliumEndpoint, len(list.Items))
	for _, cep := range list.Items {
		res[cep.Namespace+"/"+cep.Name] = cep
	}
	return res
}

func validateCoreEndpoint(pod check.Pod, cep ciliumv2alpha1.CoreCiliumEndpoint) error {
	if cep.IdentityID <= 0 {
		return fmt.Errorf("expected non-zero identity ID, got %d", cep.IdentityID)
	}
	if err := validateEndpointNetworking(pod, cep.Networking); err != nil {
		return err
	}
	if pod.HasLabel("kind", "echo") {
		if err := validateEchoNamedPorts(cep.NamedPorts); err != nil {
			return err
		}
	}
	return nil
}

func validateCiliumEndpoint(pod check.Pod, cep ciliumv2.CiliumEndpoint) error {
	if cep.Status.Identity == nil || cep.Status.Identity.ID <= 0 {
		return fmt.Errorf("expected non-zero status identity ID")
	}
	if err := validateEndpointNetworking(pod, cep.Status.Networking); err != nil {
		return err
	}
	if pod.HasLabel("kind", "echo") {
		if err := validateEchoNamedPorts(cep.Status.NamedPorts); err != nil {
			return err
		}
	}
	return nil
}

func validateEndpointNetworking(pod check.Pod, net *ciliumv2.EndpointNetworking) error {
	if net == nil || len(net.Addressing) == 0 {
		return fmt.Errorf("missing networking addressing")
	}

	publishedIPs := make(map[string]struct{}, len(net.Addressing)*2)
	for _, pair := range net.Addressing {
		if pair.IPV4 != "" {
			publishedIPs[pair.IPV4] = struct{}{}
		}
		if pair.IPV6 != "" {
			publishedIPs[pair.IPV6] = struct{}{}
		}
	}

	for _, podIP := range pod.Pod.Status.PodIPs {
		if _, ok := publishedIPs[podIP.IP]; !ok {
			return fmt.Errorf("pod IP %s missing from endpoint networking %v", podIP.IP, slices.Collect(maps.Keys(publishedIPs)))
		}
	}
	return nil
}

func validateEchoNamedPorts(namedPorts models.NamedPorts) error {
	expected := map[string]struct {
		port  uint16
		proto string
	}{
		"http-8080":  {port: 8080, proto: models.PortProtocolTCP},
		"dns-53":     {port: 53, proto: models.PortProtocolTCP},
		"dns-udp-53": {port: 53, proto: models.PortProtocolUDP},
	}

	found := make(map[string]*models.Port, len(namedPorts))
	for _, np := range namedPorts {
		if np != nil {
			found[np.Name] = np
		}
	}

	for name, exp := range expected {
		got, ok := found[name]
		if !ok {
			return fmt.Errorf("missing named port %q", name)
		}
		if got.Port != exp.port || got.Protocol != exp.proto {
			return fmt.Errorf("named port %q mismatch: got %s/%d, want %s/%d", name, got.Protocol, got.Port, exp.proto, exp.port)
		}
	}
	return nil
}

func validateCiliumIdentity(pod check.Pod, cid *ciliumv2.CiliumIdentity, customLabelFilter bool) error {
	expectedLabels := map[string]string{
		labels.LabelSourceK8s + ":io.kubernetes.pod.namespace": pod.Namespace(),
		labels.LabelSourceK8s + ":kind":                        pod.Pod.Labels["kind"],
		labels.LabelSourceK8s + ":name":                        pod.Pod.Labels["name"],
	}
	for k, want := range expectedLabels {
		if want == "" {
			continue
		}
		if got := cid.SecurityLabels[k]; got != want {
			return fmt.Errorf("missing or mismatched security label %q: got %q, want %q", k, got, want)
		}
	}

	if customLabelFilter {
		ignoredKey := labels.LabelSourceK8s + ":" + check.IgnoredTestPodLabelKey
		if val, exists := cid.SecurityLabels[ignoredKey]; exists {
			return fmt.Errorf("expected filtered label %q=%q to be absent from CiliumIdentity security labels", ignoredKey, val)
		}
	}

	if pod.HasLabel("kind", "echo") {
		var namedPortValues []string
		for k, v := range cid.SecurityLabels {
			trimmed, ok := strings.CutPrefix(k, labels.LabelSourceGenerated+":")
			if ok && ciliumio.IsNamedPortsIdentityLabelName(trimmed) {
				namedPortValues = append(namedPortValues, v)
			}
		}
		if len(namedPortValues) == 0 {
			return fmt.Errorf("missing %s:%s label on echo CiliumIdentity", labels.LabelSourceGenerated, ciliumio.NamedPortsIdentityLabelName)
		}
		joined := strings.Join(namedPortValues, "_")
		for _, expectedToken := range []string{"http-8080.TCP.8080", "dns-53.TCP.53", "dns-udp-53.UDP.53"} {
			if !strings.Contains(joined, expectedToken) {
				return fmt.Errorf("echo CiliumIdentity named-port label %q missing %q", joined, expectedToken)
			}
		}
	}

	return nil
}
