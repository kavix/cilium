// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumendpointslice_test

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/operator/k8s"
	"github.com/cilium/cilium/operator/pkg/ciliumendpointslice"
	tu "github.com/cilium/cilium/operator/pkg/ciliumendpointslice/testutils"
	"github.com/cilium/cilium/operator/pkg/ciliumidentity"
	idtu "github.com/cilium/cilium/operator/pkg/ciliumidentity/testutils"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/linux/ipsec"
	"github.com/cilium/cilium/pkg/hive"
	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	cilium_v2a1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client"
	k8sFakeClient "github.com/cilium/cilium/pkg/k8s/client/testutils"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	"github.com/cilium/cilium/pkg/labelsfilter"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/testutils"
	wgAgent "github.com/cilium/cilium/pkg/wireguard/agent"
)

func TestOperatorManagedIdentitiesWithCESIntegration(t *testing.T) {
	defer testutils.GoleakVerifyNone(
		t,
		testutils.GoleakIgnoreTopFunction("k8s.io/client-go/util/workqueue.(*Type).updateUnfinishedWorkLoop"),
	)

	testCases := []struct {
		name               string
		cesControllerMode  string
		labelFilter        []string
		expectIgnoredLabel bool
	}{
		{
			name:               "default-ces-default-labels",
			cesControllerMode:  "default",
			labelFilter:        nil,
			expectIgnoredLabel: true,
		},
		{
			name:               "slim-ces-default-labels",
			cesControllerMode:  "slim",
			labelFilter:        nil,
			expectIgnoredLabel: true,
		},
		{
			name:               "default-ces-exclusion-filter",
			cesControllerMode:  "default",
			labelFilter:        []string{"k8s:!ignored-label"},
			expectIgnoredLabel: false,
		},
		{
			name:               "slim-ces-exclusion-filter",
			cesControllerMode:  "slim",
			labelFilter:        []string{"k8s:!ignored-label"},
			expectIgnoredLabel: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			tlog := hivetest.Logger(t)

			require.NoError(t, labelsfilter.ParseLabelPrefixCfg(tlog, tc.labelFilter, nil, ""))
			t.Cleanup(func() {
				require.NoError(t, labelsfilter.ParseLabelPrefixCfg(tlog, nil, nil, ""))
			})

			var (
				fakeClient k8sClient.Clientset
				cidRes     resource.Resource[*cilium_v2.CiliumIdentity]
				cesRes     resource.Resource[*cilium_v2a1.CiliumEndpointSlice]
			)

			h := hive.New(
				k8sFakeClient.FakeClientBuilderCell(),
				k8s.ResourcesCell,
				ipsec.OperatorCell,
				wgAgent.OperatorCell,
				cell.Provide(func() cmtypes.ClusterInfo {
					return cmtypes.DefaultClusterInfo
				}),
				cell.Provide(func() ciliumidentity.SharedConfig {
					return ciliumidentity.SharedConfig{
						EnableCiliumEndpointSlice: true,
						DisableNetworkPolicy:      false,
					}
				}),
				cell.Provide(func() ciliumendpointslice.SharedConfig {
					return ciliumendpointslice.SharedConfig{
						EnableCiliumEndpointSlice: true,
					}
				}),
				cell.Provide(func(f k8sClient.ClientBuilderFunc) k8sClient.Clientset {
					cs, err := f("operator-identity-ces-integration")
					require.NoError(t, err)
					return cs
				}),
				ciliumidentity.Cell,
				ciliumendpointslice.Cell,
				cell.Invoke(func(
					cs k8sClient.Clientset,
					cid resource.Resource[*cilium_v2.CiliumIdentity],
					ces resource.Resource[*cilium_v2a1.CiliumEndpointSlice],
				) {
					fakeClient = cs
					cidRes = cid
					cesRes = ces
				}),
			)

			h.Viper().Set(option.IdentityManagementMode, option.IdentityManagementModeOperator)
			h.Viper().Set(ciliumendpointslice.CESControllerMode, tc.cesControllerMode)

			require.NoError(t, h.Start(tlog, ctx))
			t.Cleanup(func() {
				require.NoError(t, h.Stop(tlog, ctx))
			})

			node := tu.CreateStoreNode("node1")
			_, err := fakeClient.CiliumV2().CiliumNodes().Create(ctx, node, meta_v1.CreateOptions{})
			require.NoError(t, err)

			ns := idtu.NewNamespace("ns1", nil)
			_, err = fakeClient.Slim().CoreV1().Namespaces().Create(ctx, ns, meta_v1.CreateOptions{})
			require.NoError(t, err)

			pod := idtu.NewPod("pod1", "ns1", map[string]string{
				"app":           "named-port",
				"ignored-label": "true",
			}, "node1")
			pod.Spec.Containers = []slim_corev1.Container{
				{
					Name: "app",
					Ports: []slim_corev1.ContainerPort{
						{Name: "http-8080", ContainerPort: 8080, Protocol: slim_corev1.ProtocolTCP},
						{Name: "dns-53", ContainerPort: 53, Protocol: slim_corev1.ProtocolUDP},
					},
				},
			}
			_, err = fakeClient.Slim().CoreV1().Pods("ns1").Create(ctx, pod, meta_v1.CreateOptions{})
			require.NoError(t, err)

			cidStore, err := cidRes.Store(ctx)
			require.NoError(t, err)
			cesStore, err := cesRes.Store(ctx)
			require.NoError(t, err)

			var initialCID *cilium_v2.CiliumIdentity
			require.NoError(t, testutils.WaitUntil(func() bool {
				for _, cid := range cidStore.List() {
					if cid.SecurityLabels["k8s:app"] == "named-port" {
						initialCID = cid
						return true
					}
				}
				return false
			}, 5*time.Second))

			require.Equal(t, "ns1", initialCID.SecurityLabels["k8s:io.kubernetes.pod.namespace"])
			require.Equal(t, "dns-53.UDP.53_http-8080.TCP.8080", initialCID.SecurityLabels["gen:io.cilium.k8s.named-ports"])
			if tc.expectIgnoredLabel {
				require.Equal(t, "true", initialCID.SecurityLabels["k8s:ignored-label"])
			} else {
				require.NotContains(t, initialCID.SecurityLabels, "k8s:ignored-label")
			}

			initialID, err := strconv.ParseInt(initialCID.Name, 10, 64)
			require.NoError(t, err)

			if tc.cesControllerMode == "default" {
				cep := tu.CreateStoreEndpoint("pod1", "ns1", initialID)
				cep.Status.NamedPorts = models.NamedPorts{
					{Name: "http-8080", Port: 8080, Protocol: models.PortProtocolTCP},
					{Name: "dns-53", Port: 53, Protocol: models.PortProtocolUDP},
				}
				_, err = fakeClient.CiliumV2().CiliumEndpoints("ns1").Create(ctx, cep, meta_v1.CreateOptions{})
				require.NoError(t, err)
			}

			findPodInCES := func(expectedID int64) (*cilium_v2a1.CoreCiliumEndpoint, bool) {
				for _, ces := range cesStore.List() {
					if ces.Namespace != "ns1" {
						continue
					}
					for i := range ces.Endpoints {
						ep := ces.Endpoints[i]
						if ep.Name == "pod1" && ep.IdentityID == expectedID {
							return &ep, true
						}
					}
				}
				return nil, false
			}

			var publishedEP *cilium_v2a1.CoreCiliumEndpoint
			require.NoError(t, testutils.WaitUntil(func() bool {
				ep, ok := findPodInCES(initialID)
				if !ok {
					return false
				}
				publishedEP = ep
				return true
			}, 5*time.Second))

			require.ElementsMatch(t, models.NamedPorts{
				{Name: "http-8080", Port: 8080, Protocol: models.PortProtocolTCP},
				{Name: "dns-53", Port: 53, Protocol: models.PortProtocolUDP},
			}, publishedEP.NamedPorts)

			// Update pod label and ensure identity and CES update cleanly.
			latestPod, err := fakeClient.Slim().CoreV1().Pods("ns1").Get(ctx, "pod1", meta_v1.GetOptions{})
			require.NoError(t, err)
			updatedPod := latestPod.DeepCopy()
			updatedPod.Labels["app"] = "named-port-updated"
			_, err = fakeClient.Slim().CoreV1().Pods("ns1").Update(ctx, updatedPod, meta_v1.UpdateOptions{})
			require.NoError(t, err)

			var updatedCID *cilium_v2.CiliumIdentity
			require.NoError(t, testutils.WaitUntil(func() bool {
				for _, cid := range cidStore.List() {
					if cid.SecurityLabels["k8s:app"] == "named-port-updated" {
						updatedCID = cid
						return true
					}
				}
				return false
			}, 5*time.Second))

			require.Equal(t, "dns-53.UDP.53_http-8080.TCP.8080", updatedCID.SecurityLabels["gen:io.cilium.k8s.named-ports"])
			updatedID, err := strconv.ParseInt(updatedCID.Name, 10, 64)
			require.NoError(t, err)
			require.NotEqual(t, initialID, updatedID)

			if tc.cesControllerMode == "default" {
				latestCEP, err := fakeClient.CiliumV2().CiliumEndpoints("ns1").Get(ctx, "pod1", meta_v1.GetOptions{})
				require.NoError(t, err)
				updatedCEP := latestCEP.DeepCopy()
				updatedCEP.Status.Identity.ID = updatedID
				_, err = fakeClient.CiliumV2().CiliumEndpoints("ns1").Update(ctx, updatedCEP, meta_v1.UpdateOptions{})
				require.NoError(t, err)
			}

			require.NoError(t, testutils.WaitUntil(func() bool {
				_, ok := findPodInCES(updatedID)
				return ok
			}, 5*time.Second))

			// Verify cleanup when pod (and CEP in default mode) is deleted.
			require.NoError(t, fakeClient.Slim().CoreV1().Pods("ns1").Delete(ctx, "pod1", meta_v1.DeleteOptions{}))
			if tc.cesControllerMode == "default" {
				require.NoError(t, fakeClient.CiliumV2().CiliumEndpoints("ns1").Delete(ctx, "pod1", meta_v1.DeleteOptions{}))
			}

			require.NoError(t, testutils.WaitUntil(func() bool {
				for _, ces := range cesStore.List() {
					for _, ep := range ces.Endpoints {
						if ep.Name == "pod1" {
							return false
						}
					}
				}
				return true
			}, 5*time.Second), fmt.Sprintf("expected pod1 to be removed from CES in %s mode", tc.cesControllerMode))
		})
	}
}
