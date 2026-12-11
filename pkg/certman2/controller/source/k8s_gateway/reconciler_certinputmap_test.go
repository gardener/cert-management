// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package k8s_gateway

import (
	"context"

	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayapisv1 "sigs.k8s.io/gateway-api/apis/v1"

	certmanclient "github.com/gardener/cert-management/pkg/certman2/client"
	"github.com/gardener/cert-management/pkg/certman2/controller/source/common"
)

var _ = Describe("Reconciler", func() {
	var (
		ctx                = context.Background()
		log                = logr.Discard()
		emptyMap           = common.CertInputMap{}
		standardObjectMeta = metav1.ObjectMeta{
			Namespace: "test",
			Name:      "g1",
			Annotations: map[string]string{
				common.AnnotationPurposeKey: common.AnnotationPurposeValueManaged,
			},
		}
		fakeClient client.Client
		reconciler *Reconciler

		allRoutes = func() []*gatewayapisv1.HTTPRoute {
			route1 := &gatewayapisv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "test",
					Name:      "route1",
				},
				Spec: gatewayapisv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
						{
							Namespace: ptr.To[gatewayapisv1.Namespace]("test"),
							Name:      "g1",
						},
					}},
					Hostnames: []gatewayapisv1.Hostname{"foo.example.com", "bar.example.com"},
				},
			}
			route2 := &gatewayapisv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "test",
					Name:      "route2",
				},
				Spec: gatewayapisv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
						{
							Namespace: ptr.To[gatewayapisv1.Namespace]("test"),
							Name:      "g1",
						},
					}},
					Hostnames: []gatewayapisv1.Hostname{"foo.example.com"},
				},
			}
			route3 := &gatewayapisv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "test",
					Name:      "route3",
				},
				Spec: gatewayapisv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
						{
							Namespace: ptr.To[gatewayapisv1.Namespace]("test"),
							Name:      "g2",
						},
					}},
					Hostnames: []gatewayapisv1.Hostname{"bla.example.com"},
				},
			}
			return []*gatewayapisv1.HTTPRoute{route1, route2, route3}
		}

		// mixedDomainRoutes returns routes attached to g1 with hostnames from two distinct domains.
		mixedDomainRoutes = func() []*gatewayapisv1.HTTPRoute {
			routeExample := &gatewayapisv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: "route-example"},
				Spec: gatewayapisv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
						{Namespace: ptr.To[gatewayapisv1.Namespace]("test"), Name: "g1"},
					}},
					Hostnames: []gatewayapisv1.Hostname{"foo.example.com", "sub.bar.example.com"},
				},
			}
			routeLegacy := &gatewayapisv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: "route-legacy"},
				Spec: gatewayapisv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
						{Namespace: ptr.To[gatewayapisv1.Namespace]("test"), Name: "g1"},
					}},
					Hostnames: []gatewayapisv1.Hostname{"app.legacy.io"},
				},
			}
			return []*gatewayapisv1.HTTPRoute{routeExample, routeLegacy}
		}

		// sectionRoutes returns routes pinned to specific listeners of g1 via ParentRef.SectionName,
		// plus one route without a section name that contributes to all listeners.
		sectionRoutes = func() []*gatewayapisv1.HTTPRoute {
			routeSectionWeb := &gatewayapisv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: "route-web"},
				Spec: gatewayapisv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
						{
							Namespace:   ptr.To[gatewayapisv1.Namespace]("test"),
							Name:        "g1",
							SectionName: ptr.To(gatewayapisv1.SectionName("web")),
						},
					}},
					Hostnames: []gatewayapisv1.Hostname{"api.web.example.com"},
				},
			}
			routeSectionAdmin := &gatewayapisv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: "route-admin"},
				Spec: gatewayapisv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
						{
							Namespace:   ptr.To[gatewayapisv1.Namespace]("test"),
							Name:        "g1",
							SectionName: ptr.To(gatewayapisv1.SectionName("admin")),
						},
					}},
					Hostnames: []gatewayapisv1.Hostname{"api.admin.example.com"},
				},
			}
			routeSectionGeneric := &gatewayapisv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: "route-generic"},
				Spec: gatewayapisv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
						{
							Namespace:   ptr.To[gatewayapisv1.Namespace]("test"),
							Name:        "g1",
							SectionName: ptr.To(gatewayapisv1.SectionName("generic")),
						},
					}},
					Hostnames: []gatewayapisv1.Hostname{"api.generic-example.com", "generic-example.com"},
				},
			}
			routeNoSection := &gatewayapisv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: "route-shared"},
				Spec: gatewayapisv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
						{
							Namespace: ptr.To[gatewayapisv1.Namespace]("test"),
							Name:      "g1",
						},
					}},
					Hostnames: []gatewayapisv1.Hostname{"api.shared.example.com"},
				},
			}
			return []*gatewayapisv1.HTTPRoute{routeSectionWeb, routeSectionAdmin, routeSectionGeneric, routeNoSection}
		}

		// foreignRoute lives in another namespace and targets g1 with no sectionName,
		// so it attaches to every listener unless allowedRoutes rejects its namespace.
		foreignRoute = func() []*gatewayapisv1.HTTPRoute {
			return []*gatewayapisv1.HTTPRoute{{
				ObjectMeta: metav1.ObjectMeta{Namespace: "attacker", Name: "route-foreign"},
				Spec: gatewayapisv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
						{
							Namespace: ptr.To[gatewayapisv1.Namespace]("test"),
							Name:      "g1",
						},
					}},
					Hostnames: []gatewayapisv1.Hostname{"evil.example.com"},
				},
			}}
		}
	)

	BeforeEach(func() {
		fakeClient = fakeclient.NewClientBuilder().WithScheme(certmanclient.ClusterScheme).Build()
		reconciler = &Reconciler{}
		reconciler.Client = fakeClient
		reconciler.ActiveVersion = VersionV1
		reconciler.Complete()
		// namespace of foreignRoute, labeled for the allowedRoutes Selector case.
		Expect(fakeClient.Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: "attacker", Labels: map[string]string{"team": "trusted"}},
		})).To(Succeed())
		Expect(fakeClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "test"}})).To(Succeed())
	})

	_ = DescribeTable("#getCertificateInputMap",
		func(gateway *gatewayapisv1.Gateway, httpRoutes []*gatewayapisv1.HTTPRoute, expectedMap common.CertInputMap) {
			for _, route := range httpRoutes {
				Expect(fakeClient.Create(ctx, route)).NotTo(HaveOccurred(), route.Name)
			}
			actualMap, err := reconciler.getCertificateInputMap(ctx, log, gateway)
			if err != nil {
				if expectedMap != nil {
					Fail("unexpected error: " + err.Error())
				}
				return
			}
			if expectedMap == nil {
				Fail("expected error, but got CertsInputMap")
				return
			}
			if len(actualMap) == 0 {
				actualMap = common.CertInputMap{}
			}
			Expect(actualMap).To(Equal(expectedMap))
		},
		Entry("should be empty if there are no listeners", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec:       gatewayapisv1.GatewaySpec{},
		}, nil, emptyMap),
		Entry("should have empty info if there are no TLS config", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("a.example.com"),
					},
				},
			},
		}, nil, emptyMap),
		Entry("should have empty info if multiple certificate refs are provided", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("a.example.com"),
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo"},
								{Name: "bar"},
							},
						},
					},
				},
			},
		}, nil, emptyMap),
		Entry("should have empty info if certificate ref with custom object is provided", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("a.example.com"),
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Kind: ptr.To(gatewayapisv1.Kind("MySpecialKind")), Name: "foo"},
							},
						},
					},
				},
			},
		}, nil, emptyMap),
		Entry("should have empty certsInfo info if protocol is HTTP", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("a.example.com"),
						Protocol: gatewayapisv1.HTTPProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo"},
							},
						},
					},
				},
			},
		}, nil, emptyMap),
		Entry("should have empty certsInfo info if tls mode is passthrough", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("a.example.com"),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							Mode: ptr.To(gatewayapisv1.TLSModePassthrough),
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo"},
							},
						},
					},
				},
			},
		}, nil, emptyMap),
		Entry("should have single certsInfo info if single certificate is provided and protocol is HTTPS", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("a.example.com"),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Namespace: ptr.To(gatewayapisv1.Namespace("ns1")), Name: "foo"},
							},
						},
					},
				},
			},
		}, nil, singleCertInput("foo", new("ns1"), "a.example.com")),
		Entry("should have single certsInfo info if single certificate is provided and protocol is TLSProtocolType", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("a.example.com"),
						Protocol: gatewayapisv1.TLSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo"},
							},
						},
					},
				},
			},
		}, nil, singleCertInput("foo", nil, "a.example.com")),
		Entry("gateway with multiple listeners", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("a.example.com"),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo1"},
							},
						},
					},
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("b.example.com"),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo2"},
							},
						},
					},
				},
			},
		}, nil, toMap(
			makeCertInput("foo1", nil, "a.example.com"),
			makeCertInput("foo2", nil, "b.example.com"),
		)),
		Entry("assigned gateway to service with wildcard hostname and HTTPRoutes", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("*.example.com"),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo"},
							},
						},
					},
				},
			},
		}, allRoutes(), singleCertInput("foo", nil, "*.example.com")),
		Entry("assigned gateway to service with hostname and HTTPRoutes", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("b.example.com"),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo"},
							},
						},
					},
				},
			},
		}, allRoutes(), singleCertInput("foo", nil, "b.example.com")),
		Entry("hosts in cert annotation override all hosts", &gatewayapisv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "test",
				Name:      "g1",
				Annotations: map[string]string{
					common.AnnotCertDNSNames:    "a.example.com,c.example.com",
					common.AnnotationPurposeKey: common.AnnotationPurposeValueManaged,
				},
			},
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("b.example.com"),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo"},
							},
						},
					},
				},
			},
		}, allRoutes(), singleCertInput("foo", nil, "a.example.com", "c.example.com")),
		Entry("check various cert annotations", &gatewayapisv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "test",
				Name:      "g1",
				Annotations: map[string]string{
					common.AnnotationPurposeKey:       common.AnnotationPurposeValueManaged,
					common.AnnotPreferredChain:        "chain2",
					common.AnnotCommonName:            "a.example.com",
					common.AnnotCertDNSNames:          "c.example.com,d.example.com",
					common.AnnotIssuer:                "test-issuer",
					common.AnnotPrivateKeyAlgorithm:   "ECDSA",
					common.AnnotPrivateKeySize:        "384",
					common.AnnotCertSecretLabels:      "a=b, c=bar42",
					common.AnnotDNSRecordProviderType: "dummy-type",
					common.AnnotDNSRecordSecretRef:    "dummy",
				},
			},
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("b.example.com"),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo"},
							},
						},
					},
				},
			},
		}, allRoutes(), toMap(modifyCertInput(makeCertInput("foo", nil, "a.example.com", "c.example.com", "d.example.com"), func(info common.CertInput) common.CertInput {
			info.PreferredChain = "chain2"
			info.PrivateKeyAlgorithm = "ECDSA"
			info.PrivateKeySize = 384
			info.IssuerName = new("test-issuer")
			info.SecretLabels = map[string]string{"a": "b", "c": "bar42"}
			info.Annotations = map[string]string{
				common.AnnotDNSRecordProviderType: "dummy-type",
				common.AnnotDNSRecordSecretRef:    "dummy",
			}
			return info
		}))),
		Entry("multiple listeners with mixed-domain HTTPRoutes should not pollute SANs", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("*.example.com"),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-example"}},
						},
					},
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("*.legacy.io"),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-legacy"}},
						},
					},
				},
			},
		}, mixedDomainRoutes(), toMap(
			makeCertInput("cert-example", nil, "*.example.com", "sub.bar.example.com"),
			makeCertInput("cert-legacy", nil, "*.legacy.io"),
		)),
		Entry("single listener should not pick up hostnames from unrelated domain", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To[gatewayapisv1.Hostname]("*.example.com"),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-example"}},
						},
					},
				},
			},
		}, mixedDomainRoutes(), singleCertInput("cert-example", nil, "*.example.com", "sub.bar.example.com")),
		Entry("single listener should not pick up all hostnames if listener does not specify hostname", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-example"}},
						},
					},
				},
			},
		}, allRoutes(), singleCertInput("cert-example", nil, "foo.example.com", "bar.example.com")),
		Entry("HTTPRoutes with section name should only add hosts to the matching listener", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Name:     "web",
						Hostname: ptr.To[gatewayapisv1.Hostname]("*.example.com"),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-web"}},
						},
					},
					{
						Name:     "admin",
						Hostname: ptr.To[gatewayapisv1.Hostname]("*.example.com"),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-admin"}},
						},
					},
					{
						Name:     "generic",
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-generic"}},
						},
					},
				},
			},
		}, sectionRoutes(), toMap(
			makeCertInput("cert-web", nil, "*.example.com", "api.shared.example.com", "api.web.example.com"),
			makeCertInput("cert-admin", nil, "*.example.com", "api.admin.example.com", "api.shared.example.com"),
			makeCertInput("cert-generic", nil, "api.generic-example.com", "generic-example.com", "api.shared.example.com"),
		)),
		Entry("listeners with different section names sharing one certificate secret should merge their hosts", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Name:     "web",
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-shared"}},
						},
					},
					{
						Name:     "admin",
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-shared"}},
						},
					},
				},
			},
		}, sectionRoutes(), toMap(
			makeCertInput("cert-shared", nil, "api.shared.example.com", "api.web.example.com", "api.admin.example.com"),
		)),
		Entry("cross-namespace route is dropped when gateway does not opt in (allowedRoutes default Same)", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Name:     "web",
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-web"}},
						},
					},
				},
			},
		}, foreignRoute(), singleCertInput("cert-web", nil)),
		Entry("cross-namespace route attaches only to the listener that admits it, not to a sibling Same listener on the same gateway", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Name:     "open",
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-open"}},
						},
						AllowedRoutes: &gatewayapisv1.AllowedRoutes{
							Namespaces: &gatewayapisv1.RouteNamespaces{From: ptr.To(gatewayapisv1.NamespacesFromAll)},
						},
					},
					{
						Name:     "closed",
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-closed"}},
						},
					},
				},
			},
		}, foreignRoute(), toMap(
			makeCertInput("cert-open", nil, "evil.example.com"),
			makeCertInput("cert-closed", nil),
		)),
		Entry("cross-namespace route is admitted when the listener Selector matches the route namespace labels", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Name:     "web",
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-web"}},
						},
						AllowedRoutes: &gatewayapisv1.AllowedRoutes{
							Namespaces: &gatewayapisv1.RouteNamespaces{
								From:     ptr.To(gatewayapisv1.NamespacesFromSelector),
								Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "trusted"}},
							},
						},
					},
				},
			},
		}, foreignRoute(), singleCertInput("cert-web", nil, "evil.example.com")),
		Entry("cross-namespace route is dropped when the listener Selector does not match the route namespace labels", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Name:     "web",
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-web"}},
						},
						AllowedRoutes: &gatewayapisv1.AllowedRoutes{
							Namespaces: &gatewayapisv1.RouteNamespaces{
								From:     ptr.To(gatewayapisv1.NamespacesFromSelector),
								Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "other"}},
							},
						},
					},
				},
			},
		}, foreignRoute(), singleCertInput("cert-web", nil)),
		Entry("cross-namespace route is dropped without error when the listener Selector is invalid", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Name:     "web",
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-web"}},
						},
						AllowedRoutes: &gatewayapisv1.AllowedRoutes{
							Namespaces: &gatewayapisv1.RouteNamespaces{
								From: ptr.To(gatewayapisv1.NamespacesFromSelector),
								Selector: &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
									{Key: "team", Operator: "Bogus", Values: []string{"trusted"}},
								}},
							},
						},
					},
				},
			},
		}, foreignRoute(), singleCertInput("cert-web", nil)),
		Entry("same-namespace route is dropped when the listener Selector does not match the gateway namespace", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Name:     "web",
						Port:     443,
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-web"}},
						},
						AllowedRoutes: &gatewayapisv1.AllowedRoutes{
							Namespaces: &gatewayapisv1.RouteNamespaces{
								From:     ptr.To(gatewayapisv1.NamespacesFromSelector),
								Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "trusted"}},
							},
						},
					},
				},
			},
		}, []*gatewayapisv1.HTTPRoute{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: "route-local"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Name: "g1",
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"local.example.com"},
			},
		}}, singleCertInput("cert-web", nil)),
		Entry("same-namespace route is dropped when the listener allowedRoutes.kinds exclude HTTPRoute", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Name:     "web",
						Port:     443,
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-web"}},
						},
						AllowedRoutes: &gatewayapisv1.AllowedRoutes{
							Kinds: []gatewayapisv1.RouteGroupKind{{Kind: "GRPCRoute"}},
						},
					},
				},
			},
		}, []*gatewayapisv1.HTTPRoute{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: "route-local"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Name: "g1",
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"local.example.com"},
			},
		}}, singleCertInput("cert-web", nil)),
		Entry("same-namespace route is admitted when its parentRef port matches the listener port", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Name:     "web",
						Port:     443,
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-web"}},
						},
					},
				},
			},
		}, []*gatewayapisv1.HTTPRoute{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: "route-local"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Name: "g1",
						Port: ptr.To[gatewayapisv1.PortNumber](443),
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"local.example.com"},
			},
		}}, singleCertInput("cert-web", nil, "local.example.com")),
		Entry("same-namespace route is dropped when its parentRef port does not match the listener port", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Name:     "web",
						Port:     443,
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-web"}},
						},
					},
				},
			},
		}, []*gatewayapisv1.HTTPRoute{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: "route-local"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Name: "g1",
						Port: ptr.To[gatewayapisv1.PortNumber](80),
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"local.example.com"},
			},
		}}, singleCertInput("cert-web", nil)),
	)
})

func singleCertInput(secretName string, ns *string, names ...string) common.CertInputMap {
	info := makeCertInput(secretName, ns, names...)
	return toMap(info)
}

func toMap(inputs ...common.CertInput) common.CertInputMap {
	result := common.CertInputMap{}
	for _, input := range inputs {
		result[input.SecretObjectKey] = input
	}
	return result
}

func makeCertInput(secretName string, ns *string, names ...string) common.CertInput {
	namespace := "test"
	if ns != nil {
		namespace = *ns
	}
	return common.CertInput{
		SecretObjectKey: client.ObjectKey{Namespace: namespace, Name: secretName},
		Domains:         names,
	}
}

func modifyCertInput(input common.CertInput, modifier func(common.CertInput) common.CertInput) common.CertInput {
	return modifier(input)
}
