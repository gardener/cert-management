// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package gatewayapi

import (
	"github.com/gardener/controller-manager-library/pkg/logger"
	"github.com/gardener/controller-manager-library/pkg/resources"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	gatewayapisv1 "sigs.k8s.io/gateway-api/apis/v1"

	api "github.com/gardener/cert-management/pkg/apis/cert/v1alpha1"
	"github.com/gardener/cert-management/pkg/cert/source"
	ctrlsource "github.com/gardener/cert-management/pkg/controller/source"
)

var _ = Describe("Kubernetes Networking Gateway Handler", func() {
	var (
		route1 = &gatewayapisv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "test"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Namespace: ptr.To(gatewayapisv1.Namespace("test")),
						Name:      "g1",
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"foo.example.com", "bar.example.com"},
			},
		}
		route2 = &gatewayapisv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "test"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Namespace: ptr.To(gatewayapisv1.Namespace("test")),
						Name:      "g1",
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"foo.example.com"},
			},
		}
		route3 = &gatewayapisv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "test"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Namespace: ptr.To(gatewayapisv1.Namespace("test")),
						Name:      "g2",
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"bla.example.com"},
			},
		}
		routes = []*gatewayapisv1.HTTPRoute{route1, route2, route3}

		routeExample = &gatewayapisv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "test"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Namespace: ptr.To(gatewayapisv1.Namespace("test")),
						Name:      "g1",
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"foo.example.com", "sub.bar.example.com"},
			},
		}
		routeLegacy = &gatewayapisv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "test"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Namespace: ptr.To(gatewayapisv1.Namespace("test")),
						Name:      "g1",
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"app.legacy.io"},
			},
		}
		mixedDomainRoutes = []*gatewayapisv1.HTTPRoute{routeExample, routeLegacy}

		routeSectionWeb = &gatewayapisv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "test"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Namespace:   ptr.To(gatewayapisv1.Namespace("test")),
						Name:        "g1",
						SectionName: ptr.To(gatewayapisv1.SectionName("web")),
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"api.web.example.com"},
			},
		}
		routeSectionAdmin = &gatewayapisv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "test"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Namespace:   ptr.To(gatewayapisv1.Namespace("test")),
						Name:        "g1",
						SectionName: ptr.To(gatewayapisv1.SectionName("admin")),
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"api.admin.example.com"},
			},
		}
		routeSectionGeneric = &gatewayapisv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "test"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Namespace:   ptr.To(gatewayapisv1.Namespace("test")),
						Name:        "g1",
						SectionName: ptr.To(gatewayapisv1.SectionName("generic")),
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"api.generic-example.com", "generic-example.com"},
			},
		}
		routeNoSection = &gatewayapisv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "test"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Namespace: ptr.To(gatewayapisv1.Namespace("test")),
						Name:      "g1",
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"api.shared.example.com"},
			},
		}
		sectionRoutes = []*gatewayapisv1.HTTPRoute{routeSectionWeb, routeSectionAdmin, routeSectionGeneric, routeNoSection}

		// foreignRoute lives in another namespace but targets gateway g1 in "test".
		foreignRoute = &gatewayapisv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "attacker"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Namespace: ptr.To(gatewayapisv1.Namespace("test")),
						Name:      "g1",
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"evil.example.com"},
			},
		}

		// ghostRoute lives in a namespace that no longer exists (NotFound on label lookup).
		ghostRoute = &gatewayapisv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ghost"},
			Spec: gatewayapisv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayapisv1.CommonRouteSpec{ParentRefs: []gatewayapisv1.ParentReference{
					{
						Namespace: ptr.To(gatewayapisv1.Namespace("test")),
						Name:      "g1",
					},
				}},
				Hostnames: []gatewayapisv1.Hostname{"evil.example.com"},
			},
		}

		log                = logger.NewContext("", "TestEnv")
		emptyMap           = map[types.NamespacedName]source.CertInfo{}
		standardObjectMeta = metav1.ObjectMeta{
			Namespace: "test",
			Name:      "g1",
			Annotations: map[string]string{
				ctrlsource.AnnotationPurposeKey: ctrlsource.AnnotationPurposeValueManaged,
			},
		}
	)

	var _ = DescribeTable("GetCertsInfo",
		func(gateway *gatewayapisv1.Gateway, httpRoutes []*gatewayapisv1.HTTPRoute, expectedMap map[types.NamespacedName]source.CertInfo) {
			handler, err := newGatewaySourceWithRouteLister(&testRouteLister{routes: httpRoutes},
				&testNamespaceLister{labelsByNamespace: map[string]labels.Set{"attacker": {"team": "trusted"}, "test": {}}}, newState())
			Expect(err).To(Succeed())

			actual, err := handler.GetCertsInfo(log, gateway)
			if err != nil {
				if expectedMap != nil {
					Fail("unexpected error: " + err.Error())
				}
				return
			}
			if expectedMap == nil {
				Fail("expected error, but got CertsInfo")
				return
			}
			expectedInfo := source.NewCertsInfo()
			expectedInfo.Certs = expectedMap
			Expect(*actual).To(Equal(*expectedInfo))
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
						Hostname: ptr.To(gatewayapisv1.Hostname("a.example.com")),
					},
				},
			},
		}, nil, emptyMap),
		Entry("should have empty info if multiple certificate refs are provided", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("a.example.com")),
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
						Hostname: ptr.To(gatewayapisv1.Hostname("a.example.com")),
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
						Hostname: ptr.To(gatewayapisv1.Hostname("a.example.com")),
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
						Hostname: ptr.To(gatewayapisv1.Hostname("a.example.com")),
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
						Hostname: ptr.To(gatewayapisv1.Hostname("a.example.com")),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Namespace: ptr.To(gatewayapisv1.Namespace("ns1")), Name: "foo"},
							},
						},
					},
				},
			},
		}, nil, singleCertInfo("foo", new("ns1"), "a.example.com")),
		Entry("should have single certsInfo info if single certificate is provided and protocol is TLSProtocolType", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("a.example.com")),
						Protocol: gatewayapisv1.TLSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo"},
							},
						},
					},
				},
			},
		}, nil, singleCertInfo("foo", nil, "a.example.com")),
		Entry("gateway with multiple listeners", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("a.example.com")),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo1"},
							},
						},
					},
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("b.example.com")),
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
			makeCertInfo("foo1", nil, "a.example.com"),
			makeCertInfo("foo2", nil, "b.example.com"),
		)),
		Entry("assigned gateway to service with wildcard hostname and HTTPRoutes", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("*.example.com")),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo"},
							},
						},
					},
				},
			},
		}, routes, singleCertInfo("foo", nil, "*.example.com")),
		Entry("assigned gateway to service with hostname and HTTPRoutes", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("b.example.com")),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo"},
							},
						},
					},
				},
			},
		}, routes, singleCertInfo("foo", nil, "b.example.com")),
		Entry("hosts in cert annotation override all hosts", &gatewayapisv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "test",
				Name:      "g1",
				Annotations: map[string]string{
					source.AnnotCertDNSNames:        "a.example.com,c.example.com",
					ctrlsource.AnnotationPurposeKey: ctrlsource.AnnotationPurposeValueManaged,
				},
			},
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("b.example.com")),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo"},
							},
						},
					},
				},
			},
		}, routes, singleCertInfo("foo", nil, "a.example.com", "c.example.com")),
		Entry("check various cert annotations", &gatewayapisv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "test",
				Name:      "g1",
				Annotations: map[string]string{
					ctrlsource.AnnotationPurposeKey:   ctrlsource.AnnotationPurposeValueManaged,
					source.AnnotPreferredChain:        "chain2",
					source.AnnotCommonName:            "a.example.com",
					source.AnnotCertDNSNames:          "c.example.com,d.example.com",
					source.AnnotIssuer:                "test-issuer",
					source.AnnotPrivateKeyAlgorithm:   "ECDSA",
					source.AnnotPrivateKeySize:        "384",
					source.AnnotCertSecretLabels:      "a=b, c=bar42",
					source.AnnotDNSRecordProviderType: "dummy-type",
					source.AnnotDNSRecordSecretRef:    "dummy",
				},
			},
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("b.example.com")),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "foo"},
							},
						},
					},
				},
			},
		}, routes, toMap(modifyCertInfo(makeCertInfo("foo", nil, "a.example.com", "c.example.com", "d.example.com"), func(info source.CertInfo) source.CertInfo {
			info.PreferredChain = "chain2"
			info.PrivateKeyAlgorithm = "ECDSA"
			info.PrivateKeySize = 384
			info.IssuerName = new("test-issuer")
			info.SecretLabels = map[string]string{"a": "b", "c": "bar42"}
			info.Annotations = map[string]string{
				source.AnnotDNSRecordProviderType: "dummy-type",
				source.AnnotDNSRecordSecretRef:    "dummy",
			}
			return info
		}))),
		Entry("literal subject annotation is propagated", &gatewayapisv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "test",
				Name:      "g1",
				Annotations: map[string]string{
					ctrlsource.AnnotationPurposeKey: ctrlsource.AnnotationPurposeValueManaged,
					source.AnnotLiteralSubject:      "CN=foo.example.com,O=MyOrg,C=DE",
				},
			},
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("foo.example.com")),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "mysecret"},
							},
						},
					},
				},
			},
		}, nil, toMap(modifyCertInfo(makeCertInfo("mysecret", nil, "foo.example.com"), func(info source.CertInfo) source.CertInfo {
			info.LiteralSubject = "CN=foo.example.com,O=MyOrg,C=DE"
			return info
		}))),
		Entry("usages annotation is propagated", &gatewayapisv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "test",
				Name:      "g1",
				Annotations: map[string]string{
					ctrlsource.AnnotationPurposeKey: ctrlsource.AnnotationPurposeValueManaged,
					source.AnnotUsages:              "digital signature,server auth",
				},
			},
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("foo.example.com")),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "mysecret"},
							},
						},
					},
				},
			},
		}, nil, toMap(modifyCertInfo(makeCertInfo("mysecret", nil, "foo.example.com"), func(info source.CertInfo) source.CertInfo {
			info.Usages = []api.KeyUsage{api.UsageDigitalSignature, api.UsageServerAuth}
			return info
		}))),
		Entry("unknown usages in annotation are silently dropped", &gatewayapisv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "test",
				Name:      "g1",
				Annotations: map[string]string{
					ctrlsource.AnnotationPurposeKey: ctrlsource.AnnotationPurposeValueManaged,
					source.AnnotUsages:              "digital signature,not-a-valid-usage",
				},
			},
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("foo.example.com")),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{
								{Name: "mysecret"},
							},
						},
					},
				},
			},
		}, nil, toMap(modifyCertInfo(makeCertInfo("mysecret", nil, "foo.example.com"), func(info source.CertInfo) source.CertInfo {
			info.Usages = []api.KeyUsage{api.UsageDigitalSignature}
			return info
		}))),
		Entry("multiple listeners with mixed-domain HTTPRoutes should not pollute SANs", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("*.example.com")),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-example"}},
						},
					},
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("*.legacy.io")),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-legacy"}},
						},
					},
				},
			},
		}, mixedDomainRoutes, toMap(
			makeCertInfo("cert-example", nil, "*.example.com", "sub.bar.example.com"),
			makeCertInfo("cert-legacy", nil, "*.legacy.io"),
		)),
		Entry("single listener should not pick up hostnames from unrelated domain", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Hostname: ptr.To(gatewayapisv1.Hostname("*.example.com")),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-example"}},
						},
					},
				},
			},
		}, mixedDomainRoutes, singleCertInfo("cert-example", nil, "*.example.com", "sub.bar.example.com")),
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
		}, routes, singleCertInfo("cert-example", nil, "foo.example.com", "bar.example.com")),
		Entry("HTTPRoutes with section name should only add hosts to the matching listener", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Name:     "web",
						Hostname: ptr.To(gatewayapisv1.Hostname("*.example.com")),
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "cert-web"}},
						},
					},
					{
						Name:     "admin",
						Hostname: ptr.To(gatewayapisv1.Hostname("*.example.com")),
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
		}, sectionRoutes, toMap(
			makeCertInfo("cert-web", nil, "*.example.com", "api.web.example.com", "api.shared.example.com"),
			makeCertInfo("cert-admin", nil, "*.example.com", "api.admin.example.com", "api.shared.example.com"),
			makeCertInfo("cert-generic", nil, "api.generic-example.com", "generic-example.com", "api.shared.example.com"),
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
		}, sectionRoutes, toMap(
			makeCertInfo("cert-shared", nil, "api.web.example.com", "api.shared.example.com", "api.admin.example.com"),
		)),
		Entry("cross-namespace route is dropped when gateway does not opt in (allowedRoutes default Same)", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "foo"}},
						},
					},
				},
			},
		}, []*gatewayapisv1.HTTPRoute{foreignRoute}, singleCertInfo("foo", nil)),
		Entry("cross-namespace route is admitted when a listener allows namespaces From=All", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "foo"}},
						},
						AllowedRoutes: &gatewayapisv1.AllowedRoutes{
							Namespaces: &gatewayapisv1.RouteNamespaces{From: ptr.To(gatewayapisv1.NamespacesFromAll)},
						},
					},
				},
			},
		}, []*gatewayapisv1.HTTPRoute{foreignRoute}, singleCertInfo("foo", nil, "evil.example.com")),
		Entry("cross-namespace route is admitted when a listener Selector matches the route namespace labels", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "foo"}},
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
		}, []*gatewayapisv1.HTTPRoute{foreignRoute}, singleCertInfo("foo", nil, "evil.example.com")),
		Entry("cross-namespace route is dropped when a listener Selector does not match the route namespace labels", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "foo"}},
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
		}, []*gatewayapisv1.HTTPRoute{foreignRoute}, singleCertInfo("foo", nil)),
		Entry("cross-namespace route is dropped when its namespace was deleted, so cleanup can proceed", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "foo"}},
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
		}, []*gatewayapisv1.HTTPRoute{ghostRoute}, singleCertInfo("foo", nil)),
		Entry("cross-namespace route is dropped without error when the listener Selector is invalid", &gatewayapisv1.Gateway{
			ObjectMeta: standardObjectMeta,
			Spec: gatewayapisv1.GatewaySpec{
				Listeners: []gatewayapisv1.Listener{
					{
						Protocol: gatewayapisv1.HTTPSProtocolType,
						TLS: &gatewayapisv1.ListenerTLSConfig{
							CertificateRefs: []gatewayapisv1.SecretObjectReference{{Name: "foo"}},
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
		}, []*gatewayapisv1.HTTPRoute{ghostRoute}, singleCertInfo("foo", nil)),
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
		}, []*gatewayapisv1.HTTPRoute{foreignRoute}, toMap(
			makeCertInfo("cert-open", nil, "evil.example.com"),
			makeCertInfo("cert-closed", nil),
		)),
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
		}}, singleCertInfo("cert-web", nil)),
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
		}}, singleCertInfo("cert-web", nil)),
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
		}}, singleCertInfo("cert-web", nil, "local.example.com")),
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
		}}, singleCertInfo("cert-web", nil)),
	)
})

type testRouteLister struct {
	routes []*gatewayapisv1.HTTPRoute
}

// testNamespaceLister returns labels per namespace for the allowedRoutes Selector case.
type testNamespaceLister struct {
	labelsByNamespace map[string]labels.Set
}

func (t *testNamespaceLister) NamespaceLabels(name string) (labels.Set, error) {
	l, ok := t.labelsByNamespace[name]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "namespaces"}, name)
	}
	return l, nil
}

var _ httpRouteLister = &testRouteLister{}

func (t testRouteLister) ListHTTPRoutes(gateway *resources.ObjectName) ([]resources.ObjectData, error) {
	var filtered []resources.ObjectData
	for _, r := range t.routes {
		if gateway != nil {
			gw := *gateway
			for _, ref := range r.Spec.ParentRefs {
				if gw.Name() == string(ref.Name) &&
					(ref.Namespace == nil || string(*ref.Namespace) == gw.Namespace()) {
					filtered = append(filtered, r)
					break
				}
			}
		} else {
			if len(r.Spec.ParentRefs) > 0 {
				filtered = append(filtered, r)
			}
		}
	}
	return filtered, nil
}

func singleCertInfo(secretName string, ns *string, names ...string) map[types.NamespacedName]source.CertInfo {
	info := makeCertInfo(secretName, ns, names...)
	return toMap(info)
}

func toMap(infos ...source.CertInfo) map[types.NamespacedName]source.CertInfo {
	result := map[types.NamespacedName]source.CertInfo{}
	for _, info := range infos {
		result[info.SecretName] = info
	}
	return result
}

func makeCertInfo(secretName string, ns *string, names ...string) source.CertInfo {
	namespace := "test"
	if ns != nil {
		namespace = *ns
	}
	return source.CertInfo{
		SecretName: types.NamespacedName{Name: secretName, Namespace: namespace},
		Domains:    names,
	}
}

func modifyCertInfo(info source.CertInfo, modifier func(info source.CertInfo) source.CertInfo) source.CertInfo {
	return modifier(info)
}
