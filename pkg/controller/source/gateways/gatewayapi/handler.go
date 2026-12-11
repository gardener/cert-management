// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package gatewayapi

import (
	"fmt"

	"github.com/gardener/controller-manager-library/pkg/controllermanager/controller"
	"github.com/gardener/controller-manager-library/pkg/logger"
	"github.com/gardener/controller-manager-library/pkg/resources"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	gatewayapisv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayapisv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	"github.com/gardener/cert-management/pkg/cert/source"
	ctrlsource "github.com/gardener/cert-management/pkg/controller/source"
	"github.com/gardener/cert-management/pkg/shared"
)

type httpRouteLister interface {
	ListHTTPRoutes(gateway *resources.ObjectName) ([]resources.ObjectData, error)
}

type gatewaySource struct {
	source.DefaultCertSource
	lister   httpRouteLister
	nsLister namespaceLister
	state    *routesState
}

// NewGatewaySource is the DNSSource for gateways.gateway.networking.k8s.io resources.
func NewGatewaySource(c controller.Interface) (source.CertSource, error) {
	lister, err := newServiceLister(c)
	if err != nil {
		return nil, err
	}
	nsLister, err := newNamespaceLister(c)
	if err != nil {
		return nil, err
	}
	state, err := getOrCreateSharedState(c)
	if err != nil {
		return nil, err
	}
	return newGatewaySourceWithRouteLister(lister, nsLister, state)
}

func newGatewaySourceWithRouteLister(lister httpRouteLister, nsLister namespaceLister, state *routesState) (source.CertSource, error) {
	return &gatewaySource{lister: lister, nsLister: nsLister, DefaultCertSource: source.NewDefaultCertSource(nil), state: state}, nil
}

func (s *gatewaySource) Setup() error {
	routes, err := s.lister.ListHTTPRoutes(nil)
	if err != nil {
		return err
	}
	for _, route := range routes {
		gateways := extractGatewayNames(route)
		s.state.AddRoute(resources.NewObjectNameForData(route), gateways)
	}
	return nil
}

func (s *gatewaySource) GetCertsInfo(logger logger.LogContext, objData resources.ObjectData) (*source.CertsInfo, error) {
	return ctrlsource.GetCertsInfoByCollector(logger, objData, func(objData resources.ObjectData) ([]*ctrlsource.TLSData, error) {
		var array []*ctrlsource.TLSData

		var spec *gatewayapisv1.GatewaySpec
		switch data := objData.(type) {
		case *gatewayapisv1.Gateway:
			spec = &data.Spec
		case *gatewayapisv1beta1.Gateway:
			spec = &data.Spec
		default:
			return nil, fmt.Errorf("unexpected istio gateway type: %#v", objData)
		}
		if spec != nil {
			for i, listener := range spec.Listeners {
				if listener.Protocol == gatewayapisv1.HTTPSProtocolType || listener.Protocol == gatewayapisv1.TLSProtocolType {
					if listener.TLS != nil && (listener.TLS.Mode == nil || *listener.TLS.Mode == gatewayapisv1.TLSModeTerminate) {
						if len(listener.TLS.CertificateRefs) != 1 {
							logger.Warnf("unexpected number %d of listeners[%d].tls.certificateRefs: cannot select secret for storing certificate",
								len(listener.TLS.CertificateRefs), i)
							continue
						}
						ref := listener.TLS.CertificateRefs[0]
						if ptr.Deref(ref.Group, "") != "" || ptr.Deref(ref.Kind, "Secret") != "Secret" {
							logger.Warnf("unexpected group/kind of listeners[%d].tls.certificateRefs: cannot select secret for storing certificate", i)
							continue
						}
						if len(ref.Name) == 0 {
							continue
						}
						tlsData := &ctrlsource.TLSData{
							SecretName:  string(ref.Name),
							SectionName: string(listener.Name),
						}
						if ref.Namespace != nil {
							ns := string(*ref.Namespace)
							tlsData.SecretNamespace = &ns
						}
						if listener.Hostname != nil {
							tlsData.Hosts = []string{string(*listener.Hostname)}
						}
						array = append(array, tlsData)
					}
				}
			}
		}

		if len(array) > 0 {
			gateway := resources.NewObjectNameForData(objData)
			routes, err := s.lister.ListHTTPRoutes(new(gateway))
			if err != nil {
				return nil, err
			}
			// Per Gateway API allowedRoutes, admission is evaluated per listener: a route's
			// hostnames may only land on a listener whose namespace rules admit the route's
			// namespace, so a route cannot inject hostnames into a listener across namespaces.
			listeners := map[string]gatewayapisv1.Listener{}
			for _, l := range spec.Listeners {
				listeners[string(l.Name)] = l
			}
			listenerSectionNames := map[string]struct{}{}
			for _, item := range array {
				listenerSectionNames[item.SectionName] = struct{}{}
			}
			for _, item := range array {
				var listenerHost string
				if len(item.Hosts) > 0 {
					listenerHost = item.Hosts[0]
				}
				item.Hosts, err = s.appendHostsFromHTTPRoutes(logger, gatewayListener{Gateway: gateway, ListenerSectionName: item.SectionName}, routes, item.Hosts, listenerHost, objData.GetNamespace(), listeners[item.SectionName])
				if err != nil {
					return nil, err
				}
			}
			logRoutesWithUnmatchedSection(logger, gateway, routes, listenerSectionNames)
		}

		return array, nil
	})
}

func (s *gatewaySource) appendHostsFromHTTPRoutes(logger logger.LogContext, gl gatewayListener, routes []resources.ObjectData, hosts []string, listenerHost, gatewayNamespace string, listener gatewayapisv1.Listener) ([]string, error) {
	addHost := func(hosts []string, host string) []string {
		for _, h := range hosts {
			if h == host || shared.MatchesWildcardSingleSubdomain(host, h) {
				return hosts
			}
		}
		if listenerHost != "" {
			if !shared.MatchesWildcardAnySubdomain(host, listenerHost) && !shared.MatchesWildcardAnySubdomain(listenerHost, host) {
				// foreign host for another listener, do not add
				logger.Debugf("skipping HTTPRoute host %q for gateway %s listener section %q: does not match listener hostname %q",
					host, gl.Gateway.String(), gl.ListenerSectionName, listenerHost)
				return hosts
			}
		}
		return append(hosts, host)
	}

	for _, route := range routes {
		var parentRefs []gatewayapisv1.ParentReference
		switch r := route.(type) {
		case *gatewayapisv1.HTTPRoute:
			parentRefs = r.Spec.ParentRefs
		case *gatewayapisv1beta1.HTTPRoute:
			parentRefs = r.Spec.ParentRefs
		default:
			continue
		}
		if !matchesGatewayListener(parentRefs, gl, listener.Port) {
			continue
		}
		// Enforce this listener's allowedRoutes before letting the route's hostnames
		// attach, so a route cannot inject hostnames into a listener across namespaces.
		admitted, err := listenerAdmitsRoute(logger, s.nsLister, gatewayNamespace, route.GetNamespace(), listener)
		if err != nil {
			return nil, err
		}
		if !admitted {
			continue
		}
		switch r := route.(type) {
		case *gatewayapisv1.HTTPRoute:
			for _, h := range r.Spec.Hostnames {
				hosts = addHost(hosts, string(h))
			}
		case *gatewayapisv1beta1.HTTPRoute:
			for _, h := range r.Spec.Hostnames {
				hosts = addHost(hosts, string(h))
			}
		}
	}
	return hosts, nil
}

// logRoutesWithUnmatchedSection warns about HTTPRoutes that reference the gateway with a
// listener section name that matches none of the gateway's listeners with a TLS certificate.
// Their hosts are silently dropped from all certificates, which is otherwise hard to debug.
func logRoutesWithUnmatchedSection(logger logger.LogContext, gateway resources.ObjectName, routes []resources.ObjectData, listenerSectionNames map[string]struct{}) {
	warn := func(routeParentRefs []gatewayapisv1.ParentReference, routeName string) {
		for _, ref := range routeParentRefs {
			if ref.SectionName == nil {
				continue
			}
			if string(ref.Name) == gateway.Name() &&
				(ref.Namespace == nil || string(*ref.Namespace) == gateway.Namespace()) {
				if _, ok := listenerSectionNames[string(*ref.SectionName)]; !ok {
					logger.Debugf("HTTPRoute %q references listener section name %q of gateway %s that matches no TLS listener; its hosts are ignored",
						routeName, string(*ref.SectionName), gateway.String())
				}
			}
		}
	}
	for _, route := range routes {
		switch r := route.(type) {
		case *gatewayapisv1.HTTPRoute:
			warn(r.Spec.ParentRefs, r.GetName())
		case *gatewayapisv1beta1.HTTPRoute:
			warn(r.Spec.ParentRefs, r.GetName())
		}
	}
}

func matchesGatewayListener(parentRefs []gatewayapisv1.ParentReference, gl gatewayListener, port gatewayapisv1.PortNumber) bool {
	for _, ref := range parentRefs {
		if string(ref.Name) == gl.Gateway.Name() &&
			(ref.Namespace == nil || string(*ref.Namespace) == gl.Gateway.Namespace()) &&
			(ref.SectionName == nil || gl.ListenerSectionName == "" || string(*ref.SectionName) == gl.ListenerSectionName) &&
			(ref.Port == nil || *ref.Port == port) {
			return true
		}
	}
	return false
}

var _ httpRouteLister = &httprouteLister{}

type httprouteLister struct {
	httprouteResources resources.Interface
}

func newServiceLister(c controller.Interface) (*httprouteLister, error) {
	httprouteResources, err := c.GetMainCluster().Resources().GetByGK(resources.NewGroupKind(Group, "HTTPRoute"))
	if err != nil {
		return nil, err
	}
	return &httprouteLister{httprouteResources: httprouteResources}, nil
}

func (l *httprouteLister) ListHTTPRoutes(gateway *resources.ObjectName) ([]resources.ObjectData, error) {
	objs, err := l.httprouteResources.List(metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	var array []resources.ObjectData
	for _, obj := range objs {
		for g := range extractGatewayNames(obj.Data()) {
			if gateway == nil || g == *gateway {
				array = append(array, obj.Data())
			}
		}
	}
	return array, nil
}
