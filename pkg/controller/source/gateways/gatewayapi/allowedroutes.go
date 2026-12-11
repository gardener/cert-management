// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package gatewayapi

import (
	"github.com/gardener/controller-manager-library/pkg/controllermanager/controller"
	"github.com/gardener/controller-manager-library/pkg/logger"
	"github.com/gardener/controller-manager-library/pkg/resources"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	gatewayapisv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// namespaceLister fetches the labels of a namespace, needed for the
// allowedRoutes "Selector" case.
type namespaceLister interface {
	NamespaceLabels(name string) (labels.Set, error)
}

var _ namespaceLister = &cachedNamespaceLister{}

type cachedNamespaceLister struct {
	namespaces resources.Interface
}

func newNamespaceLister(c controller.Interface) (*cachedNamespaceLister, error) {
	nsResources, err := c.GetMainCluster().Resources().GetByExample(&corev1.Namespace{})
	if err != nil {
		return nil, err
	}
	return &cachedNamespaceLister{namespaces: nsResources}, nil
}

func (l *cachedNamespaceLister) NamespaceLabels(name string) (labels.Set, error) {
	obj, err := l.namespaces.GetCached(name)
	if err != nil {
		return nil, err
	}
	return obj.GetLabels(), nil
}

// listenerAdmitsRoute reports whether a single listener accepts an HTTPRoute from
// routeNamespace per Gateway API allowedRoutes semantics (kinds and namespaces).
// The namespace default (unset allowedRoutes) is "Same", i.e. only the gateway's own namespace.
func listenerAdmitsRoute(logger logger.LogContext, nsLister namespaceLister, gatewayNamespace, routeNamespace string, listener gatewayapisv1.Listener) (bool, error) {
	if !listenerAllowsHTTPRoute(listener) {
		return false, nil
	}
	ar := listener.AllowedRoutes
	from := gatewayapisv1.NamespacesFromSame
	if ar != nil && ar.Namespaces != nil && ar.Namespaces.From != nil {
		from = *ar.Namespaces.From
	}
	switch from {
	case gatewayapisv1.NamespacesFromSame:
		return routeNamespace == gatewayNamespace, nil
	case gatewayapisv1.NamespacesFromAll:
		return true, nil
	case gatewayapisv1.NamespacesFromSelector:
		if ar.Namespaces.Selector == nil {
			return false, nil
		}
		selector, err := metav1.LabelSelectorAsSelector(ar.Namespaces.Selector)
		if err != nil {
			// the CRD does not validate selector operators; an invalid one admits nothing
			// instead of aborting the reconcile, which would block cleanup
			logger.Warnf("ignoring listener %q with invalid allowedRoutes namespace selector: %s", listener.Name, err)
			return false, nil
		}
		nsLabels, err := nsLister.NamespaceLabels(routeNamespace)
		if err != nil {
			if apierrors.IsNotFound(err) {
				return false, nil // deleted namespace matches no selector; let cleanup proceed
			}
			return false, err
		}
		return selector.Matches(nsLabels), nil
	}
	return false, nil
}

// listenerAllowsHTTPRoute reports whether the listener's allowedRoutes.kinds permit HTTPRoutes.
func listenerAllowsHTTPRoute(listener gatewayapisv1.Listener) bool {
	if listener.AllowedRoutes == nil || len(listener.AllowedRoutes.Kinds) == 0 {
		// the default kinds follow the protocol; only TLS/TCP/UDP listeners cannot carry HTTPRoutes
		switch listener.Protocol {
		case gatewayapisv1.TLSProtocolType, gatewayapisv1.TCPProtocolType, gatewayapisv1.UDPProtocolType:
			return false
		}
		return true
	}
	for _, kind := range listener.AllowedRoutes.Kinds {
		if (kind.Group == nil || *kind.Group == gatewayapisv1.GroupName) && kind.Kind == "HTTPRoute" {
			return true
		}
	}
	return false
}
