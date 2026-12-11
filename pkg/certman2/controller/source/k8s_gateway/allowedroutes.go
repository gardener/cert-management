// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package k8s_gateway

import (
	"context"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayapisv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// listenerAdmitsRoute reports whether a single listener accepts an HTTPRoute from
// routeNamespace per Gateway API allowedRoutes semantics (kinds and namespaces).
// The namespace default (unset allowedRoutes) is "Same", i.e. only the gateway's own namespace.
func (r *Reconciler) listenerAdmitsRoute(ctx context.Context, log logr.Logger, gatewayNamespace, routeNamespace string, listener gatewayapisv1.Listener) (bool, error) {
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
			log.Info("ignoring listener with invalid allowedRoutes namespace selector", "listener", listener.Name, "error", err.Error())
			return false, nil
		}
		ns := &corev1.Namespace{}
		if err := r.Client.Get(ctx, client.ObjectKey{Name: routeNamespace}, ns); err != nil {
			if apierrors.IsNotFound(err) {
				return false, nil // deleted namespace matches no selector; let cleanup proceed
			}
			return false, err
		}
		return selector.Matches(labels.Set(ns.GetLabels())), nil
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
