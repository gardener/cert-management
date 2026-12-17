/*
 * SPDX-FileCopyrightText: Contributors to the Gardener project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package certificate

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"hash"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/gardener/controller-manager-library/pkg/controllermanager/cluster"
	"github.com/gardener/controller-manager-library/pkg/controllermanager/controller"
	"github.com/gardener/controller-manager-library/pkg/controllermanager/controller/reconcile"
	cmlerrors "github.com/gardener/controller-manager-library/pkg/errors"
	"github.com/gardener/controller-manager-library/pkg/logger"
	"github.com/gardener/controller-manager-library/pkg/resources"
	cmlutils "github.com/gardener/controller-manager-library/pkg/utils"
	dnsapi "github.com/gardener/external-dns-management/pkg/apis/dns/v1alpha1"
	v1beta1constants "github.com/gardener/gardener/pkg/apis/core/v1beta1/constants"
	extensionsv1alpha "github.com/gardener/gardener/pkg/apis/extensions/v1alpha1"
	"github.com/go-acme/lego/v5/certificate"
	corev1 "k8s.io/api/core/v1"
	apierrrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	api "github.com/gardener/cert-management/pkg/apis/cert/v1alpha1"
	certclient "github.com/gardener/cert-management/pkg/cert/client"
	"github.com/gardener/cert-management/pkg/cert/source"
	"github.com/gardener/cert-management/pkg/cert/utils"
	ctrl "github.com/gardener/cert-management/pkg/controller"
	"github.com/gardener/cert-management/pkg/controller/issuer/core"
	"github.com/gardener/cert-management/pkg/shared"
	"github.com/gardener/cert-management/pkg/shared/legobridge"
	"github.com/gardener/cert-management/pkg/shared/metrics"
)

const (
	// LabelCertificateNewHashKey is the new label for the certificate hash
	LabelCertificateNewHashKey = api.GroupName + "/hash"
	// LabelCertificateKey is the label for marking secrets created for a certificate
	LabelCertificateKey = api.GroupName + "/certificate"
	// LabelCertificateBackup is the label for marking backup secrets
	LabelCertificateBackup = api.GroupName + "/backup"
	// LabelCertificateSerialNumber is the label for the certificate serial number
	LabelCertificateSerialNumber = api.GroupName + "/certificate-serialnumber"
	// AnnotationNotBefore is the annotation for storing the not-before timestamp
	AnnotationNotBefore = api.GroupName + "/not-before"
	// AnnotationNotAfter is the annotation for storing the not-after timestamp
	AnnotationNotAfter = api.GroupName + "/not-after"
	// AnnotationRevoked is the label for marking revoked secrets
	AnnotationRevoked = api.GroupName + "/revoked"
	// AnnotationRequestedAt is the annotation for storing the timestamp when the certificate was requested
	AnnotationRequestedAt = api.GroupName + "/requestedAt"
)

type backoffMode int

const (
	boNone backoffMode = iota
	boIncrease
	boStop
)

type secretRecord struct {
	ref       *corev1.SecretReference
	specHash  string
	notBefore *time.Time
	notAfter  *time.Time
}

// CertReconciler creates a certReconciler.
func CertReconciler(c controller.Interface, support *core.Support) (reconcile.Interface, error) {
	targetCluster := c.GetCluster(ctrl.TargetCluster)
	certResources, err := targetCluster.Resources().GetByExample(&api.Certificate{})
	if err != nil {
		return nil, err
	}
	certSecretResources, err := targetCluster.Resources().GetByExample(&corev1.Secret{})
	if err != nil {
		return nil, err
	}

	copt, _ := c.GetStringOption(source.OptClass)
	classes := controller.NewClasses(c, copt, source.AnnotClass, source.DefaultClass)

	deactivateAuthorizations, _ := c.GetBoolOption(core.OptACMEDeactivateAuthorizations)

	algorithm, _ := c.GetStringOption(core.OptDefaultPrivateKeyAlgorithm)
	rsaSize, _ := c.GetIntOption(core.OptDefaultRSAPrivateKeySize)
	ecdsaSize, _ := c.GetIntOption(core.OptDefaultECDSAPrivateKeySize)
	defaults, err := legobridge.NewCertificatePrivateKeyDefaults(api.PrivateKeyAlgorithm(algorithm), api.PrivateKeySize(rsaSize), api.PrivateKeySize(ecdsaSize)) // #nosec G115 -- only validated values in int32 range are used
	if err != nil {
		return nil, err
	}
	c.Infof(defaults.String())

	dnsCluster := c.GetCluster(ctrl.DNSCluster)
	dnsClient, err := client.New(new(dnsCluster.Config()), client.Options{Scheme: certclient.ClusterScheme})
	if err != nil {
		return nil, fmt.Errorf("creating client for DNS controller failed: %w", err)
	}

	targetClient, err := client.New(new(targetCluster.Config()), client.Options{Scheme: certclient.ClusterScheme})
	if err != nil {
		return nil, fmt.Errorf("creating client for target cluster failed: %w", err)
	}

	reconciler := &certReconciler{
		support:                        support,
		obtainer:                       legobridge.NewObtainer(utils.LoggerFactory),
		classes:                        classes,
		targetCluster:                  targetCluster,
		dnsCluster:                     dnsCluster,
		dnsClient:                      dnsClient,
		certResources:                  certResources,
		certSecretResources:            certSecretResources,
		certSecretClient:               targetClient,
		rateLimiting:                   120 * time.Second,
		pendingRequests:                legobridge.NewPendingRequests(),
		pendingResults:                 legobridge.NewPendingResults(),
		alwaysDeactivateAuthorizations: deactivateAuthorizations,
		certificatePrivateKeyDefaults:  *defaults,
	}

	dnsNamespace, _ := c.GetStringOption(core.OptDNSNamespace)
	if dnsNamespace != "" {
		reconciler.dnsNamespace = &dnsNamespace
	}
	dnsClass, _ := c.GetStringOption(core.OptDNSClass)
	if dnsClass != "" {
		reconciler.dnsClass = &dnsClass
	}
	dnsOwnerID, _ := c.GetStringOption(core.OptDNSOwnerID)
	if dnsOwnerID != "" {
		reconciler.dnsOwnerID = &dnsOwnerID
	}
	reconciler.useDNSRecords, _ = c.GetBoolOption(core.OptUseDNSRecords)
	reconciler.cascadeDelete, _ = c.GetBoolOption(core.OptCascadeDelete)

	renewalWindow, err := c.GetDurationOption(core.OptRenewalWindow)
	if err != nil {
		return nil, err
	}
	reconciler.renewalWindow = renewalWindow
	renewalOverdueWindow, err := c.GetDurationOption(core.OptRenewalOverdueWindow)
	if err != nil {
		return nil, err
	}
	reconciler.renewalOverdueWindow = renewalOverdueWindow

	precheckNameservers, _ := c.GetStringOption(core.OptPrecheckNameservers)
	reconciler.precheckNameservers = shared.PreparePrecheckNameservers(strings.Split(precheckNameservers, ","))
	c.Infof("Using these default nameservers for DNS propagation checks: %s", strings.Join(reconciler.precheckNameservers, ","))

	reconciler.propagationTimeout, _ = c.GetDurationOption(core.OptPropagationTimeout)
	c.Infof("Propagation timeout: %d seconds", int(reconciler.propagationTimeout.Seconds()))
	reconciler.additionalWait, _ = c.GetDurationOption(core.OptPrecheckAdditionalWait)
	c.Infof("Additional wait time: %d seconds", int(reconciler.additionalWait.Seconds()))

	reconciler.namespaceRestricted, _ = c.GetBoolOption(core.OptNamespaceRestriction)
	if reconciler.namespaceRestricted {
		targetNamespaces, err := c.GetStringOption(core.OptNamespaceRestrictionAllowedTargetNamespaces)
		if err != nil {
			return nil, err
		}
		if targetNamespaces != "" {
			reconciler.namespaceRestrictionTargetNamespaces = strings.Split(targetNamespaces, ",")
		}
	}
	return reconciler, nil
}

type certReconciler struct {
	reconcile.DefaultReconciler
	support                *core.Support
	obtainer               legobridge.Obtainer
	targetCluster          cluster.Interface
	dnsCluster             cluster.Interface
	dnsClient              client.Client
	certResources          resources.Interface
	certSecretResources    resources.Interface
	certSecretClient       client.Client
	rateLimiting           time.Duration
	pendingRequests        *legobridge.PendingCertificateRequests
	pendingResults         *legobridge.PendingResults
	dnsNamespace           *string
	dnsClass               *string
	dnsOwnerID             *string
	useDNSRecords          bool
	precheckNameservers    []string
	additionalWait         time.Duration
	propagationTimeout     time.Duration
	renewalWindow          time.Duration
	renewalOverdueWindow   time.Duration
	classes                *controller.Classes
	cascadeDelete          bool
	garbageCollectorTicker *time.Ticker

	namespaceRestricted                  bool
	namespaceRestrictionTargetNamespaces []string

	alwaysDeactivateAuthorizations bool
	certificatePrivateKeyDefaults  legobridge.CertificatePrivateKeyDefaults
}

func (r *certReconciler) Start() error {
	if !r.useDNSRecords {
		if err := r.cleanupOrphanDNSEntriesFromOldChallenges(); err != nil {
			return fmt.Errorf("failed cleaning up orphaned DNS entries: %w", err)
		}
	} else {
		if err := r.cleanupOrphanDNSRecordsFromOldChallenges(); err != nil {
			return fmt.Errorf("failed cleaning up orphaned DNS records: %w", err)
		}
	}

	if err := r.cleanupOrphanOutdatedCertificateSecrets(); err != nil {
		return fmt.Errorf("failed cleaning up orphaned, outdated certificate secrets: %w", err)
	}
	r.garbageCollectorTicker = time.NewTicker(7 * 24 * time.Hour)
	go func() {
		for range r.garbageCollectorTicker.C {
			if err := r.cleanupOrphanOutdatedCertificateSecrets(); err != nil {
				logger.Warnf("Garbage collection failed: %v", err)
			}
		}
	}()

	return nil
}

func (r *certReconciler) Reconcile(logctx logger.LogContext, obj resources.Object) reconcile.Status {
	logctx.Infof("reconciling certificate")
	cert, ok := obj.Data().(*api.Certificate)
	if !ok {
		return r.failedStop(logctx, obj, api.StateError, fmt.Errorf("casting to Certificate failed"))
	}

	if !r.classes.IsResponsibleFor(logctx, obj) {
		logctx.Infof("not responsible")
		return reconcile.Succeeded(logctx)
	}

	if r.isOrphanedPendingCertificate(cert) {
		// invalid orphan pending state unfinished from former controller instance, reset status to trigger retry.
		cert.Status.LastPendingTimestamp = nil
		mod, _ := r.prepareUpdateStatus(obj, "", nil, boNone)
		err := mod.UpdateStatus()
		if err != nil {
			return reconcile.Failed(logctx, err)
		}
		return reconcile.Succeeded(logctx)
	}

	if cert.Annotations[v1beta1constants.GardenerOperation] == v1beta1constants.GardenerOperationReconcile {
		if cert.Status.BackOff != nil {
			// delete backoff to allow immediate retry
			mod := resources.NewModificationState(obj)
			cert.Status.BackOff = nil
			mod.Modified = true
			if err := mod.UpdateStatus(); err != nil {
				return reconcile.Delay(logctx, err)
			}
			return reconcile.Succeeded(logctx)
		}
		if _, err := obj.Modify(func(data resources.ObjectData) (bool, error) {
			annotations := data.GetAnnotations()
			delete(annotations, v1beta1constants.GardenerOperation)
			data.SetAnnotations(annotations)
			return true, nil
		}); err != nil {
			return reconcile.Delay(logctx, err)
		}
	}

	if cert.Status.BackOff != nil &&
		obj.GetGeneration() == cert.Status.BackOff.ObservedGeneration &&
		time.Now().Before(cert.Status.BackOff.RetryAfter.Time) {
		interval := max(time.Until(cert.Status.BackOff.RetryAfter.Time), 1*time.Second)
		return reconcile.Recheck(logctx, fmt.Errorf("backoff"), interval)
	}

	oldMsg := cert.Status.Message
	status := r.reconcileCert(logctx, obj, cert)
	newMsg := cert.Status.Message
	changedMsg := !reflect.DeepEqual(newMsg, oldMsg)
	if changedMsg {
		r.addEvent(obj, status, newMsg)
	}
	return status
}

func (r *certReconciler) isOrphanedPendingCertificate(cert *api.Certificate) bool {
	return cert.Status.State == api.StatePending && !r.challengePending(cert) && r.pendingResults.Peek(client.ObjectKeyFromObject(cert)) == nil
}

func (r *certReconciler) reconcileCert(logctx logger.LogContext, obj resources.Object, cert *api.Certificate) reconcile.Status {
	ctx := context.Background()

	if status := r.checkNamespaceRestriction(logctx, obj, cert); status != nil {
		return *status
	}

	r.support.AddCertificate(cert)

	if r.challengePending(cert) {
		return reconcile.Recheck(logctx, fmt.Errorf("challenge pending for at least one domain of certificate"), 30*time.Second)
	}

	if result := r.pendingResults.Peek(client.ObjectKeyFromObject(cert)); result != nil {
		status, remove := r.handleObtainOutput(logctx, obj, result)
		if remove {
			r.pendingResults.Remove(client.ObjectKeyFromObject(cert))
			r.support.RemoveScheduledReconciliation(cert)
		}
		return status
	}

	secretRef, err := r.determineSecretRef(cert.Namespace, &cert.Spec)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, err)
	}

	issuerKey := r.support.IssuerClusterObjectKey(cert.Namespace, &cert.Spec)
	issuer, err := r.support.LoadIssuer(issuerKey)
	if err != nil {
		return r.failed(logctx, obj, api.StateError, err)
	}
	if r.support.GetIssuerSecretHash(issuerKey) == "" && issuer.Spec.SelfSigned == nil {
		// issuer not reconciled yet
		logctx.Infof("waiting for reconciliation of issuer %s", issuerKey)
		return reconcile.Delay(logctx, nil)
	}
	var secret *corev1.Secret
	if secretRef != nil {
		secret, err = r.loadSecret(secretRef)
		if err != nil {
			if !apierrrors.IsNotFound(cmlerrors.Cause(err)) {
				return r.failed(logctx, obj, api.StateError, err)
			}
			// ignore if SecretRef is specified but not existing
			// will later be used to store the secret
		} else if x509cert, err := legobridge.DecodeCertificateFromSecretData(secret.Data); err == nil {
			if storedHash := cert.Labels[LabelCertificateNewHashKey]; storedHash != "" {
				specHash := r.buildSpecNewHash(&cert.Spec, issuerKey)
				if specHash != storedHash {
					return r.removeStoredHashKeyAndRepeat(logctx, obj)
				}
				if err := r.updateSecretLabels(obj, secret); err != nil {
					return r.failed(logctx, obj, api.StateError, err)
				}
				if status := r.updateNotAfterAnnotation(logctx, obj, x509cert.NotAfter); status != nil {
					return *status
				}
				return r.checkForRenewAndSucceeded(ctx, logctx, obj, secret)
			}

			// corner case: existing secret but no stored hash, check if renewal is overdue
			if r.isRenewalOverdue(x509cert) {
				r.support.SetCertRenewalOverdue(obj.ObjectName())
			}
		}
	}

	if r.lastPendingRateLimiting(cert.Status.LastPendingTimestamp) {
		remainingSeconds := r.lastPendingRateLimitingSeconds(cert.Status.LastPendingTimestamp)
		return reconcile.Delay(logctx, fmt.Errorf("waiting for end of pending rate limiting in %d seconds", remainingSeconds))
	}

	return r.obtainCertificateAndPending(ctx, logctx, obj, false)
}

func (r *certReconciler) addEvent(obj resources.Object, status reconcile.Status, msg *string) {
	eventType := corev1.EventTypeNormal
	if status.IsFailed() {
		eventType = corev1.EventTypeWarning
	}
	if msg != nil {
		obj.Event(eventType, "reconcile", *msg)
	}
}

func (r *certReconciler) handleObtainOutput(logctx logger.LogContext, obj resources.Object, result *legobridge.ObtainOutput) (reconcile.Status, bool) {
	if result.Err != nil {
		return r.failed(logctx, obj, api.StateError, fmt.Errorf("obtaining certificate failed: %w", result.Err)), true
	}

	cert, _ := obj.Data().(*api.Certificate)
	specSecretRef, err := r.determineSecretRef(cert.Namespace, &cert.Spec)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, err), false
	}

	// reconstruct original certificate spec
	spec := &api.CertificateSpec{
		DNSNames:       result.DNSNames,
		IPAddresses:    cert.Spec.IPAddresses,
		EmailAddresses: cert.Spec.EmailAddresses,
		URIs:           cert.Spec.URIs,
		CSR:            result.CSR,
		IssuerRef:      &api.IssuerRef{Name: result.IssuerInfo.Key().Name(), Namespace: result.IssuerInfo.Key().Namespace()},
		PrivateKey:     legobridge.FromKeyType(result.KeyType),
		LiteralSubject: cert.Spec.LiteralSubject,
		Subject:        cert.Spec.Subject,
		Usages:         cert.Spec.Usages,
	}
	if cert.Spec.LiteralSubject == nil {
		spec.CommonName = result.CommonName
	}
	issuerKey := r.support.IssuerClusterObjectKey(cert.Namespace, spec)
	specHash := r.buildSpecNewHash(spec, issuerKey)

	now := time.Now()
	secretRef, err := r.writeCertificateSecret(logctx, result.IssuerInfo, cert.ObjectMeta, result.Certificates, specHash,
		specSecretRef, &now, spec.Keystores, cert.Spec.SecretLabels)
	if err != nil {
		return r.failed(logctx, obj, api.StateError, fmt.Errorf("writing certificate secret failed: %w", err)), false
	}
	logctx.Infof("certificate written in secret %s/%s", secretRef.Namespace, secretRef.Name)

	var (
		notBefore *time.Time
		notAfter  *time.Time
	)
	x509cert, err := legobridge.DecodeCertificate(result.Certificates.Certificate)
	if err == nil {
		notBefore = &x509cert.NotBefore
		notAfter = &x509cert.NotAfter
	}

	status := r.updateSecretRefAndSucceeded(logctx, obj, &secretRecord{secretRef, specHash, notBefore, notAfter})
	return status, status.Error == nil
}

func (r *certReconciler) Deleted(logctx logger.LogContext, key resources.ClusterObjectKey) reconcile.Status {
	r.support.RemoveCertificate(key.ObjectName())
	logctx.Infof("deleted")

	return reconcile.Succeeded(logctx)
}

func (r *certReconciler) lastPendingRateLimiting(timestamp *metav1.Time) bool {
	endTime := r.rateLimitingEndTime(timestamp)
	return endTime != nil && endTime.After(time.Now())
}

func (r *certReconciler) rateLimitingEndTime(timestamp *metav1.Time) *time.Time {
	if timestamp == nil {
		return nil
	}
	endTime := timestamp.Add(r.rateLimiting).Add(r.additionalWait)
	if r.propagationTimeout > r.rateLimiting/2 {
		endTime = endTime.Add(r.propagationTimeout - r.rateLimiting/2)
	}
	return &endTime
}

func (r *certReconciler) lastPendingRateLimitingSeconds(timestamp *metav1.Time) int {
	endTime := r.rateLimitingEndTime(timestamp)
	if endTime == nil {
		return 0
	}
	seconds := int(time.Until(*endTime).Seconds() + 0.5)
	if seconds > 0 {
		return seconds
	}
	return 0
}

func (r *certReconciler) challengePending(crt *api.Certificate) bool {
	return r.pendingRequests.Contains(client.ObjectKeyFromObject(crt))
}

func (r *certReconciler) obtainCertificateAndPending(ctx context.Context, logctx logger.LogContext, obj resources.Object, renew bool) reconcile.Status {
	cert := obj.Data().(*api.Certificate)
	logctx.Infof("obtain certificate")

	issuerKey := r.support.IssuerClusterObjectKey(cert.Namespace, &cert.Spec)
	issuer, err := r.support.LoadIssuer(issuerKey)
	if err != nil {
		return r.failed(logctx, obj, api.StateError, err)
	}

	if hasMultipleIssuerTypes(issuer) {
		return r.failed(logctx, obj, api.StateError, fmt.Errorf("invalid issuer spec: either ACME, CA or selfSigned can be set"))
	}
	if issuer.Spec.ACME != nil {
		return r.obtainCertificateAndPendingACME(ctx, logctx, obj, renew, cert, issuerKey, issuer)
	}
	if issuer.Spec.CA != nil {
		return r.obtainCertificateCA(ctx, logctx, obj, renew, cert, issuerKey, issuer)
	}
	if issuer.Spec.SelfSigned != nil {
		return r.obtainCertificateSelfSigned(ctx, logctx, obj, renew, cert, issuerKey)
	}
	return r.failed(logctx, obj, api.StateError, fmt.Errorf("incomplete issuer spec (ACME or CA section must be provided)"))
}

type notAcceptedError struct {
	message  string
	waitTime time.Duration
}

func (e *notAcceptedError) Error() string {
	return e.message
}

func (r *certReconciler) obtainCertificateAndPendingACME(ctx context.Context, logctx logger.LogContext, obj resources.Object,
	renew bool, cert *api.Certificate, issuerKey utils.IssuerKey, issuer *api.Issuer) reconcile.Status {
	reguser, err := r.support.RestoreRegUser(issuerKey, issuer)
	if err != nil {
		return r.failed(logctx, obj, api.StateError, err)
	}
	if cert.Spec.Duration != nil {
		return r.failedStop(logctx, obj, api.StateError, fmt.Errorf("duration cannot be set for ACME certificate"))
	}
	if cert.Spec.IsCA != nil {
		return r.failedStop(logctx, obj, api.StateError, fmt.Errorf("isCA cannot be set for ACME certificate"))
	}
	err = r.validateDomainsAndCsr(&cert.Spec, issuer.Spec.ACME.Domains, issuerKey)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, err)
	}
	// ACME orders need at least one domain; literalSubject alone is ignored by ACME issuers.
	if cert.Spec.CSR == nil {
		domains, err := utils.ExtractDomains(&cert.Spec)
		if err != nil {
			return r.failedStop(logctx, obj, api.StateError, err)
		}
		if len(domains) == 0 {
			return r.failedStop(logctx, obj, api.StateError,
				fmt.Errorf("at least one domain (commonName or dnsNames) must be specified for ACME certificates; literalSubject alone is not supported by ACME issuers"))
		}
	}

	secret, err := r.findSecretByHashLabel(cert.Namespace, &cert.Spec)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, err)
	}
	if secret != nil {
		// reuse found certificate
		issuerInfo := shared.NewACMEIssuerInfo(issuerKey)
		secretRef, err := r.copySecretIfNeeded(logctx, issuerInfo, cert.ObjectMeta, secret.ref, secret.specHash, &cert.Spec)
		if err != nil {
			return r.failed(logctx, obj, api.StateError, err)
		}
		secret.ref = secretRef
		return r.updateSecretRefAndSucceeded(logctx, obj, secret)
	}

	preflightCheck := func() error {
		if accepted, requestsPerDayQuota := r.support.TryAcceptCertificateRequest(issuerKey); !accepted {
			waitMinutes := 1
			if requestsPerDayQuota == 0 {
				return &notAcceptedError{
					message:  fmt.Sprintf("request quota lookup failed for issuer %s. Retrying in %d min. ", issuerKey, waitMinutes),
					waitTime: time.Duration(waitMinutes) * time.Minute,
				}
			}
			waitMinutes = max(1440/requestsPerDayQuota/2, 5)
			return &notAcceptedError{
				message: fmt.Sprintf("request quota exhausted. Retrying in %d min. "+
					"Up to %d requests per day are allowed. To change the quota, set `spec.requestsPerDayQuota` for issuer %s",
					waitMinutes, requestsPerDayQuota, issuerKey),
				waitTime: time.Duration(waitMinutes) * time.Minute,
			}
		}
		return nil
	}

	objectKey := client.ObjectKeyFromObject(cert)
	sublogctx := logctx.NewContext("callback", cert.Name)
	callback := func(output *legobridge.ObtainOutput) {
		r.pendingRequests.Remove(objectKey)
		r.pendingResults.Add(objectKey, output)
		key := resources.NewClusterKey(r.targetCluster.GetId(), api.Kind(api.CertificateKind), objectKey.Namespace, objectKey.Name)
		err := r.support.EnqueueKey(key)
		if err != nil {
			sublogctx.Warnf("Enqueue %s failed with %s", objectKey, err.Error())
		}
	}
	var dnsSettings *legobridge.DNSControllerSettings
	if issuer.Spec.ACME.SkipDNSChallengeValidation == nil || !*issuer.Spec.ACME.SkipDNSChallengeValidation {
		followCNAME := false
		if cert.Spec.FollowCNAME != nil && *cert.Spec.FollowCNAME {
			followCNAME = true
		}
		precheckNameservers := r.precheckNameservers
		if issuer.Spec.ACME.PrecheckNameservers != nil {
			precheckNameservers = shared.PreparePrecheckNameservers(issuer.Spec.ACME.PrecheckNameservers)
		}
		dnsSettings = &legobridge.DNSControllerSettings{
			Client:               r.dnsClient,
			Namespace:            cert.Namespace,
			OwnerID:              r.dnsOwnerID,
			PrecheckNameservers:  precheckNameservers,
			AdditionalWait:       r.additionalWait,
			PropagationTimeout:   r.propagationTimeout,
			FollowCNAME:          followCNAME,
			NamespaceRestriction: r.namespaceRestricted,
		}
		if r.dnsNamespace != nil {
			dnsSettings.Namespace = *r.dnsNamespace
		}
		if r.useDNSRecords {
			dnsSettings.DNSRecordSettings, err = createDNSRecordSettings(cert)
			if err != nil {
				return r.failed(logctx, obj, api.StateError, err)
			}
		}
	}
	targetDNSClass := ""
	if r.dnsClass != nil {
		targetDNSClass = *r.dnsClass
	}
	preferredChain := ""
	if cert.Spec.PreferredChain != nil {
		preferredChain = *cert.Spec.PreferredChain
	}
	keySpec, err := r.certificatePrivateKeyDefaults.ToKeySpec(cert.Spec.PrivateKey)
	if err != nil {
		return r.failed(logctx, obj, api.StateError, fmt.Errorf("invalid private key configuration: %w", err))
	}

	input := legobridge.ObtainInput{
		User:                           reguser,
		DNSSettings:                    dnsSettings,
		IssuerKey:                      issuerKey,
		CommonName:                     cert.Spec.CommonName,
		DNSNames:                       cert.Spec.DNSNames,
		CSR:                            cert.Spec.CSR,
		TargetClass:                    targetDNSClass,
		Callback:                       callback,
		RequestName:                    client.ObjectKey{Namespace: obj.GetNamespace(), Name: obj.GetName()},
		Renew:                          renew,
		AlwaysDeactivateAuthorizations: r.alwaysDeactivateAuthorizations,
		PreferredChain:                 preferredChain,
		KeySpec:                        keySpec,
		PreflightCheck:                 preflightCheck,
	}

	err = r.obtainer.Obtain(ctx, input)
	if err != nil {
		var concurrentObtainError *legobridge.ConcurrentObtainError
		var notAcceptedError *notAcceptedError
		switch {
		case errors.As(err, &concurrentObtainError):
			return r.delay(logctx, obj, api.StateWaiting, err)
		case errors.As(err, &notAcceptedError):
			return r.recheck(logctx, obj, api.StateWaiting, err, notAcceptedError.waitTime)
		default:
			return r.failed(logctx, obj, api.StateError, fmt.Errorf("preparing obtaining certificates failed: %w", err))
		}
	}
	r.pendingRequests.Add(objectKey)
	msg := "certificate requested, preparing/waiting for successful DNS01 challenge"
	return r.pending(logctx, obj, msg)
}

func (r *certReconciler) restoreCA(issuerKey utils.IssuerKey, issuer *api.Issuer) (*legobridge.TLSKeyPair, error) {
	// fetch issuer secret
	secretRef := issuer.Spec.CA.PrivateKeySecretRef
	if secretRef == nil {
		return nil, fmt.Errorf("missing secret ref in issuer")
	}
	if issuer.Status.State != api.StateReady {
		if issuer.Status.State != api.StateError {
			return nil, &core.RecoverableError{Msg: fmt.Sprintf("referenced issuer not ready: state=%s", issuer.Status.State)}
		}
		return nil, fmt.Errorf("referenced issuer not ready: state=%s", issuer.Status.State)
	}
	if issuer.Status.CA == nil || issuer.Status.CA.Raw == nil {
		return nil, fmt.Errorf("CA registration? missing in status")
	}
	issuerSecretObjectName := resources.NewObjectName(secretRef.Namespace, secretRef.Name)
	secretResources, err := r.support.GetIssuerSecretResources(issuerKey)
	if err != nil {
		return nil, fmt.Errorf("fetching issuer secret failed: %w", err)
	}
	issuerSecret := &corev1.Secret{}
	_, err = secretResources.GetInto(issuerSecretObjectName, issuerSecret)
	if err != nil {
		return nil, fmt.Errorf("fetching issuer secret failed: %w", err)
	}

	CAKeyPair, err := legobridge.CAKeyPairFromSecretData(issuerSecret.Data)
	if err != nil {
		return nil, fmt.Errorf("restoring CA issuer from issuer secret failed: %w", err)
	}

	return CAKeyPair, nil
}

func (r *certReconciler) obtainCertificateSelfSigned(ctx context.Context, logctx logger.LogContext, obj resources.Object,
	renew bool, cert *api.Certificate, issuerKey utils.IssuerKey) reconcile.Status {
	if cert.Spec.IsCA == nil || !*cert.Spec.IsCA {
		return r.failedStop(logctx, obj, api.StateError, fmt.Errorf("self signed certificates must set 'spec.isCA: true'"))
	}
	duration, err := r.getDuration(cert)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, err)
	}
	if duration == nil {
		duration = ptr.To(legobridge.DefaultCertDuration)
	}
	err = r.validateDomainsAndCsr(&cert.Spec, nil, issuerKey)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, err)
	}

	if err := ValidateEmailAddresses(cert.Spec.EmailAddresses); err != nil {
		return r.failedStop(logctx, obj, api.StateError, fmt.Errorf("invalid email address in 'spec.emailAddresses': %w", err))
	}

	ipAddresses, err := ParseIPAddresses(cert.Spec.IPAddresses)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, fmt.Errorf("invalid IP address in 'spec.IPAddresses': %w", err))
	}

	uris, err := ParseURIs(cert.Spec.URIs)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, fmt.Errorf("invalid URI in 'spec.URIs': %w", err))
	}

	secret, err := r.findSecretByHashLabel(cert.Namespace, &cert.Spec)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, err)
	}
	if secret != nil {
		// reuse found certificate
		issuerInfo := shared.NewSelfSignedIssuerInfo(issuerKey)
		secretRef, err := r.copySecretIfNeeded(logctx, issuerInfo, cert.ObjectMeta, secret.ref, secret.specHash, &cert.Spec)
		if err != nil {
			return r.failed(logctx, obj, api.StateError, err)
		}
		secret.ref = secretRef
		return r.updateSecretRefAndSucceeded(logctx, obj, secret)
	}

	objectKey := client.ObjectKeyFromObject(cert)
	sublogctx := logctx.NewContext("callback", cert.Name)
	callback := func(output *legobridge.ObtainOutput) {
		r.pendingResults.Add(objectKey, output)
		r.pendingRequests.Remove(objectKey)
		key := resources.NewClusterKey(r.targetCluster.GetId(), api.Kind(api.CertificateKind), objectKey.Namespace, objectKey.Name)
		err := r.support.EnqueueKey(key)
		if err != nil {
			sublogctx.Warnf("Enqueue %s failed with %s", objectKey, err.Error())
		}
	}

	keySpec, err := r.certificatePrivateKeyDefaults.ToKeySpec(cert.Spec.PrivateKey)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, err)
	}
	input := legobridge.ObtainInput{
		IssuerKey:      issuerKey,
		CommonName:     cert.Spec.CommonName,
		DNSNames:       cert.Spec.DNSNames,
		EmailAddresses: cert.Spec.EmailAddresses,
		IPAddresses:    ipAddresses,
		URIs:           uris,
		Subject:        cert.Spec.Subject,
		LiteralSubject: cert.Spec.LiteralSubject,
		Usages:         cert.Spec.Usages,
		Callback:       callback,
		Renew:          renew,
		KeySpec:        keySpec,
		IsCA:           true,
		Duration:       duration,
		CSR:            cert.Spec.CSR,
	}

	err = r.obtainer.Obtain(ctx, input)
	if err != nil {
		return r.failed(logctx, obj, api.StateError, fmt.Errorf("obtaining self signed certificate failed: %w", err))
	}

	r.pendingRequests.Add(objectKey)
	msg := "self signed certificate requested, waiting for creation"
	return r.pending(logctx, obj, msg)
}

func (r *certReconciler) obtainCertificateCA(ctx context.Context, logctx logger.LogContext, obj resources.Object,
	renew bool, cert *api.Certificate, issuerKey utils.IssuerKey, issuer *api.Issuer) reconcile.Status {
	// A CA from the shared default issuer would let tenants sign arbitrary names outside the default issuer domain ranges.
	if ptr.Deref(cert.Spec.IsCA, false) && r.support.IsDefaultIssuer(issuerKey) {
		return r.failedStop(logctx, obj, api.StateError, fmt.Errorf("isCA cannot be set for certificates of the default issuer"))
	}
	CAKeyPair, err := r.restoreCA(issuerKey, issuer)
	if err != nil {
		return r.failed(logctx, obj, api.StateError, err)
	}

	duration, err := r.getDuration(cert)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, err)
	}
	if duration == nil {
		duration = ptr.To(2 * legobridge.DefaultCertDuration)
	}
	keySpec, err := r.certificatePrivateKeyDefaults.ToKeySpec(cert.Spec.PrivateKey)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, err)
	}
	err = r.validateCertDuration(duration, CAKeyPair)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, err)
	}
	err = r.validateDomainsAndCsr(&cert.Spec, nil, issuerKey)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, err)
	}

	ipAddresses, err := ParseIPAddresses(cert.Spec.IPAddresses)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, fmt.Errorf("invalid IP address in 'spec.IPAddresses': %w", err))
	}

	uris, err := ParseURIs(cert.Spec.URIs)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, fmt.Errorf("invalid URI in 'spec.URIs': %w", err))
	}

	secret, err := r.findSecretByHashLabel(cert.Namespace, &cert.Spec)
	if err != nil {
		return r.failedStop(logctx, obj, api.StateError, err)
	}
	if secret != nil {
		// reuse found certificate
		issuerInfo := shared.NewCAIssuerInfo(issuerKey)
		secretRef, err := r.copySecretIfNeeded(logctx, issuerInfo, cert.ObjectMeta, secret.ref, secret.specHash, &cert.Spec)
		if err != nil {
			return r.failed(logctx, obj, api.StateError, err)
		}
		secret.ref = secretRef
		return r.updateSecretRefAndSucceeded(logctx, obj, secret)
	}

	objectKey := client.ObjectKeyFromObject(cert)
	sublogctx := logctx.NewContext("callback", cert.Name)
	callback := func(output *legobridge.ObtainOutput) {
		r.pendingRequests.Remove(objectKey)
		r.pendingResults.Add(objectKey, output)
		key := resources.NewClusterKey(r.targetCluster.GetId(), api.Kind(api.CertificateKind), objectKey.Namespace, objectKey.Name)
		err := r.support.EnqueueKey(key)
		if err != nil {
			sublogctx.Warnf("Enqueue %s failed with %s", objectKey, err.Error())
		}
	}

	input := legobridge.ObtainInput{CAKeyPair: CAKeyPair, IssuerKey: issuerKey,
		CommonName: cert.Spec.CommonName, DNSNames: cert.Spec.DNSNames, EmailAddresses: cert.Spec.EmailAddresses, IPAddresses: ipAddresses, URIs: uris, CSR: cert.Spec.CSR,
		Subject: cert.Spec.Subject, LiteralSubject: cert.Spec.LiteralSubject, Usages: cert.Spec.Usages,
		Callback: callback, Renew: renew, Duration: duration, KeySpec: keySpec, IsCA: ptr.Deref(cert.Spec.IsCA, false)}

	err = r.obtainer.Obtain(ctx, input)
	if err != nil {
		var concurrentObtainError *legobridge.ConcurrentObtainError
		switch {
		case errors.As(err, &concurrentObtainError):
			return r.delay(logctx, obj, api.StatePending, err)
		default:
			return r.failed(logctx, obj, api.StateError, fmt.Errorf("preparing obtaining certificates failed: %w", err))
		}
	}
	r.pendingRequests.Add(objectKey)

	msg := "certificate requested, waiting for creation by CA"
	return r.pending(logctx, obj, msg)
}

func (r *certReconciler) validateDomainsAndCsr(spec *api.CertificateSpec, issuerDomains *api.DNSSelection, issuerKey utils.IssuerKey) error {
	domainsToValidate, err := utils.ExtractDomains(spec)
	if err != nil {
		return err
	}

	names := sets.Set[string]{}
	for _, name := range domainsToValidate {
		if names.Has(name) {
			return fmt.Errorf("duplicate domain: %s", name)
		}
		names.Insert(name)
	}
	err = r.checkDomainRangeRestriction(issuerDomains, domainsToValidate, issuerKey)
	return err
}

func (r *certReconciler) checkDomainRangeRestriction(issuerDomains *api.DNSSelection, domains []string, issuerKey utils.IssuerKey) error {
	if r.support.IsDefaultIssuer(issuerKey) && r.support.DefaultIssuerDomainRanges() != nil {
		ranges := r.support.DefaultIssuerDomainRanges()
		for _, domain := range domains {
			if !utils.IsInDomainRanges(domain, ranges) {
				return fmt.Errorf("domain %s is not in domain ranges of default issuer (%s)", domain, strings.Join(ranges, ","))
			}
		}
	}
	if issuerDomains != nil {
		for _, domain := range domains {
			if len(issuerDomains.Exclude) > 0 && utils.IsInDomainRanges(domain, issuerDomains.Exclude) {
				return fmt.Errorf("domain %s is an excluded domain of issuer %s (excluded: %s)",
					domain, issuerKey, strings.Join(issuerDomains.Exclude, ","))
			}
			if !utils.IsInDomainRanges(domain, issuerDomains.Include) {
				return fmt.Errorf("domain %s is not an included domain of issuer %s (included: %s)",
					domain, issuerKey, strings.Join(issuerDomains.Include, ","))
			}
		}
	}
	return nil
}

func (r *certReconciler) getDuration(cert *api.Certificate) (*time.Duration, error) {
	if cert.Spec.Duration == nil {
		return nil, nil
	}
	duration := cert.Spec.Duration.Duration
	if duration < 2*r.renewalWindow {
		return nil, fmt.Errorf("certificate duration must be at least %v", 2*r.renewalWindow)
	}
	return new(duration), nil
}

func (r *certReconciler) validateCertDuration(duration *time.Duration, caKeyPair *legobridge.TLSKeyPair) error {
	if duration == nil {
		return nil
	}
	caNotAfter := caKeyPair.Cert.NotAfter
	now := time.Now()
	if now.Add(*duration).After(caNotAfter) {
		return fmt.Errorf("certificate lifetime (%v) is longer than the lifetime of the CA certificate (%v)", now.Add(*duration), caNotAfter)
	}
	return nil
}

func (r *certReconciler) loadSecret(secretRef *corev1.SecretReference) (*corev1.Secret, error) {
	secretObjectName := resources.NewObjectName(secretRef.Namespace, secretRef.Name)
	secret := &corev1.Secret{}
	_, err := r.certSecretResources.GetInto(secretObjectName, secret)
	if err != nil {
		return nil, fmt.Errorf("fetching certificate secret failed: %w", err)
	}

	return secret, nil
}

func isReservedSecretLabel(key string) bool {
	switch key {
	case LabelCertificateNewHashKey, LabelCertificateKey, LabelCertificateBackup:
		return true
	default:
		return false
	}
}

func (r *certReconciler) updateSecretLabels(obj resources.Object, secret *corev1.Secret) error {
	crt := obj.Data().(*api.Certificate)
	modified := false
	for k, v := range crt.Spec.SecretLabels {
		if isReservedSecretLabel(k) {
			continue // never let tenant-supplied labels overwrite reserved pool/hash labels
		}
		if secret.Labels[k] != v {
			resources.SetLabel(secret, k, v)
			modified = true
		}
	}
	if modified {
		_, err := r.certSecretResources.Update(secret)
		return err
	}
	return nil
}

func (r *certReconciler) checkForRenewAndSucceeded(ctx context.Context, logctx logger.LogContext, obj resources.Object, secret *corev1.Secret) reconcile.Status {
	crt := obj.Data().(*api.Certificate)

	if (crt.Spec.Renew != nil && *crt.Spec.Renew) || crt.Spec.EnsureRenewedAfter != nil {
		status := r.updateForRenewalAndRepeat(logctx, obj)
		if status != nil {
			return *status
		}
	}

	cert, err := legobridge.DecodeCertificateFromSecretData(secret.Data)
	if err != nil {
		logctx.Errorf("certificate secret cannot be decoded: %s", err)
	}

	if status := r.checkScheduledRenewal(logctx, obj, cert); status != nil {
		return *status
	}

	revoked := false
	if _, ok := resources.GetAnnotation(secret, AnnotationRevoked); ok {
		revoked = true
	}
	if revoked {
		r.support.SetCertRevoked(obj.ObjectName())
	} else if cert != nil && r.isRenewalOverdue(cert) {
		r.support.SetCertRenewalOverdue(obj.ObjectName())
	} else {
		r.support.ClearCertRevoked(obj.ObjectName())
		r.support.ClearCertRenewalOverdue(obj.ObjectName())
	}
	requestedAt := ExtractRequestedAtFromAnnotation(secret)
	if cert == nil || r.explicitRenewalRequested(cert, requestedAt, crt.Spec.EnsureRenewedAfter) || !revoked && r.needsRenewal(cert, &crt.Spec) {
		if crt.Status.State == api.StatePending && r.lastPendingRateLimiting(crt.Status.LastPendingTimestamp) {
			return reconcile.Succeeded(logctx)
		}

		logctx.Infof("start obtaining certificate")
		return r.obtainCertificateAndPending(ctx, logctx, obj, true)
	}
	if revoked {
		return r.revoked(logctx, obj)
	}

	msg := fmt.Sprintf("certificate (SN %s) valid from %v to %v", SerialNumberToString(cert.SerialNumber, false), cert.NotBefore, cert.NotAfter)
	logctx.Infof(msg)
	if err := r.updateKeystoresIfSpecChanged(logctx, secret, crt.Spec.Keystores); err != nil {
		return r.failed(logctx, obj, api.StateError, err)
	}
	return r.succeeded(logctx, obj, &msg)
}

func (r *certReconciler) checkScheduledRenewal(logctx logger.LogContext, obj resources.Object, cert *x509.Certificate) *reconcile.Status {
	crt := obj.Data().(*api.Certificate)

	renewalWindow := r.renewalWindow
	renewBefore := crt.Spec.RenewBefore
	if renewBefore != nil {
		if err := r.validateRenewBefore(renewBefore.Duration, cert); err != nil {
			status := r.failed(logctx, obj, api.StateError, err)
			return &status
		}
		renewalWindow = renewBefore.Duration
	}

	renewalDate := cert.NotAfter.Add(-renewalWindow)
	renewalDateFormatted := new(renewalDate.Format(time.RFC3339))
	if !ptr.Equal(renewalDateFormatted, crt.Status.RenewalDate) {
		crt.Status.RenewalDate = renewalDateFormatted
		if err := obj.UpdateStatus(); err != nil {
			status := r.failed(logctx, obj, api.StateError, fmt.Errorf("updating renewal date: %w", err))
			return &status
		}
	}

	if !r.support.HasScheduledReconciliation(crt, renewalDate) && !r.needsRenewal(cert, &crt.Spec) {
		status := reconcile.RescheduleAfter(logctx, time.Until(renewalDate))
		r.support.AddScheduledReconciliation(crt, renewalDate)
		return &status
	}

	return nil
}

func (r *certReconciler) validateRenewBefore(renewBefore time.Duration, cert *x509.Certificate) error {
	lower := 5 * time.Minute
	upper := cert.NotAfter.Add(-5 * time.Minute).Sub(cert.NotBefore)
	if renewBefore < lower {
		return fmt.Errorf("renewBefore must be at least 5 minutes (%v)", renewBefore)
	}
	if renewBefore > upper {
		return fmt.Errorf("renewBefore must not be greater than the duration of the issued certificate minus 5 minutes (%v)", upper)
	}
	return nil
}

func (r *certReconciler) updateNotAfterAnnotation(logctx logger.LogContext, obj resources.Object, notAfter time.Time) *reconcile.Status {
	notAfterStr := notAfter.Format(time.RFC3339)
	if obj.GetAnnotation(AnnotationNotAfter) != notAfterStr {
		crt := obj.Data().(*api.Certificate)
		resources.SetAnnotation(crt, AnnotationNotAfter, notAfterStr)
		if err := obj.Update(); err != nil {
			status := r.failed(logctx, obj, crt.Status.State, fmt.Errorf("updating annotation: %w", err))
			return &status
		}
	}
	return nil
}

func (r *certReconciler) updateForRenewalAndRepeat(logctx logger.LogContext, obj resources.Object) *reconcile.Status {
	crt := obj.Data().(*api.Certificate)

	now := &metav1.Time{Time: time.Now()}
	var renewalTime *metav1.Time
	if crt.Spec.EnsureRenewedAfter != nil && crt.Spec.EnsureRenewedAfter.Before(now) {
		renewalTime = crt.Spec.EnsureRenewedAfter
	} else {
		renewalTime = now
	}
	if crt.Spec.Renew != nil || !reflect.DeepEqual(crt.Spec.EnsureRenewedAfter, renewalTime) {
		logctx.Infof("Ensure renewal after %s", renewalTime)
		crt.Spec.Renew = nil
		crt.Spec.EnsureRenewedAfter = renewalTime
		err := obj.Update()
		if err != nil {
			status := r.failed(logctx, obj, crt.Status.State, fmt.Errorf("requesting renewal: %w", err))
			return &status
		}
		status := reconcile.RescheduleAfter(logctx, 1*time.Second)
		return &status
	}
	return nil
}

func hashWrite(h hash.Hash, prefix string, payloads ...string) {
	for _, payload := range payloads {
		h.Write([]byte(prefix))
		h.Write([]byte{0})
		h.Write([]byte(payload))
		h.Write([]byte{0})
	}
}

func (r *certReconciler) buildSpecNewHash(spec *api.CertificateSpec, issuerKey utils.IssuerKey) string {
	h := sha256.New224()
	commonName := spec.CommonName
	if commonName == nil && spec.LiteralSubject == nil && spec.CSR != nil {
		// mirror the store path: CommonName is extracted from CSR when not explicitly set
		commonName, _, _ = shared.ExtractCommonNameAnDNSNames(spec.CSR)
	}
	if commonName != nil {
		h.Write([]byte(*commonName))
		h.Write([]byte{0})
	}
	for _, domain := range spec.DNSNames {
		h.Write([]byte(domain))
		h.Write([]byte{0})
	}
	for _, domain := range spec.EmailAddresses {
		h.Write([]byte(domain))
		h.Write([]byte{0})
	}
	for _, domain := range spec.IPAddresses {
		h.Write([]byte(domain))
		h.Write([]byte{0})
	}
	for _, domain := range spec.URIs {
		h.Write([]byte(domain))
		h.Write([]byte{0})
	}
	if spec.CSR != nil {
		h.Write([]byte{0})
		h.Write(spec.CSR)
		h.Write([]byte{0})
	}
	if spec.LiteralSubject != nil {
		hashWrite(h, "literalSubject", *spec.LiteralSubject)
	}
	if spec.Subject != nil {
		s := spec.Subject
		hashWrite(h, "O", s.Organizations...)
		hashWrite(h, "C", s.Countries...)
		hashWrite(h, "OU", s.OrganizationalUnits...)
		hashWrite(h, "L", s.Localities...)
		hashWrite(h, "ST", s.Provinces...)
		hashWrite(h, "STREET", s.StreetAddresses...)
		hashWrite(h, "PC", s.PostalCodes...)
		if s.SerialNumber != "" {
			hashWrite(h, "SN", s.SerialNumber)
		}
	}
	usages := make([]string, len(spec.Usages))
	for i, u := range spec.Usages {
		usages[i] = string(u)
	}
	hashWrite(h, "usage", usages...)
	h.Write([]byte(issuerKey.String()))
	h.Write([]byte{0})
	if keyType, err := r.certificatePrivateKeyDefaults.ToKeyType(spec.PrivateKey); err == nil && !r.certificatePrivateKeyDefaults.IsDefaultKeyType(keyType) {
		h.Write([]byte(keyType))
		h.Write([]byte{0})
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func (r *certReconciler) explicitRenewalRequested(cert *x509.Certificate, requestedAt *time.Time, ensureRenewalAfter *metav1.Time) bool {
	return ensureRenewalAfter != nil && WasRequestedBefore(cert, requestedAt, ensureRenewalAfter.Time)
}

func (r *certReconciler) needsRenewal(cert *x509.Certificate, crt *api.CertificateSpec) bool {
	renewalWindow := r.renewalWindow
	if crt.RenewBefore != nil {
		renewalWindow = crt.RenewBefore.Duration
	}
	return cert.NotAfter.Before(time.Now().Add(renewalWindow))
}

func (r *certReconciler) isRenewalOverdue(cert *x509.Certificate) bool {
	return cert.NotAfter.Before(time.Now().Add(r.renewalOverdueWindow))
}

func (r *certReconciler) determineSecretRef(namespace string, spec *api.CertificateSpec) (*corev1.SecretReference, error) {
	ns := core.NormalizeNamespace(namespace)
	if spec.SecretRef != nil {
		if spec.SecretRef.Name == "" {
			return nil, fmt.Errorf("secretRef.name must not be empty if specified")
		}
		if spec.SecretName != nil && *spec.SecretName != spec.SecretRef.Name {
			return nil, fmt.Errorf("conflicting names in secretRef.Name and secretName: %s != %s", spec.SecretRef.Name, *spec.SecretName)
		}
		if spec.SecretRef.Namespace != "" {
			ns = spec.SecretRef.Namespace
		}
		return &corev1.SecretReference{
			Name:      spec.SecretRef.Name,
			Namespace: ns,
		}, nil
	} else if spec.SecretName != nil && *spec.SecretName != "" {
		return &corev1.SecretReference{
			Name:      *spec.SecretName,
			Namespace: ns,
		}, nil
	}

	// secret reference name will be generated
	return nil, nil
}

func (r *certReconciler) findSecretByHashLabel(namespace string, spec *api.CertificateSpec) (*secretRecord, error) {
	if r.namespaceRestricted {
		return nil, nil // reuse across namespaces disabled under namespace restriction
	}

	issuerKey := r.support.IssuerClusterObjectKey(namespace, spec)
	specHash := r.buildSpecNewHash(spec, issuerKey)
	objs, err := FindAllCertificateSecretsByNewHashLabel(r.certSecretResources, specHash)
	if err != nil {
		return nil, fmt.Errorf("failed to find all certificate secrets by new hash label: %w", err)
	}

	secretRef, _ := r.determineSecretRef(namespace, spec)
	var best resources.Object
	var (
		notBefore    time.Time
		bestNotAfter time.Time
	)
	for _, obj := range objs {
		if obj.GetAnnotation(AnnotationRevoked) != "" {
			continue
		}
		secret := obj.Data().(*corev1.Secret)
		cert, err := legobridge.DecodeCertificateFromSecretData(secret.Data)
		if err != nil {
			continue
		}

		requestedAt := ExtractRequestedAtFromAnnotation(secret)
		if !r.needsRenewal(cert, spec) && !r.explicitRenewalRequested(cert, requestedAt, spec.EnsureRenewedAfter) {
			if best == nil ||
				bestNotAfter.Before(cert.NotAfter) ||
				secretRef != nil && bestNotAfter.Equal(cert.NotAfter) && obj.GetName() == secretRef.Name && core.NormalizeNamespace(obj.GetNamespace()) == core.NormalizeNamespace(secretRef.Namespace) {
				best = obj
				notBefore = cert.NotBefore
				bestNotAfter = cert.NotAfter
			}
		}
	}
	if best == nil {
		return nil, nil
	}
	ref := &corev1.SecretReference{Namespace: best.GetNamespace(), Name: best.GetName()}
	return &secretRecord{ref, specHash, &notBefore, &bestNotAfter}, nil
}

func (r *certReconciler) copySecretIfNeeded(logctx logger.LogContext, issuerInfo shared.IssuerInfo,
	objectMeta metav1.ObjectMeta, secretRef *corev1.SecretReference, specHash string, spec *api.CertificateSpec) (*corev1.SecretReference, error) {
	ns := core.NormalizeNamespace(objectMeta.Namespace)
	specSecretRef, _ := r.determineSecretRef(ns, spec)
	if specSecretRef != nil && secretRef.Name == specSecretRef.Name &&
		(secretRef.Namespace == specSecretRef.Namespace || (secretRef.Namespace == "" && specSecretRef.Namespace == ns)) {
		return specSecretRef, nil
	}
	secret, err := r.loadSecret(secretRef)
	if err != nil {
		return nil, err
	}
	certificates := legobridge.SecretDataToCertificates(secret.Data)

	requestedAt := ExtractRequestedAtFromAnnotation(secret)
	return r.writeCertificateSecret(logctx, issuerInfo, objectMeta, certificates, specHash, specSecretRef, requestedAt, spec.Keystores, spec.SecretLabels)
}

func (r *certReconciler) writeCertificateSecret(logctx logger.LogContext, issuerInfo shared.IssuerInfo, objectMeta metav1.ObjectMeta,
	certificates *certificate.Resource, specHash string, specSecretRef *corev1.SecretReference,
	requestedAt *time.Time, keystores *api.CertificateKeystores,
	secretLabels map[string]string) (*corev1.SecretReference, error) {
	secret := &corev1.Secret{
		Type: corev1.SecretTypeTLS,
	}
	secret.SetNamespace(core.NormalizeNamespace(objectMeta.GetNamespace()))
	if specSecretRef != nil {
		secret.SetName(specSecretRef.Name)
		if specSecretRef.Namespace != "" {
			secret.SetNamespace(specSecretRef.Namespace)
		}
		// reuse existing secret (especially keep existing annotations and labels)
		obj, err := r.certSecretResources.GetInto1(secret)
		if err == nil {
			secret = obj.Data().(*corev1.Secret)
		}
	} else {
		secret.SetGenerateName(objectMeta.GetName() + "-")
	}
	for k, v := range secretLabels {
		resources.SetLabel(secret, k, v)
	}
	resources.SetLabel(secret, LabelCertificateNewHashKey, specHash)
	resources.SetLabel(secret, LabelCertificateKey, "true")
	resources.RemoveAnnotation(secret, AnnotationRevoked)
	setRequestedAtAnnotation(secret, requestedAt)
	secret.Data = legobridge.CertificatesToSecretData(certificates)
	if r.cascadeDelete {
		ownerReferences := []metav1.OwnerReference{{APIVersion: api.Version, Kind: api.CertificateKind, Name: objectMeta.GetName(), UID: objectMeta.GetUID()}}
		if objectMeta.GetAnnotations() != nil && objectMeta.GetAnnotations()[source.AnnotForwardOwnerRefs] == "true" {
			if objectMeta.OwnerReferences != nil {
				ownerReferences = append(ownerReferences, objectMeta.OwnerReferences...)
			}
		}
		secret.SetOwnerReferences(ownerReferences)
	}

	err := r.addKeystores(secret, keystores)
	if err != nil {
		return nil, fmt.Errorf("adding keystores to secret failed: %w", err)
	}
	obj, err := r.certSecretResources.CreateOrUpdate(secret)
	if err != nil {
		return nil, fmt.Errorf("creating/updating certificate secret failed: %w", err)
	}
	legobridge.RemoveKeystoresFromSecret(secret)

	if !r.namespaceRestricted {
		ref, created, err := BackupSecret(r.certSecretResources, secret, specHash, issuerInfo)
		if err != nil {
			logctx.Warnf("Backup of secret %s/%s failed: %s", secret.Namespace, secret.Name, err)
		} else if created {
			logctx.Infof("Created backup secret %s/%s", ref.Namespace, ref.Name)
		}
	}

	return &corev1.SecretReference{Name: obj.GetName(), Namespace: obj.GetNamespace()}, nil
}

func (r *certReconciler) addKeystores(secret *corev1.Secret, keystores *api.CertificateKeystores) error {
	return legobridge.AddKeystoresToSecret(context.Background(), r.certSecretClient, secret, keystores)
}

func (r *certReconciler) updateKeystoresIfSpecChanged(logctx logger.LogContext, secret *corev1.Secret, keystores *api.CertificateKeystores) error {
	modified, err := legobridge.UpdateKeystoresToSecret(context.Background(), r.certSecretClient, secret, keystores)
	if err != nil {
		return err
	}
	if !modified {
		return nil
	}
	_, err = r.certSecretResources.CreateOrUpdate(secret)
	if err != nil {
		return fmt.Errorf("creating/updating certificate secret for keystores failed: %w", err)
	}
	logctx.Infof("updated keystores in certificate secret")
	return nil
}

func (r *certReconciler) updateSecretRefAndSucceeded(logctx logger.LogContext, obj resources.Object, secretRec *secretRecord) reconcile.Status {
	crt := obj.Data().(*api.Certificate)
	crt.Spec.SecretRef = secretRec.ref
	if crt.Labels == nil {
		crt.Labels = map[string]string{}
	}
	crt.Labels[LabelCertificateNewHashKey] = secretRec.specHash
	if secretRec.notBefore != nil {
		resources.SetAnnotation(crt, AnnotationNotBefore, secretRec.notBefore.Format(time.RFC3339))
	} else {
		resources.RemoveAnnotation(crt, AnnotationNotBefore)
	}
	if secretRec.notAfter != nil {
		resources.SetAnnotation(crt, AnnotationNotAfter, secretRec.notAfter.Format(time.RFC3339))
	} else {
		resources.RemoveAnnotation(crt, AnnotationNotAfter)
	}
	obj2, err := r.certResources.Update(crt)
	if err != nil {
		return r.failed(logctx, obj, api.StateError, fmt.Errorf("updating certificate resource failed: %w", err))
	}
	return r.succeeded(logctx, obj2, nil)
}

func (r *certReconciler) removeStoredHashKeyAndRepeat(logctx logger.LogContext, obj resources.Object) reconcile.Status {
	c := obj.Data().(*api.Certificate)
	delete(c.Labels, LabelCertificateNewHashKey)
	obj2, err := r.certResources.Update(c)
	if err != nil {
		return r.failed(logctx, obj, api.StateError, fmt.Errorf("updating certificate resource failed: %w", err))
	}
	return r.repeat(logctx, obj2)
}

func (r *certReconciler) prepareUpdateStatus(obj resources.Object, state string, msg *string, mode backoffMode) (*resources.ModificationState, *api.CertificateStatus) {
	crt := obj.Data().(*api.Certificate)
	status := &crt.Status

	mod := resources.NewModificationState(obj)
	mod.AssureStringPtrPtr(&status.Message, msg)
	mod.AssureStringValue(&status.State, state)
	mod.AssureInt64Value(&status.ObservedGeneration, obj.GetGeneration())
	switch state {
	case api.StateReady:
		mod.Modify(status.BackOff != nil)
		status.BackOff = nil
		mod.Modify(status.LastPendingTimestamp != nil)
		status.LastPendingTimestamp = nil
	case api.StatePending:
		// nothing to do
	default:
		if mode != boNone {
			interval := r.rateLimiting
			if status.BackOff != nil && status.ObservedGeneration == status.BackOff.ObservedGeneration {
				interval += status.BackOff.RetryInterval.Duration
				if interval > 8*time.Hour {
					interval = 8 * time.Hour
				}
			}
			if mode == boStop {
				interval = 24 * time.Hour
			}
			status.BackOff = &api.BackOffState{
				ObservedGeneration: status.ObservedGeneration,
				RetryAfter:         metav1.Time{Time: time.Now().Add(interval)},
				RetryInterval:      metav1.Duration{Duration: interval},
			}
			mod.Modify(true)
		}
	}

	status.Conditions = r.updateReadyCondition(mod, status.Conditions, state, msg, status.ObservedGeneration)

	cn := crt.Spec.CommonName
	dnsNames := crt.Spec.DNSNames
	if crt.Spec.CSR != nil {
		cn, dnsNames, _ = shared.ExtractCommonNameAnDNSNames(crt.Spec.CSR)
	} else if cn == nil && crt.Spec.LiteralSubject != nil {
		// When only a literal subject is requested (no explicit common name), derive
		// the common name from it so that the status reflects the issued certificate.
		cn = shared.ExtractCommonNameFromLiteralSubject(*crt.Spec.LiteralSubject)
	}
	mod.AssureStringPtrPtr(&status.CommonName, cn)
	utils.AssureStringSlice(mod.ModificationState, &status.DNSNames, dnsNames)

	var issuanceDate *string
	notBefore, ok := resources.GetAnnotation(crt, AnnotationNotBefore)
	if ok {
		issuanceDate = &notBefore
	}
	mod.AssureStringPtrPtr(&status.IssuanceDate, issuanceDate)

	var expirationDate *string
	notAfter, ok := resources.GetAnnotation(crt, AnnotationNotAfter)
	if ok {
		expirationDate = &notAfter
	}
	mod.AssureStringPtrPtr(&status.ExpirationDate, expirationDate)

	issuerKey := r.support.IssuerClusterObjectKey(crt.Namespace, &crt.Spec)
	newRef := api.QualifiedIssuerRef{Cluster: issuerKey.ClusterName(), Name: issuerKey.Name(), Namespace: issuerKey.NamespaceOrDefault(r.support.IssuerNamespace())}
	if status.IssuerRef == nil || !reflect.DeepEqual(*status.IssuerRef, newRef) {
		status.IssuerRef = &newRef
		mod.Modify(true)
	}

	return mod, status
}

func (r *certReconciler) updateReadyCondition(mod *resources.ModificationState, oldConditions []metav1.Condition,
	state string, msg *string, observedGeneration int64) []metav1.Condition {
	if state == "" {
		// ignore intermediate state
		return oldConditions
	}
	oldReadyCondition := &metav1.Condition{
		Type:               api.CertificateConditionReady,
		LastTransitionTime: metav1.NewTime(time.Now()),
	}
	if len(oldConditions) == 1 && oldConditions[0].Type == api.CertificateConditionReady {
		oldReadyCondition = &oldConditions[0]
	}
	status := metav1.ConditionFalse
	message := cmlutils.StringValue(msg)
	if state == api.StateReady {
		status = metav1.ConditionTrue
		message = ""
	}
	newReadyCondition := metav1.Condition{
		Type:               api.CertificateConditionReady,
		Status:             status,
		Message:            message,
		ObservedGeneration: observedGeneration,
		Reason:             state,
		LastTransitionTime: oldReadyCondition.LastTransitionTime,
	}
	modified := false
	if oldReadyCondition.Status != newReadyCondition.Status {
		newReadyCondition.LastTransitionTime = metav1.NewTime(time.Now())
		modified = true
	}
	modified = modified || oldReadyCondition.Message != newReadyCondition.Message
	modified = modified || oldReadyCondition.ObservedGeneration != newReadyCondition.ObservedGeneration
	modified = modified || oldReadyCondition.Reason != newReadyCondition.Reason
	if modified {
		mod.Modify(true)
		return []metav1.Condition{newReadyCondition}
	}
	return oldConditions
}

func (r *certReconciler) updateStatus(logctx logger.LogContext, mod *resources.ModificationState) {
	err := mod.UpdateStatus()
	if err != nil {
		logctx.Warnf("updating status failed with: %s", err)
	}
}

func (r *certReconciler) failed(logctx logger.LogContext, obj resources.Object, state string, err error) reconcile.Status {
	return r.status(logctx, obj, state, err, false)
}

func (r *certReconciler) failedStop(logctx logger.LogContext, obj resources.Object, state string, err error) reconcile.Status {
	return r.status(logctx, obj, state, err, true)
}

func (r *certReconciler) status(logctx logger.LogContext, obj resources.Object, state string, err error, stop bool) reconcile.Status {
	msg, ok := legobridge.SanitizeACMEError(err)
	if ok {
		logctx.Errorf("ACME server error detail: %s", err)
	}

	var rerr *core.RecoverableError
	isRecoverable := errors.As(err, &rerr)
	backoffMode := boNone
	if !isRecoverable {
		if stop {
			backoffMode = boStop
		} else {
			backoffMode = boIncrease
		}
	}
	mod, _ := r.prepareUpdateStatus(obj, state, &msg, backoffMode)
	r.updateStatus(logctx, mod)

	if isRecoverable {
		if rerr.Interval != 0 {
			return reconcile.Recheck(logctx, err, rerr.Interval)
		}
		return reconcile.Delay(logctx, err)
	}
	return reconcile.Failed(logctx, err)
}

func (r *certReconciler) delay(logctx logger.LogContext, obj resources.Object, state string, err error) reconcile.Status {
	return r.recheck(logctx, obj, state, err, 30*time.Second)
}

func (r *certReconciler) recheck(logctx logger.LogContext, obj resources.Object, state string, err error, interval time.Duration) reconcile.Status {
	msg, ok := legobridge.SanitizeACMEError(err)
	if ok {
		logctx.Errorf("ACME server error detail: %s", err)
	}
	return r.status(logctx, obj, state, &core.RecoverableError{Msg: msg, Interval: interval}, false)
}

func (r *certReconciler) succeeded(logctx logger.LogContext, obj resources.Object, msg *string) reconcile.Status {
	mod, _ := r.prepareUpdateStatus(obj, api.StateReady, msg, boNone)
	r.updateStatus(logctx, mod)

	return reconcile.Succeeded(logctx)
}

func (r *certReconciler) revoked(logctx logger.LogContext, obj resources.Object) reconcile.Status {
	msg := "certificate has been revoked"
	mod, _ := r.prepareUpdateStatus(obj, api.StateRevoked, &msg, boNone)
	r.updateStatus(logctx, mod)

	return reconcile.Succeeded(logctx)
}

func (r *certReconciler) pending(logctx logger.LogContext, obj resources.Object, msg string) reconcile.Status {
	mod, status := r.prepareUpdateStatus(obj, api.StatePending, &msg, boNone)
	status.LastPendingTimestamp = &metav1.Time{Time: time.Now()}
	mod.Modified = true
	r.updateStatus(logctx, mod)

	return reconcile.Succeeded(logctx)
}

func (r *certReconciler) repeat(logctx logger.LogContext, obj resources.Object) reconcile.Status {
	mod, _ := r.prepareUpdateStatus(obj, "", nil, boNone)
	r.updateStatus(logctx, mod)

	return reconcile.Repeat(logctx)
}

func (r *certReconciler) cleanupOrphanDNSEntriesFromOldChallenges() error {
	// find orphan dnsentries from DNSChallenges and try to delete them
	// should only happen if cert-manager is terminated during running DNS challenge(s)

	entriesResource, err := r.dnsCluster.Resources().GetByExample(&dnsapi.DNSEntry{})
	if err != nil {
		return fmt.Errorf("issuer: cleanupOrphanDNSEntriesFromOldChallenges failed with: %w", err)
	}
	var objects []resources.Object
	if r.dnsNamespace != nil {
		objects, err = entriesResource.Namespace(*r.dnsNamespace).List(metav1.ListOptions{})
	} else {
		objects, err = entriesResource.List(metav1.ListOptions{})
	}
	if err != nil {
		return fmt.Errorf("issuer: cleanupOrphanDNSEntriesFromOldChallenges failed with: %w", err)
	}
	count := 0
	expectedClass := ""
	if r.dnsClass != nil {
		expectedClass = *r.dnsClass
	}
	for _, obj := range objects {
		class, _ := resources.GetAnnotation(obj.Data(), shared.AnnotDNSClass)
		challenge, _ := resources.GetAnnotation(obj.Data(), shared.AnnotACMEDNSChallenge)
		if challenge != "" && class == expectedClass {
			err = entriesResource.Delete(obj.Data())
			if err != nil {
				logger.Warnf("issuer: deleting DNS entry %s/%s failed with: %s", obj.GetNamespace(), obj.GetName(), err)
			} else {
				count++
			}
		}
	}
	logger.Infof("issuer: cleanup: %d orphan DNS entries deleted", count)
	return nil
}

func (r *certReconciler) cleanupOrphanDNSRecordsFromOldChallenges() error {
	// find orphan dnsentries from DNSChallenges and try to delete them
	// should only happen if cert-manager is terminated during running DNS challenge(s)

	recordsResource, err := r.dnsCluster.Resources().GetByExample(&extensionsv1alpha.DNSRecord{})
	if err != nil {
		return fmt.Errorf("issuer: cleanupOrphanDNSRecordsFromOldChallenges failed with: %w", err)
	}
	var objects []resources.Object
	if r.dnsNamespace != nil {
		objects, err = recordsResource.Namespace(*r.dnsNamespace).List(metav1.ListOptions{})
	} else {
		objects, err = recordsResource.List(metav1.ListOptions{})
	}
	if err != nil {
		return fmt.Errorf("issuer: cleanupOrphanDNSRecordsFromOldChallenges failed with: %w", err)
	}
	count := 0
	for _, obj := range objects {
		challenge, _ := resources.GetAnnotation(obj.Data(), shared.AnnotACMEDNSChallenge)
		if challenge != "" {
			if resources.SetAnnotation(obj.Data(), v1beta1constants.ConfirmationDeletion, "true") {
				if _, err := recordsResource.Update(obj.Data()); err != nil {
					logger.Warnf("issuer: annotating DNSRecord %s/%s failed: %w", obj.GetNamespace(), obj.GetName(), err)
					continue
				}
			}

			err = recordsResource.Delete(obj.Data())
			if err != nil {
				logger.Warnf("issuer: deleting DNSRecord %s/%s failed with: %s", obj.GetNamespace(), obj.GetName(), err)
				continue
			}
			count++
		}
	}
	logger.Infof("issuer: cleanup: %d orphan DNSRecords deleted", count)
	return nil
}

// cleanupOrphanOutdatedCertificateSecrets performs a garbage collection of orphan secrets.
// A certificate secret is deleted if it is not referenced by a certificate custom resource and
// if its TLS certificate is not valid since at least 14 days.
func (r *certReconciler) cleanupOrphanOutdatedCertificateSecrets() error {
	const prefix = "issuer: cleanup-secrets: "
	logger.Infof(prefix + "starting GC for orphan outdated certificate secrets")
	deleted := 0
	outdated := 0
	backup := 0
	revoked := 0
	// only select secrets with label `cert.gardener.cloud/certificate=true`
	opts := metav1.ListOptions{
		LabelSelector: fmt.Sprintf("%s=true", LabelCertificateKey),
	}
	secrets, err := r.certSecretResources.List(opts)
	if err != nil {
		return fmt.Errorf("%slist secrets failed with %w", prefix, err)
	}
	certs, err := r.certResources.List(metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("%slist certificates failed with %w", prefix, err)
	}
	secretNamesToKeep := cmlutils.StringSet{}
	for _, obj := range certs {
		cert := obj.Data().(*api.Certificate)
		ref := cert.Spec.SecretRef
		if ref != nil {
			secretNamesToKeep.Add(ref.Namespace + "/" + ref.Name)
		}
	}
	for _, obj := range secrets {
		secret := obj.Data().(*corev1.Secret)
		key := secret.Namespace + "/" + secret.Name
		if value, ok := resources.GetLabel(secret, LabelCertificateBackup); ok && value == "true" {
			backup++
		}
		if value, ok := resources.GetAnnotation(secret, AnnotationRevoked); ok && value == "true" {
			revoked++
		}
		if secretNamesToKeep.Contains(key) {
			continue
		}
		cert, err := legobridge.DecodeCertificateFromSecretData(secret.Data)
		if err != nil {
			logger.Warnf(prefix+"cannot decode certificate for secret %s: %s", key, err)
			continue
		}
		if cert.NotAfter.Add(14 * 24 * time.Hour).After(time.Now()) {
			continue
		}
		outdated++
		err = r.certSecretResources.Delete(secret)
		if err != nil {
			logger.Warnf(prefix+"cannot delete certificate secret %s: %s", key, err)
			continue
		}
		deleted++
	}

	metrics.ReportCertificateSecrets("total", len(secrets))
	metrics.ReportCertificateSecrets("backup", backup)
	metrics.ReportCertificateSecrets("revoked", revoked)

	logger.Infof("issuer: cleanup-secrets: %d/%d orphan outdated certificate secrets deleted (%d total, %d backups, %d revoked)",
		deleted, outdated, len(secrets), backup, revoked)
	return nil
}

func (r *certReconciler) checkNamespaceRestriction(logctx logger.LogContext, obj resources.Object, cert *api.Certificate) *reconcile.Status {
	if !r.namespaceRestricted {
		return nil
	}

	if secretRef := cert.Spec.SecretRef; secretRef != nil && secretRef.Namespace != "" {
		if allowed, allowedNamespaces := r.isSecretNamespaceAllowed(cert.Namespace, secretRef.Namespace); !allowed {
			return new(r.failedStop(logctx, obj, api.StateError, fmt.Errorf("namespace restriction is enabled, `.spec.secretRef.Namespace`=%s is not allowed (allowed namespaces: \"%s\")", secretRef.Namespace, strings.Join(allowedNamespaces, "\", \""))))
		}
	}

	issuerKey := r.support.IssuerClusterObjectKey(cert.Namespace, &cert.Spec)
	if issuerKey.Cluster() == utils.ClusterTarget && issuerKey.Namespace() != cert.Namespace {
		return new(r.failedStop(logctx, obj, api.StateError, fmt.Errorf("namespace restriction is enabled, `.spec.issuerRef` resolves to %s, which is not allowed", issuerKey)))
	}

	return nil
}

// isSecretNamespaceAllowed reports whether a certificate's secretRef may point to secretNamespace
// under namespace restriction: the certificate's own namespace plus any configured target namespaces.
// It also returns the list of allowed namespaces for error messages.
func (r *certReconciler) isSecretNamespaceAllowed(certNamespace, secretNamespace string) (bool, []string) {
	allowedNamespaces := append([]string{certNamespace}, r.namespaceRestrictionTargetNamespaces...)
	return slices.Contains(allowedNamespaces, secretNamespace), allowedNamespaces
}

func createDNSRecordSettings(cert *api.Certificate) (*legobridge.DNSRecordSettings, error) {
	typ := cert.Annotations[source.AnnotDNSRecordProviderType]
	if typ == "" {
		return nil, fmt.Errorf("missing annotation %s for creating DNSRecord", source.AnnotDNSRecordProviderType)
	}
	ref := cert.Annotations[source.AnnotDNSRecordSecretRef]
	if ref == "" {
		return nil, fmt.Errorf("missing annotation %s for creating DNSRecord", source.AnnotDNSRecordSecretRef)
	}
	parts := strings.SplitN(ref, "/", 2)
	var secretRef corev1.SecretReference
	if len(parts) == 1 {
		secretRef.Namespace = cert.Namespace
		secretRef.Name = parts[0]
	} else {
		secretRef.Namespace = parts[0]
		secretRef.Name = parts[1]
	}
	return &legobridge.DNSRecordSettings{
		Type:      typ,
		SecretRef: secretRef,
		Class:     cert.Annotations[source.AnnotDNSRecordClass],
	}, nil
}
