package v1alpha2

import (
	"context"
	"fmt"
	"maps"

	alpha1 "github.com/navikt/union-operator/api/v1alpha1"
	alpha2 "github.com/navikt/union-operator/api/v1alpha2"
	"github.com/navikt/union-operator/internal/adapter"
	uniontypes "github.com/navikt/union-operator/internal/types"
	admissionv1 "k8s.io/api/admission/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apivalidation "k8s.io/apimachinery/pkg/api/validation"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

const (
	mutatePath   = "/mutate-data-nav-no-v1alpha2-unionteamserviceaccounts"
	validatePath = "/validate-data-nav-no-v1alpha2-unionteamserviceaccounts"
)

// +kubebuilder:webhook:path=/mutate-data-nav-no-v1alpha2-unionteamserviceaccounts,mutating=true,failurePolicy=fail,matchPolicy=Exact,reinvocationPolicy=IfNeeded,sideEffects=None,groups=data.nav.no,resources=unionteamserviceaccounts,verbs=create;update,versions=v1alpha2,name=mutate-utsa-v1alpha2.data.nav.no,admissionReviewVersions=v1
// +kubebuilder:webhook:path=/validate-data-nav-no-v1alpha2-unionteamserviceaccounts,mutating=false,failurePolicy=fail,matchPolicy=Exact,sideEffects=None,groups=data.nav.no,resources=unionteamserviceaccounts,verbs=create;update,versions=v1alpha2,name=validate-utsa-v1alpha2.data.nav.no,admissionReviewVersions=v1

func SetupUnionTeamServiceAccountsWebhookWithManager(mgr ctrl.Manager, hosts uniontypes.OnpremHostMap) error {
	handler := &compatibilityAdmission{decoder: admission.NewDecoder(mgr.GetScheme()), hosts: hosts}
	return ctrl.NewWebhookManagedBy(mgr, &alpha2.UnionTeamServiceAccounts{}).
		WithDefaulter(handler).
		WithDefaulterCustomPath(mutatePath).
		WithValidator(handler).
		WithValidatorCustomPath(validatePath).
		Complete()
}

type compatibilityAdmission struct {
	decoder admission.Decoder
	hosts   uniontypes.OnpremHostMap
}

var compatibilityKeys = [...]string{alpha1.RoutingAnnotation, alpha1.RequiresV1Alpha2Annotation}

func (a *compatibilityAdmission) Default(ctx context.Context, next *alpha2.UnionTeamServiceAccounts) error {
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return fmt.Errorf("read v1alpha2 admission request: %w", err)
	}
	var old *alpha2.UnionTeamServiceAccounts
	switch req.Operation {
	case admissionv1.Update:
		old = &alpha2.UnionTeamServiceAccounts{}
		if err := a.decoder.DecodeRaw(req.OldObject, old); err != nil {
			return fmt.Errorf("decode stored v1alpha2 object: %w", err)
		}
	case admissionv1.Create:
	default:
		return fmt.Errorf("unexpected compatibility admission operation %q", req.Operation)
	}
	expected, err := alpha1.CompatibilityAnnotations(old, next)
	if err != nil {
		return err
	}
	for _, key := range compatibilityKeys {
		delete(next.Annotations, key)
	}
	if len(expected) != 0 {
		if next.Annotations == nil {
			next.Annotations = make(map[string]string)
		}
		maps.Copy(next.Annotations, expected)
	}
	return apivalidation.ValidateAnnotationsSize(next.Annotations)
}

func (a *compatibilityAdmission) ValidateCreate(_ context.Context, next *alpha2.UnionTeamServiceAccounts) (admission.Warnings, error) {
	return nil, a.validate(nil, next)
}

func (a *compatibilityAdmission) ValidateUpdate(_ context.Context, old, next *alpha2.UnionTeamServiceAccounts) (admission.Warnings, error) {
	return nil, a.validate(old, next)
}

func (a *compatibilityAdmission) validate(old, next *alpha2.UnionTeamServiceAccounts) error {
	if err := validateCompatibilityAnnotations(old, next); err != nil {
		return err
	}
	// Metadata-only writes must remain possible when host map changes make a
	// previously admitted configuration invalid, including finalizer removal.
	if old != nil && apiequality.Semantic.DeepEqual(old.Spec, next.Spec) {
		return nil
	}
	_, err := adapter.FromV1Alpha2(next, "", a.hosts)
	if err != nil {
		return err
	}
	_, native, err := alpha1.SplitAllowlist(next)
	if err != nil {
		return err
	}
	for i, hosts := range native {
		for _, host := range hosts {
			if _, internal := a.hosts[host.Host]; host.Host != "" && !internal && host.Protocol == "" {
				return fmt.Errorf("service account %q: external hostname %q requires an explicit protocol (http or tcp)", next.Spec.ServiceAccounts[i].Name, host.Host)
			}
		}
	}
	return nil
}

func (*compatibilityAdmission) ValidateDelete(_ context.Context, _ *alpha2.UnionTeamServiceAccounts) (admission.Warnings, error) {
	return nil, nil
}

func validateCompatibilityAnnotations(old, next *alpha2.UnionTeamServiceAccounts) error {
	expected, err := alpha1.CompatibilityAnnotations(old, next)
	if err != nil {
		return err
	}
	for _, key := range compatibilityKeys {
		got, present := next.Annotations[key]
		want, required := expected[key]
		if present != required || got != want {
			return fmt.Errorf("annotation %q must be maintained by UTSA compatibility admission", key)
		}
	}
	return nil
}
