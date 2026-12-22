package v1alpha2

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	alpha1 "github.com/navikt/union-operator/api/v1alpha1"
	alpha2 "github.com/navikt/union-operator/api/v1alpha2"
	uniontypes "github.com/navikt/union-operator/internal/types"
	admissionv1 "k8s.io/api/admission/v1"
	registration "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kubeadmission "k8s.io/apiserver/pkg/admission"
	admissioncel "k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/policy/validating"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/cel/environment"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
	"sigs.k8s.io/yaml"
)

const requiresV1Alpha2Value = "true"

func TestCompatibilityAdmissionProtectsStoredRoutingHints(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := alpha2.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	handler := &compatibilityAdmission{decoder: admission.NewDecoder(scheme)}
	var old alpha2.UnionTeamServiceAccounts
	legacy := &alpha1.UnionTeamServiceAccounts{Spec: alpha1.UnionTeamServiceAccountsSpec{
		ServiceAccounts: []alpha1.UnionServiceAccount{{Name: "worker", CloudSQL: []alpha1.CloudSQLInstance{{IP: "192.0.2.10"}}}},
	}}
	if err := legacy.ConvertTo(&old); err != nil {
		t.Fatal(err)
	}
	base := old.Spec.ServiceAccounts[0].Allowlist[0]
	native := alpha2.Host{IP: "192.0.2.20", Protocol: "tcp", Ports: []int32{3307}}

	t.Run("create with forged legacy hints", func(t *testing.T) {
		next := old.DeepCopy()
		defaultCompatibility(t, handler, nil, next)
		if _, present := next.Annotations[alpha1.RoutingAnnotation]; present ||
			next.Annotations[alpha1.RequiresV1Alpha2Annotation] != requiresV1Alpha2Value {
			t.Fatalf("create trusted client-supplied hints: %v", next.Annotations)
		}
		if _, err := handler.ValidateCreate(t.Context(), next); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("same object can migrate without changing legacy grants", func(t *testing.T) {
		next := old.DeepCopy()
		next.Annotations = nil
		defaultCompatibility(t, handler, &old, next)
		if _, present := next.Annotations[alpha1.RequiresV1Alpha2Annotation]; present ||
			next.Annotations[alpha1.RoutingAnnotation] != old.Annotations[alpha1.RoutingAnnotation] {
			t.Fatalf("compatible update did not retain the stored hints: %v", next.Annotations)
		}
		if _, err := handler.ValidateUpdate(t.Context(), &old, next); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("new rule marks the old view and marker cannot be removed", func(t *testing.T) {
		next := old.DeepCopy()
		next.Spec.ServiceAccounts[0].Allowlist = []alpha2.Host{base, native}
		defaultCompatibility(t, handler, &old, next)
		if _, err := handler.ValidateUpdate(t.Context(), &old, next); err != nil {
			t.Fatal(err)
		}
		var view alpha1.UnionTeamServiceAccounts
		if err := view.ConvertFrom(next); err != nil {
			t.Fatal(err)
		}
		if view.Annotations[alpha1.RequiresV1Alpha2Annotation] != requiresV1Alpha2Value || len(view.Spec.ServiceAccounts[0].CloudSQL) != 1 {
			t.Fatalf("old view must expose the marker and only the legacy rule: %#v", view)
		}
		delete(next.Annotations, alpha1.RequiresV1Alpha2Annotation)
		if _, err := handler.ValidateUpdate(t.Context(), &old, next); err == nil {
			t.Fatal("accepted a new rule without the compatibility marker")
		}
	})

	t.Run("removed legacy hints cannot be restored by a client", func(t *testing.T) {
		next := old.DeepCopy()
		next.Spec.ServiceAccounts[0].Allowlist = nil
		defaultCompatibility(t, handler, &old, next)
		readded := old.DeepCopy()
		defaultCompatibility(t, handler, next, readded)
		if _, present := readded.Annotations[alpha1.RoutingAnnotation]; present ||
			readded.Annotations[alpha1.RequiresV1Alpha2Annotation] != requiresV1Alpha2Value {
			t.Fatalf("re-added rule inherited removed legacy hints: %v", readded.Annotations)
		}
	})
}

func TestAdmissionRequiresProtocolForExternalHostnames(t *testing.T) {
	handler := &compatibilityAdmission{
		hosts: uniontypes.OnpremHostMap{"managed.example.com": {Protocol: "TCP"}},
	}
	obj := &alpha2.UnionTeamServiceAccounts{Spec: alpha2.UnionTeamServiceAccountsSpec{
		ServiceAccounts: []alpha2.UnionServiceAccount{{Name: "worker", Allowlist: []alpha2.Host{
			{Host: "managed.example.com"},
			{Host: "slack.com"},
		}}},
	}}
	defaultCompatibility(t, handler, nil, obj)
	if _, err := handler.ValidateCreate(t.Context(), obj); err == nil || !strings.Contains(err.Error(), `external hostname "slack.com" requires an explicit protocol`) {
		t.Fatalf("expected a missing protocol error, got %v", err)
	}
	obj.Spec.ServiceAccounts[0].Allowlist[1].Protocol = "http"
	defaultCompatibility(t, handler, nil, obj)
	if _, err := handler.ValidateCreate(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
}

func TestAdmissionRejectsManagedHostProtocolButAllowsFinalizerUpdates(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := alpha2.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	handler := &compatibilityAdmission{
		decoder: admission.NewDecoder(scheme),
		hosts:   uniontypes.OnpremHostMap{"managed.example.com": {Protocol: "TCP"}},
	}
	next := &alpha2.UnionTeamServiceAccounts{Spec: alpha2.UnionTeamServiceAccountsSpec{
		ServiceAccounts: []alpha2.UnionServiceAccount{{Name: "worker", Allowlist: []alpha2.Host{
			{Host: "managed.example.com", Protocol: "tcp"},
		}}},
	}}
	defaultCompatibility(t, handler, nil, next)
	if _, err := handler.ValidateCreate(t.Context(), next); err == nil || !strings.Contains(err.Error(), "omit protocol and ports") {
		t.Fatalf("expected a host map validation error, got %v", err)
	}
	old := next.DeepCopy()
	old.Finalizers = []string{"data.nav.no/finalizer"}
	defaultCompatibility(t, handler, old, next)
	if _, err := handler.ValidateUpdate(t.Context(), old, next); err != nil {
		t.Fatalf("metadata-only update must remain possible: %v", err)
	}
}

func defaultCompatibility(t *testing.T, handler *compatibilityAdmission, old, next *alpha2.UnionTeamServiceAccounts) {
	t.Helper()
	req := admissionv1.AdmissionRequest{Operation: admissionv1.Create}
	if old != nil {
		req.Operation = admissionv1.Update
		var err error
		req.OldObject.Raw, err = json.Marshal(old)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := handler.Default(admission.NewContextWithRequest(t.Context(), admission.Request{AdmissionRequest: req}), next); err != nil {
		t.Fatal(err)
	}
}

func TestV1Alpha1CompatibilityPolicyChecksExistingObject(t *testing.T) {
	data, err := os.ReadFile("../../../config/base/admission/utsa-version-compatibility.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var policy registration.ValidatingAdmissionPolicy
	if err := yaml.Unmarshal(data, &policy); err != nil {
		t.Fatal(err)
	}
	expressions := make([]admissioncel.ExpressionAccessor, 0, len(policy.Spec.Validations))
	for _, rule := range policy.Spec.Validations {
		expressions = append(expressions, &validating.ValidationCondition{Expression: rule.Expression})
	}
	env := environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())
	evaluator := admissioncel.NewConditionCompiler(env).CompileCondition(expressions, admissioncel.OptionalVariableDeclarations{}, environment.NewExpressions)
	if errs := evaluator.CompilationErrors(); len(errs) != 0 {
		t.Fatalf("policy expressions failed to compile: %v", errs)
	}
	marked := &alpha1.UnionTeamServiceAccounts{ObjectMeta: metav1.ObjectMeta{
		Annotations: map[string]string{alpha1.RequiresV1Alpha2Annotation: requiresV1Alpha2Value},
	}}
	forged := &alpha1.UnionTeamServiceAccounts{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{alpha1.RoutingAnnotation: "{}"}}}
	normal := &alpha1.UnionTeamServiceAccounts{}
	for _, tc := range []struct {
		name      string
		old, next runtime.Object
		allowed   bool
	}{
		{"create", nil, normal, true},
		{"update compatible object", normal, normal, true},
		{"update omitting marker on protected object", marked, normal, false},
		{"create with forged hint", nil, forged, false},
		{"update with client-supplied marker", normal, marked, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, _, err := evaluator.ForInput(t.Context(), &kubeadmission.VersionedAttributes{
				VersionedOldObject: kubeadmission.NewLazyObject(tc.old),
				VersionedObject:    kubeadmission.NewLazyObject(tc.next),
			}, &admissionv1.AdmissionRequest{}, admissioncel.OptionalVariableBindings{}, nil, celconfig.RuntimeCELCostBudget)
			if err != nil {
				t.Fatal(err)
			}
			allowed := true
			for _, eval := range result {
				if eval.Error != nil {
					t.Fatal(eval.Error)
				}
				allowed = allowed && eval.EvalResult.Value() == true
			}
			if allowed != tc.allowed {
				t.Fatalf("allowed: %t, want %t", allowed, tc.allowed)
			}
		})
	}
}
