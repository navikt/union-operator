package v1alpha1_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	alpha1 "github.com/navikt/union-operator/api/v1alpha1"
	alpha2 "github.com/navikt/union-operator/api/v1alpha2"
	apiextensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	webhook "sigs.k8s.io/controller-runtime/pkg/webhook/conversion"
)

const routingAnnotation = "data.nav.no/v1alpha1-routing"

func TestUTSAConversionWebhookRoundTripsLegacyRules(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{alpha1.AddToScheme, alpha2.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	handler := webhook.NewWebhookHandler(scheme, webhook.NewRegistry())
	source := &alpha1.UnionTeamServiceAccounts{
		TypeMeta: metav1.TypeMeta{APIVersion: alpha1.GroupVersion.String(), Kind: "UnionTeamServiceAccounts"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "team", Namespace: "project-dev", UID: "team-uid", ResourceVersion: "10",
			Annotations: map[string]string{"data.nav.no/github.sha": "revision", routingAnnotation: "ignored"},
			Labels:      map[string]string{"team": "worker"},
			Finalizers:  []string{"data.nav.no/finalizer"},
		},
		Spec: alpha1.UnionTeamServiceAccountsSpec{
			Project: "project", Domain: "dev",
			ServiceAccounts: []alpha1.UnionServiceAccount{{
				Name:              "worker",
				InternalAllowlist: []alpha1.Host{{Host: "same.example.com", Paths: []string{"/same"}}, {Host: "inside.example.com"}},
				ExternalAllowlist: []alpha1.Host{{Host: "same.example.com", Paths: []string{"/same"}}, {Host: "outside.example.com", Paths: []string{"/api"}}},
				CloudSQL:          []alpha1.CloudSQLInstance{{IP: "192.0.2.10"}},
			}, {Name: "reader"}},
		},
		Status: alpha1.UnionTeamServiceAccountsStatus{Conditions: []metav1.Condition{{
			Type: "Degraded", Status: metav1.ConditionFalse, Reason: "Reconciled", ObservedGeneration: 2,
		}}},
	}
	var hub alpha2.UnionTeamServiceAccounts
	convertReview(t, handler, source, alpha2.GroupVersion.String(), &hub)
	rules := hub.Spec.ServiceAccounts[0].Allowlist
	if hub.APIVersion != alpha2.GroupVersion.String() || len(rules) != 5 ||
		rules[4].IP != "192.0.2.10" || rules[4].Protocol != "tcp" ||
		len(rules[4].Ports) != 1 || rules[4].Ports[0] != 3307 {
		t.Fatalf("unexpected flattened object: %#v", hub)
	}
	hub.Spec.ServiceAccounts[0].Allowlist = append([]alpha2.Host{
		{Host: "new.example.com", Protocol: "tcp", Ports: []int32{443}},
		{IP: "192.0.2.20", Protocol: "tcp", Ports: []int32{3307}},
	}, rules...)
	var restored alpha1.UnionTeamServiceAccounts
	convertReview(t, handler, &hub, alpha1.GroupVersion.String(), &restored)

	want := source.DeepCopy()
	delete(want.Annotations, routingAnnotation)
	if !equality.Semantic.DeepEqual(want, &restored) {
		t.Fatalf("expected only the legacy rules, unchanged: got spec %#v and metadata %#v", restored.Spec, restored.ObjectMeta)
	}
}

func TestUTSAConversionDoesNotInferLegacyRoutesFromIPOrPort(t *testing.T) {
	hub := &alpha2.UnionTeamServiceAccounts{Spec: alpha2.UnionTeamServiceAccountsSpec{
		ServiceAccounts: []alpha2.UnionServiceAccount{{Name: "worker", Allowlist: []alpha2.Host{
			{IP: "192.0.2.10", Protocol: "tcp", Ports: []int32{3307}},
		}}},
	}}
	var old alpha1.UnionTeamServiceAccounts
	if err := old.ConvertFrom(hub); err != nil {
		t.Fatal(err)
	}
	if len(old.Spec.ServiceAccounts) != 1 || old.Spec.ServiceAccounts[0].Name != "worker" || len(old.Spec.ServiceAccounts[0].CloudSQL) != 0 {
		t.Fatalf("native IP rule was incorrectly projected as Cloud SQL: %#v", old.Spec)
	}
}

func convertReview(t *testing.T, handler http.Handler, src runtime.Object, version string, dst runtime.Object) {
	t.Helper()
	review := apiextensions.ConversionReview{
		TypeMeta: metav1.TypeMeta{APIVersion: apiextensions.SchemeGroupVersion.String(), Kind: "ConversionReview"},
		Request: &apiextensions.ConversionRequest{
			UID: "conversion", DesiredAPIVersion: version, Objects: []runtime.RawExtension{{Object: src}},
		},
	}
	body, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/convert", bytes.NewReader(body)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("conversion returned HTTP %d: %s", recorder.Code, recorder.Body.String())
	}
	var response apiextensions.ConversionReview
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if response.Response == nil || response.Response.UID != "conversion" ||
		response.Response.Result.Status != metav1.StatusSuccess || len(response.Response.ConvertedObjects) != 1 {
		t.Fatalf("conversion failed: %#v", response.Response)
	}
	if err := json.Unmarshal(response.Response.ConvertedObjects[0].Raw, dst); err != nil {
		t.Fatal(err)
	}
}
