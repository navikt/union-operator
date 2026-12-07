package v1alpha2

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	apiextensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	schemacel "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	schemavalidation "k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"
)

func TestFlatAllowlistSchema(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "base", "crd", "bases", "data.nav.no_unionteamserviceaccounts.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(data, &crd); err != nil {
		t.Fatal(err)
	}
	var props apiextensions.JSONSchemaProps
	found := false
	for _, version := range crd.Spec.Versions {
		if version.Name != GroupVersion.Version {
			continue
		}
		if version.Served || version.Storage {
			t.Fatal("v1alpha2 must not be served or used for storage before conversion is implemented")
		}
		if err := apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(version.Schema.OpenAPIV3Schema, &props, nil); err != nil {
			t.Fatal(err)
		}
		found = true
	}
	if !found {
		t.Fatal("v1alpha2 schema is missing")
	}
	openAPIValidator, _, err := schemavalidation.NewSchemaValidator(&props)
	if err != nil {
		t.Fatal(err)
	}
	structural, err := schema.NewStructural(&props)
	if err != nil {
		t.Fatal(err)
	}
	celValidator := schemacel.NewValidator(structural, true, celconfig.PerCallLimit)
	for _, tt := range []struct {
		name  string
		host  string
		valid bool
	}{
		{name: "hostname", host: "api.example.com", valid: true},
		{name: "Microsoft login", host: "login.microsoftonline.com"},
		{name: "Google API", host: "storage.googleapis.com"},
		{name: "nested Google API", host: "region.storage.googleapis.com"},
		{name: "other Microsoft host", host: "other.microsoftonline.com", valid: true},
		{name: "Google APIs apex", host: "googleapis.com", valid: true},
		{name: "similar Google hostname", host: "notgoogleapis.com", valid: true},
		{name: "Google name in other domain", host: "storage.googleapis.com.example.com", valid: true},
		{name: "long hostname", host: strings.Repeat("a", 63) + ".example.com", valid: true},
		{name: "IPv6", host: "2001:db8::1"},
		{name: "scheme", host: "https://api.example.com"},
		{name: "port", host: "api.example.com:3307"},
		{name: "long label", host: strings.Repeat("a", 64) + ".example.com"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			obj := map[string]any{
				"apiVersion": GroupVersion.String(), "kind": "UnionTeamServiceAccounts",
				"metadata": map[string]any{"name": "test"},
				"spec": map[string]any{
					"project": "project", "domain": "dev",
					"serviceAccounts": []any{map[string]any{
						"name": "worker",
						"allowlist": []any{map[string]any{
							"host": tt.host, "paths": []any{"/api/*"},
						}},
					}},
				},
			}
			path := field.NewPath("resource")
			errs := schemavalidation.ValidateCustomResource(path, obj, openAPIValidator)
			if len(errs) == 0 {
				celErrs, _ := celValidator.Validate(context.Background(), path, structural, obj, nil, celconfig.RuntimeCELCostBudget)
				errs = append(errs, celErrs...)
			}
			if (len(errs) == 0) != tt.valid {
				t.Fatalf("valid=%t, got errors: %v", tt.valid, errs)
			}
		})
	}
}
