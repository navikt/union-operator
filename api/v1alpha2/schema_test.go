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
		entry map[string]any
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
		{name: "TCP hostname", entry: map[string]any{"host": "snowflake.example.com", "protocol": "tcp", "ports": []any{int64(443)}}, valid: true},
		{name: "TCP IP", entry: map[string]any{"ip": "192.0.2.1", "protocol": "tcp", "ports": []any{int64(5432), int64(5433)}}, valid: true},
		{name: "TCP IPv6", entry: map[string]any{"ip": "2001:db8::1", "protocol": "tcp", "ports": []any{int64(5432)}}, valid: true},
		{name: "TCP IP on port 3307", entry: map[string]any{"ip": "192.0.2.1", "protocol": "tcp", "ports": []any{int64(3307)}}, valid: true},
		{name: "host and IP", entry: map[string]any{"host": "api.example.com", "ip": "192.0.2.1", "protocol": "tcp", "ports": []any{int64(443)}}},
		{name: "missing destination", entry: map[string]any{}},
		{name: "IP in hostname field", host: "192.0.2.1"},
		{name: "invalid IP", entry: map[string]any{"ip": "192.0.2.256", "protocol": "tcp", "ports": []any{int64(443)}}},
		{name: "IP without ports", entry: map[string]any{"ip": "192.0.2.1", "protocol": "tcp"}},
		{name: "IP without protocol", entry: map[string]any{"ip": "192.0.2.1", "ports": []any{int64(443)}}},
		{name: "empty ports", entry: map[string]any{"host": "api.example.com", "protocol": "tcp", "ports": []any{}}},
		{name: "zero port", entry: map[string]any{"host": "api.example.com", "protocol": "tcp", "ports": []any{int64(0)}}},
		{name: "port above range", entry: map[string]any{"host": "api.example.com", "protocol": "tcp", "ports": []any{int64(65536)}}},
		{name: "TCP with paths", entry: map[string]any{"host": "api.example.com", "protocol": "tcp", "ports": []any{int64(443)}, "paths": []any{"/api"}}},
		{name: "explicit HTTP", entry: map[string]any{"host": "api.example.com", "protocol": "http"}, valid: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			entry := tt.entry
			if entry == nil {
				entry = map[string]any{"host": tt.host, "paths": []any{"/api/*"}}
			}
			obj := map[string]any{
				"apiVersion": GroupVersion.String(), "kind": "UnionTeamServiceAccounts",
				"metadata": map[string]any{"name": "test"},
				"spec": map[string]any{
					"project": "project", "domain": "dev",
					"serviceAccounts": []any{map[string]any{
						"name":      "worker",
						"allowlist": []any{entry},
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
