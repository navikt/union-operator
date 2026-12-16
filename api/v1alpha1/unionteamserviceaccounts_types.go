/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// EDIT THIS FILE!  THIS IS SCAFFOLDING FOR YOU TO OWN!
// NOTE: json tags are required.  Any new fields you add must have json tags for the fields to be serialized.

// UnionTeamServiceAccountsSpec defines the desired state of UnionTeamServiceAccounts
type UnionTeamServiceAccountsSpec struct {
	// INSERT ADDITIONAL SPEC FIELDS - desired state of cluster
	// Important: Run "make" to regenerate code after modifying this file
	// The following markers will use OpenAPI v3 schema to validate the value
	// More info: https://book.kubebuilder.io/reference/markers/crd-validation.html

	// +required
	Project string `json:"project"`
	// +required
	Domain string `json:"domain"`
	// +required
	ServiceAccounts []UnionServiceAccount `json:"serviceAccounts"`
}

type UnionServiceAccount struct {
	// +required
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern="^[a-z0-9-]+$"
	// +kubebuilder:validation:XValidation:rule="self != 'default'",message="The name 'default' is reserved"
	Name string `json:"name"`
	// +optional
	ExternalAllowlist []Host `json:"externalAllowlist,omitempty"`
	// +optional
	InternalAllowlist []Host `json:"internalAllowlist,omitempty"`
	// +optional
	CloudSQL []CloudSQLInstance `json:"cloudSQL,omitempty"`
}

type Host struct {
	// +required
	// +kubebuilder:validation:XValidation:rule="self != 'login.microsoftonline.com'",message="Host 'login.microsoftonline.com' is not handled by this configuration"
	// +kubebuilder:validation:XValidation:rule="!self.endsWith('.googleapis.com')",message="*.googleapis.com hosts are not handled by this configuration"
	Host string `json:"host"`
	// +optional
	Paths []string `json:"paths,omitempty"`
}

func (a Host) Name() string {
	if len(a.Host) <= 63 {
		return "host-" + a.identifier()
	}
	return strings.ReplaceAll(a.Host, ".", "-")
}

// LabelValue preserves existing host labels and encodes hosts that exceed the
// Kubernetes label-value limit. The underscore separates this namespace from
// literal DNS hostnames, which cannot contain underscores.
func (a Host) LabelValue() string {
	if len(a.Host) <= 63 {
		return "host_" + a.identifier()
	}
	return a.Host
}

func (a Host) identifier() string {
	hash := sha256.Sum256([]byte(a.Host))
	return hex.EncodeToString(hash[:16])
}

type CloudSQLInstance struct {
	// +required
	IP string `json:"ip"`
}

func (c CloudSQLInstance) Host() string {
	return fmt.Sprintf("%s.cloudsql", strings.ReplaceAll(c.IP, ".", "-"))
}

func (c CloudSQLInstance) Name() string {
	return fmt.Sprintf("cloudsql-%s", strings.ReplaceAll(c.IP, ".", "-"))
}

// UnionTeamServiceAccountsStatus defines the observed state of UnionTeamServiceAccounts.
type UnionTeamServiceAccountsStatus struct {
	// INSERT ADDITIONAL STATUS FIELD - define observed state of cluster
	// Important: Run "make" to regenerate code after modifying this file

	// For Kubernetes API conventions, see:
	// https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md#typical-status-properties

	// conditions represent the current state of the UnionTeamServiceAccounts resource.
	// Each condition has a unique type and reflects the status of a specific aspect of the resource.
	//
	// Standard condition types include:
	// - "Available": the resource is fully functional
	// - "Progressing": the resource is being created or updated
	// - "Degraded": the resource failed to reach or maintain its desired state
	//
	// The status of each condition is one of True, False, or Unknown.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=utsa
// +kubebuilder:storageversion

// UnionTeamServiceAccounts is the Schema for the unionteamserviceaccounts API
type UnionTeamServiceAccounts struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of UnionTeamServiceAccounts
	// +required
	Spec UnionTeamServiceAccountsSpec `json:"spec"`

	// status defines the observed state of UnionTeamServiceAccounts
	// +optional
	Status UnionTeamServiceAccountsStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// UnionTeamServiceAccountsList contains a list of UnionTeamServiceAccounts
type UnionTeamServiceAccountsList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []UnionTeamServiceAccounts `json:"items"`
}

func init() {
	SchemeBuilder.Register(&UnionTeamServiceAccounts{}, &UnionTeamServiceAccountsList{})
}
