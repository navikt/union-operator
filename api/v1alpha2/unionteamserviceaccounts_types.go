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

package v1alpha2

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// UnionTeamServiceAccountsSpec defines the desired state of UnionTeamServiceAccounts
type UnionTeamServiceAccountsSpec struct {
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
	Allowlist []Host `json:"allowlist,omitempty"`
}

type Host struct {
	// Host is a DNS name, not an IP literal. Internal hosts use the hostmap protocol;
	// external hosts use HTTPS.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern="^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
	// +kubebuilder:validation:XValidation:rule="self != 'login.microsoftonline.com'",message="Host 'login.microsoftonline.com' is not handled by this configuration"
	// +kubebuilder:validation:XValidation:rule="!self.endsWith('.googleapis.com')",message="*.googleapis.com hosts are not handled by this configuration"
	Host string `json:"host"`
	// +optional
	Paths []string `json:"paths,omitempty"`
}

// UnionTeamServiceAccountsStatus defines the observed state of UnionTeamServiceAccounts.
type UnionTeamServiceAccountsStatus struct {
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
// +kubebuilder:unservedversion

// UnionTeamServiceAccounts defines a flat hostname allowlist.
// This version remains unserved until conversion from v1alpha1 is implemented.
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
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &UnionTeamServiceAccounts{}, &UnionTeamServiceAccountsList{})
		return nil
	})
}
