package types

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"

	datanavnov1 "github.com/navikt/union-operator/api/v1alpha1"
	"github.com/navikt/union-operator/internal/allowlist"
	"go.yaml.in/yaml/v2"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const (
	APIVersion                         = "data.nav.no/v1"
	UTSAKind                           = "UnionTeamServiceAccounts"
	maxServiceAccountDisplayNameLength = 100
	akImagePullSecretName              = "ak-registry-pull-secret"
	maxDevBucketNameLength             = 59
)

type UnionDataplaneConfig struct {
	GCPProjectName         string                 `yaml:"gcpProjectName"`
	FastRegistrationBucket string                 `yaml:"fastRegistrationBucket"`
	Environment            string                 `yaml:"environment"`
	DataBucket             string                 `yaml:"dataBucket"`
	OnpremHostMapFilePath  string                 `yaml:"onpremHostMapFilePath"`
	AllowlistHistory       AllowlistHistoryConfig `yaml:"allowlistHistory"`
}

type AllowlistHistoryConfig struct {
	Project         string `yaml:"project"`
	BigqueryDataset string `yaml:"bigqueryDataset"`
	TableName       string `yaml:"tableName"`
}

func (c *UnionDataplaneConfig) LoadFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	return yaml.Unmarshal(data, c)
}

type OnpremHostMap map[string]OnpremHost

type OnpremHost struct {
	VIP      []string `json:"vip,omitempty"`
	Protocol string   `json:"protocol"`
}

type UTSAOwnerReference struct {
	APIVersion string
	Kind       string
	Name       string
	UID        types.UID
}

type ServiceAccount struct {
	allowlist.ServiceAccount
	CloudSQL        []datanavnov1.CloudSQLInstance
	TLSDestinations []TLSDestination
	TCPDestinations []TCPDestination
	*UnionEnv
}

type TLSDestination struct {
	Host  string
	Ports []int32
}

type TCPDestination struct {
	IP    netip.Addr
	Ports []int32
}

type TeamServiceAccounts struct {
	metav1.ObjectMeta
	*UnionEnv
	ServiceAccounts []ServiceAccount
}

func (s *ServiceAccount) AKImagePullSecretName() string {
	return akImagePullSecretName
}

type UnionEnv struct {
	UTSAOwnerReference *UTSAOwnerReference
	Project            string
	Domain             string
	Environment        string
	GCPProjectName     string
}

func (u *UnionEnv) OwnerUID() types.UID {
	if u == nil || u.UTSAOwnerReference == nil {
		return ""
	}
	return u.UTSAOwnerReference.UID
}

func (u *UnionEnv) Owns(obj metav1.Object) bool {
	owner := metav1.GetControllerOf(obj)
	return u.OwnerUID() != "" && owner != nil && owner.UID == u.OwnerUID() && owner.Kind == UTSAKind
}

func (s *UnionEnv) OwnerReferences() []metav1.OwnerReference {
	return []metav1.OwnerReference{
		{
			APIVersion:         s.UTSAOwnerReference.APIVersion,
			Kind:               s.UTSAOwnerReference.Kind,
			Name:               s.UTSAOwnerReference.Name,
			UID:                s.UTSAOwnerReference.UID,
			Controller:         new(true),
			BlockOwnerDeletion: new(true),
		},
	}
}

func (u *UnionEnv) Namespace() string {
	return fmt.Sprintf("%s-%s", u.Project, u.Domain)
}

func (u *UnionEnv) ServiceAccount(sa allowlist.ServiceAccount) ServiceAccount {
	return ServiceAccount{
		ServiceAccount: sa,
		UnionEnv:       u,
	}
}

func (u *UnionEnv) ServiceAccountByName(name string) ServiceAccount {
	return u.ServiceAccount(allowlist.ServiceAccount{Name: name})
}

func (u *UnionEnv) UnionDataBucket() string {
	projectDomain := fmt.Sprintf("%s/%s", u.Project, u.Domain)
	hash := sha256.Sum256([]byte(projectDomain))
	hashStr := hex.EncodeToString(hash[:2])

	bucketName := fmt.Sprintf("union-nav-metadata-%s-%s-%s", u.Project, u.Domain, hashStr)
	if u.Environment == "dev" {
		if len(bucketName) > maxDevBucketNameLength {
			bucketName = bucketName[:maxDevBucketNameLength]
		}
		bucketName = bucketName + "-dev"
		return bucketName
	}

	return bucketName
}

func (s *ServiceAccount) GoogleServiceAccountName() string {
	name := fmt.Sprintf("%s-%s-%s", s.Name, s.Domain, s.Project)
	hash := sha256.Sum256([]byte(name))

	prefixLength := min(22, len(name))
	return fmt.Sprintf("%s-%s", name[:prefixLength], hex.EncodeToString(hash[:])[:5])
}

func (s *ServiceAccount) GoogleServiceAccountDisplayName() string {
	displayName := fmt.Sprintf("Union service account (project: %s, domain: %s) %s", s.Project, s.Domain, s.Name)
	return displayName[:min(maxServiceAccountDisplayNameLength, len(displayName))]
}

func (s *ServiceAccount) GoogleServiceAccountEmail() string {
	return fmt.Sprintf("%s@%s.iam.gserviceaccount.com", s.GoogleServiceAccountName(), s.GCPProjectName)
}
