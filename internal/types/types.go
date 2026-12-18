package types

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

	datanavnov1 "github.com/navikt/union-operator/api/v1alpha1"
	"go.yaml.in/yaml/v2"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const (
	APIVersion                         = "data.nav.no/v1"
	UTSAKind                           = "UnionTeamServiceAccounts"
	maxServiceAccountDisplayNameLength = 100
	akImagePullSecretName              = "ak-registry-pull-secret"
	maxBucketNamePrefixLength          = 59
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
	datanavnov1.UnionServiceAccount
	*UnionEnv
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

func (u *UnionEnv) ServiceAccount(sa datanavnov1.UnionServiceAccount) ServiceAccount {
	return ServiceAccount{
		UnionServiceAccount: sa,
		UnionEnv:            u,
	}
}

func (u *UnionEnv) ServiceAccountByName(name string) ServiceAccount {
	return u.ServiceAccount(datanavnov1.UnionServiceAccount{Name: name})
}

func (u *UnionEnv) UnionDataBucket() string {
	projectDomain := fmt.Sprintf("%s/%s", u.Project, u.Domain)
	hash := sha256.Sum256([]byte(projectDomain))
	hashStr := hex.EncodeToString(hash[:2])

	bucketNamePrefix := fmt.Sprintf("union-nav-metadata-%s-%s", u.Project, u.Domain)
	bucketName := fmt.Sprintf("%s-%s", bucketNamePrefix[:min(len(bucketNamePrefix), maxBucketNamePrefixLength)], hashStr)
	if u.Environment == "dev" {
		return fmt.Sprintf("%s-dev", bucketName[:min(len(bucketName), maxBucketNamePrefixLength)])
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
