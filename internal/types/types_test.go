package types

import (
	"strings"
	"testing"

	datanavnov1 "github.com/navikt/union-operator/api/v1alpha1"
)

func makeServiceAccount(name, domain, project, environment, gcpProject string) ServiceAccount {
	return ServiceAccount{
		UnionServiceAccount: datanavnov1.UnionServiceAccount{Name: name},
		UnionEnv: &UnionEnv{
			Domain:         domain,
			Project:        project,
			GCPProjectName: gcpProject,
			Environment:    environment,
		},
	}
}

func TestGoogleServiceAccountName(t *testing.T) {
	tests := []struct {
		name     string
		saName   string
		domain   string
		project  string
		expected string
	}{
		{
			name:     "short name is not truncated",
			saName:   "sa",
			domain:   "dev",
			project:  "proj",
			expected: "sa-dev-proj-719a5",
		},
		{
			name:     "name at exactly 22 chars is not truncated",
			saName:   "abcdefg",
			domain:   "hijklmn",
			project:  "opqrst",
			expected: "abcdefg-hijklmn-opqrst-13085",
		},
		{
			name:     "long name is truncated to 22-char prefix",
			saName:   "dataplattform",
			domain:   "development",
			project:  "nav-data-union-restricted-dev",
			expected: "dataplattform-developm-a97a3",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sa := makeServiceAccount(tt.saName, tt.domain, tt.project, "", "")
			got := sa.GoogleServiceAccountName()
			if got != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, got)
			}
		})
	}
}

func TestGoogleServiceAccountNameFormat(t *testing.T) {
	sa := makeServiceAccount("sa", "dev", "proj", "", "")
	got := sa.GoogleServiceAccountName()

	// Must end with a 5-char hex suffix after a dash.
	parts := strings.Split(got, "-")
	suffix := parts[len(parts)-1]
	if len(suffix) != 5 {
		t.Errorf("expected 5-char hex suffix, got %q in %q", suffix, got)
	}
	for _, c := range suffix {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			t.Errorf("suffix %q contains non-hex character %q", suffix, c)
		}
	}
}

func TestGoogleServiceAccountEmail(t *testing.T) {
	sa := makeServiceAccount("sa", "dev", "proj", "", "my-gcp-project")
	got := sa.GoogleServiceAccountEmail()
	expected := "sa-dev-proj-719a5@my-gcp-project.iam.gserviceaccount.com"
	if got != expected {
		t.Errorf("expected %q, got %q", expected, got)
	}
}

func TestGoogleServiceAccountEmailFormat(t *testing.T) {
	sa := makeServiceAccount("sa", "dev", "proj", "", "my-gcp-project")
	email := sa.GoogleServiceAccountEmail()

	if !strings.HasSuffix(email, "@my-gcp-project.iam.gserviceaccount.com") {
		t.Errorf("email %q does not end with expected domain", email)
	}

	gsaName := sa.GoogleServiceAccountName()
	if !strings.HasPrefix(email, gsaName+"@") {
		t.Errorf("email %q does not start with GSA name %q", email, gsaName)
	}
}

func TestGoogleServiceAccountDisplayNameMaxLength(t *testing.T) {
	sa := makeServiceAccount("super-long-service-account-name", "development", "super-long-project-name", "", "my-gcp-project")
	displayName := sa.GoogleServiceAccountDisplayName()
	if len(displayName) > maxServiceAccountDisplayNameLength {
		t.Errorf("expected display name length <= %d, got %d", maxServiceAccountDisplayNameLength, len(displayName))
	}
}

func TestUnionDataBucketName(t *testing.T) {
	tests := []struct {
		name        string
		saName      string
		domain      string
		project     string
		environment string
		expected    string
	}{
		{
			name:        "regular bucket name not exceeding max length dev",
			saName:      "sa",
			domain:      "development",
			project:     "team-a",
			environment: "prod",
			expected:    "union-nav-metadata-team-a-development-ec01",
		},
		{
			name:        "regular bucket name not exceeding max length prod",
			saName:      "sa",
			domain:      "development",
			project:     "team-a",
			environment: "dev",
			expected:    "union-nav-metadata-team-a-development-ec01-dev",
		},
		{
			name:        "long project and domain prod",
			saName:      "sa",
			domain:      "development",
			project:     "long-union-project-name-making-bucket-name-exceed-max-character-limit",
			environment: "prod",
			expected:    "union-nav-metadata-long-union-project-name-making-bucket-na-8e1f",
		},
		{
			name:        "long project and domain dev",
			saName:      "sa",
			domain:      "development",
			project:     "long-union-project-name-making-bucket-name-exceed-max-character-limit",
			environment: "dev",
			expected:    "union-nav-metadata-long-union-project-name-making-bucket-na-dev",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sa := makeServiceAccount(tt.saName, tt.domain, tt.project, tt.environment, "")
			got := sa.UnionDataBucket()
			if got != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, got)
			}
		})
	}
}
