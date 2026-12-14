package cloudauth

import (
	"context"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/qdynamicsco/admrl-core/api/container"
)

// A cloud ECR credential without keys never falls back to the ambient AWS
// identity: the pull is anonymous.
func TestForNeverAmbientAWS(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAAMBIENT")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "ambient")
	ref, _ := name.ParseReference("123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:1")
	if a := For(context.Background(), ref, &container.AuthConfig{AWS: &container.AWSAuthConfig{Region: "eu-west-1"}}); a != nil {
		t.Fatalf("ambient credentials used: %v", a)
	}
	if a := For(context.Background(), ref, nil); a != nil {
		t.Fatal("auth without config")
	}
	hub, _ := name.ParseReference("nginx:1")
	c, _ := For(context.Background(), hub, &container.AuthConfig{RegistryToken: "tok"}).Authorization()
	if c.Username != "<token>" || c.Password != "tok" {
		t.Fatalf("token auth %+v", c)
	}
}
