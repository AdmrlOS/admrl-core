// Package cloudauth resolves a dashboard build's registry credential
// (api/container AuthConfig) to an authenticator for media.PullTar. It is
// apart from package media so the standalone assembler, which only takes
// docker-login style credentials (media.RegistryKeychain), never links the
// AWS SDK.
package cloudauth

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	aws_config "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/qdynamicsco/admrl-core/api/container"
)

// For returns the authenticator for ref from a cloud registry credential,
// nil for none (anonymous). ECR keys are exchanged for a token
// with those keys only: the assembler's own ambient AWS identity (env, shared
// config, instance role) is never used, so a customer's preload cannot read
// ECR as Admiral.
func For(ctx context.Context, ref name.Reference, a *container.AuthConfig) authn.Authenticator {
	if a == nil {
		return nil
	}
	reg := ref.Context().RegistryStr()
	var auth authn.AuthConfig
	hasAuth := false
	// AWS ECR Direct Resolution
	if a.AWS != nil && strings.Contains(reg, "amazonaws.com") {
		if a.AWS.AccessKeyID != "" {
			region := a.AWS.Region
			if region == "" {
				parts := strings.Split(reg, ".")
				if len(parts) >= 4 && parts[1] == "dkr" && parts[2] == "ecr" {
					region = parts[3]
				}
			}
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			cfg, err := aws_config.LoadDefaultConfig(ctx,
				aws_config.WithRegion(region),
				aws_config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(
					a.AWS.AccessKeyID,
					a.AWS.SecretAccessKey,
					a.AWS.SessionToken,
				)),
			)
			if err == nil {
				client := ecr.NewFromConfig(cfg)
				out, err := client.GetAuthorizationToken(ctx, &ecr.GetAuthorizationTokenInput{})
				if err == nil && len(out.AuthorizationData) > 0 && out.AuthorizationData[0].AuthorizationToken != nil {
					if decoded, err := base64.StdEncoding.DecodeString(*out.AuthorizationData[0].AuthorizationToken); err == nil {
						parts := strings.SplitN(string(decoded), ":", 2)
						if len(parts) == 2 {
							auth = authn.AuthConfig{Username: parts[0], Password: parts[1]}
							hasAuth = true
						}
					}
				}
			}
		}
		// Without explicit keys the pull is anonymous.
	} else if a.Username != "" || a.RegistryToken != "" {
		auth = authn.AuthConfig{Username: a.Username, Password: a.Password, RegistryToken: a.RegistryToken}
		if auth.Username == "" && auth.RegistryToken != "" {
			auth.Username = "<token>"
			auth.Password = auth.RegistryToken
		}
		hasAuth = true
	}
	if !hasAuth {
		return nil
	}
	return authn.FromConfig(auth)
}
