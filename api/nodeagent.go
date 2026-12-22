package api

import (
	"context"
	"time"
)

type PodIdentity struct {
	Namespace      string
	Name           string
	UID            string
	ServiceAccount string
	RoleARN        string
	Token          string
	TokenExpiry    time.Time
	Tokens         map[string]string
	Annotations    map[string]string
}

const (
	ProviderAWS   = "aws"
	ProviderGCP   = "gcp"
	ProviderAzure = "azure"
)

type SecretRef struct {
	Provider string `json:"provider,omitempty"`
	ID       string `json:"id"`
	Region   string `json:"region,omitempty"`
	File     string `json:"file"`
}

type SecretSource interface {
	Mount(ctx context.Context, pod PodIdentity, ref SecretRef) ([]byte, error)
	Reload(ctx context.Context, pod PodIdentity, ref SecretRef, current []byte, attempt int, previousRead time.Time) ([]byte, error)
	Forget(pod PodIdentity)
}
