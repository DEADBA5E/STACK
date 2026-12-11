package api

import (
	"context"
	"net/http"

	"github.com/DEADBA5E/stack/gateway/secrets"
	"github.com/cockroachdb/errors"
	"github.com/danielgtaylor/huma/v2"
)

var (
	clientsScope = []map[string][]string{{"bearer": {secrets.ScopeClients}}}
	secretsScope = []map[string][]string{{"bearer": {secrets.ScopeSecrets}}}
)

type putSecretRequest struct {
	Body secrets.PutSecretIn
	Name string `maxLength:"128" path:"name" pattern:"^[a-z0-9][a-z0-9._-]*$"`
}

type secretRequest struct {
	Name string `path:"name"`
}

type secretResponse struct {
	Body secrets.Secret
}

type putClientRequest struct {
	Body secrets.PutClientIn
	ID   string `maxLength:"128" path:"id" pattern:"^[a-z0-9][a-z0-9._-]*$"`
}

type clientResponse struct {
	Body secrets.Client
}

func registerSecrets(api huma.API, h handlers) {
	huma.Register(api, huma.Operation{Method: http.MethodPut, OperationID: "put-secret", Path: "/v1/secrets/{name}", Security: secretsScope, Summary: "Create or replace a secret", Tags: []string{"secrets"}}, h.putSecret)
	huma.Register(api, huma.Operation{Method: http.MethodGet, OperationID: "get-secret", Path: "/v1/secrets/{name}", Security: secretsScope, Summary: "Get a secret", Tags: []string{"secrets"}}, h.getSecret)
	huma.Register(api, huma.Operation{DefaultStatus: http.StatusNoContent, Method: http.MethodDelete, OperationID: "delete-secret", Path: "/v1/secrets/{name}", Security: secretsScope, Summary: "Delete a secret", Tags: []string{"secrets"}}, h.deleteSecret)
	huma.Register(api, huma.Operation{Method: http.MethodPut, OperationID: "put-client", Path: "/v1/clients/{id}", Security: clientsScope, Summary: "Create or replace an OAuth client", Tags: []string{"clients"}}, h.putClient)
}

func (h handlers) putSecret(ctx context.Context, in *putSecretRequest) (*secretResponse, error) {
	return respondSecret(h.secrets.PutSecret(ctx, in.Name, in.Body))
}

func (h handlers) getSecret(ctx context.Context, in *secretRequest) (*secretResponse, error) {
	return respondSecret(h.secrets.GetSecret(ctx, in.Name))
}

func (h handlers) deleteSecret(ctx context.Context, in *secretRequest) (*struct{}, error) {
	return nil, serviceError(h.secrets.DeleteSecret(ctx, in.Name))
}

func (h handlers) putClient(ctx context.Context, in *putClientRequest) (*clientResponse, error) {
	client, err := h.secrets.PutClient(ctx, in.ID, in.Body)
	if err != nil {
		return nil, serviceError(err)
	}
	return &clientResponse{Body: client}, nil
}

func respondSecret(secret secrets.Secret, err error) (*secretResponse, error) {
	if err != nil {
		return nil, serviceError(err)
	}
	return &secretResponse{Body: secret}, nil
}

func serviceError(err error) error {
	switch {
	case errors.Is(err, secrets.ErrNotFound):
		return huma.Error404NotFound("not found")
	case errors.Is(err, secrets.ErrConflict):
		return huma.Error409Conflict(err.Error())
	case errors.Is(err, secrets.ErrInvalid):
		return huma.Error422UnprocessableEntity(err.Error())
	}
	return err
}
