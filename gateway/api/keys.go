package api

import (
	"context"
	"net/http"

	"github.com/DEADBA5E/stack/gateway/kms"
	"github.com/DEADBA5E/stack/gateway/secrets"
	"github.com/cockroachdb/errors"
	"github.com/danielgtaylor/huma/v2"
)

var keysScope = []map[string][]string{{"bearer": {secrets.ScopeKeys}}}

type KeyList struct {
	Keys []kms.Key `json:"keys"`
}

type Rewrap struct {
	Primary   int64 `doc:"key version everything is now encrypted with" json:"primary"`
	Rewrapped int   `doc:"secrets and signing keys re-encrypted" json:"rewrapped"`
}

type keyListResponse struct {
	Body KeyList
}

type keyResponse struct {
	Body kms.Key
}

type rewrapResponse struct {
	Body Rewrap
}

type keyRequest struct {
	Version int64 `minimum:"1" path:"version"`
}

func registerKeys(api huma.API, h handlers) {
	huma.Register(api, huma.Operation{Method: http.MethodGet, OperationID: "list-keys", Path: "/v1/keys", Security: keysScope, Summary: "List encryption key versions", Tags: []string{"keys"}}, h.listKeys)
	huma.Register(api, huma.Operation{DefaultStatus: http.StatusCreated, Method: http.MethodPost, OperationID: "rotate-key", Path: "/v1/keys/rotate", Security: keysScope, Summary: "Create a new primary key version for new writes", Tags: []string{"keys"}}, h.rotateKey)
	huma.Register(api, huma.Operation{Method: http.MethodPost, OperationID: "rewrap-keys", Path: "/v1/keys/rewrap", Security: keysScope, Summary: "Re-encrypt everything with the primary key version", Tags: []string{"keys"}}, h.rewrap)
	huma.Register(api, huma.Operation{DefaultStatus: http.StatusNoContent, Method: http.MethodDelete, OperationID: "destroy-key", Path: "/v1/keys/{version}", Security: keysScope, Summary: "Destroy an unused, non-primary key version", Tags: []string{"keys"}}, h.destroyKey)
}

func (h handlers) listKeys(ctx context.Context, _ *struct{}) (*keyListResponse, error) {
	keys, err := h.keys.Keys(ctx)
	if err != nil {
		return nil, err
	}
	return &keyListResponse{Body: KeyList{Keys: keys}}, nil
}

func (h handlers) rotateKey(ctx context.Context, _ *struct{}) (*keyResponse, error) {
	key, err := h.keys.Rotate(ctx)
	if err != nil {
		return nil, err
	}
	return &keyResponse{Body: key}, nil
}

func (h handlers) rewrap(ctx context.Context, _ *struct{}) (*rewrapResponse, error) {
	n, err := h.keys.Rewrap(ctx)
	if err != nil {
		return nil, err
	}
	return &rewrapResponse{Body: Rewrap{Primary: h.keys.Primary(), Rewrapped: n}}, nil
}

func (h handlers) destroyKey(ctx context.Context, in *keyRequest) (*struct{}, error) {
	err := h.keys.Destroy(ctx, in.Version)
	switch {
	case errors.Is(err, kms.ErrNotFound):
		return nil, huma.Error404NotFound("key version not found")
	case errors.Is(err, kms.ErrPrimary), errors.Is(err, kms.ErrInUse):
		return nil, huma.Error409Conflict(err.Error())
	}
	return nil, err
}
