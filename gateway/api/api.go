package api

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"

	"github.com/DEADBA5E/stack/gateway/kms"
	"github.com/DEADBA5E/stack/gateway/oidc"
	"github.com/DEADBA5E/stack/gateway/secrets"
	"github.com/cockroachdb/errors"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
)

const formContentType = "application/x-www-form-urlencoded"

func Config() huma.Config {
	config := huma.DefaultConfig("Gateway", "0.1.0")
	config.CreateHooks = nil
	config.Formats = maps.Clone(config.Formats)
	config.Formats[formContentType] = huma.Format{Marshal: marshalForm, Unmarshal: unmarshalForm}
	config.Components.SecuritySchemes = map[string]*huma.SecurityScheme{"bearer": {BearerFormat: "JWT", Scheme: "bearer", Type: "http"}}
	return config
}

func New(mux *http.ServeMux, service *secrets.Service, issuer *oidc.Issuer, keys *kms.Keyring) huma.API {
	api := humago.New(mux, Config())
	h := handlers{issuer: issuer, keys: keys, secrets: service}
	api.UseMiddleware(h.authorize(api))
	registerOIDC(api, h)
	registerSecrets(api, h)
	registerKeys(api, h)
	return api
}

func Spec() ([]byte, error) {
	return New(http.NewServeMux(), &secrets.Service{}, &oidc.Issuer{URL: "http://gateway:8080"}, &kms.Keyring{}).OpenAPI().YAML()
}

type handlers struct {
	issuer  *oidc.Issuer
	keys    *kms.Keyring
	secrets *secrets.Service
}

func (h handlers) authorize(api huma.API) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		var scopes []string
		for _, requirement := range ctx.Operation().Security {
			scopes = append(scopes, requirement["bearer"]...)
		}
		if len(scopes) == 0 {
			next(ctx)
			return
		}
		token, ok := strings.CutPrefix(ctx.Header("Authorization"), "Bearer ")
		if !ok {
			_ = huma.WriteErr(api, ctx, http.StatusUnauthorized, "bearer token required")
			return
		}
		claims, err := h.issuer.Verify(token)
		if err != nil {
			_ = huma.WriteErr(api, ctx, http.StatusUnauthorized, "invalid token")
			return
		}
		for _, scope := range scopes {
			if !claims.HasScope(scope) {
				_ = huma.WriteErr(api, ctx, http.StatusForbidden, "token lacks scope "+scope)
				return
			}
		}
		next(ctx)
	}
}

func marshalForm(w io.Writer, v any) error {
	return errors.New("api: form responses are not supported")
}

func unmarshalForm(data []byte, v any) error {
	values, err := url.ParseQuery(string(data))
	if err != nil {
		return errors.Wrap(err, "api: parse form")
	}
	fields := map[string]string{}
	for key := range values {
		fields[key] = values.Get(key)
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return errors.Wrap(err, "api: encode form")
	}
	return errors.Wrap(json.Unmarshal(encoded, v), "api: decode form")
}
