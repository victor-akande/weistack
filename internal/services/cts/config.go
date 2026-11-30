package cts

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// The Configuration Center: one record per region and project, which
// decides what ListTraces shows. Until a PUT, it is CTS's default:
// nothing synchronised, no read traces.

const (
	kindConfiguration = "cts.configuration"
	configurationID   = "configuration"
)

// configuration mirrors the SDK model of ShowConfiguration's response.
type configuration struct {
	IsSyncGlobalTrace       bool     `json:"is_sync_global_trace"`
	IsSupportReadOnly       bool     `json:"is_support_read_only"`
	SupportReadOnlyServices []string `json:"support_read_only_services"`
}

// showsRead reports whether CTS shows the read (query) traces of a
// service under this configuration. The services list is kept whatever
// the flag; with the flag on, every service's reads are shown.
func (c configuration) showsRead(serviceType string) bool {
	return c.IsSupportReadOnly || slices.Contains(c.SupportReadOnlyServices, serviceType)
}

func (s *Service) configurations(t tenant) store.Collection[configuration] {
	return store.Of[configuration](s.store, store.Scope{Region: t.Region, ProjectID: t.ProjectID, Kind: kindConfiguration})
}

// configuration returns the tenant's configuration, or the default.
func (s *Service) configuration(ctx context.Context, t tenant) (configuration, error) {
	c, err := s.configurations(t).Get(ctx, configurationID)
	if errors.Is(err, store.ErrNotFound) {
		return configuration{SupportReadOnlyServices: []string{}}, nil
	}
	if err != nil {
		return c, err
	}
	if c.SupportReadOnlyServices == nil {
		c.SupportReadOnlyServices = []string{}
	}
	return c, nil
}

// handleShowConfiguration is GET /v3/{project_id}/configuration.
func (s *Service) handleShowConfiguration(w http.ResponseWriter, r *http.Request, t tenant) error {
	c, err := s.configuration(r.Context(), t)
	if err != nil {
		return readFailed(err)
	}
	return httpx.WriteJSON(w, http.StatusOK, c)
}

// configurationBody mirrors the SDK's UpdateConfigurationRequestBody:
// both flags are required.
type configurationBody struct {
	IsSyncGlobalTrace       *bool    `json:"is_sync_global_trace"`
	IsSupportReadOnly       *bool    `json:"is_support_read_only"`
	SupportReadOnlyServices []string `json:"support_read_only_services"`
}

// handleUpdateConfiguration is PUT /v3/{project_id}/configuration. It
// replaces the configuration and answers 204, as Huawei does (Terraform
// accepts nothing else).
func (s *Service) handleUpdateConfiguration(w http.ResponseWriter, r *http.Request, t tenant) error {
	var b configurationBody
	if err := httpx.DecodeJSON(r, &b); err != nil {
		return invalid("send a JSON object with is_sync_global_trace and is_support_read_only")
	}
	if b.IsSyncGlobalTrace == nil || b.IsSupportReadOnly == nil {
		return invalid("is_sync_global_trace and is_support_read_only are both required")
	}
	c := configuration{
		IsSyncGlobalTrace:       *b.IsSyncGlobalTrace,
		IsSupportReadOnly:       *b.IsSupportReadOnly,
		SupportReadOnlyServices: []string{},
	}
	for _, svc := range b.SupportReadOnlyServices {
		if svc == "" {
			return invalid("support_read_only_services holds an empty name; give service types such as ECS")
		}
		if !slices.Contains(c.SupportReadOnlyServices, svc) {
			c.SupportReadOnlyServices = append(c.SupportReadOnlyServices, svc)
		}
	}
	if err := s.configurations(t).Put(r.Context(), configurationID, c); err != nil {
		return writeFailed(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
