//go:build linux && (amd64 || arm64)

package memcache // import "github.com/wehzzz/memcache-probe/memcache"

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
)

// NewFactory returns an extension.Factory for the memcache extension.
func NewFactory() extension.Factory {
	return extension.NewFactory(
		Type,
		func() component.Config { return createDefaultConfig() },
		createExtension,
		stability,
	)
}

func createExtension(_ context.Context, set extension.Settings, cfg component.Config) (extension.Extension, error) {
	return &memcacheProbe{
		cfg:    cfg.(*Config),
		logger: set.Logger,
	}, nil
}
