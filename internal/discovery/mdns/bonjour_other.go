//go:build !darwin

package mdns

import "context"

func startPlatformBonjour(ctx context.Context, cfg ServiceConfig, onExit func(error)) (bonjourHandle, error) {
	return nil, errBonjourUnsupported
}
