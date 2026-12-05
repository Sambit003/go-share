package storage

import (
	"context"
	"io"
	"time"
)

// ObjectInfo holds basic metadata about a stored blob.
type ObjectInfo struct {
	Key          string
	Size         int64
	LastModified time.Time
}

// Backend defines the contract for pluggable blob storage (local FS, S3/MinIO/R2, etc.).
type Backend interface {
	Put(ctx context.Context, key string, r io.Reader) (int64, error)
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	Stat(ctx context.Context, key string) (ObjectInfo, error)
	Ping(ctx context.Context) error
}
