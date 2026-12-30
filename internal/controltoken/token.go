// Package controltoken defines the one-shot runsc entrypoint protocol.
package controltoken

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"time"
)

const (
	Key      = "ADX_RUNTIME_CONTROL_TOKEN"
	Launcher = "/.sandboxd-token-init"
	Timeout  = 30 * time.Second
	// One frame fits in PIPE_BUF even before the reader starts.
	maxSize = 4096 - 4
)

type contextKey struct{}
type credential string

func (credential) String() string { return "[redacted]" }

func WithToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, contextKey{}, credential(token))
}

func FromContext(ctx context.Context) string {
	token, _ := ctx.Value(contextKey{}).(credential)
	return string(token)
}

func Valid(token string) bool {
	return len(token) > 0 && len(token) <= maxSize && !strings.ContainsRune(token, 0)
}

func Frame(token string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(token))), token...)
}

func Read(r io.Reader) (string, error) {
	frame, err := io.ReadAll(io.LimitReader(r, maxSize+5))
	if err != nil {
		return "", err
	}
	if len(frame) < 4 || int(binary.BigEndian.Uint32(frame)) != len(frame)-4 || !Valid(string(frame[4:])) {
		return "", errors.New("invalid control token frame")
	}
	return string(frame[4:]), nil
}
