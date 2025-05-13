package logger

import (
	"context"

	"go.uber.org/zap"
)

// ctxKey is an unexported type for context keys in this package
type ctxKey struct{}

var loggerKey = ctxKey{}

// FromContext returns a context‐scoped *zap.SugaredLogger
// (or the global one if none was stored).
func FromContext(ctx context.Context) *zap.SugaredLogger {
	if ctx == nil {
		return S()
	}
	if l, ok := ctx.Value(loggerKey).(*zap.SugaredLogger); ok {
		return l
	}
	return S()
}

// WithContext returns a copy of parent with logger stored.
func WithContext(ctx context.Context, sug *zap.SugaredLogger) context.Context {
	return context.WithValue(ctx, loggerKey, sug)
}

// NewContextWithRequestID attaches a child logger with "request_id" to ctx.
func NewContextWithRequestID(ctx context.Context, reqID string) context.Context {
	return WithContext(ctx, FromContext(ctx).With("request_id", reqID))
}

// Context helpers
func DebugContext(ctx context.Context, msg string, fields ...interface{}) {
	FromContext(ctx).Debugw(msg, fields...)
}
func InfoContext(ctx context.Context, msg string, fields ...interface{}) {
	FromContext(ctx).Infow(msg, fields...)
}
func WarnContext(ctx context.Context, msg string, fields ...interface{}) {
	FromContext(ctx).Warnw(msg, fields...)
}
func ErrorContext(ctx context.Context, msg string, fields ...interface{}) {
	FromContext(ctx).Errorw(msg, fields...)
}
func FatalContext(ctx context.Context, msg string, fields ...interface{}) {
	FromContext(ctx).Fatalw(msg, fields...)
}
