package logger

import (
	"go.uber.org/zap"
)

// StandardLogAdapter implements io.Writer for the standard log.Logger
// so that you can do:
//
//	std := log.New(logging.StdLogAdapter(), "", 0)
//	std.Println("hello")
type StandardLogAdapter struct {
	sug *zap.SugaredLogger
}

func (a *StandardLogAdapter) Write(p []byte) (n int, err error) {
	a.sug.Info(string(p))
	return len(p), nil
}

// StdLog returns an io.Writer you can give to the standard library.
func StdLog() *StandardLogAdapter {
	return &StandardLogAdapter{sug: S()}
}

// TemporalAdapter implements Temporal’s log.Logger interface
type TemporalAdapter struct {
	sug *zap.SugaredLogger
}

// NewTemporalAdapter returns a fresh TemporalAdapter bound to your global logger.
func NewTemporalAdapter() *TemporalAdapter {
	return &TemporalAdapter{sug: S()}
}

func (t *TemporalAdapter) Debug(msg string, keyvals ...interface{}) {
	t.sug.Debugw(msg, keyvals...)
}
func (t *TemporalAdapter) Info(msg string, keyvals ...interface{}) {
	t.sug.Infow(msg, keyvals...)
}
func (t *TemporalAdapter) Warn(msg string, keyvals ...interface{}) {
	t.sug.Warnw(msg, keyvals...)
}
func (t *TemporalAdapter) Error(msg string, keyvals ...interface{}) {
	t.sug.Errorw(msg, keyvals...)
}

// WithKeyValues creates a child adapter with extra context fields.
func (t *TemporalAdapter) WithKeyValues(keyvals ...interface{}) *TemporalAdapter {
	return &TemporalAdapter{sug: t.sug.With(keyvals...)}
}

// If you need a zap.Logger → your own interface adapter, just do:
//   func MyAdapter(zl *zap.Logger) MyIface { return &myAdapter{ sug: zl.Sugar() } }
//
