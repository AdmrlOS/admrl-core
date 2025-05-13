// Package logging provides a global zap‐based logger with
// easy initialization, context support, and adapters.
package logger

// Config holds your logger configuration.  Call Init(cfg)
// before you use any of the other top‐level functions.
type Config struct {
	// Level is one of "debug", "info", "warn", "error", "dpanic", "panic", "fatal"
	Level string

	// Format is either "json" or "console"
	Format string

	// OutputPath is a single path: "stdout", "stderr", or a filename
	OutputPath string

	// Development toggles color‐console and stacktraces on warnings
	Development bool

	// AppName, AppVersion will be added as top‐level fields if nonempty
	AppName    string
	AppVersion string
}
