package logger

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var (
	// atomicLevel allows runtime level changes
	atomicLevel = zap.NewAtomicLevel()
	// logger holds our *zap.Logger
	logger atomic.Value
)

// Init installs a global zap logger according to cfg.
// It is safe to call multiple times; the last call wins.
func Init(cfg Config) error {
	// choose base config
	var zcfg zap.Config
	if cfg.Development {
		zcfg = zap.NewDevelopmentConfig()
	} else {
		zcfg = zap.NewProductionConfig()
	}

	// override level
	if err := atomicLevel.UnmarshalText([]byte(cfg.Level)); err != nil {
		return fmt.Errorf("invalid log level %q: %w", cfg.Level, err)
	}
	zcfg.Level = atomicLevel

	// override encoding
	switch cfg.Format {
	case "console":
		zcfg.Encoding = "console"
	default:
		zcfg.Encoding = "json"
	}

	// override time formatting
	ec := zcfg.EncoderConfig
	ec.EncodeTime = zapcore.ISO8601TimeEncoder
	ec.EncodeLevel = zapcore.LowercaseLevelEncoder
	zcfg.EncoderConfig = ec

	// set output path
	out := cfg.OutputPath
	if out == "" {
		out = "stdout"
	}
	zcfg.OutputPaths = []string{out}

	// initial fields
	if cfg.AppName != "" || cfg.AppVersion != "" {
		fields := make(map[string]interface{})
		if cfg.AppName != "" {
			fields["app"] = cfg.AppName
		}
		if cfg.AppVersion != "" {
			fields["version"] = cfg.AppVersion
		}
		zcfg.InitialFields = fields
	}

	// build the logger
	l, err := zcfg.Build(zap.AddCaller(), zap.AddCallerSkip(1))
	if err != nil {
		return fmt.Errorf("failed to build logger: %w", err)
	}

	logger.Store(l)
	return nil
}

// L returns the active *zap.Logger, or a default dev logger if Init was never called.
func L() *zap.Logger {
	if v := logger.Load(); v != nil {
		return v.(*zap.Logger)
	}
	// fallback to a development logger
	l, _ := zap.NewDevelopment()
	return l
}

// S returns a *zap.SugaredLogger for structured, key‐value logging.
func S() *zap.SugaredLogger {
	return L().Sugar()
}

// SetLevel lets you change the log level at runtime.
// e.g. SetLevel("debug").
func SetLevel(level string) error {
	return atomicLevel.UnmarshalText([]byte(level))
}

// Sync attempts to flush any buffered logs, but with a timeout
// to prevent indefinite blocking on stdout/stderr.
func Sync() error {
	if v := logger.Load(); v != nil {
		zapLogger := v.(*zap.Logger)

		// Use a very short timeout for the sync operation.
		// If it takes longer, something is likely wrong with the underlying I/O.
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond) // Increased slightly
		defer cancel()

		syncDone := make(chan error, 1)
		go func() {
			// The Sync() method itself might panic if the underlying writer is closed incorrectly.
			defer func() {
				if r := recover(); r != nil {
					syncDone <- fmt.Errorf("panic during logger sync: %v", r)
				}
			}()

			syncDone <- zapLogger.Sync()
		}()

		select {
		case err := <-syncDone:
			if err != nil {
				// LogFileSyncError(fmt.Sprintf("Failed to sync logger: %v", err)) // Optional: Log to a file if possible
			}
			return err
		case <-ctx.Done():
			// LogFileSyncError("Logger sync timed out") // Optional: Log to a file if possible
			return fmt.Errorf("logger sync timed out")
		}
	}
	return fmt.Errorf("logger not initialized for sync")
}

// SafeShutdown attempts to sync the logger with a timeout
// // Use this during application shutdown
// func SafeShutdown() {
// 	fmt.Println("Safely shutting down logger...")

// 	syncDone := make(chan struct{})
// 	go func() {
// 		if err := Sync(); err != nil {
// 			fmt.Printf("CRITICAL: Failed to sync logger: %v\n", err)
// 		}
// 		close(syncDone)
// 	}()

// 	select {
// 	case <-syncDone:
// 		fmt.Println("Logger synced successfully")
// 	case <-time.After(2 * time.Second):
// 		fmt.Println("Logger sync timed out, forcing shutdown")
// 	}
// }

// LogToFile writes a message directly to a file without using zap
// This is useful for critical shutdown logs when the main logger might block
func LogToFile(filename, message string) error {
	f, err := os.OpenFile(filename, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()

	timestamp := time.Now().Format(time.RFC3339)
	_, err = fmt.Fprintf(f, "[%s] %s\n", timestamp, message)
	return err
}

// The following functions should be safe for normal operation but may
// cause blocking during shutdown if stdout/stderr is involved

// Convenience wrappers around S().XXXw(...)
func Debug(msg string, fields ...interface{}) { S().Debugw(msg, fields...) }
func Info(msg string, fields ...interface{})  { S().Infow(msg, fields...) }
func Warn(msg string, fields ...interface{})  { S().Warnw(msg, fields...) }
func Error(msg string, fields ...interface{}) { S().Errorw(msg, fields...) }
func Fatal(msg string, fields ...interface{}) { S().Fatalw(msg, fields...) }

// Safe logging functions for use during shutdown that won't attempt to flush
// These use fmt.Printf directly for guaranteed non-blocking operation
// func NonBlockingInfo(msg string, fields ...interface{}) {
// 	formatMsg := fmt.Sprintf("[INFO] %s", msg)
// 	if len(fields) > 0 {
// 		fieldStr := ""
// 		for i := 0; i < len(fields); i += 2 {
// 			if i+1 < len(fields) {
// 				fieldStr += fmt.Sprintf(" %v=%v", fields[i], fields[i+1])
// 			}
// 		}
// 		formatMsg += fieldStr
// 	}
// 	fmt.Println(formatMsg)
// }

// func NonBlockingError(msg string, fields ...interface{}) {
// 	formatMsg := fmt.Sprintf("[ERROR] %s", msg)
// 	if len(fields) > 0 {
// 		fieldStr := ""
// 		for i := 0; i < len(fields); i += 2 {
// 			if i+1 < len(fields) {
// 				fieldStr += fmt.Sprintf(" %v=%v", fields[i], fields[i+1])
// 			}
// 		}
// 		formatMsg += fieldStr
// 	}
// 	fmt.Println(formatMsg)
// }
