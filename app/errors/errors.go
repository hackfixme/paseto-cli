package errors

import (
	"fmt"
	"log/slog"
)

// WithCause is implemented by errors that expose an underlying cause.
type WithCause interface{ Cause() error }

// WithHint is implemented by errors that expose additional guidance.
type WithHint interface{ Hint() string }

// WithMessage is implemented by errors that expose a display message.
type WithMessage interface{ Message() string }

// RuntimeError describes a runtime error with an optional cause and hint.
type RuntimeError struct {
	msg   string
	cause error
	hint  string
}

// NewRuntimeError creates a runtime error with the given message, cause, and hint.
func NewRuntimeError(msg string, cause error, hint string) RuntimeError {
	return RuntimeError{msg: msg, cause: cause, hint: hint}
}

func (e RuntimeError) Error() string {
	msgFmt := "%s"
	args := []any{e.msg}
	if e.cause != nil {
		msgFmt += ": %s"
		args = append(args, e.cause.Error())
	}
	if e.hint != "" {
		msgFmt += " (%s)"
		args = append(args, e.hint)
	}
	return fmt.Sprintf(msgFmt, args...)
}

// Cause returns the underlying error, if any.
func (e RuntimeError) Cause() error {
	return e.cause
}

// Hint returns additional guidance for resolving the error.
func (e RuntimeError) Hint() string {
	return e.hint
}

// Message returns the error's display message.
func (e RuntimeError) Message() string {
	return e.msg
}

// Errorf logs an error message, extracting a hint or cause field if available.
func Errorf(err error, args ...any) {
	msg := err.Error()
	if errh, ok := err.(WithMessage); ok {
		mmsg := errh.Message()
		if mmsg != "" {
			msg = mmsg
		}
	}
	if errh, ok := err.(WithHint); ok {
		hint := errh.Hint()
		if hint != "" {
			args = append([]any{"hint", hint}, args...)
		}
	}
	if errc, ok := err.(WithCause); ok {
		cause := errc.Cause()
		if cause != nil {
			args = append([]any{"cause", cause}, args...)
		}
	}

	slog.Error(msg, args...)
}
