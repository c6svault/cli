package processcontrol

// StartedError marks the rare failure to observe an already created process.
// It preserves cancellation/exit classification without exposing process input.
type StartedError struct{ Err error }

func (e *StartedError) Error() string { return e.Err.Error() }
func (e *StartedError) Unwrap() error { return e.Err }
