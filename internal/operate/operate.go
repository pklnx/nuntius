// Package operate is what the commands and the pages of the administration do
// with an installation, each operation once: its checks, its steps and what
// its caller must be told. A caller only reads its input and shows the result.
//
// An operation gets a store that already has the actor of the audit log, and
// writes the row under it. It checks every argument itself, also when the
// caller has done so before to refuse a value early. It works on the database
// alone, so a command works while `nuntius serve` is stopped. A password comes
// only as an argument and stands in no error; the package has no standard input,
// no output, no environment and no log.
package operate

import "fmt"

// InvalidError is a value that an operation or a Parse function refuses
// because of its form, before anything contacts the database. Its text is the
// cause's.
type InvalidError struct{ err error }

func (e *InvalidError) Error() string { return e.err.Error() }
func (e *InvalidError) Unwrap() error { return e.err }

// invalidf is an InvalidError with a formatted text.
func invalidf(format string, a ...any) error { return &InvalidError{fmt.Errorf(format, a...)} }

// optional is the value of a filter: parsed, or "" for no filter.
func optional(value string, parse func(string) (string, error)) (string, error) {
	if value == "" {
		return "", nil
	}
	return parse(value)
}
