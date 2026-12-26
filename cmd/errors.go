package cmd

import (
	"errors"
	"fmt"

	"github.com/retlehs/quien/internal/resolver"
	"github.com/spf13/cobra"
)

// domainLookupError reports an unregistered domain as a plain message rather
// than a failure. The command still exits non-zero.
func domainLookupError(cmd *cobra.Command, prefix string, err error) error {
	if printNoMatch(cmd, err) {
		cmd.SilenceErrors = true
		return err
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

// printNoMatch prints a message to stderr if err means the domain isn't
// registered, and reports whether it did.
func printNoMatch(cmd *cobra.Command, err error) bool {
	notFound, ok := errors.AsType[*resolver.NotFoundError](err)
	if ok {
		cmd.PrintErrln("No match for domain " + notFound.Domain)
	}
	return ok
}
