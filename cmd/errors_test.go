package cmd

import (
	"bytes"
	"errors"
	"testing"

	"github.com/retlehs/quien/internal/resolver"
	"github.com/spf13/cobra"
)

func TestDomainLookupError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"unregistered", &resolver.NotFoundError{Domain: "example.com"}, "No match for domain example.com\n"},
		{"failed", errors.New("i/o timeout"), "Error: lookup failed: i/o timeout\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stderr bytes.Buffer
			cmd := &cobra.Command{
				SilenceUsage: true,
				RunE: func(cmd *cobra.Command, _ []string) error {
					return domainLookupError(cmd, "lookup failed", tt.err)
				},
			}
			cmd.SetArgs(nil)
			cmd.SetErr(&stderr)
			if err := cmd.Execute(); err == nil {
				t.Error("expected an error so the command exits non-zero")
			}
			if got := stderr.String(); got != tt.want {
				t.Errorf("stderr = %q, want %q", got, tt.want)
			}
		})
	}
}
