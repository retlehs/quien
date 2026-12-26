package cmd

import (
	"fmt"
	"net"
	"os"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/retlehs/quien/internal/display"
	"github.com/retlehs/quien/internal/dnsutil"
	"github.com/retlehs/quien/internal/mail"
	"github.com/retlehs/quien/internal/resolver"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var jsonFlag bool
var resolverFlag string
var dkimSelectorFlag []string

var rootCmd = &cobra.Command{
	Use:          "quien [domain or IP]",
	Short:        "A better whois and domain intelligence toolkit",
	Long:         "Inspect a domain or IP across registration (WHOIS/RDAP), DNS, mail authentication (SPF/DMARC/DKIM/BIMI), TLS, HTTP, SEO, and tech stack — interactive TUI by default, JSON via subcommands.",
	Args:         cobra.MaximumNArgs(1),
	SilenceUsage: true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if len(dkimSelectorFlag) > 0 {
			if err := os.Setenv(mail.DKIMSelectorsEnvVar, strings.Join(dkimSelectorFlag, ",")); err != nil {
				return err
			}
		}

		if resolverFlag != "" {
			normalized, err := dnsutil.NormalizeResolver(resolverFlag)
			if err != nil {
				return fmt.Errorf("invalid --resolver: %w", err)
			}
			return os.Setenv(dnsutil.ResolverEnvVar, normalized)
		}

		if envResolver := strings.TrimSpace(os.Getenv(dnsutil.ResolverEnvVar)); envResolver != "" {
			normalized, err := dnsutil.NormalizeResolver(envResolver)
			if err != nil {
				return fmt.Errorf("invalid %s: %w", dnsutil.ResolverEnvVar, err)
			}
			return os.Setenv(dnsutil.ResolverEnvVar, normalized)
		}

		return nil
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		// No args — show interactive prompt
		if len(args) == 0 {
			if !term.IsTerminal(int(os.Stdout.Fd())) {
				return fmt.Errorf("no domain or IP provided")
			}
			prompt := display.NewPromptModel()
			p := tea.NewProgram(prompt)
			result, err := p.Run()
			if err != nil {
				return err
			}
			pm := result.(display.PromptModel)
			input, isIP, submitted := pm.Result()
			if !submitted {
				return nil
			}
			return runLookup(cmd, input, isIP)
		}

		input, err := normalizeDomain(args[0])
		if err != nil {
			return err
		}

		isIP := net.ParseIP(input) != nil

		if jsonFlag {
			if isIP {
				info, err := resolver.LookupIP(input)
				if err != nil {
					return fmt.Errorf("IP lookup failed: %w", err)
				}
				fmt.Println(display.RenderIPJSON(info))
			} else {
				info, err := resolver.Lookup(input)
				if err != nil {
					return domainLookupError(cmd, "lookup failed", err)
				}
				fmt.Println(display.RenderJSON(*info))
			}
			return nil
		}

		return runLookup(cmd, input, isIP)
	},
}

func runLookup(cmd *cobra.Command, input string, isIP bool) error {
	if !isIP {
		normalized, err := normalizeDomain(input)
		if err != nil {
			return err
		}
		input = normalized
		if _, err := resolver.RegistrableDomain(input); err != nil {
			return err
		}
	}
	if term.IsTerminal(int(os.Stdout.Fd())) {
		var m display.Model
		if isIP {
			m = display.NewIPModel(input)
		} else {
			m = display.NewModel(input)
		}
		p := tea.NewProgram(m)
		if _, err := p.Run(); err != nil {
			return fmt.Errorf("interactive mode failed: %w", err)
		}
		return nil
	}

	// Non-interactive fallback
	if isIP {
		info, err := resolver.LookupIP(input)
		if err != nil {
			return fmt.Errorf("IP lookup failed: %w", err)
		}
		fmt.Println(display.RenderIP(info))
	} else {
		info, err := resolver.Lookup(input)
		if err != nil {
			return domainLookupError(cmd, "lookup failed", err)
		}
		display.Render(*info)
	}
	return nil
}

func init() {
	rootCmd.Flags().BoolVar(&jsonFlag, "json", false, "output as JSON")
	rootCmd.PersistentFlags().StringVar(&resolverFlag, "resolver", "", "DNS resolver to use for DNS/mail lookups (host or host:port). Overrides "+dnsutil.ResolverEnvVar)
	rootCmd.PersistentFlags().StringSliceVar(&dkimSelectorFlag, "dkim-selector", nil, "DKIM selector(s) to probe in addition to the built-in common list (repeatable, comma-separated). Overrides "+mail.DKIMSelectorsEnvVar)
}

func Execute(version, commit, date string) {
	rootCmd.Version = fmt.Sprintf("%s (commit %s, built %s)", version, commit, date)
	rootCmd.SetVersionTemplate("quien version {{.Version}}\n")
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
