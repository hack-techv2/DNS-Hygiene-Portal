package cmd

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glend/dhp-cli/internal/model"
	"github.com/glend/dhp-cli/pkg/discovery"
	"github.com/glend/dhp-cli/pkg/fingerprints"
	"github.com/glend/dhp-cli/pkg/remediation"
	"github.com/glend/dhp-cli/pkg/scanner"
	"github.com/spf13/cobra"
)

var (
	// Flags
	inputFile        string
	useStdin         bool
	outputFormat     string
	workers          int
	noRecurse        bool
	fingerprintsPath string
)

var rootCmd = &cobra.Command{
	Use:   "dhp-cli",
	Short: "DNS Hygiene Portal CLI - Subdomain Takeover Detection Tool",
	Long: `DHP-CLI is a command-line tool for detecting subdomain takeover vulnerabilities.
It performs DNS resolution, fingerprinting, and verification to identify potentially
vulnerable subdomains.`,
}

var scanCmd = &cobra.Command{
	Use:   "scan [domain]",
	Short: "Scan a domain or list of subdomains for takeover vulnerabilities",
	Long: `Scan performs comprehensive subdomain takeover detection including:
- DNS resolution and CNAME chain analysis
- HTTP/HTTPS fingerprinting
- Vulnerability verification
- Remediation recommendations`,
	Args: cobra.MaximumNArgs(1),
	RunE: runScan,
}

var fingerprintsCmd = &cobra.Command{
	Use:   "fingerprints",
	Short: "Manage vulnerability fingerprints",
}

var listFingerprintsCmd = &cobra.Command{
	Use:   "list",
	Short: "List all loaded fingerprints",
	RunE:  listFingerprints,
}

func init() {
	// Scan command flags
	scanCmd.Flags().StringVarP(&inputFile, "file", "f", "", "File containing list of subdomains (one per line)")
	scanCmd.Flags().BoolVar(&useStdin, "stdin", false, "Read subdomains from stdin")
	scanCmd.Flags().StringVarP(&outputFormat, "output", "o", "text", "Output format: text, json, markdown")
	scanCmd.Flags().IntVarP(&workers, "workers", "w", 20, "Number of concurrent workers")
	scanCmd.Flags().BoolVar(&noRecurse, "no-recurse", false, "Skip subdomain enumeration, scan only the provided URL")
	scanCmd.Flags().StringVar(&fingerprintsPath, "fingerprints", "fingerprints.json", "Path to fingerprints.json file")

	// Fingerprints command flags
	listFingerprintsCmd.Flags().StringVar(&fingerprintsPath, "fingerprints", "fingerprints.json", "Path to fingerprints.json file")

	// Add commands
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(fingerprintsCmd)
	fingerprintsCmd.AddCommand(listFingerprintsCmd)
}

func Execute() error {
	return rootCmd.Execute()
}

func runScan(cmd *cobra.Command, args []string) error {
	// Load fingerprints
	if err := loadFingerprintsFile(); err != nil {
		return fmt.Errorf("failed to load fingerprints: %w", err)
	}

	// Get subdomains to scan
	subdomains, domain, err := getSubdomainsToScan(args)
	if err != nil {
		return err
	}

	if len(subdomains) == 0 {
		return fmt.Errorf("no subdomains to scan")
	}

	fmt.Fprintf(os.Stderr, "Scanning %d subdomains with %d workers...\n", len(subdomains), workers)

	// Perform scan
	results, err := scanner.ScanSubdomains(subdomains, workers)
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	// Categorize results
	categorized := scanner.CategorizeResults(results)

	// Build scan result
	scanResult := buildScanResult(domain, results, categorized)

	// Output results
	return outputResults(scanResult, categorized)
}

func getSubdomainsToScan(args []string) ([]string, string, error) {
	var subdomains []string
	var domain string

	// Priority: stdin > file > domain argument
	if useStdin {
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" {
				subdomains = append(subdomains, line)
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, "", fmt.Errorf("failed to read stdin: %w", err)
		}
	} else if inputFile != "" {
		file, err := os.Open(inputFile)
		if err != nil {
			return nil, "", fmt.Errorf("failed to open file: %w", err)
		}
		defer file.Close()

		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				subdomains = append(subdomains, line)
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, "", fmt.Errorf("failed to read file: %w", err)
		}
	} else if len(args) > 0 {
		domain = args[0]

		if noRecurse {
			// Just scan the domain itself (no subdomain enumeration)
			subdomains = []string{domain}
		} else {
			// Default: Use subfinder for enumeration
			if !discovery.IsAvailable() {
				return nil, "", fmt.Errorf("subfinder not available. Install it or provide subdomains via --file or --stdin, or use --no-recurse to scan only the provided URL")
			}

			discovered, err := discovery.DiscoverSubdomains(domain)
			if err != nil {
				return nil, "", err
			}
			subdomains = discovered
		}
	} else {
		return nil, "", fmt.Errorf("provide domain as argument, or use --file or --stdin")
	}

	if domain == "" && len(subdomains) > 0 {
		domain = subdomains[0]
	}

	return subdomains, domain, nil
}

func buildScanResult(domain string, results []*model.DiscoveryResult, categorized map[string][]*model.DiscoveryResult) *model.ScanResult {
	scanResult := &model.ScanResult{
		Domain:             domain,
		TotalSubdomains:    len(results),
		CriticalCount:      0,
		MediumCount:        len(categorized["potential"]),
		InformationalCount: len(categorized["informational"]),
		SafeCount:          len(categorized["safe"]),
		Vulnerabilities:    []model.Vulnerability{},
		CreatedAt:          time.Now(),
	}

	// Convert discovery results to vulnerabilities
	// Check if vulnerable services are actually informational (ELB, CloudFront, etc.)
	for _, result := range categorized["vulnerable"] {
		severity := "CRITICAL"
		provider := result.MatchedService

		// Check if this is an informational service (ELB, CloudFront, etc.)
		if result.CNAME != "" {
			if infoSvc := fingerprints.IsInformationalService(result.CNAME); infoSvc != nil {
				severity = "INFORMATIONAL"
				provider = infoSvc.Name
				scanResult.InformationalCount++
			} else {
				scanResult.CriticalCount++
			}
		} else {
			scanResult.CriticalCount++
		}

		vuln := model.Vulnerability{
			Subdomain:  result.Subdomain,
			CNAME:      result.CNAME,
			Provider:   provider,
			Confidence: result.Confidence,
			Severity:   severity,
			Claimable:  result.FingerprintMatch && severity == "CRITICAL",
			CreatedAt:  time.Now(),
		}
		scanResult.Vulnerabilities = append(scanResult.Vulnerabilities, vuln)
	}

	for _, result := range categorized["potential"] {
		vuln := model.Vulnerability{
			Subdomain:  result.Subdomain,
			CNAME:      result.CNAME,
			Provider:   result.MatchedService,
			Confidence: result.Confidence,
			Severity:   "MEDIUM",
			Claimable:  false,
			CreatedAt:  time.Now(),
		}
		scanResult.Vulnerabilities = append(scanResult.Vulnerabilities, vuln)
	}

	// Also add informational results from categorized
	for _, result := range categorized["informational"] {
		vuln := model.Vulnerability{
			Subdomain:  result.Subdomain,
			CNAME:      result.CNAME,
			Provider:   result.MatchedService,
			Confidence: result.Confidence,
			Severity:   "INFORMATIONAL",
			Claimable:  false,
			CreatedAt:  time.Now(),
		}
		scanResult.Vulnerabilities = append(scanResult.Vulnerabilities, vuln)
	}

	// Determine risk level
	if scanResult.CriticalCount > 0 {
		scanResult.RiskLevel = "CRITICAL"
	} else if scanResult.MediumCount > 0 {
		scanResult.RiskLevel = "WARNING"
	} else if scanResult.InformationalCount > 0 {
		scanResult.RiskLevel = "INFO"
	} else {
		scanResult.RiskLevel = "SAFE"
	}

	return scanResult
}

func outputResults(scanResult *model.ScanResult, categorized map[string][]*model.DiscoveryResult) error {
	switch outputFormat {
	case "json":
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(scanResult)

	case "markdown":
		summary := remediation.GenerateExecutiveSummary(scanResult)
		fmt.Println(summary)
		return nil

	default: // text
		fmt.Printf("\n=== DNS Hygiene Scan Results ===\n\n")
		fmt.Printf("Domain: %s\n", scanResult.Domain)
		fmt.Printf("Risk Level: %s\n\n", scanResult.RiskLevel)

		fmt.Printf("Summary:\n")
		fmt.Printf("  Total Subdomains: %d\n", scanResult.TotalSubdomains)
		fmt.Printf("  Critical: %d\n", scanResult.CriticalCount)
		fmt.Printf("  Medium: %d\n", scanResult.MediumCount)
		fmt.Printf("  Informational: %d\n", scanResult.InformationalCount)
		fmt.Printf("  Safe: %d\n\n", scanResult.SafeCount)

		// Show critical/medium vulnerabilities
		criticalVulns := []model.Vulnerability{}
		informationalVulns := []model.Vulnerability{}
		for _, v := range scanResult.Vulnerabilities {
			if v.Severity == "INFORMATIONAL" {
				informationalVulns = append(informationalVulns, v)
			} else {
				criticalVulns = append(criticalVulns, v)
			}
		}

		if len(criticalVulns) > 0 {
			fmt.Println("⚠️  VULNERABILITIES (Action Required):")
			fmt.Printf("%-45s %-50s %s\n", "SUBDOMAIN", "CNAME", "SERVICE")
			fmt.Println(strings.Repeat("-", 120))
			for _, vuln := range criticalVulns {
				subdomain := truncateStr(vuln.Subdomain, 44)
				cname := truncateStr(vuln.CNAME, 49)
				fmt.Printf("%-45s %-50s %s\n", subdomain, cname, vuln.Provider)
			}
			fmt.Println()
		}

		if len(informationalVulns) > 0 {
			fmt.Println("ℹ️  INFORMATIONAL (DNS Hygiene - No Security Risk):")
			fmt.Printf("%-45s %-50s %s\n", "SUBDOMAIN", "CNAME", "SERVICE")
			fmt.Println(strings.Repeat("-", 120))
			for _, vuln := range informationalVulns {
				subdomain := truncateStr(vuln.Subdomain, 44)
				cname := truncateStr(vuln.CNAME, 49)
				fmt.Printf("%-45s %-50s %s\n", subdomain, cname, vuln.Provider)
			}
			fmt.Println()
		}

		if len(scanResult.Vulnerabilities) == 0 {
			fmt.Println("✅ No vulnerabilities found!")
		}
	}

	return nil
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

func listFingerprints(cmd *cobra.Command, args []string) error {
	if err := loadFingerprintsFile(); err != nil {
		return fmt.Errorf("failed to load fingerprints: %w", err)
	}

	all := fingerprints.GetAllFingerprints()
	vulnerable := fingerprints.GetVulnerableServices()

	fmt.Printf("Total Fingerprints: %d\n", len(all))
	fmt.Printf("Vulnerable Services: %d\n\n", len(vulnerable))

	fmt.Printf("%-30s %-15s %-10s\n", "SERVICE", "STATUS", "VULNERABLE")
	fmt.Println(strings.Repeat("-", 60))

	for _, fp := range all {
		vuln := "No"
		if fp.Vulnerable {
			vuln = "Yes"
		}
		fmt.Printf("%-30s %-15s %-10s\n", fp.Service, fp.Status, vuln)
	}

	return nil
}

func loadFingerprintsFile() error {
	// Try multiple paths
	paths := []string{
		fingerprintsPath,
		"fingerprints.json",
		"../fingerprints.json",
		filepath.Join(os.Getenv("HOME"), ".dhp-cli", "fingerprints.json"),
	}

	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return fingerprints.LoadFingerprints(path)
		}
	}

	return fmt.Errorf("fingerprints.json not found. Tried paths: %v", paths)
}
