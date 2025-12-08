package discovery

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

// SubfinderResult represents a single result from subfinder JSON output
type SubfinderResult struct {
	Host  string `json:"host"`
	Input string `json:"input"`
	// Source can be either a string or array, so we'll ignore it for now
}

// DiscoverSubdomains uses subfinder to discover subdomains for a given domain
func DiscoverSubdomains(domain string) ([]string, error) {
	// Check if subfinder is available
	_, err := exec.LookPath("subfinder")
	if err != nil {
		return nil, fmt.Errorf("subfinder not found in PATH. Please install subfinder or provide subdomains via file/stdin.\n\nInstallation:\n  go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest")
	}

	// Execute subfinder with JSON output
	cmd := exec.Command("subfinder", "-d", domain, "-silent", "-json")
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("subfinder execution failed: %w", err)
	}

	// Check if subfinder returned any output at all
	outputLen := len(bytes.TrimSpace(output))
	if outputLen == 0 {
		// Subfinder ran successfully but found no subdomains
		fmt.Printf("[INFO] Subfinder found no subdomains for %s\n", domain)
		fmt.Printf("[INFO] This could mean:\n")
		fmt.Printf("  - The domain has no publicly indexed subdomains\n")
		fmt.Printf("  - The domain is not in subfinder's data sources\n")
		fmt.Printf("  - You may want to try: --no-recurse to scan just the root domain\n")
		return nil, fmt.Errorf("no subdomains discovered for %s (subfinder found no results)", domain)
	}

	// Parse subfinder JSON output (one JSON object per line)
	subdomains := []string{}
	seen := make(map[string]bool) // Deduplicate
	parseErrors := 0

	scanner := bufio.NewScanner(bytes.NewReader(output))
	lineCount := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		lineCount++
		if line == "" {
			continue
		}

		var result SubfinderResult
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			parseErrors++
			// Debug: show what failed to parse
			if parseErrors <= 3 {
				fmt.Printf("[DEBUG] Failed to parse line %d: %s (error: %v)\n", lineCount, line[:min(100, len(line))], err)
			}
			continue
		}

		// Extract subdomain and deduplicate
		subdomain := strings.ToLower(strings.TrimSpace(result.Host))
		if subdomain != "" && !seen[subdomain] {
			subdomains = append(subdomains, subdomain)
			seen[subdomain] = true
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read subfinder output: %w", err)
	}

	// Debug: show how many were found
	fmt.Printf("[DEBUG] Subfinder returned %d lines, parsed %d unique subdomains\n", lineCount, len(subdomains))

	if len(subdomains) == 0 {
		// Subfinder returned output but we couldn't parse any valid subdomains
		if parseErrors > 0 {
			return nil, fmt.Errorf("no subdomains discovered for %s (subfinder returned %d lines but all failed to parse)", domain, lineCount)
		}
		return nil, fmt.Errorf("no subdomains discovered for %s (subfinder returned empty results)", domain)
	}

	return subdomains, nil
}

// IsAvailable checks if subfinder is available in the system
func IsAvailable() bool {
	_, err := exec.LookPath("subfinder")
	return err == nil
}
