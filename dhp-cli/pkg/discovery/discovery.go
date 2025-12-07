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

	// Parse subfinder JSON output (one JSON object per line)
	subdomains := []string{}
	seen := make(map[string]bool) // Deduplicate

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
			// Debug: show what failed to parse
			if lineCount <= 3 {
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
		return nil, fmt.Errorf("failed to parse subfinder output: %w", err)
	}

	// Debug: show how many were found
	fmt.Printf("[DEBUG] Parsed %d subdomains from subfinder output\n", len(subdomains))

	if len(subdomains) == 0 {
		return nil, fmt.Errorf("no subdomains discovered for %s (subfinder returned output but parsing failed)", domain)
	}

	return subdomains, nil
}

// IsAvailable checks if subfinder is available in the system
func IsAvailable() bool {
	_, err := exec.LookPath("subfinder")
	return err == nil
}
