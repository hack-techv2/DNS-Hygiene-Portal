package fingerprints

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// ServiceFingerprint represents a service fingerprint from fingerprints.json
type ServiceFingerprint struct {
	Service       string   `json:"service"`
	CNAME         []string `json:"cname"`
	Fingerprint   string   `json:"fingerprint"`
	Vulnerable    bool     `json:"vulnerable"`
	NXDOMAIN      bool     `json:"nxdomain"`
	HTTPStatus    *int     `json:"http_status"`
	Status        string   `json:"status"`
	Discussion    string   `json:"discussion"`
	Documentation string   `json:"documentation"`
	CICDPass      bool     `json:"cicd_pass"`
}

var (
	// Global fingerprints cache
	fingerprints []ServiceFingerprint
	// Compiled regex patterns for CNAME matching
	cnamePatterns map[string]*regexp.Regexp
)

// LoadFingerprints loads fingerprints from the JSON file
func LoadFingerprints(filepath string) error {
	data, err := os.ReadFile(filepath)
	if err != nil {
		return fmt.Errorf("failed to read fingerprints file: %w", err)
	}

	err = json.Unmarshal(data, &fingerprints)
	if err != nil {
		return fmt.Errorf("failed to parse fingerprints JSON: %w", err)
	}

	// Compile CNAME patterns for faster matching
	cnamePatterns = make(map[string]*regexp.Regexp)
	for _, fp := range fingerprints {
		for _, pattern := range fp.CNAME {
			// Convert simple patterns to regex
			// e.g., "github.io" -> ".*\.github\.io$"
			regexPattern := fmt.Sprintf(".*\\.%s$", regexp.QuoteMeta(pattern))
			compiled, err := regexp.Compile(regexPattern)
			if err == nil {
				cnamePatterns[pattern] = compiled
			}
		}
	}

	return nil
}

// GetAllFingerprints returns all loaded fingerprints
func GetAllFingerprints() []ServiceFingerprint {
	return fingerprints
}

// GetVulnerableServices returns only vulnerable services
func GetVulnerableServices() []ServiceFingerprint {
	var vulnerable []ServiceFingerprint
	for _, fp := range fingerprints {
		if fp.Vulnerable {
			vulnerable = append(vulnerable, fp)
		}
	}
	return vulnerable
}

// MatchCNAME matches a CNAME record to a known service
// Returns the matched fingerprint or nil if no match
func MatchCNAME(cname string) *ServiceFingerprint {
	cnameLower := strings.ToLower(strings.TrimSuffix(cname, "."))

	for _, fp := range fingerprints {
		for _, pattern := range fp.CNAME {
			// Try exact match first
			if strings.HasSuffix(cnameLower, strings.ToLower(pattern)) {
				return &fp
			}

			// Try regex match
			if regex, ok := cnamePatterns[pattern]; ok {
				if regex.MatchString(cnameLower) {
					return &fp
				}
			}
		}
	}

	return nil
}

// IsVulnerable checks if a CNAME points to a vulnerable service
func IsVulnerable(cname string) bool {
	match := MatchCNAME(cname)
	if match == nil {
		return false
	}
	return match.Vulnerable
}

// GetServiceByName returns a fingerprint by service name
func GetServiceByName(serviceName string) *ServiceFingerprint {
	serviceNameLower := strings.ToLower(serviceName)
	for _, fp := range fingerprints {
		if strings.ToLower(fp.Service) == serviceNameLower {
			return &fp
		}
	}
	return nil
}

// MatchFingerprint checks if an HTTP response body matches a service fingerprint
func MatchFingerprint(body string, service *ServiceFingerprint) bool {
	if service == nil || service.Fingerprint == "" {
		return false
	}

	// Special cases for HTTP status codes
	if service.Fingerprint == "NXDOMAIN" {
		return false // NXDOMAIN is checked separately via DNS
	}

	// Check for regex patterns in fingerprint
	if strings.Contains(service.Fingerprint, "|") || strings.Contains(service.Fingerprint, ".*") {
		// Try as regex
		regex, err := regexp.Compile(service.Fingerprint)
		if err == nil && regex.MatchString(body) {
			return true
		}
	}

	// Simple substring match (case-insensitive)
	return strings.Contains(strings.ToLower(body), strings.ToLower(service.Fingerprint))
}

// GetFingerprintCount returns the total number of loaded fingerprints
func GetFingerprintCount() int {
	return len(fingerprints)
}

// GetVulnerableCount returns the count of vulnerable services
func GetVulnerableCount() int {
	count := 0
	for _, fp := range fingerprints {
		if fp.Vulnerable {
			count++
		}
	}
	return count
}
