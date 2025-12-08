package scanner

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/glend/dhp-cli/internal/model"
	"github.com/glend/dhp-cli/pkg/dns"
	"github.com/glend/dhp-cli/pkg/fingerprints"
)

const (
	DefaultTimeout   = 10 * time.Second
	MaxBodySize      = 1024 * 1024 // 1MB
	DefaultUserAgent = "DHP-CLI/1.0"
)

// ProbeHTTP probes an HTTP endpoint and returns the response details
func ProbeHTTP(subdomain string, useHTTPS bool, timeout time.Duration) (*model.HTTPProbeResult, error) {
	if timeout == 0 {
		timeout = DefaultTimeout
	}

	scheme := "http"
	if useHTTPS {
		scheme = "https"
	}

	url := fmt.Sprintf("%s://%s", scheme, subdomain)

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // Skip cert verification for takeover detection
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Don't follow redirects
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("User-Agent", DefaultUserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return &model.HTTPProbeResult{
			Error: err.Error(),
		}, nil
	}
	defer resp.Body.Close()

	// Read body with size limit
	limitedReader := io.LimitReader(resp.Body, MaxBodySize)
	body, err := io.ReadAll(limitedReader)
	if err != nil {
		return &model.HTTPProbeResult{
			StatusCode: resp.StatusCode,
			Error:      fmt.Sprintf("failed to read body: %v", err),
		}, nil
	}

	// Extract headers
	headers := make(map[string]string)
	for key, values := range resp.Header {
		if len(values) > 0 {
			headers[key] = values[0]
		}
	}

	return &model.HTTPProbeResult{
		StatusCode: resp.StatusCode,
		Body:       string(body),
		Headers:    headers,
	}, nil
}

// ProbeHTTPAndHTTPS probes both HTTP and HTTPS endpoints
func ProbeHTTPAndHTTPS(subdomain string, timeout time.Duration) (httpResult, httpsResult *model.HTTPProbeResult) {
	// Probe HTTP
	httpResult, _ = ProbeHTTP(subdomain, false, timeout)

	// Probe HTTPS
	httpsResult, _ = ProbeHTTP(subdomain, true, timeout)

	return httpResult, httpsResult
}

// FingerprintSubdomain performs HTTP/HTTPS fingerprinting on a subdomain
func FingerprintSubdomain(subdomain string, cname string, service *fingerprints.ServiceFingerprint) (bool, map[string]any) {
	details := make(map[string]any)

	// Probe both HTTP and HTTPS
	httpResult, httpsResult := ProbeHTTPAndHTTPS(subdomain, DefaultTimeout)

	details["http_probed"] = httpResult != nil
	details["https_probed"] = httpsResult != nil

	if httpResult != nil {
		details["http_status"] = httpResult.StatusCode
		if httpResult.Error != "" {
			details["http_error"] = httpResult.Error
		}
	}

	if httpsResult != nil {
		details["https_status"] = httpsResult.StatusCode
		if httpsResult.Error != "" {
			details["https_error"] = httpsResult.Error
		}
	}

	// If no service matched, return false
	if service == nil {
		return false, details
	}

	// Check for HTTP status-based fingerprints
	if service.HTTPStatus != nil {
		if httpResult != nil && httpResult.StatusCode == *service.HTTPStatus {
			details["match_type"] = "http_status"
			details["matched_status"] = *service.HTTPStatus
			return true, details
		}
		if httpsResult != nil && httpsResult.StatusCode == *service.HTTPStatus {
			details["match_type"] = "https_status"
			details["matched_status"] = *service.HTTPStatus
			return true, details
		}
	}

	// Check for body fingerprints
	if service.Fingerprint != "" && service.Fingerprint != "NXDOMAIN" {
		// Check HTTP response
		if httpResult != nil && httpResult.Body != "" {
			if fingerprints.MatchFingerprint(httpResult.Body, service) {
				details["match_type"] = "http_body"
				details["fingerprint"] = service.Fingerprint
				return true, details
			}
		}

		// Check HTTPS response
		if httpsResult != nil && httpsResult.Body != "" {
			if fingerprints.MatchFingerprint(httpsResult.Body, service) {
				details["match_type"] = "https_body"
				details["fingerprint"] = service.Fingerprint
				return true, details
			}
		}
	}

	return false, details
}

// DiscoverAndFingerprint performs DNS resolution and HTTP fingerprinting for a subdomain
func DiscoverAndFingerprint(subdomain string) (*model.DiscoveryResult, error) {
	result := &model.DiscoveryResult{
		Subdomain:          subdomain,
		FingerprintDetails: make(map[string]any),
	}

	// Perform DNS resolution
	dnsResult, err := dns.ResolveDNSRecursive(subdomain)
	if err != nil {
		return nil, fmt.Errorf("DNS resolution failed: %w", err)
	}

	result.CNAME = dnsResult.CNAME
	result.CNAMEChain = dnsResult.CNAMEChain
	result.HasARecord = dnsResult.HasARecord
	result.ARecords = dnsResult.ARecords
	result.AAAARecords = dnsResult.AAAARecords
	result.NXDOMAINOnTarget = dnsResult.NXDOMAINOnTarget

	// If no CNAME, check for direct A records
	if result.CNAME == "" && result.HasARecord {
		result.Status = "safe"
		result.Confidence = "high"
		result.FingerprintDetails["reason"] = "Direct A record, no CNAME (not vulnerable to takeover)"
		return result, nil
	}

	// If no CNAME chain, mark as safe
	if len(result.CNAMEChain) == 0 {
		result.Status = "safe"
		result.Confidence = "low"
		result.FingerprintDetails["reason"] = "No CNAME found"
		return result, nil
	}

	// Match CNAME to known service
	var matchedService *fingerprints.ServiceFingerprint
	for _, cname := range result.CNAMEChain {
		matchedService = fingerprints.MatchCNAME(cname)
		if matchedService != nil {
			result.MatchedService = matchedService.Service
			break
		}
	}

	// Check for NXDOMAIN-based vulnerabilities
	if result.NXDOMAINOnTarget {
		if matchedService != nil && matchedService.NXDOMAIN {
			result.Status = "vulnerable"
			result.Confidence = "high"
			result.FingerprintMatch = true
			result.FingerprintDetails["type"] = "nxdomain"
			result.FingerprintDetails["service"] = matchedService.Service
			return result, nil
		} else if matchedService == nil {
			// Unknown provider with NXDOMAIN - still potentially vulnerable
			result.Status = "potential"
			result.Confidence = "medium"
			result.FingerprintMatch = true
			result.MatchedService = "unknown"
			result.FingerprintDetails["type"] = "nxdomain"
			result.FingerprintDetails["service"] = "unknown"
			result.FingerprintDetails["reason"] = "NXDOMAIN on CNAME target (unknown provider)"
			return result, nil
		}
	}

	// Perform HTTP fingerprinting if service matched
	if matchedService != nil {
		matched, details := FingerprintSubdomain(subdomain, result.CNAME, matchedService)
		result.FingerprintMatch = matched
		for k, v := range details {
			result.FingerprintDetails[k] = v
		}

		if matched {
			if matchedService.Vulnerable {
				result.Status = "vulnerable"
				result.Confidence = "high"
			} else if matchedService.Status == "Edge case" {
				result.Status = "potential"
				result.Confidence = "medium"
			} else {
				result.Status = "informational"
				result.Confidence = "low"
			}
		} else {
			result.Status = "safe"
			result.Confidence = "medium"
		}
	} else {
		// No service matched - check for generic vulnerability indicators
		// Try HTTP fingerprinting with nil service (will check generic patterns)
		matched, details := FingerprintSubdomain(subdomain, result.CNAME, nil)
		result.FingerprintMatch = matched
		for k, v := range details {
			result.FingerprintDetails[k] = v
		}

		if matched {
			// Generic error pattern found on unknown provider
			result.Status = "potential"
			result.Confidence = "low"
			result.MatchedService = "unknown"
		} else {
			result.Status = "safe"
			result.Confidence = "low"
			result.FingerprintDetails["reason"] = "CNAME not in vulnerability database"
		}
	}

	// Check IP reachability if we have A/AAAA records
	allIPs := append(result.ARecords, result.AAAARecords...)
	if len(allIPs) > 0 {
		reachable, reachableIPs, _ := dns.CheckIPReachability(allIPs, 2*time.Second)
		result.IPReachable = reachable
		result.DanglingIP = !reachable && len(allIPs) > 0

		if result.DanglingIP {
			result.FingerprintDetails["dangling_ips"] = allIPs
			result.FingerprintDetails["reachable"] = false

			// If we have dangling IPs and no matched service, upgrade to potential
			if result.MatchedService == "" || result.MatchedService == "unknown" {
				result.Status = "potential"
				result.Confidence = "medium"
				result.MatchedService = "unknown"
				result.FingerprintMatch = true
				result.FingerprintDetails["reason"] = "Dangling CNAME with unreachable IPs (unknown provider)"
			}
		} else if reachable {
			result.FingerprintDetails["reachable_ips"] = reachableIPs
		}
	}

	return result, nil
}

// ScanSubdomains scans multiple subdomains concurrently
func ScanSubdomains(subdomains []string, concurrency int) ([]*model.DiscoveryResult, error) {
	if concurrency <= 0 {
		concurrency = 20
	}

	results := make([]*model.DiscoveryResult, 0, len(subdomains))
	resultChan := make(chan *model.DiscoveryResult, len(subdomains))
	semaphore := make(chan struct{}, concurrency)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Launch workers
	for _, subdomain := range subdomains {
		subdomain := subdomain // Capture loop variable
		go func() {
			semaphore <- struct{}{}        // Acquire
			defer func() { <-semaphore }() // Release

			select {
			case <-ctx.Done():
				return
			default:
				result, err := DiscoverAndFingerprint(subdomain)
				if err == nil && result != nil {
					resultChan <- result
				}
			}
		}()
	}

	// Collect results
	for i := 0; i < len(subdomains); i++ {
		select {
		case result := <-resultChan:
			results = append(results, result)
		case <-time.After(60 * time.Second):
			// Timeout after 60 seconds
			break
		}
	}

	return results, nil
}

// CategorizeResults categorizes results by severity
func CategorizeResults(results []*model.DiscoveryResult) map[string][]*model.DiscoveryResult {
	categorized := map[string][]*model.DiscoveryResult{
		"vulnerable":    {},
		"potential":     {},
		"informational": {},
		"safe":          {},
	}

	for _, result := range results {
		status := strings.ToLower(result.Status)
		if _, ok := categorized[status]; ok {
			categorized[status] = append(categorized[status], result)
		} else {
			categorized["safe"] = append(categorized["safe"], result)
		}
	}

	return categorized
}
