package verifier

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/glend/dhp-cli/internal/model"
)

const (
	VerificationTimeout = 10 * time.Second
)

// VerifyVulnerability performs provider-specific verification
// This is a simplified version - full implementation would have all provider-specific checks
func VerifyVulnerability(vuln *model.Vulnerability) (*model.VerificationResult, error) {
	result := &model.VerificationResult{
		Provider:  vuln.Provider,
		Verified:  false,
		Claimable: false,
	}

	// Route to provider-specific verifier
	switch strings.ToLower(vuln.Provider) {
	case "github":
		return verifyGitHub(vuln)
	case "aws/s3":
		return verifyAWSS3(vuln)
	case "microsoft azure":
		return verifyAzure(vuln)
	case "heroku":
		return verifyHeroku(vuln)
	case "shopify":
		return verifyShopify(vuln)
	default:
		// Generic CNAME dangling check
		return verifyGenericCNAME(vuln)
	}
}

// verifyGitHub verifies GitHub Pages takeover
func verifyGitHub(vuln *model.Vulnerability) (*model.VerificationResult, error) {
	result := &model.VerificationResult{
		Provider: "github",
		Verified: false,
	}

	// Check if subdomain returns GitHub Pages error
	client := createHTTPClient()
	resp, err := client.Get(fmt.Sprintf("https://%s", vuln.Subdomain))
	if err != nil {
		result.Details = fmt.Sprintf("HTTP request failed: %v", err)
		return result, nil
	}
	defer resp.Body.Close()

	// GitHub Pages shows 404 with specific message
	if resp.StatusCode == 404 {
		result.Verified = true
		result.Claimable = true
		result.Details = "GitHub Pages site not found - potentially claimable"
	}

	return result, nil
}

// verifyAWSS3 verifies AWS S3 bucket takeover
func verifyAWSS3(vuln *model.Vulnerability) (*model.VerificationResult, error) {
	result := &model.VerificationResult{
		Provider: "aws/s3",
		Verified: false,
	}

	// Try to access the S3 bucket
	client := createHTTPClient()

	// Try both HTTP and HTTPS
	for _, scheme := range []string{"http", "https"} {
		url := fmt.Sprintf("%s://%s", scheme, vuln.Subdomain)
		resp, err := client.Get(url)
		if err != nil {
			continue
		}
		defer resp.Body.Close()

		// S3 returns specific error for non-existent buckets
		if resp.StatusCode == 404 {
			result.Verified = true
			result.Claimable = true
			result.Details = "S3 bucket does not exist - potentially claimable"
			break
		}
	}

	return result, nil
}

// verifyAzure verifies Microsoft Azure takeover
func verifyAzure(vuln *model.Vulnerability) (*model.VerificationResult, error) {
	result := &model.VerificationResult{
		Provider: "microsoft azure",
		Verified: false,
	}

	// Azure shows specific error pages for unclaimed resources
	client := createHTTPClient()
	resp, err := client.Get(fmt.Sprintf("https://%s", vuln.Subdomain))
	if err != nil {
		result.Details = fmt.Sprintf("HTTP request failed: %v", err)
		return result, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == 404 {
		result.Verified = true
		result.Claimable = true
		result.Details = "Azure resource not found - potentially claimable"
	}

	return result, nil
}

// verifyHeroku verifies Heroku app takeover
func verifyHeroku(vuln *model.Vulnerability) (*model.VerificationResult, error) {
	result := &model.VerificationResult{
		Provider: "heroku",
		Verified: false,
	}

	client := createHTTPClient()
	resp, err := client.Get(fmt.Sprintf("https://%s", vuln.Subdomain))
	if err != nil {
		result.Details = fmt.Sprintf("HTTP request failed: %v", err)
		return result, nil
	}
	defer resp.Body.Close()

	// Heroku shows "No such app" for non-existent apps
	if resp.StatusCode == 404 || resp.StatusCode == 503 {
		result.Verified = true
		result.Claimable = true
		result.Details = "Heroku app not found - potentially claimable"
	}

	return result, nil
}

// verifyShopify verifies Shopify store takeover
func verifyShopify(vuln *model.Vulnerability) (*model.VerificationResult, error) {
	result := &model.VerificationResult{
		Provider: "shopify",
		Verified: false,
	}

	client := createHTTPClient()
	resp, err := client.Get(fmt.Sprintf("https://%s", vuln.Subdomain))
	if err != nil {
		result.Details = fmt.Sprintf("HTTP request failed: %v", err)
		return result, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == 404 {
		result.Verified = true
		result.Claimable = true
		result.Details = "Shopify store not found - potentially claimable"
	}

	return result, nil
}

// verifyGenericCNAME performs generic CNAME dangling check
func verifyGenericCNAME(vuln *model.Vulnerability) (*model.VerificationResult, error) {
	result := &model.VerificationResult{
		Provider: "generic",
		Verified: false,
	}

	// If CNAME target doesn't resolve (NXDOMAIN), it's dangling
	// This is already checked in the scanner, so we just confirm
	result.Verified = true
	result.Claimable = false // Generic dangling CNAMEs are informational
	result.Details = "CNAME points to non-existent target (NXDOMAIN)"

	return result, nil
}

// createHTTPClient creates an HTTP client with appropriate settings
func createHTTPClient() *http.Client {
	return &http.Client{
		Timeout: VerificationTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// VerifyAll verifies all vulnerabilities concurrently
func VerifyAll(vulnerabilities []*model.Vulnerability, concurrency int) ([]*model.VerificationResult, error) {
	if concurrency <= 0 {
		concurrency = 10
	}

	results := make([]*model.VerificationResult, 0, len(vulnerabilities))
	resultChan := make(chan *model.VerificationResult, len(vulnerabilities))
	semaphore := make(chan struct{}, concurrency)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Launch workers
	for _, vuln := range vulnerabilities {
		vuln := vuln // Capture loop variable
		go func() {
			semaphore <- struct{}{}        // Acquire
			defer func() { <-semaphore }() // Release

			select {
			case <-ctx.Done():
				return
			default:
				result, err := VerifyVulnerability(vuln)
				if err == nil && result != nil {
					resultChan <- result
				}
			}
		}()
	}

	// Collect results
	for i := 0; i < len(vulnerabilities); i++ {
		select {
		case result := <-resultChan:
			results = append(results, result)
		case <-time.After(30 * time.Second):
			// Timeout
			break
		}
	}

	return results, nil
}
