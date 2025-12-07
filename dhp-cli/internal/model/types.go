package model

import "time"

// TakeoverStatus represents the vulnerability status of a service
type TakeoverStatus string

const (
	Vulnerable    TakeoverStatus = "vulnerable"
	EdgeCase      TakeoverStatus = "edge_case"
	NotVulnerable TakeoverStatus = "not_vulnerable"
	Informational TakeoverStatus = "informational"
)

// ServiceFingerprint represents a service fingerprint for subdomain takeover detection
type ServiceFingerprint struct {
	Name             string         `json:"name"`
	Status           TakeoverStatus `json:"status"`
	CNAMEPatterns    []string       `json:"cname_patterns"`
	Fingerprint      string         `json:"fingerprint"`
	IsNXDOMAIN       bool           `json:"is_nxdomain"`
	DiscussionURL    string         `json:"discussion_url,omitempty"`
	DocumentationURL string         `json:"documentation_url,omitempty"`
	Notes            string         `json:"notes,omitempty"`
}

// DNSResult contains DNS resolution information
type DNSResult struct {
	Subdomain        string   `json:"subdomain"`
	CNAME            string   `json:"cname,omitempty"`
	CNAMEChain       []string `json:"cname_chain,omitempty"`
	HasARecord       bool     `json:"has_a_record"`
	ARecords         []string `json:"a_records,omitempty"`
	AAAARecords      []string `json:"aaaa_records,omitempty"`
	NXDOMAINOnTarget bool     `json:"nxdomain_on_target"`
	HasRecords       bool     `json:"has_records"`
}

// DiscoveryResult represents the result of DNS discovery and fingerprinting
type DiscoveryResult struct {
	Subdomain          string         `json:"subdomain"`
	CNAME              string         `json:"cname,omitempty"`
	CNAMEChain         []string       `json:"cname_chain,omitempty"`
	HasARecord         bool           `json:"has_a_record"`
	NXDOMAINOnTarget   bool           `json:"nxdomain_on_target"`
	MatchedService     string         `json:"matched_service,omitempty"`
	FingerprintMatch   bool           `json:"fingerprint_match"`
	FingerprintDetails map[string]any `json:"fingerprint_details,omitempty"`
	Confidence         string         `json:"confidence"`
	Status             string         `json:"status"`
	ARecords           []string       `json:"a_records,omitempty"`
	AAAARecords        []string       `json:"aaaa_records,omitempty"`
	IPReachable        bool           `json:"ip_reachable"`
	DanglingIP         bool           `json:"dangling_ip"`
}

// Vulnerability represents a detected vulnerability
type Vulnerability struct {
	ID                  string    `json:"id"`
	Subdomain           string    `json:"subdomain"`
	CNAME               string    `json:"cname,omitempty"`
	CNAMETarget         string    `json:"cname_target,omitempty"`
	Provider            string    `json:"provider,omitempty"`
	Confidence          string    `json:"confidence"`
	Claimable           bool      `json:"claimable"`
	Verified            bool      `json:"verified"`
	IsInformational     bool      `json:"is_informational"`
	Severity            string    `json:"severity"`
	HTTPStatus          int       `json:"http_status,omitempty"`
	VerificationDetails string    `json:"verification_details,omitempty"`
	RemediationSteps    []string  `json:"remediation_steps,omitempty"`
	CreatedAt           time.Time `json:"created_at"`
}

// ScanResult represents the complete scan result
type ScanResult struct {
	Domain             string          `json:"domain"`
	TotalSubdomains    int             `json:"total_subdomains"`
	CriticalCount      int             `json:"critical_count"`
	MediumCount        int             `json:"medium_count"`
	InformationalCount int             `json:"informational_count"`
	SafeCount          int             `json:"safe_count"`
	RiskLevel          string          `json:"risk_level"`
	Vulnerabilities    []Vulnerability `json:"vulnerabilities"`
	ExecutiveSummary   string          `json:"executive_summary,omitempty"`
	CreatedAt          time.Time       `json:"created_at"`
}

// HTTPProbeResult contains HTTP/HTTPS probe information
type HTTPProbeResult struct {
	StatusCode int               `json:"status_code"`
	Body       string            `json:"body"`
	Headers    map[string]string `json:"headers"`
	Error      string            `json:"error,omitempty"`
}

// VerificationResult contains verification details
type VerificationResult struct {
	Verified  bool   `json:"verified"`
	Claimable bool   `json:"claimable"`
	Details   string `json:"details"`
	Provider  string `json:"provider"`
}
