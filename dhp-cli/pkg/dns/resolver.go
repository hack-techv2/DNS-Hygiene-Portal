package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/glend/dhp-cli/internal/model"
)

const (
	MaxCNAMEDepth = 10
	DNSTimeout    = 5 * time.Second
)

// ResolveCNAMEChain resolves the full CNAME chain and checks if final target exists
// Returns: (cname_chain, target_exists, a_records, aaaa_records)
func ResolveCNAMEChain(subdomain string, maxDepth int) ([]string, bool, []string, []string, error) {
	if maxDepth <= 0 {
		maxDepth = MaxCNAMEDepth
	}

	chain := []string{}
	current := subdomain
	targetExists := true

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: DNSTimeout}
			return d.DialContext(ctx, network, address)
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), DNSTimeout)
	defer cancel()

	// Resolve CNAME chain
	for i := 0; i < maxDepth; i++ {
		cname, err := resolver.LookupCNAME(ctx, current)
		if err != nil {
			// Check if it's NXDOMAIN
			if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
				targetExists = false
			}
			break
		}

		// Remove trailing dot
		cname = strings.TrimSuffix(cname, ".")

		// If CNAME is the same as current, we've reached the end
		if cname == current || cname == current+"." {
			break
		}

		chain = append(chain, cname)
		current = cname
	}

	// Resolve A and AAAA records on final target
	var aRecords, aaaaRecords []string

	if len(chain) > 0 {
		finalTarget := chain[len(chain)-1]

		// Resolve A records
		aRecords, _ = ResolveARecords(finalTarget)

		// Resolve AAAA records
		aaaaRecords, _ = ResolveAAAARecords(finalTarget)
	}

	return chain, targetExists, aRecords, aaaaRecords, nil
}

// ResolveARecords checks if domain has A record and returns the IP addresses
func ResolveARecords(domain string) ([]string, error) {
	resolver := &net.Resolver{PreferGo: true}
	ctx, cancel := context.WithTimeout(context.Background(), DNSTimeout)
	defer cancel()

	ips, err := resolver.LookupIP(ctx, "ip4", domain)
	if err != nil {
		return nil, err
	}

	var records []string
	for _, ip := range ips {
		records = append(records, ip.String())
	}

	return records, nil
}

// ResolveAAAARecords checks if domain has AAAA record and returns the IPv6 addresses
func ResolveAAAARecords(domain string) ([]string, error) {
	resolver := &net.Resolver{PreferGo: true}
	ctx, cancel := context.WithTimeout(context.Background(), DNSTimeout)
	defer cancel()

	ips, err := resolver.LookupIP(ctx, "ip6", domain)
	if err != nil {
		return nil, err
	}

	var records []string
	for _, ip := range ips {
		records = append(records, ip.String())
	}

	return records, nil
}

// ResolveDNSRecursive performs comprehensive recursive DNS resolution
// Returns DNSResult with CNAME chain, A/AAAA records, and existence status
func ResolveDNSRecursive(domain string) (*model.DNSResult, error) {
	result := &model.DNSResult{
		Subdomain: domain,
	}

	// Resolve CNAME chain
	cnameChain, targetExists, aRecords, aaaaRecords, err := ResolveCNAMEChain(domain, MaxCNAMEDepth)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve CNAME chain: %w", err)
	}

	result.CNAMEChain = cnameChain
	result.NXDOMAINOnTarget = !targetExists

	// Set CNAME if chain exists
	if len(cnameChain) > 0 {
		result.CNAME = cnameChain[0]
	}

	// If no CNAME chain, try direct A/AAAA lookup
	if len(cnameChain) == 0 {
		aRecords, _ = ResolveARecords(domain)
		aaaaRecords, _ = ResolveAAAARecords(domain)
	}

	result.ARecords = aRecords
	result.AAAARecords = aaaaRecords
	result.HasARecord = len(aRecords) > 0
	result.HasRecords = len(aRecords) > 0 || len(aaaaRecords) > 0

	return result, nil
}

// CheckIPReachability checks if any of the given IP addresses are reachable
// Performs lightweight connectivity checks using TCP connection attempts
func CheckIPReachability(ipAddresses []string, timeout time.Duration) (bool, []string, error) {
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	commonPorts := []string{"80", "443", "22", "21"}
	reachableIPs := []string{}

	for _, ip := range ipAddresses {
		for _, port := range commonPorts {
			address := net.JoinHostPort(ip, port)
			conn, err := net.DialTimeout("tcp", address, timeout)
			if err == nil {
				conn.Close()
				reachableIPs = append(reachableIPs, ip)
				break // IP is reachable, move to next IP
			}
		}
	}

	return len(reachableIPs) > 0, reachableIPs, nil
}
