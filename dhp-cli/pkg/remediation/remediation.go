package remediation

import (
	"fmt"
	"strings"

	"github.com/glend/dhp-cli/internal/model"
)

// GetRemediationSteps returns remediation instructions for a vulnerability
func GetRemediationSteps(vuln *model.Vulnerability) []string {
	provider := strings.ToLower(vuln.Provider)

	switch {
	case strings.Contains(provider, "github"):
		return getGitHubRemediation(vuln)
	case strings.Contains(provider, "s3"):
		return getAWSS3Remediation(vuln)
	case strings.Contains(provider, "azure"):
		return getAzureRemediation(vuln)
	case strings.Contains(provider, "heroku"):
		return getHerokuRemediation(vuln)
	case strings.Contains(provider, "shopify"):
		return getShopifyRemediation(vuln)
	default:
		return getGenericRemediation(vuln)
	}
}

func getGitHubRemediation(vuln *model.Vulnerability) []string {
	return []string{
		"1. Remove the CNAME DNS record pointing to GitHub Pages",
		"2. If you need GitHub Pages, create the repository and enable Pages",
		"3. Add a CNAME file in the repository with your custom domain",
		"4. Verify the domain is properly configured in repository settings",
	}
}

func getAWSS3Remediation(vuln *model.Vulnerability) []string {
	return []string{
		"1. Remove the CNAME DNS record pointing to the S3 bucket",
		"2. If you need the S3 bucket, create it in your AWS account",
		"3. Configure the bucket for static website hosting",
		"4. Update bucket permissions and CORS settings as needed",
	}
}

func getAzureRemediation(vuln *model.Vulnerability) []string {
	return []string{
		"1. Remove the CNAME DNS record pointing to Azure",
		"2. If you need the Azure resource, create it in your subscription",
		"3. Configure custom domain settings in Azure portal",
		"4. Add domain verification TXT record as required",
	}
}

func getHerokuRemediation(vuln *model.Vulnerability) []string {
	return []string{
		"1. Remove the CNAME DNS record pointing to Heroku",
		"2. If you need the Heroku app, create it in your account",
		"3. Add custom domain in Heroku app settings",
		"4. Update DNS to point to the Heroku DNS target",
	}
}

func getShopifyRemediation(vuln *model.Vulnerability) []string {
	return []string{
		"1. Remove the CNAME DNS record pointing to Shopify",
		"2. If you need the Shopify store, create it in your account",
		"3. Add custom domain in Shopify admin panel",
		"4. Follow Shopify's domain verification process",
	}
}

func getGenericRemediation(vuln *model.Vulnerability) []string {
	return []string{
		"1. Remove the dangling CNAME DNS record",
		"2. Verify no services are using this subdomain",
		"3. Monitor for any unexpected DNS changes",
		"4. Consider implementing DNS monitoring alerts",
	}
}

// GenerateExecutiveSummary creates a summary of scan results
func GenerateExecutiveSummary(result *model.ScanResult) string {
	var sb strings.Builder

	sb.WriteString(fmt.Sprintf("# DNS Hygiene Report for %s\n\n", result.Domain))
	sb.WriteString(fmt.Sprintf("**Scan Date:** %s\n\n", result.CreatedAt.Format("2006-01-02 15:04:05")))

	// Risk Level
	sb.WriteString(fmt.Sprintf("## Risk Level: %s\n\n", result.RiskLevel))

	// Summary Statistics
	sb.WriteString("## Summary\n\n")
	sb.WriteString(fmt.Sprintf("- **Total Subdomains Scanned:** %d\n", result.TotalSubdomains))
	sb.WriteString(fmt.Sprintf("- **Critical Vulnerabilities:** %d\n", result.CriticalCount))
	sb.WriteString(fmt.Sprintf("- **Medium Risk:** %d\n", result.MediumCount))
	sb.WriteString(fmt.Sprintf("- **Informational:** %d\n", result.InformationalCount))
	sb.WriteString(fmt.Sprintf("- **Safe:** %d\n\n", result.SafeCount))

	// Risk Assessment
	if result.CriticalCount > 0 {
		sb.WriteString("### ⚠️ IMMEDIATE ACTION REQUIRED\n\n")
		sb.WriteString(fmt.Sprintf("Found %d critical vulnerabilities that could allow attackers to take control of your subdomains.\n\n", result.CriticalCount))
	} else if result.MediumCount > 0 {
		sb.WriteString("### ⚡ Action Recommended\n\n")
		sb.WriteString(fmt.Sprintf("Found %d potential vulnerabilities that should be investigated.\n\n", result.MediumCount))
	} else {
		sb.WriteString("### ✅ Good DNS Hygiene\n\n")
		sb.WriteString("No critical vulnerabilities detected.\n\n")
	}

	// Vulnerabilities
	if len(result.Vulnerabilities) > 0 {
		sb.WriteString("## Vulnerabilities\n\n")
		for i, vuln := range result.Vulnerabilities {
			sb.WriteString(fmt.Sprintf("### %d. %s\n\n", i+1, vuln.Subdomain))
			sb.WriteString(fmt.Sprintf("- **Provider:** %s\n", vuln.Provider))
			sb.WriteString(fmt.Sprintf("- **Severity:** %s\n", vuln.Severity))
			sb.WriteString(fmt.Sprintf("- **Confidence:** %s\n", vuln.Confidence))
			if vuln.CNAME != "" {
				sb.WriteString(fmt.Sprintf("- **CNAME:** %s\n", vuln.CNAME))
			}
			if vuln.Claimable {
				sb.WriteString("- **Claimable:** Yes ⚠️\n")
			}
			sb.WriteString("\n")
		}
	}

	return sb.String()
}

// FormatVulnerabilityTable formats vulnerabilities as a text table
func FormatVulnerabilityTable(vulnerabilities []model.Vulnerability) string {
	if len(vulnerabilities) == 0 {
		return "No vulnerabilities found.\n"
	}

	var sb strings.Builder

	// Header
	sb.WriteString(fmt.Sprintf("%-40s %-20s %-15s %-10s\n", "SUBDOMAIN", "PROVIDER", "SEVERITY", "CLAIMABLE"))
	sb.WriteString(strings.Repeat("-", 90) + "\n")

	// Rows
	for _, vuln := range vulnerabilities {
		claimable := "No"
		if vuln.Claimable {
			claimable = "Yes"
		}
		sb.WriteString(fmt.Sprintf("%-40s %-20s %-15s %-10s\n",
			truncate(vuln.Subdomain, 40),
			truncate(vuln.Provider, 20),
			vuln.Severity,
			claimable,
		))
	}

	return sb.String()
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}
