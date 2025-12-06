"""
Remediation Logic - Provider-Specific Fix Instructions
Maps vulnerabilities to human-readable step-by-step remediation guides.
Designed for non-technical SME owners.
"""

from typing import Dict, Any, List


def get_remediation_steps(vulnerability: Dict[str, Any]) -> Dict[str, Any]:
    """
    Returns detailed remediation instructions based on the vulnerability provider.
    """
    provider = vulnerability.get("provider", "unknown")
    subdomain = vulnerability.get("subdomain", "")
    cname = vulnerability.get("cname", "")
    claimable = vulnerability.get("claimable", False)
    
    remediation = {
        "provider": provider,
        "severity": "CRITICAL" if claimable else "MEDIUM",
        "risk_level": "High" if claimable else "Medium",
        "title": "",
        "description": "",
        "steps": [],
        "technical_details": {
            "subdomain": subdomain,
            "cname": cname,
            "claimable": claimable
        },
        "estimated_time": "",
        "difficulty": ""
    }
    
    if provider == "github":
        remediation.update({
            "title": "GitHub Pages Subdomain Takeover",
            "description": f"Your subdomain '{subdomain}' points to a GitHub Pages site that doesn't exist. An attacker could create this repository and host malicious content on your domain.",
            "estimated_time": "5-10 minutes",
            "difficulty": "Easy",
            "steps": [
                {
                    "step": 1,
                    "action": "Log into your DNS provider",
                    "details": "Access your domain registrar or DNS hosting service (e.g., GoDaddy, Cloudflare, Route53)"
                },
                {
                    "step": 2,
                    "action": "Locate DNS records",
                    "details": f"Navigate to DNS management and find the CNAME record for '{subdomain}'"
                },
                {
                    "step": 3,
                    "action": "Delete the CNAME record",
                    "details": f"Remove the CNAME record pointing to '{cname}'"
                },
                {
                    "step": 4,
                    "action": "Verify deletion",
                    "details": "Wait 5-10 minutes for DNS propagation, then verify the subdomain no longer resolves"
                },
                {
                    "step": 5,
                    "action": "Alternative: Reclaim the GitHub Pages site",
                    "details": "If you still need this subdomain, create the GitHub repository and configure GitHub Pages properly",
                    "optional": True
                }
            ]
        })
    
    elif provider == "heroku":
        remediation.update({
            "title": "Heroku App Subdomain Takeover",
            "description": f"Your subdomain '{subdomain}' points to a deleted or non-existent Heroku app. An attacker could claim this app name and serve content on your domain.",
            "estimated_time": "5-10 minutes",
            "difficulty": "Easy",
            "steps": [
                {
                    "step": 1,
                    "action": "Access your DNS management console",
                    "details": "Log into your DNS provider (GoDaddy, Cloudflare, AWS Route53, etc.)"
                },
                {
                    "step": 2,
                    "action": "Find the vulnerable CNAME record",
                    "details": f"Look for the CNAME record: '{subdomain}' → '{cname}'"
                },
                {
                    "step": 3,
                    "action": "Delete the CNAME record immediately",
                    "details": "Remove this DNS record to prevent takeover"
                },
                {
                    "step": 4,
                    "action": "If you still use this Heroku app",
                    "details": "Recreate the Heroku app with the same name, or update the CNAME to point to your active app",
                    "optional": True
                }
            ]
        })
    
    elif provider == "aws_s3":
        remediation.update({
            "title": "AWS S3 Bucket Subdomain Takeover",
            "description": f"Your subdomain '{subdomain}' points to a non-existent S3 bucket. An attacker could create this bucket and host malicious files accessible via your domain.",
            "estimated_time": "10-15 minutes",
            "difficulty": "Medium",
            "steps": [
                {
                    "step": 1,
                    "action": "Verify S3 bucket status",
                    "details": f"Check if the S3 bucket '{cname}' exists in your AWS account"
                },
                {
                    "step": 2,
                    "action": "Option A: Delete the DNS record (Recommended)",
                    "details": f"Go to your DNS provider and delete the CNAME record for '{subdomain}'"
                },
                {
                    "step": 3,
                    "action": "Option B: Recreate the S3 bucket",
                    "details": "If you need this subdomain, create the S3 bucket and configure it properly",
                    "optional": True
                },
                {
                    "step": 4,
                    "action": "Review AWS security",
                    "details": "Audit all S3 buckets and ensure proper naming and permissions"
                }
            ]
        })
    
    elif provider == "azure":
        remediation.update({
            "title": "Azure Web App Subdomain Takeover",
            "description": f"Your subdomain '{subdomain}' points to a deleted or non-existent Azure Web App. This could allow an attacker to claim the app name.",
            "estimated_time": "10 minutes",
            "difficulty": "Easy",
            "steps": [
                {
                    "step": 1,
                    "action": "Access DNS management",
                    "details": "Log into your DNS hosting provider"
                },
                {
                    "step": 2,
                    "action": "Locate the CNAME record",
                    "details": f"Find '{subdomain}' pointing to '{cname}'"
                },
                {
                    "step": 3,
                    "action": "Delete the CNAME record",
                    "details": "Remove this DNS entry immediately"
                },
                {
                    "step": 4,
                    "action": "If Azure app is still needed",
                    "details": "Recreate the Azure Web App or update DNS to point to correct app",
                    "optional": True
                }
            ]
        })
    
    elif provider in ["fastly", "shopify", "tumblr", "wordpress", "pantheon"]:
        provider_name = provider.replace("_", " ").title()
        remediation.update({
            "title": f"{provider_name} Subdomain Takeover",
            "description": f"Your subdomain '{subdomain}' points to a non-existent {provider_name} resource. Delete the DNS record to prevent takeover.",
            "estimated_time": "5-10 minutes",
            "difficulty": "Easy",
            "steps": [
                {
                    "step": 1,
                    "action": "Access your DNS provider",
                    "details": "Log into your DNS management console"
                },
                {
                    "step": 2,
                    "action": "Delete the CNAME record",
                    "details": f"Remove the CNAME: '{subdomain}' → '{cname}'"
                },
                {
                    "step": 3,
                    "action": "Verify removal",
                    "details": "Wait for DNS propagation and confirm subdomain no longer resolves"
                }
            ]
        })
    
    else:
        remediation.update({
            "title": "Potential Subdomain Takeover",
            "description": f"Your subdomain '{subdomain}' may be vulnerable to takeover. Please review and update DNS records.",
            "estimated_time": "10 minutes",
            "difficulty": "Medium",
            "steps": [
                {
                    "step": 1,
                    "action": "Review DNS records",
                    "details": f"Check the CNAME record for '{subdomain}'"
                },
                {
                    "step": 2,
                    "action": "Verify target resource exists",
                    "details": f"Confirm that '{cname}' is a valid, active resource you control"
                },
                {
                    "step": 3,
                    "action": "Delete or update record",
                    "details": "If resource doesn't exist or isn't yours, delete the CNAME record"
                }
            ]
        })
    
    return remediation


def generate_executive_summary(vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Generates a non-technical executive summary of findings.
    """
    total_vulns = len(vulnerabilities)
    critical_count = sum(1 for v in vulnerabilities if v.get("claimable", False))
    
    risk_assessment = "SAFE"
    if critical_count > 0:
        risk_assessment = "CRITICAL"
    elif total_vulns > 0:
        risk_assessment = "WARNING"
    
    summary = {
        "risk_level": risk_assessment,
        "total_issues": total_vulns,
        "critical_issues": critical_count,
        "medium_issues": total_vulns - critical_count,
        "message": "",
        "priority_action": ""
    }
    
    if risk_assessment == "CRITICAL":
        summary["message"] = f"⚠️ URGENT: {critical_count} critical subdomain takeover vulnerabilities detected. Immediate action required."
        summary["priority_action"] = "Delete vulnerable DNS records immediately to prevent attackers from hosting malicious content on your domain."
    elif risk_assessment == "WARNING":
        summary["message"] = f"⚡ {total_vulns} potential DNS misconfiguration(s) detected. Review recommended."
        summary["priority_action"] = "Review flagged subdomains and remove unused DNS records."
    else:
        summary["message"] = "✅ No critical subdomain takeover vulnerabilities detected. Your DNS hygiene looks good!"
        summary["priority_action"] = "Continue monitoring your DNS records regularly."
    
    return summary


def get_dns_provider_guides() -> Dict[str, str]:
    """
    Returns quick links to popular DNS provider documentation.
    """
    return {
        "cloudflare": "https://developers.cloudflare.com/dns/manage-dns-records/how-to/create-dns-records/",
        "godaddy": "https://www.godaddy.com/help/manage-dns-records-680",
        "namecheap": "https://www.namecheap.com/support/knowledgebase/article.aspx/767/10/how-to-change-dns-for-a-domain/",
        "aws_route53": "https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resource-record-sets-editing.html",
        "google_domains": "https://support.google.com/domains/answer/3290350",
        "azure_dns": "https://docs.microsoft.com/en-us/azure/dns/dns-operations-recordsets-portal"
    }

