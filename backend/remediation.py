"""
Remediation Logic - Provider-Specific Fix Instructions
Maps vulnerabilities to human-readable step-by-step remediation guides.
Designed for non-technical SME owners.
"""

from typing import Dict, Any, List
from collections import defaultdict


def group_vulnerabilities_by_action(vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Groups vulnerabilities by provider, claimability, and action type.
    Returns structured data for critical, potential, and informational misconfigurations.
    """
    critical_groups = defaultdict(lambda: {"subdomains": [], "provider": "", "cname_examples": set(), "verified": True, "detailed_mappings": []})
    potential_groups = defaultdict(lambda: {"subdomains": [], "provider": "", "cname_examples": set(), "verified": False, "detailed_mappings": []})
    informational_groups = defaultdict(lambda: {"subdomains": [], "provider": "", "cname_examples": set(), "is_informational": True, "detailed_mappings": []})
    
    for vuln in vulnerabilities:
        provider = vuln.get("provider", "unknown")
        subdomain = vuln.get("subdomain", "")
        cname = vuln.get("cname", "")
        claimable = vuln.get("claimable", False)
        verified = vuln.get("verified", False)
        is_informational = vuln.get("is_informational", False)
        
        # Create detailed mapping entry for this subdomain
        mapping_entry = {
            "subdomain": subdomain,
            "cname_target": cname,
            "status": "verified" if verified else "potential",
            "verification_method": vuln.get("verification_details", {}).get("method", "unknown")
        }
        
        # Group key: provider
        group_key = provider
        
        # Separate into three categories: critical, potential, and informational
        if is_informational:
            # Informational: dangling but not exploitable
            informational_groups[group_key]["subdomains"].append(subdomain)
            informational_groups[group_key]["provider"] = provider
            informational_groups[group_key]["cname_examples"].add(cname)
            informational_groups[group_key]["detailed_mappings"].append(mapping_entry)
        elif verified and claimable:
            # Critical: verified and exploitable
            critical_groups[group_key]["subdomains"].append(subdomain)
            critical_groups[group_key]["provider"] = provider
            critical_groups[group_key]["cname_examples"].add(cname)
            critical_groups[group_key]["detailed_mappings"].append(mapping_entry)
        else:
            # Potential: needs review
            potential_groups[group_key]["subdomains"].append(subdomain)
            potential_groups[group_key]["provider"] = provider
            potential_groups[group_key]["cname_examples"].add(cname)
            potential_groups[group_key]["detailed_mappings"].append(mapping_entry)
    
    # Convert sets to lists for JSON serialization
    for group in critical_groups.values():
        group["cname_examples"] = list(group["cname_examples"])
    for group in potential_groups.values():
        group["cname_examples"] = list(group["cname_examples"])
    for group in informational_groups.values():
        group["cname_examples"] = list(group["cname_examples"])
    
    # Convert defaultdicts to regular dicts
    critical_result = []
    for provider, data in critical_groups.items():
        critical_result.append({
            "provider": provider,
            "subdomains": data["subdomains"],
            "cname_examples": data["cname_examples"],
            "detailed_mappings": data["detailed_mappings"],
            "count": len(data["subdomains"]),
            "severity": "CRITICAL",
            "verified": True
        })
    
    potential_result = []
    for provider, data in potential_groups.items():
        potential_result.append({
            "provider": provider,
            "subdomains": data["subdomains"],
            "cname_examples": data["cname_examples"],
            "detailed_mappings": data["detailed_mappings"],
            "count": len(data["subdomains"]),
            "severity": "MEDIUM",
            "verified": False
        })
    
    informational_result = []
    for provider, data in informational_groups.items():
        informational_result.append({
            "provider": provider,
            "subdomains": data["subdomains"],
            "cname_examples": data["cname_examples"],
            "detailed_mappings": data["detailed_mappings"],
            "count": len(data["subdomains"]),
            "severity": "INFORMATIONAL",
            "is_informational": True
        })
    
    return {
        "critical_groups": critical_result,
        "potential_groups": potential_result,
        "informational_groups": informational_result,
        "total_critical": sum(g["count"] for g in critical_result),
        "total_potential": sum(g["count"] for g in potential_result),
        "total_informational": sum(g["count"] for g in informational_result)
    }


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
    
    elif provider == "aws_cloudfront":
        remediation.update({
            "title": "AWS CloudFront Potential Misconfiguration",
            "description": f"Your subdomain '{subdomain}' points to a CloudFront distribution. IMPORTANT: If you received a 403 'AccessDenied' error, this is likely a FALSE POSITIVE - the distribution exists and is active (safe). Only distributions returning NXDOMAIN on the CloudFront target are potentially vulnerable, and AWS Domain Ownership Verification (since April 2019) largely prevents exploitation.",
            "estimated_time": "10-15 minutes",
            "difficulty": "Medium",
            "steps": [
                {
                    "step": 1,
                    "action": "Verify CloudFront distribution status",
                    "details": f"Log into AWS CloudFront console and verify if the distribution for '{cname}' exists and is active. A 403 AccessDenied response means it's SAFE."
                },
                {
                    "step": 2,
                    "action": "Check DNS resolution of CloudFront target",
                    "details": f"Use 'nslookup {cname}' or 'dig {cname}' to verify the CloudFront distribution resolves. If it resolves, the distribution exists and is NOT vulnerable."
                },
                {
                    "step": 3,
                    "action": "If distribution doesn't exist (NXDOMAIN only)",
                    "details": f"Only if '{cname}' returns NXDOMAIN, consider deleting the DNS CNAME record or recreating the CloudFront distribution.",
                    "optional": True
                },
                {
                    "step": 4,
                    "action": "Review AWS security best practices",
                    "details": "Ensure CloudFront distribution has proper access controls. AWS Domain Ownership Verification (enabled by default since April 2019) protects against takeovers."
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


def get_informational_remediation_steps(provider: str, subdomain: str, cname: str, reason: str = "", recommendation: str = "") -> Dict[str, Any]:
    """
    Returns remediation instructions for informational findings (dangling but not exploitable).
    
    Args:
        provider: Service provider name (aws_cloudfront, aws_elb, heroku_modern)
        subdomain: The subdomain with dangling DNS
        cname: The CNAME target
        reason: Explanation of why it's not exploitable
        recommendation: What action to take
    """
    remediation = {
        "provider": provider,
        "severity": "INFORMATIONAL",
        "risk_level": "None (DNS Hygiene Only)",
        "title": "",
        "description": "",
        "steps": [],
        "technical_details": {
            "subdomain": subdomain,
            "cname": cname,
            "claimable": False,
            "is_informational": True,
            "reason": reason,
            "recommendation": recommendation
        },
        "estimated_time": "5 minutes",
        "difficulty": "Easy"
    }
    
    if provider == "aws_cloudfront":
        remediation.update({
            "title": "CloudFront Unused DNS Record (Not Exploitable)",
            "description": f"Your subdomain '{subdomain}' points to a CloudFront distribution that may be deleted or misconfigured. However, this is NOT a security risk because CloudFront distribution IDs are globally unique and randomly generated. AWS also requires Domain Ownership Verification (TXT record) to associate custom domains with distributions since April 2019. Even if the distribution is deleted, an attacker cannot reuse the unique ID.",
            "steps": [
                {
                    "step": 1,
                    "action": "Verify distribution status (OPTIONAL)",
                    "details": f"If you want to verify: Use 'dig {cname}' or 'nslookup {cname}' to check if the CloudFront distribution resolves. If it returns NXDOMAIN, the distribution is deleted."
                },
                {
                    "step": 2,
                    "action": "Clean up DNS for hygiene (OPTIONAL)",
                    "details": f"While there's no security risk, you may want to remove the CNAME record '{subdomain} → {cname}' from your DNS for cleanliness."
                },
                {
                    "step": 3,
                    "action": "No urgent action required",
                    "details": "This is informational only. CloudFront's unique distribution IDs and domain verification prevent takeover attacks."
                }
            ]
        })
    
    elif provider == "aws_elb":
        remediation.update({
            "title": "AWS ELB Unused DNS Record (Not Exploitable)",
            "description": f"Your subdomain '{subdomain}' points to an AWS Elastic Load Balancer that may be deleted. However, this is NOT a security risk because AWS ELB endpoints contain permanent, random numerical identifiers generated at creation. Even if an attacker creates a new ELB with the same name in the same region, AWS will generate a NEW random ID, making your old CNAME record useless to them.",
            "steps": [
                {
                    "step": 1,
                    "action": "Verify ELB status (OPTIONAL)",
                    "details": f"Check if the ELB '{cname}' still exists in your AWS account. The unique numerical ID in the endpoint name prevents takeover."
                },
                {
                    "step": 2,
                    "action": "Clean up DNS for hygiene (OPTIONAL)",
                    "details": f"If the ELB is deleted, you can remove the CNAME record '{subdomain} → {cname}' for cleanliness, but there's no security risk."
                },
                {
                    "step": 3,
                    "action": "No urgent action required",
                    "details": "This is informational only. AWS ELB's unique random identifiers prevent takeover attacks."
                }
            ]
        })
    
    elif provider == "heroku_modern":
        remediation.update({
            "title": "Modern Heroku Unused DNS Record (Not Exploitable)",
            "description": f"Your subdomain '{subdomain}' points to a Heroku app using the modern herokudns.com format. Unlike legacy herokuapp.com (which was vulnerable), the modern herokudns.com format uses random security tokens that bind the domain to a unique token. If an attacker recreates the app, they will receive a DIFFERENT token, making your old CNAME record useless.",
            "steps": [
                {
                    "step": 1,
                    "action": "Verify app status (OPTIONAL)",
                    "details": f"Check if the Heroku app still exists. Note the security token in '{cname}' - this prevents takeover."
                },
                {
                    "step": 2,
                    "action": "Clean up DNS for hygiene (OPTIONAL)",
                    "details": f"If the app is deleted, you can remove the CNAME record '{subdomain} → {cname}' for cleanliness."
                },
                {
                    "step": 3,
                    "action": "No urgent action required",
                    "details": "Modern Heroku herokudns.com format is NOT vulnerable. Only legacy herokuapp.com is exploitable."
                }
            ]
        })
    
    else:
        remediation.update({
            "title": "Dangling DNS Record (Informational)",
            "description": f"Your subdomain '{subdomain}' has a dangling DNS record pointing to '{cname}'. {reason or 'This service has protections that prevent subdomain takeover.'}",
            "steps": [
                {
                    "step": 1,
                    "action": "Review for DNS hygiene",
                    "details": f"While not a security risk, consider removing unused DNS record: '{subdomain} → {cname}'"
                },
                {
                    "step": 2,
                    "action": "No urgent action required",
                    "details": recommendation or "This is informational only - no security risk detected."
                }
            ]
        })
    
    return remediation


def get_grouped_remediation_steps(provider: str, subdomains: List[str], cname_examples: List[str], claimable: bool = False, is_informational: bool = False) -> Dict[str, Any]:
    """
    Returns remediation instructions for a group of subdomains with the same issue.
    Similar to get_remediation_steps but handles multiple subdomains.
    
    Args:
        provider: Service provider name
        subdomains: List of affected subdomains
        cname_examples: List of CNAME targets
        claimable: Whether the vulnerability is exploitable
        is_informational: Whether this is informational only (dangling but not exploitable)
    """
    subdomain_list = ", ".join(subdomains[:3])
    if len(subdomains) > 3:
        subdomain_list += f" (and {len(subdomains) - 3} more)"
    
    cname_example = cname_examples[0] if cname_examples else "unknown"
    
    # Determine severity based on flags
    if is_informational:
        severity = "INFORMATIONAL"
        risk_level = "None (DNS Hygiene Only)"
    elif claimable:
        severity = "CRITICAL"
        risk_level = "High"
    else:
        severity = "MEDIUM"
        risk_level = "Medium"
    
    remediation = {
        "provider": provider,
        "severity": severity,
        "risk_level": risk_level,
        "title": "",
        "description": "",
        "steps": [],
        "technical_details": {
            "subdomains": subdomains,
            "cname_examples": cname_examples,
            "claimable": claimable,
            "is_informational": is_informational,
            "count": len(subdomains)
        },
        "estimated_time": "",
        "difficulty": ""
    }
    
    subdomain_plural = "subdomains" if len(subdomains) > 1 else "subdomain"
    these_those = "These" if len(subdomains) > 1 else "This"
    
    # Handle informational findings differently
    if is_informational:
        if provider == "aws_cloudfront":
            remediation.update({
                "title": "CloudFront Unused DNS Record (Not Exploitable)",
                "description": f"{these_those} {subdomain_plural} ({subdomain_list}) point to CloudFront distributions. This is NOT a security risk because CloudFront distribution IDs are globally unique and AWS requires Domain Ownership Verification since April 2019.",
                "estimated_time": "5 minutes per subdomain (optional cleanup)",
                "difficulty": "Easy",
                "steps": [
                    {
                        "step": 1,
                        "action": "No urgent action required",
                        "details": "CloudFront's unique distribution IDs and domain verification prevent takeover attacks. This is a FALSE POSITIVE."
                    },
                    {
                        "step": 2,
                        "action": "Optional: Clean up DNS for hygiene",
                        "details": f"If desired, you can remove the {len(subdomains)} CNAME record(s) pointing to CloudFront for cleanliness."
                    }
                ]
            })
        elif provider == "aws_elb":
            remediation.update({
                "title": "AWS ELB Unused DNS Record (Not Exploitable)",
                "description": f"{these_those} {subdomain_plural} ({subdomain_list}) point to AWS Elastic Load Balancers with unique random identifiers. These cannot be taken over even if the ELBs are deleted.",
                "estimated_time": "5 minutes per subdomain (optional cleanup)",
                "difficulty": "Easy",
                "steps": [
                    {
                        "step": 1,
                        "action": "No urgent action required",
                        "details": "AWS ELB's unique random identifiers prevent takeover attacks. This is a FALSE POSITIVE."
                    },
                    {
                        "step": 2,
                        "action": "Optional: Clean up DNS for hygiene",
                        "details": f"If desired, you can remove the {len(subdomains)} CNAME record(s) pointing to deleted ELBs for cleanliness."
                    }
                ]
            })
        elif provider == "heroku_modern":
            remediation.update({
                "title": "Modern Heroku Unused DNS Record (Not Exploitable)",
                "description": f"{these_those} {subdomain_plural} ({subdomain_list}) point to modern Heroku (herokudns.com) apps with tokenized IDs. Unlike legacy herokuapp.com, these cannot be taken over.",
                "estimated_time": "5 minutes per subdomain (optional cleanup)",
                "difficulty": "Easy",
                "steps": [
                    {
                        "step": 1,
                        "action": "No urgent action required",
                        "details": "Modern Heroku herokudns.com format is NOT vulnerable (only legacy herokuapp.com is). This is a FALSE POSITIVE."
                    },
                    {
                        "step": 2,
                        "action": "Optional: Clean up DNS for hygiene",
                        "details": f"If desired, you can remove the {len(subdomains)} CNAME record(s) for cleanliness."
                    }
                ]
            })
        else:
            remediation.update({
                "title": "Dangling DNS Records (Informational Only)",
                "description": f"{these_those} {subdomain_plural} ({subdomain_list}) have dangling DNS records but are protected from takeover by service-level protections.",
                "estimated_time": "5 minutes per subdomain",
                "difficulty": "Easy",
                "steps": [
                    {
                        "step": 1,
                        "action": "No urgent action required",
                        "details": "These records are informational only - no security risk detected."
                    },
                    {
                        "step": 2,
                        "action": "Optional: Review for DNS hygiene",
                        "details": f"Consider removing the {len(subdomains)} unused DNS record(s) for cleanliness."
                    }
                ]
            })
        return remediation
    
    # Original logic for critical/potential findings
    if provider == "github":
        remediation.update({
            "title": "GitHub Pages Subdomain Takeover",
            "description": f"{these_those} {subdomain_plural} ({subdomain_list}) point to GitHub Pages sites that don't exist. An attacker could create these repositories and host malicious content on your domain.",
            "estimated_time": "5-10 minutes per subdomain",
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
                    "details": f"Navigate to DNS management and find the CNAME records for these {len(subdomains)} {subdomain_plural}"
                },
                {
                    "step": 3,
                    "action": "Delete the CNAME records",
                    "details": f"Remove all CNAME records pointing to GitHub Pages ({cname_example})"
                },
                {
                    "step": 4,
                    "action": "Verify deletion",
                    "details": "Wait 5-10 minutes for DNS propagation, then verify the subdomains no longer resolve"
                },
                {
                    "step": 5,
                    "action": "Alternative: Reclaim the GitHub Pages sites",
                    "details": "If you still need these subdomains, create the GitHub repositories and configure GitHub Pages properly",
                    "optional": True
                }
            ]
        })
    
    elif provider == "heroku":
        remediation.update({
            "title": "Heroku App Subdomain Takeover",
            "description": f"{these_those} {subdomain_plural} ({subdomain_list}) point to deleted or non-existent Heroku apps. An attacker could claim these app names and serve content on your domain.",
            "estimated_time": "5-10 minutes per subdomain",
            "difficulty": "Easy",
            "steps": [
                {
                    "step": 1,
                    "action": "Access your DNS management console",
                    "details": "Log into your DNS provider (GoDaddy, Cloudflare, AWS Route53, etc.)"
                },
                {
                    "step": 2,
                    "action": "Find the vulnerable CNAME records",
                    "details": f"Look for the {len(subdomains)} CNAME records pointing to Heroku ({cname_example})"
                },
                {
                    "step": 3,
                    "action": "Delete the CNAME records immediately",
                    "details": "Remove these DNS records to prevent takeover"
                },
                {
                    "step": 4,
                    "action": "If you still use these Heroku apps",
                    "details": "Recreate the Heroku apps with the same names, or update the CNAMEs to point to your active apps",
                    "optional": True
                }
            ]
        })
    
    elif provider == "aws_s3":
        remediation.update({
            "title": "AWS S3 Bucket Subdomain Takeover",
            "description": f"{these_those} {subdomain_plural} ({subdomain_list}) point to non-existent S3 buckets. An attacker could create these buckets and host malicious files accessible via your domain.",
            "estimated_time": "10-15 minutes per subdomain",
            "difficulty": "Medium",
            "steps": [
                {
                    "step": 1,
                    "action": "Verify S3 bucket status",
                    "details": f"Check if the S3 buckets exist in your AWS account"
                },
                {
                    "step": 2,
                    "action": "Option A: Delete the DNS records (Recommended)",
                    "details": f"Go to your DNS provider and delete the {len(subdomains)} CNAME records"
                },
                {
                    "step": 3,
                    "action": "Option B: Recreate the S3 buckets",
                    "details": "If you need these subdomains, create the S3 buckets and configure them properly",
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
            "description": f"{these_those} {subdomain_plural} ({subdomain_list}) point to deleted or non-existent Azure Web Apps. This could allow an attacker to claim the app names.",
            "estimated_time": "10 minutes per subdomain",
            "difficulty": "Easy",
            "steps": [
                {
                    "step": 1,
                    "action": "Access DNS management",
                    "details": "Log into your DNS hosting provider"
                },
                {
                    "step": 2,
                    "action": "Locate the CNAME records",
                    "details": f"Find the {len(subdomains)} CNAME records pointing to Azure ({cname_example})"
                },
                {
                    "step": 3,
                    "action": "Delete the CNAME records",
                    "details": "Remove these DNS entries immediately"
                },
                {
                    "step": 4,
                    "action": "If Azure apps are still needed",
                    "details": "Recreate the Azure Web Apps or update DNS to point to correct apps",
                    "optional": True
                }
            ]
        })
    
    elif provider == "aws_cloudfront":
        remediation.update({
            "title": "AWS CloudFront Potential Misconfiguration",
            "description": f"{these_those} {subdomain_plural} ({subdomain_list}) point to CloudFront distributions. Note: Most CloudFront 403 'AccessDenied' responses are FALSE POSITIVES - they indicate the distribution exists and is active (safe). Only distributions with NXDOMAIN on the CloudFront target are potentially vulnerable, and even then, AWS Domain Ownership Verification (since April 2019) largely prevents exploitation.",
            "estimated_time": "10-15 minutes per subdomain",
            "difficulty": "Medium",
            "steps": [
                {
                    "step": 1,
                    "action": "Verify CloudFront distribution status",
                    "details": f"Log into AWS CloudFront console and check if these distributions exist and are active. If they return 403 AccessDenied, they are SAFE and active."
                },
                {
                    "step": 2,
                    "action": "Check DNS resolution of CloudFront target",
                    "details": f"Use 'nslookup' or 'dig' to verify the CloudFront CNAME (e.g., {cname_example}) resolves. If it resolves, the distribution exists and is NOT vulnerable."
                },
                {
                    "step": 3,
                    "action": "If distribution doesn't exist (NXDOMAIN)",
                    "details": "Only if the CloudFront target returns NXDOMAIN, consider deleting the DNS CNAME record or recreating the distribution.",
                    "optional": True
                },
                {
                    "step": 4,
                    "action": "Review AWS security best practices",
                    "details": "Ensure all CloudFront distributions have proper access controls and AWS Domain Ownership Verification is enabled (default since April 2019)."
                }
            ]
        })
    
    elif provider in ["fastly", "shopify", "tumblr", "wordpress", "pantheon"]:
        provider_name = provider.replace("_", " ").title()
        remediation.update({
            "title": f"{provider_name} Subdomain Takeover",
            "description": f"{these_those} {subdomain_plural} ({subdomain_list}) point to non-existent {provider_name} resources. Delete the DNS records to prevent takeover.",
            "estimated_time": "5-10 minutes per subdomain",
            "difficulty": "Easy",
            "steps": [
                {
                    "step": 1,
                    "action": "Access your DNS provider",
                    "details": "Log into your DNS management console"
                },
                {
                    "step": 2,
                    "action": "Delete the CNAME records",
                    "details": f"Remove the {len(subdomains)} CNAME records pointing to {provider_name}"
                },
                {
                    "step": 3,
                    "action": "Verify removal",
                    "details": "Wait for DNS propagation and confirm subdomains no longer resolve"
                }
            ]
        })
    
    else:
        remediation.update({
            "title": "Potential Subdomain Takeover",
            "description": f"{these_those} {subdomain_plural} ({subdomain_list}) may be vulnerable to takeover. Please review and update DNS records.",
            "estimated_time": "10 minutes per subdomain",
            "difficulty": "Medium",
            "steps": [
                {
                    "step": 1,
                    "action": "Review DNS records",
                    "details": f"Check the CNAME records for these {len(subdomains)} {subdomain_plural}"
                },
                {
                    "step": 2,
                    "action": "Verify target resources exist",
                    "details": f"Confirm that the target resources are valid, active resources you control"
                },
                {
                    "step": 3,
                    "action": "Delete or update records",
                    "details": "If resources don't exist or aren't yours, delete the CNAME records"
                }
            ]
        })
    
    return remediation


def generate_executive_summary(vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Generates a non-technical executive summary of findings with grouped vulnerability data.
    Now includes informational findings separately.
    """
    total_vulns = len(vulnerabilities)
    critical_count = sum(1 for v in vulnerabilities if v.get("claimable", False) and v.get("verified", False) and not v.get("is_informational", False))
    informational_count = sum(1 for v in vulnerabilities if v.get("is_informational", False))
    potential_count = total_vulns - critical_count - informational_count
    
    risk_assessment = "SAFE"
    if critical_count > 0:
        risk_assessment = "CRITICAL"
    elif potential_count > 0:
        risk_assessment = "WARNING"
    
    # Get grouped vulnerability data
    grouped_data = group_vulnerabilities_by_action(vulnerabilities)
    
    summary = {
        "risk_level": risk_assessment,
        "total_issues": total_vulns,
        "critical_issues": critical_count,
        "medium_issues": potential_count,
        "informational_issues": informational_count,
        "message": "",
        "priority_action": "",
        "grouped_vulnerabilities": grouped_data
    }
    
    # Build specific action messages based on grouped data
    action_items = []
    
    # Critical issues first
    for group in grouped_data["critical_groups"]:
        provider_name = group["provider"].replace("_", " ").title()
        subdomain_list = ", ".join(group["subdomains"][:3])
        if group["count"] > 3:
            subdomain_list += f" +{group['count'] - 3} more"
        action_items.append({
            "severity": "CRITICAL",
            "action": f"Delete DNS records for {group['count']} subdomain(s) pointing to deleted {provider_name} resources",
            "subdomains": subdomain_list,
            "full_list": group["subdomains"],
            "detailed_mappings": group.get("detailed_mappings", [])
        })
    
    # Potential issues
    for group in grouped_data["potential_groups"]:
        provider_name = group["provider"].replace("_", " ").title()
        subdomain_list = ", ".join(group["subdomains"][:3])
        if group["count"] > 3:
            subdomain_list += f" +{group['count'] - 3} more"
        action_items.append({
            "severity": "MEDIUM",
            "action": f"Review {group['count']} subdomain(s) pointing to potentially misconfigured {provider_name} resources",
            "subdomains": subdomain_list,
            "full_list": group["subdomains"],
            "detailed_mappings": group.get("detailed_mappings", [])
        })
    
    # Informational issues
    for group in grouped_data["informational_groups"]:
        provider_name = group["provider"].replace("_", " ").title()
        subdomain_list = ", ".join(group["subdomains"][:3])
        if group["count"] > 3:
            subdomain_list += f" +{group['count'] - 3} more"
        action_items.append({
            "severity": "INFORMATIONAL",
            "action": f"{group['count']} unused subdomain(s) with {provider_name} records detected. While these are not exploitable, it's recommended to remove these unused DNS records to maintain clean DNS hygiene.",
            "subdomains": subdomain_list,
            "full_list": group["subdomains"],
            "detailed_mappings": group.get("detailed_mappings", [])
        })
    
    summary["action_items"] = action_items
    
    if risk_assessment == "CRITICAL":
        summary["message"] = f"⚠️ URGENT: {critical_count} critical subdomain takeover vulnerabilities detected. Immediate action required."
        summary["priority_action"] = "Delete vulnerable DNS records immediately to prevent attackers from hosting malicious content on your domain."
        if informational_count > 0:
            summary["message"] += f" Additionally, {informational_count} unused subdomain(s) detected (not exploitable, but recommended for cleanup)."
    elif risk_assessment == "WARNING":
        summary["message"] = f"⚡ {potential_count} potential DNS misconfiguration(s) detected. Review recommended."
        summary["priority_action"] = "Review flagged subdomains and remove unused DNS records."
        if informational_count > 0:
            summary["message"] += f" Additionally, {informational_count} unused subdomain(s) detected (not exploitable, but recommended for cleanup)."
    else:
        if informational_count > 0:
            summary["message"] = f"✅ No critical vulnerabilities detected. {informational_count} unused subdomain(s) found (not exploitable, but recommended for cleanup)."
            summary["priority_action"] = "Optional: Remove unused DNS records to maintain clean DNS hygiene."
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

