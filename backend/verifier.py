"""
TrueClaim Engine - API Verification Layer (IMPROVED)
This module performs actual API checks to verify if a detected vulnerability is truly claimable.
This eliminates false positives by confirming the resource doesn't exist on the provider's end.

FIXES APPLIED:
- Improved GitHub Pages verification (checks user + repo + pages config)
- AWS S3 now uses HTTPS
- Added CloudFront verification
- Added Shopify verification
- Added verification confidence levels for providers without API access
"""

import aiohttp
import asyncio
import dns.resolver
from typing import Dict, Any, Optional
import re

# Import informational service detection
from .fingerprints import is_informational_service, get_informational_service_info


async def verify_github_pages(session: aiohttp.ClientSession, cname: str, subdomain: str) -> Dict[str, Any]:
    """
    Improved GitHub Pages verification.
    Checks user existence, repo existence, AND pages site availability.
    """
    result = {
        "verified": False,
        "claimable": False,
        "method": "github_api",
        "details": ""
    }
    
    # Extract username from CNAME (e.g., username.github.io)
    match = re.search(r'([^.]+)\.github\.io', cname)
    if not match:
        result["details"] = "Could not extract GitHub username from CNAME"
        return result
    
    username = match.group(1)
    
    try:
        # Step 1: Check if GitHub user/org exists
        async with session.get(
            f"https://api.github.com/users/{username}",
            headers={"Accept": "application/vnd.github.v3+json", "User-Agent": "DNS-Hygiene-Portal"},
            timeout=aiohttp.ClientTimeout(total=10)
        ) as response:
            if response.status == 404:
                result["verified"] = True
                result["claimable"] = True
                result["details"] = f"GitHub user '{username}' does not exist. Username can be registered by anyone."
                return result
            elif response.status == 403:
                # Rate limited - can't verify
                result["details"] = "GitHub API rate limited. Cannot verify."
                return result
        
        # Step 2: User exists - check if Pages repo exists (username.github.io)
        async with session.get(
            f"https://api.github.com/repos/{username}/{username}.github.io",
            headers={"Accept": "application/vnd.github.v3+json", "User-Agent": "DNS-Hygiene-Portal"},
            timeout=aiohttp.ClientTimeout(total=10)
        ) as response:
            if response.status == 404:
                result["verified"] = True
                result["claimable"] = True
                result["details"] = f"GitHub user '{username}' exists but Pages repo '{username}.github.io' is not created. Can be claimed by the user."
                return result
        
        # Step 3: Repo exists - check if Pages is actually serving content
        try:
            async with session.get(
                f"https://{username}.github.io",
                timeout=aiohttp.ClientTimeout(total=10),
                allow_redirects=True
            ) as pages_response:
                body = await pages_response.text()
                
                if pages_response.status == 404:
                    if "There isn't a GitHub Pages site here" in body:
                        result["verified"] = True
                        result["claimable"] = True
                        result["details"] = f"Pages repo exists but GitHub Pages is not enabled/configured."
                    else:
                        result["verified"] = True
                        result["claimable"] = False
                        result["details"] = "GitHub Pages site returns 404 but appears configured."
                else:
                    result["verified"] = True
                    result["claimable"] = False
                    result["details"] = f"GitHub Pages site is active (HTTP {pages_response.status})."
        except Exception as e:
            # Pages site unreachable might indicate misconfiguration
            result["verified"] = True
            result["claimable"] = True
            result["details"] = f"GitHub Pages site unreachable: {str(e)}"
                    
    except aiohttp.ClientError as e:
        result["details"] = f"Network error during verification: {str(e)}"
    except Exception as e:
        result["details"] = f"Verification failed: {str(e)}"
    
    return result


async def verify_heroku(session: aiohttp.ClientSession, cname: str, subdomain: str) -> Dict[str, Any]:
    """
    Verify if a Heroku app can be claimed.
    Checks if the app exists in Heroku's system.
    
    IMPORTANT: Modern herokudns.com is NOT vulnerable (uses tokenized IDs).
    Only legacy herokuapp.com is vulnerable.
    """
    result = {
        "verified": False,
        "claimable": False,
        "is_informational": False,
        "method": "heroku_http",
        "details": ""
    }
    
    # Check if this is modern Heroku (herokudns.com) - informational only
    if "herokudns.com" in cname.lower():
        info_service = is_informational_service(cname)
        if info_service:
            result["verified"] = True
            result["claimable"] = False
            result["is_informational"] = True
            result["details"] = f"Informational: {info_service['reason']} Recommendation: {info_service['recommendation']}"
            return result
    
    # Extract app name from CNAME (e.g., appname.herokuapp.com)
    match = re.search(r'([^.]+)\.herokuapp\.com', cname)
    if not match:
        result["details"] = "Could not extract Heroku app name from CNAME"
        return result
    
    app_name = match.group(1)
    
    try:
        # Try HTTPS first (Heroku enforces HTTPS)
        async with session.get(
            f"https://{app_name}.herokuapp.com",
            timeout=aiohttp.ClientTimeout(total=10),
            allow_redirects=True
        ) as response:
            body = await response.text()
            
            result["verified"] = True
            
            # Check for specific Heroku error messages indicating no app
            heroku_no_app_indicators = [
                "no such app",
                "there is no app configured at that hostname",
                "heroku | no such app"
            ]
            
            body_lower = body.lower()
            if any(indicator in body_lower for indicator in heroku_no_app_indicators):
                result["claimable"] = True
                result["details"] = f"Heroku app '{app_name}' does not exist. App name can be claimed. (Legacy herokuapp.com)"
            elif "application error" in body_lower and response.status in [503, 404]:
                # Application error could mean crashed app (not necessarily claimable)
                result["claimable"] = False
                result["details"] = f"Heroku app '{app_name}' exists but has application error."
            else:
                result["claimable"] = False
                result["details"] = f"Heroku app '{app_name}' appears to be active."
    
    except aiohttp.ClientError as e:
        result["details"] = f"Network error: {str(e)}"
    except Exception as e:
        result["details"] = f"Verification failed: {str(e)}"
    
    return result


async def verify_aws_s3(session: aiohttp.ClientSession, cname: str, subdomain: str) -> Dict[str, Any]:
    """
    Verify if an AWS S3 bucket can be claimed.
    Uses HTTPS and checks for NoSuchBucket error.
    """
    result = {
        "verified": False,
        "claimable": False,
        "method": "s3_https",
        "details": ""
    }
    
    # Extract bucket name from various S3 CNAME formats
    # Format 1: bucketname.s3.amazonaws.com
    # Format 2: bucketname.s3-region.amazonaws.com
    # Format 3: bucketname.s3.region.amazonaws.com
    match = re.search(r'([^.]+)\.s3[.-].*\.amazonaws\.com', cname)
    if not match:
        # Try simpler format
        match = re.search(r'([^.]+)\.s3\.amazonaws\.com', cname)
    
    if not match:
        result["details"] = "Could not extract S3 bucket name from CNAME"
        return result
    
    bucket_name = match.group(1)
    
    try:
        # Use HTTPS for S3 verification
        async with session.get(
            f"https://{bucket_name}.s3.amazonaws.com",
            timeout=aiohttp.ClientTimeout(total=10)
        ) as response:
            body = await response.text()
            
            result["verified"] = True
            
            # Check for NoSuchBucket error in XML response
            if "NoSuchBucket" in body:
                result["claimable"] = True
                result["details"] = f"S3 bucket '{bucket_name}' does not exist. Can be created by anyone."
            elif "AccessDenied" in body:
                result["claimable"] = False
                result["details"] = f"S3 bucket '{bucket_name}' exists but access is denied (bucket is private)."
            elif "AllAccessDisabled" in body:
                result["claimable"] = False
                result["details"] = f"S3 bucket '{bucket_name}' exists but all access is disabled."
            else:
                result["claimable"] = False
                result["details"] = f"S3 bucket '{bucket_name}' appears to exist."
    
    except aiohttp.ClientError as e:
        result["details"] = f"Network error: {str(e)}"
    except Exception as e:
        result["details"] = f"Verification failed: {str(e)}"
    
    return result


async def verify_aws_cloudfront(session: aiohttp.ClientSession, cname: str, subdomain: str) -> Dict[str, Any]:
    """
    Verify if a CloudFront distribution is claimable.
    CloudFront has unique distribution IDs and domain verification - mostly false positives.
    """
    result = {
        "verified": False,
        "claimable": False,
        "is_informational": True,  # CloudFront is informational by default
        "method": "cloudfront_http",
        "details": ""
    }
    
    # Check if this is an informational service
    info_service = is_informational_service(cname)
    if info_service:
        result["verified"] = True
        result["claimable"] = False
        result["is_informational"] = True
        result["details"] = f"Informational: {info_service['reason']} Recommendation: {info_service['recommendation']}"
        return result
    
    try:
        # Check the actual subdomain (not the cloudfront CNAME)
        async with session.get(
            f"https://{subdomain}",
            timeout=aiohttp.ClientTimeout(total=10),
            allow_redirects=False
        ) as response:
            body = await response.text()
            
            result["verified"] = True
            
            cloudfront_bad_indicators = [
                "bad request",
                "the request could not be satisfied",
                "cloudfront",
                "generated by cloudfront"
            ]
            
            body_lower = body.lower()
            if response.status in [400, 403] and any(ind in body_lower for ind in cloudfront_bad_indicators):
                # 403 means distribution exists but access denied - FALSE POSITIVE
                result["claimable"] = False
                result["is_informational"] = True
                result["details"] = "CloudFront distribution exists (403 AccessDenied). This is a FALSE POSITIVE - distribution is active and safe. CloudFront uses unique IDs and domain verification."
            else:
                result["claimable"] = False
                result["is_informational"] = True
                result["details"] = "CloudFront distribution appears active. No takeover risk due to unique distribution IDs and AWS domain verification."
                
    except aiohttp.ClientError as e:
        # Connection errors to CloudFront might indicate deleted distribution
        result["verified"] = True
        result["claimable"] = False
        result["is_informational"] = True
        result["details"] = f"CloudFront distribution unreachable: {str(e)}. However, unique distribution IDs prevent takeover."
    except Exception as e:
        result["details"] = f"Verification failed: {str(e)}"
    
    return result


async def verify_azure(session: aiohttp.ClientSession, cname: str, subdomain: str) -> Dict[str, Any]:
    """
    Verify if an Azure site can be claimed.
    """
    result = {
        "verified": False,
        "claimable": False,
        "method": "azure_https",
        "details": ""
    }
    
    # Extract site name from CNAME (azurewebsites.net or cloudapp.net)
    match = re.search(r'([^.]+)\.azurewebsites\.net', cname)
    if not match:
        match = re.search(r'([^.]+)\.cloudapp\.net', cname)
    
    if not match:
        result["details"] = "Could not extract Azure site name from CNAME"
        return result
    
    site_name = match.group(1)
    
    try:
        async with session.get(
            f"https://{site_name}.azurewebsites.net",
            timeout=aiohttp.ClientTimeout(total=10),
            allow_redirects=True
        ) as response:
            body = await response.text()
            
            result["verified"] = True
            
            azure_not_found_indicators = [
                "404 web site not found",
                "web app - unavailable",
                "error 404 - web app not found",
                "this web app is stopped"
            ]
            
            body_lower = body.lower()
            if response.status == 404 or any(ind in body_lower for ind in azure_not_found_indicators):
                result["claimable"] = True
                result["details"] = f"Azure site '{site_name}' does not exist or is stopped. Can be claimed."
            else:
                result["claimable"] = False
                result["details"] = f"Azure site '{site_name}' appears to be active."
                
    except aiohttp.ClientError as e:
        result["details"] = f"Network error: {str(e)}"
    except Exception as e:
        result["details"] = f"Verification failed: {str(e)}"
    
    return result


async def verify_shopify(session: aiohttp.ClientSession, cname: str, subdomain: str) -> Dict[str, Any]:
    """
    Verify if a Shopify store can be claimed.
    Shopify shows specific error when store doesn't exist.
    """
    result = {
        "verified": False,
        "claimable": False,
        "method": "shopify_http",
        "details": ""
    }
    
    try:
        # Check the subdomain directly
        async with session.get(
            f"https://{subdomain}",
            timeout=aiohttp.ClientTimeout(total=10),
            allow_redirects=True
        ) as response:
            body = await response.text()
            
            result["verified"] = True
            
            shopify_not_found_indicators = [
                "sorry, this shop is currently unavailable",
                "only one step left",
                "store not found"
            ]
            
            body_lower = body.lower()
            if any(ind in body_lower for ind in shopify_not_found_indicators):
                result["claimable"] = True
                result["details"] = "Shopify store does not exist. Subdomain can be claimed by creating a new store."
            else:
                result["claimable"] = False
                result["details"] = "Shopify store appears to be active."
                
    except aiohttp.ClientError as e:
        result["details"] = f"Network error: {str(e)}"
    except Exception as e:
        result["details"] = f"Verification failed: {str(e)}"
    
    return result


async def verify_fastly(session: aiohttp.ClientSession, cname: str, subdomain: str) -> Dict[str, Any]:
    """
    Verify Fastly CDN misconfiguration.
    """
    result = {
        "verified": False,
        "claimable": False,
        "method": "fastly_http",
        "details": ""
    }
    
    try:
        async with session.get(
            f"https://{subdomain}",
            timeout=aiohttp.ClientTimeout(total=10),
            allow_redirects=False
        ) as response:
            body = await response.text()
            
            result["verified"] = True
            
            if "fastly error: unknown domain" in body.lower():
                result["claimable"] = True
                result["details"] = "Fastly CDN domain is not configured. Can be claimed by adding to Fastly service."
            else:
                result["claimable"] = False
                result["details"] = "Fastly CDN appears to be configured."
                
    except aiohttp.ClientError as e:
        result["details"] = f"Network error: {str(e)}"
    except Exception as e:
        result["details"] = f"Verification failed: {str(e)}"
    
    return result


async def verify_aws_elb(session: aiohttp.ClientSession, cname: str, subdomain: str) -> Dict[str, Any]:
    """
    Verify AWS ELB (Elastic Load Balancer).
    ELB endpoints have unique random numerical identifiers that prevent takeover.
    This is INFORMATIONAL only - not exploitable.
    """
    result = {
        "verified": True,
        "claimable": False,
        "is_informational": True,
        "method": "elb_analysis",
        "details": ""
    }
    
    # Check if this is an informational service
    info_service = is_informational_service(cname)
    if info_service:
        result["details"] = f"Informational: {info_service['reason']} Recommendation: {info_service['recommendation']}"
    else:
        result["details"] = "AWS ELB has unique random identifiers that prevent takeover. While not exploitable, it's recommended to remove this unused DNS record for clean DNS hygiene."
    
    return result


async def verify_generic_cname_dangling(cname: str) -> Dict[str, Any]:
    """
    Check if the CNAME target itself resolves (NXDOMAIN check).
    A CNAME pointing to a non-existent domain is a strong takeover indicator.
    """
    result = {
        "verified": False,
        "claimable": False,
        "method": "nxdomain_check",
        "details": ""
    }
    
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 3
        
        # Try to resolve the CNAME target
        try:
            resolver.resolve(cname, 'A')
            result["verified"] = True
            result["claimable"] = False
            result["details"] = f"CNAME target '{cname}' resolves successfully."
        except dns.resolver.NXDOMAIN:
            result["verified"] = True
            result["claimable"] = True
            result["details"] = f"CNAME target '{cname}' does not exist (NXDOMAIN). Strong takeover indicator!"
        except dns.resolver.NoAnswer:
            result["verified"] = True
            result["claimable"] = False
            result["details"] = f"CNAME target '{cname}' exists but has no A record."
        except dns.resolver.NoNameservers:
            result["verified"] = True
            result["claimable"] = True
            result["details"] = f"CNAME target '{cname}' has no nameservers. Possible takeover."
            
    except Exception as e:
        result["details"] = f"DNS check failed: {str(e)}"
    
    return result


async def verify_vulnerability(vulnerability: Dict[str, Any]) -> Dict[str, Any]:
    """
    Main verification function that routes to appropriate provider-specific verifier.
    This is Stage 3 of the pipeline.
    """
    provider = vulnerability.get("provider")
    cname = vulnerability.get("cname")
    subdomain = vulnerability.get("subdomain")
    
    verification_result = {
        "provider": provider,
        "subdomain": subdomain,
        "cname": cname,
        "verified": False,
        "claimable": False,
        "is_informational": False,
        "verification_details": {},
        "confidence": vulnerability.get("confidence", "low")
    }
    
    if not provider or not cname:
        verification_result["verification_details"] = {"error": "Missing provider or CNAME"}
        return verification_result
    
    # First, check if this is an informational service (dangling but not exploitable)
    info_service = is_informational_service(cname)
    if info_service:
        verification_result["verified"] = True
        verification_result["claimable"] = False
        verification_result["is_informational"] = True
        verification_result["verification_details"] = {
            "method": "informational_service_detection",
            "details": info_service["reason"],
            "recommendation": info_service["recommendation"]
        }
        verification_result["confidence"] = "high"  # High confidence it's NOT exploitable
        return verification_result
    
    # Then, do a generic NXDOMAIN check on the CNAME target
    nxdomain_result = await verify_generic_cname_dangling(cname)
    
    # If NXDOMAIN, it's highly likely to be vulnerable regardless of provider
    if nxdomain_result.get("claimable"):
        verification_result["verified"] = True
        verification_result["claimable"] = True
        verification_result["verification_details"] = nxdomain_result
        verification_result["confidence"] = "high"
        return verification_result
    
    # Provider-specific verification
    async with aiohttp.ClientSession() as session:
        try:
            if provider == "github":
                result = await verify_github_pages(session, cname, subdomain)
            elif provider == "heroku" or provider == "heroku_modern":
                result = await verify_heroku(session, cname, subdomain)
            elif provider == "aws_s3":
                result = await verify_aws_s3(session, cname, subdomain)
            elif provider == "aws_cloudfront":
                result = await verify_aws_cloudfront(session, cname, subdomain)
            elif provider == "aws_elb":
                result = await verify_aws_elb(session, cname, subdomain)
            elif provider == "azure":
                result = await verify_azure(session, cname, subdomain)
            elif provider == "shopify":
                result = await verify_shopify(session, cname, subdomain)
            elif provider == "fastly":
                result = await verify_fastly(session, cname, subdomain)
            elif provider in ["tumblr", "wordpress", "pantheon"]:
                # These providers don't have reliable API verification
                # Fall back to HTTP fingerprint confidence
                result = {
                    "verified": vulnerability.get("confidence") == "high",
                    "claimable": vulnerability.get("confidence") == "high",
                    "is_informational": False,
                    "method": "http_fingerprint_only",
                    "details": f"No API verification available for {provider}. Based on HTTP fingerprint."
                }
            else:
                result = {
                    "verified": False,
                    "claimable": False,
                    "is_informational": False,
                    "method": "unknown",
                    "details": f"No verifier implemented for provider: {provider}"
                }
            
            verification_result["verified"] = result.get("verified", False)
            verification_result["claimable"] = result.get("claimable", False)
            verification_result["is_informational"] = result.get("is_informational", False)
            verification_result["verification_details"] = result
            
            # Upgrade confidence if API verification confirms
            if result.get("verified") and result.get("claimable"):
                verification_result["confidence"] = "high"
            elif result.get("is_informational"):
                verification_result["confidence"] = "informational"
            
        except Exception as e:
            verification_result["verification_details"] = {"error": f"Verification error: {str(e)}"}
    
    return verification_result


async def verify_all_vulnerabilities(vulnerabilities: list) -> list:
    """
    Verify all detected vulnerabilities concurrently.
    """
    if not vulnerabilities:
        return []
    
    verification_tasks = [verify_vulnerability(vuln) for vuln in vulnerabilities]
    verified_results = await asyncio.gather(*verification_tasks, return_exceptions=True)
    
    # Filter out exceptions and return verified vulnerabilities
    verified_vulns = []
    for result in verified_results:
        if isinstance(result, Exception):
            print(f"Verification exception: {result}")
            continue
        verified_vulns.append(result)
    
    return verified_vulns