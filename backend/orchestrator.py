"""
Orchestrator for the 3-Stage DNS Hygiene Pipeline:
Stage 1: Discovery (subdomain enumeration)
Stage 2: Fingerprinting (detect potential takeovers)
Stage 3: Verification (API checks via verifier.py)
"""

import asyncio
import dns.resolver
import aiohttp
from typing import List, Dict, Any
import re

from .subfinder_wrapper import run_subfinder_safe


# Common subdomain wordlist for discovery
COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "webdisk",
    "ns2", "cpanel", "whm", "autodiscover", "autoconfig", "m", "imap", "test", "ns",
    "blog", "pop3", "dev", "www2", "admin", "forum", "news", "vpn", "ns3", "mail2",
    "new", "mysql", "old", "lists", "support", "mobile", "mx", "static", "docs", "beta",
    "shop", "sql", "secure", "demo", "cp", "calendar", "wiki", "web", "media", "email",
    "images", "img", "www1", "intranet", "portal", "video", "sip", "dns2", "api", "cdn",
    "stats", "dns1", "ns4", "www3", "dns", "search", "staging", "server", "mx1", "chat",
    "wap", "my", "svn", "mail1", "sites", "proxy", "ads", "host", "crm", "cms", "backup",
    "mx2", "lyncdiscover", "info", "apps", "download", "remote", "db", "forums", "store",
    "relay", "files", "newsletter", "app", "live", "owa", "en", "start", "sms", "office",
    "exchange", "ipv4"
]

# Signatures for potential subdomain takeovers
TAKEOVER_SIGNATURES = {
    "github": {
        "cname_pattern": r"github\.io",
        "http_indicators": ["There isn't a GitHub Pages site here", "404"],
        "status_codes": [404]
    },
    "heroku": {
        "cname_pattern": r"herokuapp\.com",
        "http_indicators": ["no such app", "No such app", "Application Error"],
        "status_codes": [404, 503]
    },
    "aws_s3": {
        "cname_pattern": r"s3.*\.amazonaws\.com",
        "http_indicators": ["NoSuchBucket", "The specified bucket does not exist"],
        "status_codes": [404]
    },
    "aws_cloudfront": {
        "cname_pattern": r"cloudfront\.net",
        "http_indicators": ["Bad request", "ERROR: The request could not be satisfied"],
        "safe_indicators": ["<Code>AccessDenied</Code>", "Access Denied", "<Message>Access Denied</Message>"],
        "status_codes": [403, 404]
    },
    "azure": {
        "cname_pattern": r"azurewebsites\.net|cloudapp\.net",
        "http_indicators": ["404 Web Site not found", "Error 404"],
        "status_codes": [404]
    },
    "fastly": {
        "cname_pattern": r"fastly\.net",
        "http_indicators": ["Fastly error: unknown domain"],
        "status_codes": [404]
    },
    "shopify": {
        "cname_pattern": r"myshopify\.com",
        "http_indicators": ["Sorry, this shop is currently unavailable"],
        "status_codes": [404]
    },
    "tumblr": {
        "cname_pattern": r"tumblr\.com",
        "http_indicators": ["Whatever you were looking for doesn't currently exist"],
        "status_codes": [404]
    },
    "wordpress": {
        "cname_pattern": r"wordpress\.com",
        "http_indicators": ["Do you want to register"],
        "status_codes": [404]
    },
    "pantheon": {
        "cname_pattern": r"pantheonsite\.io",
        "http_indicators": ["404 error unknown site"],
        "status_codes": [404]
    }
}


async def discover_subdomains(domain: str) -> List[str]:
    """
    Stage 1: Subdomain Discovery
    Uses both subfinder (passive sources) and DNS resolution (active bruteforce)
    to find active subdomains.
    """
    found_subdomains = set()  # Use set for automatic deduplication
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 2
    
    # Step 1: Run subfinder for passive subdomain discovery
    print(f"  → Running subfinder for {domain}...")
    subfinder_results = await run_subfinder_safe(domain)
    
    if subfinder_results:
        print(f"  → Subfinder found {len(subfinder_results)} subdomains")
        found_subdomains.update(subfinder_results)
    else:
        print(f"  → Subfinder found no subdomains (or failed)")
    
    # Step 2: Run DNS bruteforce with common subdomain wordlist
    print(f"  → Running DNS bruteforce with {len(COMMON_SUBDOMAINS)} common subdomains...")
    
    async def check_subdomain(subdomain: str):
        full_domain = f"{subdomain}.{domain}"
        try:
            # Try to resolve A record
            answers = resolver.resolve(full_domain, 'A')
            if answers:
                return full_domain
        except:
            pass
        return None
    
    # Check all common subdomains concurrently
    tasks = [check_subdomain(sub) for sub in COMMON_SUBDOMAINS]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    
    bruteforce_count = 0
    for result in results:
        if result and not isinstance(result, Exception):
            found_subdomains.add(result)
            bruteforce_count += 1
    
    print(f"  → Bruteforce found {bruteforce_count} additional subdomains")
    
    # Convert set back to list
    final_subdomains = list(found_subdomains)
    print(f"  → Total unique subdomains discovered: {len(final_subdomains)}")
    
    return final_subdomains


async def fingerprint_subdomain(session: aiohttp.ClientSession, subdomain: str) -> Dict[str, Any]:
    """
    Stage 2: Fingerprinting
    Checks if subdomain has CNAME pointing to vulnerable service
    Returns potential takeover information
    """
    result = {
        "subdomain": subdomain,
        "cname": None,
        "potential_takeover": False,
        "provider": None,
        "http_status": None,
        "http_body": None,
        "confidence": "low"
    }
    
    try:
        # Get CNAME record
        resolver = dns.resolver.Resolver()
        resolver.timeout = 2
        answers = resolver.resolve(subdomain, 'CNAME')
        if answers:
            cname = str(answers[0].target).rstrip('.')
            result["cname"] = cname
            
            # Check against takeover signatures
            for provider, signature in TAKEOVER_SIGNATURES.items():
                if re.search(signature["cname_pattern"], cname, re.IGNORECASE):
                    result["provider"] = provider
                    result["potential_takeover"] = True
                    break
            
            # If potential takeover detected, do HTTP check
            if result["potential_takeover"]:
                try:
                    async with session.get(
                        f"http://{subdomain}",
                        timeout=aiohttp.ClientTimeout(total=5),
                        allow_redirects=True
                    ) as response:
                        result["http_status"] = response.status
                        body = await response.text()
                        result["http_body"] = body[:1000]  # First 1000 chars for better analysis
                        
                        # Check for safe indicators first (CloudFront false positive prevention)
                        signature = TAKEOVER_SIGNATURES[result["provider"]]
                        if "safe_indicators" in signature:
                            for safe_indicator in signature["safe_indicators"]:
                                if safe_indicator in body:
                                    # Found safe indicator - this is a false positive
                                    result["potential_takeover"] = False
                                    result["safe_indicator_found"] = safe_indicator
                                    break
                        
                        # Only check for vulnerability if still flagged as potential takeover
                        if result["potential_takeover"] and response.status in signature["status_codes"]:
                            for indicator in signature["http_indicators"]:
                                if indicator.lower() in body.lower():
                                    result["confidence"] = "high"
                                    break
                        
                except Exception as e:
                    result["http_error"] = str(e)
    
    except dns.resolver.NoAnswer:
        pass
    except dns.resolver.NXDOMAIN:
        pass
    except Exception as e:
        result["error"] = str(e)
    
    return result


async def run_pipeline(domain: str) -> Dict[str, Any]:
    """
    Runs the complete 3-stage pipeline
    """
    results = {
        "domain": domain,
        "stage": "discovery",
        "subdomains_found": [],
        "vulnerabilities": [],
        "total_scanned": 0,
        "critical_count": 0,
        "safe_count": 0
    }
    
    # Stage 1: Discovery
    print(f"Stage 1: Discovering subdomains for {domain}...")
    subdomains = await discover_subdomains(domain)
    results["subdomains_found"] = subdomains
    results["total_scanned"] = len(subdomains)
    results["stage"] = "fingerprinting"
    
    if not subdomains:
        results["stage"] = "completed"
        return results
    
    # Stage 2: Fingerprinting
    print(f"Stage 2: Fingerprinting {len(subdomains)} subdomains...")
    async with aiohttp.ClientSession() as session:
        fingerprint_tasks = [fingerprint_subdomain(session, sub) for sub in subdomains]
        fingerprints = await asyncio.gather(*fingerprint_tasks, return_exceptions=True)
    
    results["stage"] = "verification"
    
    # Collect potential vulnerabilities
    for fp in fingerprints:
        if isinstance(fp, Exception):
            continue
        if fp.get("potential_takeover"):
            results["vulnerabilities"].append(fp)
    
    # Stage 3: Verification (will be enhanced by verifier.py)
    results["stage"] = "completed"
    results["critical_count"] = sum(1 for v in results["vulnerabilities"] if v.get("confidence") == "high")
    results["safe_count"] = results["total_scanned"] - len(results["vulnerabilities"])
    
    return results

