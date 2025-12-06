"""
DNS Hygiene Portal - Discovery & Fingerprinting Orchestrator (IMPROVED)

FIXES APPLIED:
1. Added HTTPS probing alongside HTTP
2. Added NXDOMAIN detection on CNAME targets
3. Uses new fingerprints.py database based on can-i-take-over-xyz
4. Properly handles edge cases vs confirmed vulnerable
"""

import asyncio
import aiohttp
import dns.resolver
import dns.exception
import re
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass

# Import from new fingerprints database
from .fingerprints import (
    get_all_fingerprints,
    match_cname_to_service,
    is_not_vulnerable_service,
    TakeoverStatus,
    ServiceFingerprint
)


@dataclass
class DiscoveryResult:
    subdomain: str
    cname: Optional[str]
    cname_chain: List[str]
    has_a_record: bool
    nxdomain_on_target: bool
    matched_service: Optional[str]
    fingerprint_match: bool
    fingerprint_details: Dict[str, Any]
    confidence: str
    status: str


async def resolve_cname_chain(subdomain: str, max_depth: int = 10) -> Tuple[List[str], bool]:
    """
    Resolve full CNAME chain and check if final target exists.
    Returns: (cname_chain, target_exists)
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    
    chain = []
    current = subdomain
    target_exists = True
    
    for _ in range(max_depth):
        try:
            answers = resolver.resolve(current, 'CNAME')
            for rdata in answers:
                cname_target = str(rdata.target).rstrip('.')
                chain.append(cname_target)
                current = cname_target
        except dns.resolver.NoAnswer:
            # No CNAME, might have A record
            break
        except dns.resolver.NXDOMAIN:
            # Target doesn't exist - STRONG takeover indicator
            target_exists = False
            break
        except dns.resolver.NoNameservers:
            target_exists = False
            break
        except dns.exception.Timeout:
            break
        except Exception:
            break
    
    return chain, target_exists


async def check_a_record(domain: str) -> bool:
    """Check if domain has A record."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    
    try:
        resolver.resolve(domain, 'A')
        return True
    except:
        return False


async def probe_http_https(
    session: aiohttp.ClientSession,
    subdomain: str,
    timeout: int = 10
) -> Dict[str, Any]:
    """
    Probe both HTTP and HTTPS endpoints.
    Returns combined response data.
    """
    result = {
        "http": {"status": None, "body": "", "error": None},
        "https": {"status": None, "body": "", "error": None},
        "final_url": None
    }
    
    # Try HTTPS first (most services redirect to HTTPS anyway)
    for scheme in ["https", "http"]:
        try:
            async with session.get(
                f"{scheme}://{subdomain}",
                timeout=aiohttp.ClientTimeout(total=timeout),
                allow_redirects=True,
                ssl=False  # Don't fail on SSL errors (common with takeovers)
            ) as response:
                body = await response.text()
                result[scheme] = {
                    "status": response.status,
                    "body": body[:5000],  # Limit body size
                    "error": None
                }
                result["final_url"] = str(response.url)
        except aiohttp.ClientSSLError as e:
            result[scheme]["error"] = f"SSL Error: {str(e)}"
        except aiohttp.ClientConnectorError as e:
            result[scheme]["error"] = f"Connection Error: {str(e)}"
        except asyncio.TimeoutError:
            result[scheme]["error"] = "Timeout"
        except Exception as e:
            result[scheme]["error"] = str(e)
    
    return result


def match_fingerprint(body: str, service: ServiceFingerprint) -> Tuple[bool, str]:
    """
    Check if response body matches service fingerprint.
    Returns: (matched, details)
    """
    if not body or not service.fingerprint:
        return False, "No body or fingerprint"
    
    # Handle special fingerprints
    if service.fingerprint.startswith("HTTP_STATUS="):
        return False, "Status code fingerprint (checked elsewhere)"
    
    if service.fingerprint == "NXDOMAIN":
        return False, "NXDOMAIN fingerprint (checked via DNS)"
    
    # Try regex match
    try:
        pattern = re.compile(service.fingerprint, re.IGNORECASE)
        if pattern.search(body):
            return True, f"Matched fingerprint: {service.fingerprint[:50]}..."
    except re.error:
        # Plain string match
        if service.fingerprint.lower() in body.lower():
            return True, f"Matched fingerprint: {service.fingerprint[:50]}..."
    
    return False, "No fingerprint match"


async def fingerprint_subdomain(
    session: aiohttp.ClientSession,
    subdomain: str,
    cname: str,
    service: Optional[ServiceFingerprint]
) -> Dict[str, Any]:
    """
    Perform HTTP/HTTPS fingerprinting on a subdomain.
    """
    result = {
        "matched": False,
        "service": service.name if service else None,
        "confidence": "low",
        "details": "",
        "http_status": None,
        "https_status": None
    }
    
    # Probe both HTTP and HTTPS
    probe_result = await probe_http_https(session, subdomain)
    
    result["http_status"] = probe_result["http"]["status"]
    result["https_status"] = probe_result["https"]["status"]
    
    # Check fingerprint in both HTTP and HTTPS responses
    combined_body = (
        probe_result["https"]["body"] + 
        probe_result["http"]["body"]
    )
    
    if service:
        # Check for HTTP status code fingerprints
        if service.fingerprint == "HTTP_STATUS=500":
            if probe_result["http"]["status"] == 500 or probe_result["https"]["status"] == 500:
                result["matched"] = True
                result["confidence"] = "medium"
                result["details"] = "Matched HTTP 500 status fingerprint"
                return result
        
        if service.fingerprint == "HTTP_STATUS=301":
            # Check for redirect behavior
            if probe_result["http"]["status"] in [301, 302, 307]:
                result["matched"] = True
                result["confidence"] = "low"
                result["details"] = "Matched redirect status fingerprint"
                return result
        
        # Standard body fingerprint matching
        matched, details = match_fingerprint(combined_body, service)
        if matched:
            result["matched"] = True
            result["confidence"] = "high" if service.status == TakeoverStatus.VULNERABLE else "medium"
            result["details"] = details
    else:
        # No known service - check for generic error patterns
        generic_patterns = [
            (r"does not exist", "Generic 'does not exist' error"),
            (r"page not found", "Generic 404 error"),
            (r"domain is not configured", "Domain not configured"),
            (r"site not found", "Site not found error"),
        ]
        
        for pattern, description in generic_patterns:
            if re.search(pattern, combined_body, re.IGNORECASE):
                result["matched"] = True
                result["confidence"] = "low"
                result["details"] = description
                break
    
    return result


async def discover_and_fingerprint(subdomain: str) -> Optional[DiscoveryResult]:
    """
    Main discovery function for a single subdomain.
    Performs DNS resolution, CNAME chain resolution, and HTTP fingerprinting.
    """
    # Step 1: Resolve CNAME chain and check target existence
    cname_chain, target_exists = await resolve_cname_chain(subdomain)
    
    if not cname_chain:
        # No CNAME record - might still have dangling A record
        has_a = await check_a_record(subdomain)
        if not has_a:
            return None  # Nothing to investigate
        
        return DiscoveryResult(
            subdomain=subdomain,
            cname=None,
            cname_chain=[],
            has_a_record=True,
            nxdomain_on_target=False,
            matched_service=None,
            fingerprint_match=False,
            fingerprint_details={},
            confidence="low",
            status="has_a_record_only"
        )
    
    # Get the final CNAME in chain
    final_cname = cname_chain[-1] if cname_chain else None
    
    # Step 2: Check if CNAME points to known service
    service = match_cname_to_service(final_cname) if final_cname else None
    
    # Check if it's a known NOT vulnerable service (skip fingerprinting)
    if final_cname and is_not_vulnerable_service(final_cname):
        return DiscoveryResult(
            subdomain=subdomain,
            cname=final_cname,
            cname_chain=cname_chain,
            has_a_record=await check_a_record(subdomain),
            nxdomain_on_target=not target_exists,
            matched_service=None,
            fingerprint_match=False,
            fingerprint_details={"skipped": "Known not-vulnerable service"},
            confidence="none",
            status="not_vulnerable_service"
        )
    
    # Step 3: If NXDOMAIN on target, it's likely vulnerable
    if not target_exists:
        confidence = "high"
        status = "nxdomain_takeover"
        
        return DiscoveryResult(
            subdomain=subdomain,
            cname=final_cname,
            cname_chain=cname_chain,
            has_a_record=False,
            nxdomain_on_target=True,
            matched_service=service.name if service else "unknown",
            fingerprint_match=True,  # NXDOMAIN is a strong indicator
            fingerprint_details={
                "method": "nxdomain",
                "details": f"CNAME target '{final_cname}' does not exist (NXDOMAIN)"
            },
            confidence=confidence,
            status=status
        )
    
    # Step 4: HTTP/HTTPS fingerprinting
    async with aiohttp.ClientSession() as session:
        fingerprint_result = await fingerprint_subdomain(
            session, subdomain, final_cname, service
        )
    
    # Determine final status
    if fingerprint_result["matched"]:
        if service and service.status == TakeoverStatus.VULNERABLE:
            status = "vulnerable"
        elif service and service.status == TakeoverStatus.EDGE_CASE:
            status = "edge_case"
        else:
            status = "potential"
    else:
        status = "no_match"
    
    return DiscoveryResult(
        subdomain=subdomain,
        cname=final_cname,
        cname_chain=cname_chain,
        has_a_record=await check_a_record(subdomain),
        nxdomain_on_target=not target_exists,
        matched_service=service.name if service else None,
        fingerprint_match=fingerprint_result["matched"],
        fingerprint_details=fingerprint_result,
        confidence=fingerprint_result["confidence"],
        status=status
    )


async def scan_subdomains(subdomains: List[str], concurrency: int = 20) -> List[DiscoveryResult]:
    """
    Scan multiple subdomains concurrently.
    """
    semaphore = asyncio.Semaphore(concurrency)
    
    async def limited_discover(subdomain: str) -> Optional[DiscoveryResult]:
        async with semaphore:
            try:
                return await discover_and_fingerprint(subdomain)
            except Exception as e:
                print(f"Error scanning {subdomain}: {e}")
                return None
    
    tasks = [limited_discover(sub) for sub in subdomains]
    results = await asyncio.gather(*tasks)
    
    # Filter out None results and no-match results
    return [r for r in results if r and r.status != "no_match"]


def categorize_results(results: List[DiscoveryResult]) -> Dict[str, List[DiscoveryResult]]:
    """
    Categorize results by severity/status.
    """
    categories = {
        "critical": [],      # NXDOMAIN takeovers
        "high": [],          # Confirmed vulnerable services
        "medium": [],        # Edge cases requiring verification
        "low": [],           # Potential issues
        "info": []           # Informational only
    }
    
    for result in results:
        if result.status == "nxdomain_takeover":
            categories["critical"].append(result)
        elif result.status == "vulnerable" and result.confidence == "high":
            categories["high"].append(result)
        elif result.status == "edge_case":
            categories["medium"].append(result)
        elif result.status == "potential":
            categories["low"].append(result)
        else:
            categories["info"].append(result)
    
    return categories


async def run_pipeline(domain: str) -> Dict[str, Any]:
    """
    Main pipeline entry point that integrates subfinder discovery with fingerprinting.
    
    Args:
        domain: The root domain to scan
        
    Returns:
        Dictionary containing:
        - total_scanned: Number of subdomains scanned
        - subdomains_found: List of all discovered subdomains
        - vulnerabilities: List of vulnerability dictionaries
        - safe_count: Number of safe subdomains
        - categorized_results: Results categorized by severity
    """
    from .subfinder_wrapper import run_subfinder_safe
    
    # Stage 1: Discover subdomains using subfinder
    print(f"[Pipeline] Starting subdomain discovery for {domain}...")
    subdomains = await run_subfinder_safe(domain)
    
    if not subdomains:
        print(f"[Pipeline] No subdomains discovered for {domain}")
        return {
            "total_scanned": 0,
            "subdomains_found": [],
            "vulnerabilities": [],
            "safe_count": 0,
            "categorized_results": {
                "critical": [],
                "high": [],
                "medium": [],
                "low": [],
                "info": []
            }
        }
    
    print(f"[Pipeline] Discovered {len(subdomains)} subdomains. Starting fingerprinting...")
    
    # Stage 2: Fingerprint all discovered subdomains
    results = await scan_subdomains(subdomains, concurrency=20)
    
    # Categorize results
    categorized = categorize_results(results)
    
    # Convert results to vulnerability format for main.py
    vulnerabilities = []
    for result in results:
        # Extract http_status and https_status from fingerprint_details if available
        fingerprint_details = result.fingerprint_details or {}
        http_status = fingerprint_details.get("http_status")
        https_status = fingerprint_details.get("https_status")
        
        vuln = {
            "subdomain": result.subdomain,
            "cname": result.cname_chain[0] if result.cname_chain else result.cname,
            "cname_chain": result.cname_chain,
            "provider": result.matched_service or "unknown",
            "confidence": result.confidence,
            "http_status": http_status,
            "https_status": https_status,
            "fingerprint_match": result.fingerprint_match,
            "fingerprint_details": result.fingerprint_details,
            "status": result.status,
            "claimable": False,  # Will be determined by verifier
            "verified": False,   # Will be set by verifier
        }
        vulnerabilities.append(vuln)
    
    # Calculate safe count (no_match status means safe)
    safe_count = len(subdomains) - len(results)
    
    print(f"[Pipeline] Completed: {len(results)} potential vulnerabilities found, {safe_count} safe")
    
    return {
        "total_scanned": len(subdomains),
        "subdomains_found": subdomains,
        "vulnerabilities": vulnerabilities,
        "safe_count": safe_count,
        "categorized_results": {
            "critical": [r.__dict__ for r in categorized["critical"]],
            "high": [r.__dict__ for r in categorized["high"]],
            "medium": [r.__dict__ for r in categorized["medium"]],
            "low": [r.__dict__ for r in categorized["low"]],
            "info": [r.__dict__ for r in categorized["info"]]
        }
    }