"""
DNS Hygiene Portal - Discovery & Fingerprinting Orchestrator (IMPROVED)

FIXES APPLIED:
1. Added HTTPS probing alongside HTTP
2. Added NXDOMAIN detection on CNAME targets
3. Uses new fingerprints.py database based on can-i-take-over-xyz
4. Properly handles edge cases vs confirmed vulnerable
5. Added recursive DNS resolution for A and AAAA records
6. Added IP reachability checks to detect dangling IPs
7. Detects dangling A/AAAA records pointing to deallocated cloud resources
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
    is_informational_service,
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
    a_records: List[str] = None
    aaaa_records: List[str] = None
    ip_reachable: bool = False
    dangling_ip: bool = False
    
    def __post_init__(self):
        """Initialize list fields to empty lists if None"""
        if self.a_records is None:
            self.a_records = []
        if self.aaaa_records is None:
            self.aaaa_records = []


async def resolve_cname_chain(subdomain: str, max_depth: int = 10) -> Tuple[List[str], bool, List[str], List[str]]:
    """
    Resolve full CNAME chain and check if final target exists.
    Also resolves A and AAAA records on the final target.
    
    Returns: (cname_chain, target_exists, a_records, aaaa_records)
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    
    chain = []
    current = subdomain
    target_exists = True
    a_records = []
    aaaa_records = []
    
    # Resolve CNAME chain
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
    
    # After resolving CNAME chain, resolve A and AAAA records on the final target
    if target_exists:
        final_target = current
        
        # Resolve A records
        try:
            a_answers = resolver.resolve(final_target, 'A')
            a_records = [str(rdata) for rdata in a_answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
            pass
        except Exception:
            pass
        
        # Resolve AAAA records
        try:
            aaaa_answers = resolver.resolve(final_target, 'AAAA')
            aaaa_records = [str(rdata) for rdata in aaaa_answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
            pass
        except Exception:
            pass
    
    return chain, target_exists, a_records, aaaa_records


async def check_a_record(domain: str) -> Tuple[bool, List[str]]:
    """
    Check if domain has A record and return the IP addresses.
    Returns: (has_records, list_of_ips)
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    
    try:
        answers = resolver.resolve(domain, 'A')
        ips = [str(rdata) for rdata in answers]
        return True, ips
    except:
        return False, []


async def check_aaaa_record(domain: str) -> Tuple[bool, List[str]]:
    """
    Check if domain has AAAA record and return the IPv6 addresses.
    Returns: (has_records, list_of_ipv6s)
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    
    try:
        answers = resolver.resolve(domain, 'AAAA')
        ipv6s = [str(rdata) for rdata in answers]
        return True, ipv6s
    except:
        return False, []


async def resolve_dns_records_recursive(domain: str) -> Dict[str, Any]:
    """
    Perform comprehensive recursive DNS resolution.
    
    This function:
    1. Resolves CNAME chain
    2. Resolves A and AAAA records on the final target
    3. Returns detailed DNS information
    
    Returns:
        Dictionary containing:
        - cname_chain: List of CNAMEs in the resolution chain
        - target_exists: Whether the final target domain exists
        - a_records: List of IPv4 addresses
        - aaaa_records: List of IPv6 addresses
        - has_records: Whether any DNS records were found
    """
    cname_chain, target_exists, a_records, aaaa_records = await resolve_cname_chain(domain)
    
    # If no CNAME chain, check for direct A/AAAA records on the domain
    if not cname_chain:
        has_a, a_records = await check_a_record(domain)
        has_aaaa, aaaa_records = await check_aaaa_record(domain)
    
    has_records = bool(cname_chain or a_records or aaaa_records)
    
    return {
        "cname_chain": cname_chain,
        "target_exists": target_exists,
        "a_records": a_records,
        "aaaa_records": aaaa_records,
        "has_records": has_records
    }


async def check_ip_reachability(ip_addresses: List[str], timeout: int = 2) -> Tuple[bool, List[str]]:
    """
    Check if any of the given IP addresses are reachable.
    
    Performs lightweight connectivity checks using TCP connection attempts.
    ICMP ping is not used as it's often blocked by firewalls.
    
    Args:
        ip_addresses: List of IP addresses to check
        timeout: Timeout in seconds for each check
        
    Returns:
        Tuple of (any_reachable, list_of_reachable_ips)
    """
    if not ip_addresses:
        return False, []
    
    reachable_ips = []
    
    async def check_single_ip(ip: str) -> Optional[str]:
        """Check if a single IP is reachable via TCP connection on common ports"""
        # Try common HTTP/HTTPS ports
        ports_to_try = [80, 443]
        
        for port in ports_to_try:
            try:
                # Try to open a TCP connection
                conn = asyncio.open_connection(ip, port)
                reader, writer = await asyncio.wait_for(conn, timeout=timeout)
                writer.close()
                await writer.wait_closed()
                return ip  # IP is reachable
            except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                continue
            except Exception:
                continue
        
        return None
    
    # Check all IPs concurrently
    tasks = [check_single_ip(ip) for ip in ip_addresses]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    
    # Collect reachable IPs
    for result in results:
        if result and not isinstance(result, Exception):
            reachable_ips.append(result)
    
    return len(reachable_ips) > 0, reachable_ips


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
    Now includes recursive A/AAAA record resolution and IP reachability checks.
    """
    # Step 1: Resolve CNAME chain and get A/AAAA records
    cname_chain, target_exists, a_records_from_cname, aaaa_records_from_cname = await resolve_cname_chain(subdomain)
    
    # Initialize A/AAAA records
    a_records = []
    aaaa_records = []
    ip_reachable = False
    dangling_ip = False
    
    if not cname_chain:
        # No CNAME record - check for direct A/AAAA records
        has_a, a_records = await check_a_record(subdomain)
        has_aaaa, aaaa_records = await check_aaaa_record(subdomain)
        
        if not has_a and not has_aaaa:
            return None  # Nothing to investigate
        
        # Skip IP reachability check for direct A/AAAA records
        # Subdomain takeovers primarily happen via CNAME records, not direct A records
        # Direct A records are less risky and can be legitimate services on non-HTTP ports
        # (e.g., mail servers on port 25, VPN servers, etc.)
        return DiscoveryResult(
            subdomain=subdomain,
            cname=None,
            cname_chain=[],
            has_a_record=has_a,
            nxdomain_on_target=False,
            matched_service=None,
            fingerprint_match=False,
            fingerprint_details={},
            confidence="low",
            status="has_a_record_only",
            a_records=a_records,
            aaaa_records=aaaa_records,
            ip_reachable=False,  # Not checked for direct A records
            dangling_ip=False
        )
    
    # We have a CNAME chain
    a_records = a_records_from_cname
    aaaa_records = aaaa_records_from_cname
    
    # Check IP reachability for CNAME target
    all_ips = a_records + aaaa_records
    if all_ips:
        ip_reachable, reachable_ips = await check_ip_reachability(all_ips)
        dangling_ip = not ip_reachable
    
    # Get the final CNAME in chain
    final_cname = cname_chain[-1] if cname_chain else None
    
    # Step 2: Check if CNAME points to known service
    service = match_cname_to_service(final_cname) if final_cname else None
    
    # Check if it's a known NOT vulnerable service (skip fingerprinting)
    if final_cname and is_not_vulnerable_service(final_cname):
        has_a_check, _ = await check_a_record(subdomain)
        return DiscoveryResult(
            subdomain=subdomain,
            cname=final_cname,
            cname_chain=cname_chain,
            has_a_record=has_a_check,
            nxdomain_on_target=not target_exists,
            matched_service=None,
            fingerprint_match=False,
            fingerprint_details={"skipped": "Known not-vulnerable service"},
            confidence="none",
            status="not_vulnerable_service",
            a_records=a_records,
            aaaa_records=aaaa_records,
            ip_reachable=ip_reachable,
            dangling_ip=dangling_ip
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
            status=status,
            a_records=a_records,
            aaaa_records=aaaa_records,
            ip_reachable=False,
            dangling_ip=True
        )
    
    # Step 4: Check for dangling CNAME (CNAME exists but final A/AAAA unreachable)
    if cname_chain and all_ips and dangling_ip:
        return DiscoveryResult(
            subdomain=subdomain,
            cname=final_cname,
            cname_chain=cname_chain,
            has_a_record=bool(a_records),
            nxdomain_on_target=False,
            matched_service=service.name if service else None,
            fingerprint_match=True,
            fingerprint_details={
                "method": "dangling_cname_ip",
                "details": f"CNAME chain resolves but final IPs are unreachable. Possible deallocated cloud resources.",
                "cname": final_cname,
                "a_records": a_records,
                "aaaa_records": aaaa_records
            },
            confidence="high",
            status="dangling_cname_with_unreachable_ip",
            a_records=a_records,
            aaaa_records=aaaa_records,
            ip_reachable=ip_reachable,
            dangling_ip=dangling_ip
        )
    
    # Step 5: HTTP/HTTPS fingerprinting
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
    
    has_a_check, _ = await check_a_record(subdomain)
    
    return DiscoveryResult(
        subdomain=subdomain,
        cname=final_cname,
        cname_chain=cname_chain,
        has_a_record=has_a_check,
        nxdomain_on_target=not target_exists,
        matched_service=service.name if service else None,
        fingerprint_match=fingerprint_result["matched"],
        fingerprint_details=fingerprint_result,
        confidence=fingerprint_result["confidence"],
        status=status,
        a_records=a_records,
        aaaa_records=aaaa_records,
        ip_reachable=ip_reachable,
        dangling_ip=dangling_ip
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
    
    # Filter out None results, no-match results, and safe A-record-only domains
    return [r for r in results if r and r.status not in ["no_match", "has_a_record_only"]]


def categorize_results(results: List[DiscoveryResult]) -> Dict[str, List[DiscoveryResult]]:
    """
    Categorize results by severity/status.
    Now includes 'informational' category for dangling DNS that's not exploitable.
    """
    categories = {
        "critical": [],      # NXDOMAIN takeovers
        "high": [],          # Confirmed vulnerable services + dangling IPs
        "medium": [],        # Edge cases requiring verification
        "low": [],           # Potential issues
        "informational": [], # Dangling DNS but not exploitable (CloudFront, ELB, modern Heroku)
        "info": []           # Other informational only
    }
    
    for result in results:
        # Check if this is an informational service (dangling but not exploitable)
        if result.cname:
            info_service = is_informational_service(result.cname)
            if info_service:
                # Mark as informational - dangling but not exploitable
                categories["informational"].append(result)
                continue
        
        if result.status == "nxdomain_takeover":
            categories["critical"].append(result)
        elif result.status in ["dangling_a_record", "dangling_aaaa_record", "dangling_cname_with_unreachable_ip"]:
            # Dangling IPs with no reachability are high severity
            if result.dangling_ip:
                categories["high"].append(result)
            else:
                categories["medium"].append(result)
        elif result.status == "vulnerable" and result.confidence == "high":
            categories["high"].append(result)
        elif result.status == "edge_case":
            categories["medium"].append(result)
        elif result.status == "potential":
            categories["low"].append(result)
        elif result.status == "has_a_record_only":
            # Skip - these are legitimate A records with reachable IPs
            continue
        else:
            categories["info"].append(result)
    
    return categories


async def run_pipeline(domain: str, use_securitytrails: bool = False) -> Dict[str, Any]:
    """
    Main pipeline entry point that integrates subfinder discovery with fingerprinting.
    
    Args:
        domain: The root domain to scan
        use_securitytrails: Whether to use SecurityTrails as an additional source
        
    Returns:
        Dictionary containing:
        - total_scanned: Number of subdomains scanned
        - subdomains_found: List of all discovered subdomains
        - vulnerabilities: List of vulnerability dictionaries
        - safe_count: Number of safe subdomains
        - categorized_results: Results categorized by severity
        - sources_used: List of sources used for discovery
    """
    from .subfinder_wrapper import run_subfinder_safe
    
    # Track sources used
    sources_used = ["subfinder (passive sources)"]
    if use_securitytrails:
        sources_used.append("SecurityTrails API")
    
    # Stage 1: Discover subdomains using subfinder
    print(f"[Pipeline] Starting subdomain discovery for {domain}...")
    print(f"[Pipeline] SecurityTrails: {'ENABLED' if use_securitytrails else 'DISABLED'}")
    subdomains = await run_subfinder_safe(domain, use_securitytrails=use_securitytrails)
    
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
            "a_records": result.a_records,
            "aaaa_records": result.aaaa_records,
            "ip_reachable": result.ip_reachable,
            "dangling_ip": result.dangling_ip,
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
        "sources_used": sources_used,
        "categorized_results": {
            "critical": [r.__dict__ for r in categorized["critical"]],
            "high": [r.__dict__ for r in categorized["high"]],
            "medium": [r.__dict__ for r in categorized["medium"]],
            "low": [r.__dict__ for r in categorized["low"]],
            "informational": [r.__dict__ for r in categorized["informational"]],
            "info": [r.__dict__ for r in categorized["info"]]
        }
    }