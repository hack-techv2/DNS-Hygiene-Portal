"""
Subdomain Takeover Fingerprints Database
Based on: https://github.com/EdOverflow/can-i-take-over-xyz

Last updated: 2025-12-06

Status Legend:
- VULNERABLE: Confirmed takeover possible
- EDGE_CASE: Sometimes vulnerable, requires manual verification  
- NOT_VULNERABLE: Service has protections in place (DO NOT SCAN)

IMPORTANT: This list removes services marked "Not vulnerable" in the source.
Only includes VULNERABLE and EDGE_CASE services.
"""

import re
from dataclasses import dataclass
from typing import Optional, List, Dict
from enum import Enum


class TakeoverStatus(Enum):
    VULNERABLE = "vulnerable"
    EDGE_CASE = "edge_case"
    NOT_VULNERABLE = "not_vulnerable"


@dataclass
class ServiceFingerprint:
    """Represents a service fingerprint for subdomain takeover detection."""
    name: str
    status: TakeoverStatus
    cname_patterns: List[str]  # Regex patterns for CNAME matching
    fingerprint: str  # Response body indicator (or "NXDOMAIN")
    is_nxdomain: bool = False  # If True, check for NXDOMAIN on CNAME target
    discussion_url: Optional[str] = None
    documentation_url: Optional[str] = None
    notes: Optional[str] = None


# =============================================================================
# VULNERABLE SERVICES (Confirmed takeover possible)
# =============================================================================

VULNERABLE_SERVICES = [
    ServiceFingerprint(
        name="aws_elastic_beanstalk",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.elasticbeanstalk\.com$"],
        fingerprint="NXDOMAIN",
        is_nxdomain=True,
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/194",
        notes="Check for NXDOMAIN on the elasticbeanstalk CNAME target"
    ),
    ServiceFingerprint(
        name="aws_s3",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[
            r"\.s3\.amazonaws\.com$",
            r"\.s3-[a-z0-9-]+\.amazonaws\.com$",
            r"\.s3\.[a-z0-9-]+\.amazonaws\.com$"
        ],
        fingerprint="The specified bucket does not exist",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/36"
    ),
    ServiceFingerprint(
        name="agile_crm",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.agilecrm\.com$"],
        fingerprint="Sorry, this page is no longer available.",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/145"
    ),
    ServiceFingerprint(
        name="airee",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.airee\.ru$"],
        fingerprint="Ошибка 402. Сервис Айри.рф не оплачен",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/104"
    ),
    ServiceFingerprint(
        name="anima",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.animaapp\.io$"],
        fingerprint="The page you were looking for does not exist.",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/126",
        documentation_url="https://docs.animaapp.com/v1/launchpad/08-custom-domain.html"
    ),
    ServiceFingerprint(
        name="bitbucket",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.bitbucket\.io$"],
        fingerprint="Repository not found",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/97"
    ),
    ServiceFingerprint(
        name="campaign_monitor",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"createsend\.com$", r"campaignmonitor\.com$"],
        fingerprint="Trying to access your account?",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/275",
        documentation_url="https://help.campaignmonitor.com/custom-domain-names"
    ),
    ServiceFingerprint(
        name="canny",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.canny\.io$"],
        fingerprint="Company Not Found|There is no such company",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/114"
    ),
    ServiceFingerprint(
        name="cargo_collective",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"cargocollective\.com$"],
        fingerprint="404 Not Found",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/152",
        documentation_url="https://support.2.cargocollective.com/Using-a-Third-Party-Domain"
    ),
    ServiceFingerprint(
        name="digital_ocean",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.digitalocean\.com$"],
        fingerprint="Domain uses DO name servers with no records in DO",
        notes="Check for NS records pointing to DO with no corresponding zone"
    ),
    ServiceFingerprint(
        name="discourse",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.trydiscourse\.com$"],
        fingerprint="NXDOMAIN",
        is_nxdomain=True,
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/49"
    ),
    ServiceFingerprint(
        name="gemfury",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.furyns\.com$"],
        fingerprint="404: This page could not be found",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/154"
    ),
    ServiceFingerprint(
        name="getresponse",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.getresponse\.com$", r"\.gr8\.com$"],
        fingerprint="With GetResponse Landing Pages, lead generation has never been easier",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/235"
    ),
    ServiceFingerprint(
        name="ghost",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.ghost\.io$"],
        fingerprint="Site unavailable|Failed to resolve DNS path for this host",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/89"
    ),
    ServiceFingerprint(
        name="hatena_blog",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.hatenablog\.com$", r"\.hatena\.ne\.jp$"],
        fingerprint="404 Blog is not found"
    ),
    ServiceFingerprint(
        name="help_juice",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.helpjuice\.com$"],
        fingerprint="We could not find what you're looking for",
        documentation_url="https://help.helpjuice.com/en_US/using-your-custom-domain/how-to-set-up-a-custom-domain"
    ),
    ServiceFingerprint(
        name="help_scout",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.helpscoutdocs\.com$"],
        fingerprint="No settings were found for this company:",
        documentation_url="https://docs.helpscout.net/article/42-setup-custom-domain"
    ),
    ServiceFingerprint(
        name="helprace",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.helprace\.com$"],
        fingerprint="HTTP_STATUS=301",  # Special case - check for redirect
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/115"
    ),
    ServiceFingerprint(
        name="jetbrains_youtrack",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.youtrack\.cloud$", r"\.myjetbrains\.com$"],
        fingerprint="is not a registered InCloud YouTrack",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/pull/107",
        documentation_url="https://www.jetbrains.com/help/youtrack/incloud/Domain-Settings.html"
    ),
    ServiceFingerprint(
        name="launchrock",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.launchrock\.com$"],
        fingerprint="HTTP_STATUS=500",  # Returns 500 error
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/74"
    ),
    ServiceFingerprint(
        name="microsoft_azure",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[
            r"\.cloudapp\.net$",
            r"\.cloudapp\.azure\.com$",
            r"\.azurewebsites\.net$",
            r"\.blob\.core\.windows\.net$",
            r"\.azure-api\.net$",
            r"\.azurehdinsight\.net$",
            r"\.azureedge\.net$",
            r"\.azurecontainer\.io$",
            r"\.database\.windows\.net$",
            r"\.azuredatalakestore\.net$",
            r"\.search\.windows\.net$",
            r"\.azurecr\.io$",
            r"\.redis\.cache\.windows\.net$",
            r"\.servicebus\.windows\.net$",
            r"\.visualstudio\.com$",
            r"\.trafficmanager\.net$"
        ],
        fingerprint="NXDOMAIN",
        is_nxdomain=True,
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/35",
        notes="Many Azure services are vulnerable via NXDOMAIN"
    ),
    ServiceFingerprint(
        name="ngrok",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.ngrok\.io$", r"\.ngrok\.app$"],
        fingerprint="Tunnel .*.ngrok.io not found",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/92",
        documentation_url="https://ngrok.com/docs#http-custom-domains"
    ),
    ServiceFingerprint(
        name="pantheon",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.pantheonsite\.io$", r"\.pantheon\.io$"],
        fingerprint="404 error unknown site!",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/24",
        documentation_url="https://pantheon.io/docs/guides/domains/custom-domains"
    ),
    ServiceFingerprint(
        name="pingdom",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"stats\.pingdom\.com$"],
        fingerprint="Sorry, couldn't find the status page",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/144",
        documentation_url="https://help.pingdom.com/hc/en-us/articles/205386171-Public-Status-Page"
    ),
    ServiceFingerprint(
        name="readme",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.readme\.io$"],
        fingerprint="The creators of this project are still working on making everything perfect!",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/41"
    ),
    ServiceFingerprint(
        name="readthedocs",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.readthedocs\.io$", r"\.rtfd\.io$"],
        fingerprint="The link you have followed or the URL that you entered does not exist",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/160"
    ),
    ServiceFingerprint(
        name="short_io",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.short\.io$"],
        fingerprint="Link does not exist",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/260"
    ),
    ServiceFingerprint(
        name="smartjobboard",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.smartjobboard\.com$"],
        fingerprint="This job board website is either expired or its domain name is invalid",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/139",
        documentation_url="https://help.smartjobboard.com/en/articles/1269655-connecting-a-custom-domain-name"
    ),
    ServiceFingerprint(
        name="smugmug",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.smugmug\.com$"],
        fingerprint="",  # Needs manual verification
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/60"
    ),
    ServiceFingerprint(
        name="strikingly",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.strikinglydns\.com$", r"\.strikingly\.com$"],
        fingerprint="PAGE NOT FOUND",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/58"
    ),
    ServiceFingerprint(
        name="surge",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.surge\.sh$"],
        fingerprint="project not found",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/198",
        documentation_url="https://surge.sh/help/adding-a-custom-domain"
    ),
    ServiceFingerprint(
        name="surveysparrow",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.surveysparrow\.com$"],
        fingerprint="Account not found",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/281",
        documentation_url="https://help.surveysparrow.com/custom-domain"
    ),
    ServiceFingerprint(
        name="uberflip",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.uberflip\.com$"],
        fingerprint="The URL you've accessed does not provide a hub",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/150",
        documentation_url="https://help.uberflip.com/hc/en-us/articles/360018786372-Custom-Domain-Set-up-Your-Hub-on-a-Subdomain"
    ),
    ServiceFingerprint(
        name="uptimerobot",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.uptimerobot\.com$", r"stats\.uptimerobot\.com$"],
        fingerprint="page not found",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/45"
    ),
    ServiceFingerprint(
        name="wordpress",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.wordpress\.com$"],
        fingerprint="Do you want to register .*.wordpress.com?",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/pull/176"
    ),
    ServiceFingerprint(
        name="worksites",
        status=TakeoverStatus.VULNERABLE,
        cname_patterns=[r"\.worksites\.net$"],
        fingerprint="Hello! Sorry, but the website you're looking for doesn't exist",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/142"
    ),
]


# =============================================================================
# EDGE CASE SERVICES (Sometimes vulnerable, requires careful verification)
# =============================================================================

EDGE_CASE_SERVICES = [
    ServiceFingerprint(
        name="github",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.github\.io$"],
        fingerprint="There isn't a GitHub Pages site here",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/37",
        notes="Edge case: User may exist but Pages not configured. Requires multi-step verification."
    ),
    ServiceFingerprint(
        name="heroku",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.herokuapp\.com$", r"\.herokussl\.com$"],
        fingerprint="No such app|there is no app configured at that hostname",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/38",
        notes="Edge case: Some Heroku apps may show this error temporarily"
    ),
    ServiceFingerprint(
        name="shopify",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.myshopify\.com$"],
        fingerprint="Sorry, this shop is currently unavailable",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/32",
        notes="Edge case: Shop might be temporarily down. Verify shop doesn't exist."
    ),
    ServiceFingerprint(
        name="tumblr",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.tumblr\.com$"],
        fingerprint="Whatever you were looking for doesn't currently exist at this address",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/240",
        documentation_url="https://www.tumblr.com/docs/en/custom_domains",
        notes="Edge case: Blog might be temporarily disabled"
    ),
    ServiceFingerprint(
        name="netlify",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.netlify\.app$", r"\.netlify\.com$"],
        fingerprint="Not Found - Request ID:",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/40",
        notes="Edge case: Requires specific conditions"
    ),
    ServiceFingerprint(
        name="vercel",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.vercel\.app$", r"\.now\.sh$", r"\.vercel\.com$"],
        fingerprint="DEPLOYMENT_NOT_FOUND",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/183",
        documentation_url="https://vercel.com/docs/concepts/projects/domains/add-a-domain",
        notes="Edge case: Deployment must not exist"
    ),
    ServiceFingerprint(
        name="webflow",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.webflow\.io$", r"proxy-ssl\.webflow\.com$"],
        fingerprint="The page you are looking for doesn't exist or has been moved",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/44",
        notes="Edge case: Specific conditions required"
    ),
    ServiceFingerprint(
        name="wix",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.wixsite\.com$", r"\.wix\.com$"],
        fingerprint="Looks Like This Domain Isn't Connected To A Website Yet!",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/231",
        notes="Edge case: Specific conditions required"
    ),
    ServiceFingerprint(
        name="frontify",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.frontify\.com$"],
        fingerprint="404 - Page Not Found|Oops… looks like you got lost",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/170",
        notes="Edge case"
    ),
    ServiceFingerprint(
        name="intercom",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.intercom\.io$", r"custom\.intercom\.help$"],
        fingerprint="Uh oh. That page doesn't exist",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/69",
        documentation_url="https://www.intercom.com/help/",
        notes="Edge case"
    ),
    ServiceFingerprint(
        name="landingi",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.landingi\.com$"],
        fingerprint="It looks like you're lost",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/117",
        notes="Edge case"
    ),
    ServiceFingerprint(
        name="mashery",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.mashery\.com$"],
        fingerprint="Unrecognized domain",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/14",
        notes="Edge case"
    ),
    ServiceFingerprint(
        name="smartling",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.smartling\.com$"],
        fingerprint="Domain is not configured",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/67",
        notes="Edge case"
    ),
    ServiceFingerprint(
        name="tilda",
        status=TakeoverStatus.EDGE_CASE,
        cname_patterns=[r"\.tilda\.ws$", r"\.tilda\.cc$"],
        fingerprint="Please renew your subscription",
        discussion_url="https://github.com/EdOverflow/can-i-take-over-xyz/issues/155",
        notes="Edge case"
    ),
]


# =============================================================================
# INFORMATIONAL SERVICES (Dangling DNS but NOT exploitable)
# These services have dangling CNAMEs but cannot be taken over due to:
# - Unique identifiers (CloudFront distribution IDs, ELB random IDs)
# - Domain verification requirements (CloudFront since 2019)
# - Tokenized endpoints (modern Heroku herokudns.com)
# =============================================================================

INFORMATIONAL_SERVICES = [
    {
        "name": "aws_cloudfront",
        "patterns": [
            r"\.cloudfront\.net$",
            r"d[a-z0-9]+\.cloudfront\.net$"
        ],
        "reason": "CloudFront distribution IDs are globally unique and randomly generated. AWS requires Domain Ownership Verification (TXT record) to associate custom domains. Even if distribution is deleted, the unique ID cannot be reused by attackers.",
        "recommendation": "Clean up for DNS hygiene. No security risk if distribution returns 403 or NXDOMAIN."
    },
    {
        "name": "aws_elb",
        "patterns": [
            # Classic ELB format (older, no region)
            r"elb\.amazonaws\.com$",
            r"\.elb\.amazonaws\.com$",
            # Modern ELB/NLB/ALB format with region
            r"\.elb\.[a-z0-9-]+\.amazonaws\.com$",
            # With hexadecimal identifier (16 hex chars) - modern format
            r"-[a-f0-9]{16}\.elb\.[a-z0-9-]+\.amazonaws\.com$",
            # With numeric identifier (legacy format, 9+ digits)
            r"-\d{9,}\..*\.elb\.amazonaws\.com$"
        ],
        "reason": "AWS ELB endpoints contain permanent, random numerical identifiers generated at creation. Even if an attacker creates a new ELB with the same name, AWS will generate a new random ID, making the old CNAME useless.",
        "recommendation": "Clean up for DNS hygiene. No takeover risk due to unique identifiers."
    },
    {
        "name": "heroku_modern",
        "patterns": [
            r"\.herokudns\.com$",
            r"-[a-z0-9]{7,}\.herokudns\.com$"
        ],
        "reason": "Modern Heroku DNS format (herokudns.com) uses random security tokens. Unlike legacy herokuapp.com (which was vulnerable), the new format binds domains to unique tokens. Recreating the app yields a different token.",
        "recommendation": "Clean up for DNS hygiene. Legacy herokuapp.com is still vulnerable, but herokudns.com is not."
    },
    {
        "name": "aws_api_gateway",
        "patterns": [
            # API Gateway format: {api-id}.execute-api.{region}.amazonaws.com
            r"\.execute-api\.[a-z0-9-]+\.amazonaws\.com$",
            # With API ID prefix (10 alphanumeric chars)
            r"^[a-z0-9]{10}\.execute-api\.[a-z0-9-]+\.amazonaws\.com$",
            # With deployment stage
            r"\.execute-api\.[a-z0-9-]+\.amazonaws\.com/[a-z0-9-]+$"
        ],
        "reason": "AWS API Gateway endpoints contain randomly generated API IDs (e.g., d-s5zrs85whe) that are globally unique and permanent. Even if the API is deleted, the ID cannot be reused by other accounts, preventing takeover attacks.",
        "recommendation": "Clean up for DNS hygiene. No takeover risk due to unique API identifiers."
    }
]


# =============================================================================
# NOT VULNERABLE SERVICES (DO NOT SCAN - waste of resources)
# These services have implemented protections against subdomain takeover.
# =============================================================================

NOT_VULNERABLE_SERVICES = [
    "aws_api_gateway",   # API Gateway uses unique random API IDs
    "aws_elb",           # ELB is not vulnerable
    "cloudfront",        # CloudFront has ViewerCertificateException protection
    "fastly",            # Fastly is NOT vulnerable (despite fingerprint)
    "akamai",
    "desk",
    "feedpress",
    "firebase",
    "fly_io",
    "freshdesk",         # Has protection
    "gitlab",            # HackerOne #312118 confirmed not vulnerable
    "google_cloud_storage",
    "google_sites",
    "hubspot",
    "instapage",
    "key_cdn",
    "kinsta",
    "mailchimp",
    "sendgrid",
    "squarespace",
    "statuspage",        # Requires DNS verification now
    "unbounce",
    "uservoice",         # Despite fingerprint, requires authentication
    "wp_engine",
    "zendesk",
    "acquia",
    "dreamhost",
]


# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

def get_all_fingerprints() -> List[ServiceFingerprint]:
    """Returns all vulnerable and edge case fingerprints for scanning."""
    return VULNERABLE_SERVICES + EDGE_CASE_SERVICES


def get_fingerprints_by_status(status: TakeoverStatus) -> List[ServiceFingerprint]:
    """Returns fingerprints filtered by status."""
    if status == TakeoverStatus.VULNERABLE:
        return VULNERABLE_SERVICES
    elif status == TakeoverStatus.EDGE_CASE:
        return EDGE_CASE_SERVICES
    else:
        return []


def match_cname_to_service(cname: str) -> Optional[ServiceFingerprint]:
    """Match a CNAME record to a known vulnerable service."""
    cname_lower = cname.lower().rstrip('.')
    
    for service in get_all_fingerprints():
        for pattern in service.cname_patterns:
            if re.search(pattern, cname_lower, re.IGNORECASE):
                return service
    
    return None


def is_not_vulnerable_service(cname: str) -> bool:
    """Check if a CNAME points to a service known to be NOT vulnerable."""
    cname_lower = cname.lower()
    
    # Check against known not-vulnerable patterns
    not_vulnerable_patterns = [
        r"\.cloudfront\.net$",
        r"\.fastly\.net$",
        r"elb\.amazonaws\.com$",
        r"\.firebaseapp\.com$",
        r"\.hubspot\.com$",
        r"\.zendesk\.com$",
        r"\.statuspage\.io$",
    ]
    
    for pattern in not_vulnerable_patterns:
        if re.search(pattern, cname_lower, re.IGNORECASE):
            return True
    
    return False


def is_informational_service(cname: str) -> Optional[Dict[str, str]]:
    """
    Check if a CNAME points to a service that may be dangling but is NOT exploitable.
    
    Returns:
        Dictionary with service details if informational, None otherwise.
        Contains: name, reason, recommendation
    """
    cname_lower = cname.lower().rstrip('.')
    
    for service in INFORMATIONAL_SERVICES:
        for pattern in service["patterns"]:
            if re.search(pattern, cname_lower, re.IGNORECASE):
                return {
                    "name": service["name"],
                    "reason": service["reason"],
                    "recommendation": service["recommendation"]
                }
    
    return None


def get_informational_service_info(service_name: str) -> Optional[Dict[str, str]]:
    """
    Get detailed information about an informational service by name.
    
    Returns:
        Dictionary with service details if found, None otherwise.
    """
    for service in INFORMATIONAL_SERVICES:
        if service["name"] == service_name:
            return {
                "reason": service["reason"],
                "recommendation": service["recommendation"]
            }
    
    return None


def get_fingerprint_regex_patterns() -> dict:
    """
    Returns compiled regex patterns for HTTP body matching.
    Used by orchestrator for fingerprinting.
    """
    patterns = {}
    
    for service in get_all_fingerprints():
        if service.fingerprint and service.fingerprint not in ["NXDOMAIN", "HTTP_STATUS=301", "HTTP_STATUS=500"]:
            try:
                patterns[service.name] = {
                    "pattern": re.compile(service.fingerprint, re.IGNORECASE),
                    "status": service.status,
                    "is_nxdomain": service.is_nxdomain,
                    "notes": service.notes
                }
            except re.error:
                # Fingerprint is plain string, not regex
                patterns[service.name] = {
                    "pattern": re.compile(re.escape(service.fingerprint), re.IGNORECASE),
                    "status": service.status,
                    "is_nxdomain": service.is_nxdomain,
                    "notes": service.notes
                }
    
    return patterns


# =============================================================================
# LEGACY COMPATIBILITY - Map to old TAKEOVER_SIGNATURES format
# =============================================================================

TAKEOVER_SIGNATURES = {}
for service in get_all_fingerprints():
    for pattern in service.cname_patterns:
        # Convert regex pattern to simple domain suffix
        # e.g., r"\.github\.io$" -> "github.io"
        simple_pattern = pattern.replace(r"\.", ".").replace("$", "").replace("^", "").lstrip(".")
        
        TAKEOVER_SIGNATURES[simple_pattern] = {
            "provider": service.name,
            "fingerprint": service.fingerprint,
            "status": service.status.value,
            "is_nxdomain": service.is_nxdomain,
            "confidence": "high" if service.status == TakeoverStatus.VULNERABLE else "medium"
        }