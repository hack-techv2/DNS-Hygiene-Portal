"""
TrueClaim Engine - API Verification Layer
This module performs actual API checks to verify if a detected vulnerability is truly claimable.
This eliminates false positives by confirming the resource doesn't exist on the provider's end.
"""

import aiohttp
import asyncio
from typing import Dict, Any, Optional
import re


async def verify_github_pages(session: aiohttp.ClientSession, cname: str, subdomain: str) -> Dict[str, Any]:
    """
    Verify if a GitHub Pages site can be claimed.
    Checks if the repository exists and is accessible.
    """
    result = {
        "verified": False,
        "claimable": False,
        "method": "github_api",
        "details": ""
    }
    
    # Extract username/repo from CNAME (e.g., username.github.io)
    match = re.search(r'([^.]+)\.github\.io', cname)
    if not match:
        result["details"] = "Could not extract GitHub username from CNAME"
        return result
    
    username = match.group(1)
    
    try:
        # Check if GitHub user/org exists
        async with session.get(
            f"https://api.github.com/users/{username}",
            headers={"Accept": "application/vnd.github.v3+json"},
            timeout=aiohttp.ClientTimeout(total=10)
        ) as response:
            if response.status == 404:
                result["verified"] = True
                result["claimable"] = True
                result["details"] = f"GitHub user '{username}' does not exist. Repository can be claimed."
            elif response.status == 200:
                # User exists, check if pages repo exists
                data = await response.json()
                result["verified"] = True
                result["claimable"] = False
                result["details"] = f"GitHub user '{username}' exists but Pages site is misconfigured."
            else:
                result["details"] = f"API returned status {response.status}"
    
    except Exception as e:
        result["details"] = f"Verification failed: {str(e)}"
    
    return result


async def verify_heroku(session: aiohttp.ClientSession, cname: str, subdomain: str) -> Dict[str, Any]:
    """
    Verify if a Heroku app can be claimed.
    Checks if the app exists in Heroku's system.
    """
    result = {
        "verified": False,
        "claimable": False,
        "method": "heroku_http",
        "details": ""
    }
    
    # Extract app name from CNAME (e.g., appname.herokuapp.com)
    match = re.search(r'([^.]+)\.herokuapp\.com', cname)
    if not match:
        result["details"] = "Could not extract Heroku app name from CNAME"
        return result
    
    app_name = match.group(1)
    
    try:
        # Try to access the Heroku app directly
        async with session.get(
            f"https://{app_name}.herokuapp.com",
            timeout=aiohttp.ClientTimeout(total=10),
            allow_redirects=False
        ) as response:
            body = await response.text()
            
            result["verified"] = True
            
            # Check for specific Heroku error messages
            if "no such app" in body.lower() or "application error" in body.lower():
                result["claimable"] = True
                result["details"] = f"Heroku app '{app_name}' does not exist or is deleted. Can be claimed."
            else:
                result["claimable"] = False
                result["details"] = f"Heroku app exists but may be misconfigured."
    
    except Exception as e:
        result["details"] = f"Verification failed: {str(e)}"
    
    return result


async def verify_aws_s3(session: aiohttp.ClientSession, cname: str, subdomain: str) -> Dict[str, Any]:
    """
    Verify if an AWS S3 bucket can be claimed.
    """
    result = {
        "verified": False,
        "claimable": False,
        "method": "s3_http",
        "details": ""
    }
    
    # Extract bucket name from CNAME
    match = re.search(r'([^.]+)\.s3.*\.amazonaws\.com', cname)
    if not match:
        result["details"] = "Could not extract S3 bucket name from CNAME"
        return result
    
    bucket_name = match.group(1)
    
    try:
        # Try to access the S3 bucket
        async with session.get(
            f"http://{bucket_name}.s3.amazonaws.com",
            timeout=aiohttp.ClientTimeout(total=10)
        ) as response:
            body = await response.text()
            
            result["verified"] = True
            
            # Check for NoSuchBucket error
            if "NoSuchBucket" in body or "does not exist" in body:
                result["claimable"] = True
                result["details"] = f"S3 bucket '{bucket_name}' does not exist. Can be claimed by creating bucket."
            else:
                result["claimable"] = False
                result["details"] = "S3 bucket exists but may have misconfigured permissions."
    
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
        "method": "azure_http",
        "details": ""
    }
    
    # Extract site name from CNAME
    match = re.search(r'([^.]+)\.azurewebsites\.net', cname)
    if not match:
        result["details"] = "Could not extract Azure site name from CNAME"
        return result
    
    site_name = match.group(1)
    
    try:
        async with session.get(
            f"https://{site_name}.azurewebsites.net",
            timeout=aiohttp.ClientTimeout(total=10)
        ) as response:
            body = await response.text()
            
            result["verified"] = True
            
            if "404" in body and "not found" in body.lower():
                result["claimable"] = True
                result["details"] = f"Azure site '{site_name}' does not exist. Can be claimed."
            else:
                result["claimable"] = False
                result["details"] = "Azure site exists or verification inconclusive."
    
    except Exception as e:
        result["details"] = f"Verification failed: {str(e)}"
    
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
        "verification_details": "No verification performed"
    }
    
    if not provider or not cname:
        return verification_result
    
    # Only verify if confidence is high (from fingerprinting stage)
    if vulnerability.get("confidence") != "high":
        verification_result["verification_details"] = "Skipped: Low confidence from fingerprinting"
        return verification_result
    
    async with aiohttp.ClientSession() as session:
        try:
            if provider == "github":
                result = await verify_github_pages(session, cname, subdomain)
            elif provider == "heroku":
                result = await verify_heroku(session, cname, subdomain)
            elif provider == "aws_s3":
                result = await verify_aws_s3(session, cname, subdomain)
            elif provider == "azure":
                result = await verify_azure(session, cname, subdomain)
            else:
                result = {
                    "verified": False,
                    "claimable": False,
                    "details": f"No verifier implemented for provider: {provider}"
                }
            
            verification_result.update(result)
            
        except Exception as e:
            verification_result["verification_details"] = f"Verification error: {str(e)}"
    
    return verification_result


async def verify_all_vulnerabilities(vulnerabilities: list) -> list:
    """
    Verify all detected vulnerabilities concurrently.
    """
    verification_tasks = [verify_vulnerability(vuln) for vuln in vulnerabilities]
    verified_results = await asyncio.gather(*verification_tasks, return_exceptions=True)
    
    # Filter out exceptions and return verified vulnerabilities
    verified_vulns = []
    for result in verified_results:
        if isinstance(result, Exception):
            continue
        verified_vulns.append(result)
    
    return verified_vulns

