"""
Secure Subfinder Wrapper Module

This module provides a secure interface for executing the subfinder binary
with strict input validation to prevent command injection attacks.
"""

import asyncio
import json
import re
from typing import List, Optional
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Domain validation pattern (RFC 1035 compliant)
# - Must start and end with alphanumeric
# - Can contain hyphens in the middle (but not at start/end of labels)
# - Labels are separated by dots
# - Each label can be 1-63 characters
# - Total length up to 253 characters
DOMAIN_PATTERN = re.compile(
    r'^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
    r'(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$'
)

# Maximum domain length (RFC 1035)
MAX_DOMAIN_LENGTH = 253

# Subfinder binary path
SUBFINDER_PATH = "/usr/local/bin/subfinder"

# Timeout for subfinder execution (10 minutes = 600 seconds)
SUBFINDER_TIMEOUT = 600


def validate_domain_name(domain: str) -> bool:
    """
    Validate domain name to prevent command injection.
    
    Args:
        domain: The domain name to validate
        
    Returns:
        True if valid, False otherwise
    """
    if not domain:
        logger.warning("Empty domain provided")
        return False
    
    # Check length
    if len(domain) > MAX_DOMAIN_LENGTH:
        logger.warning(f"Domain too long: {len(domain)} characters (max: {MAX_DOMAIN_LENGTH})")
        return False
    
    # Check for dangerous characters
    dangerous_chars = [';', '|', '&', '$', '`', '(', ')', '<', '>', '\n', '\r', '\0', ' ']
    if any(char in domain for char in dangerous_chars):
        logger.warning(f"Domain contains dangerous characters: {domain}")
        return False
    
    # Validate against RFC 1035 pattern
    if not DOMAIN_PATTERN.match(domain):
        logger.warning(f"Domain does not match RFC 1035 pattern: {domain}")
        return False
    
    # Additional check: each label should not exceed 63 characters
    labels = domain.split('.')
    for label in labels:
        if len(label) > 63:
            logger.warning(f"Domain label too long: {label} ({len(label)} chars)")
            return False
    
    return True


async def run_subfinder(domain: str, timeout: int = SUBFINDER_TIMEOUT) -> List[str]:
    """
    Execute subfinder binary securely to discover subdomains.
    
    Args:
        domain: The domain to scan (must be validated first)
        timeout: Maximum execution time in seconds (default: 600 seconds / 10 minutes)
        
    Returns:
        List of discovered subdomains
        
    Raises:
        ValueError: If domain validation fails
        TimeoutError: If subfinder execution exceeds timeout
        RuntimeError: If subfinder execution fails
    """
    # Validate domain before execution
    if not validate_domain_name(domain):
        raise ValueError(f"Invalid domain name: {domain}")
    
    logger.info(f"Running subfinder for domain: {domain}")
    
    discovered_subdomains = []
    
    try:
        # Execute subfinder with array arguments (no shell injection possible)
        # Using create_subprocess_exec instead of shell=True is critical
        proc = await asyncio.create_subprocess_exec(
            SUBFINDER_PATH,
            '-d', domain,          # Domain argument (safely passed as separate arg)
            '-json',               # JSON output format
            '-silent',             # Silent mode (no banner)
            '-t', '10',            # 10 threads for faster execution
            '-timeout', '5',       # 5 second timeout per source
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        
        # Wait for completion with timeout
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(),
                timeout=timeout
            )
        except asyncio.TimeoutError:
            logger.error(f"Subfinder execution timed out after {timeout} seconds")
            proc.kill()
            await proc.wait()
            raise TimeoutError(f"Subfinder execution exceeded {timeout} seconds")
        
        # Check return code
        if proc.returncode != 0:
            stderr_text = stderr.decode('utf-8', errors='ignore')
            logger.warning(f"Subfinder returned non-zero exit code {proc.returncode}: {stderr_text}")
            # Don't raise error, just return empty list (graceful degradation)
            return discovered_subdomains
        
        # Parse JSON output (one JSON object per line)
        stdout_text = stdout.decode('utf-8', errors='ignore')
        
        for line in stdout_text.strip().split('\n'):
            if not line.strip():
                continue
            
            try:
                # Parse JSON line
                result = json.loads(line)
                
                # Extract host/subdomain from JSON
                # Subfinder outputs format: {"host": "subdomain.example.com", ...}
                subdomain = result.get('host', '').strip().lower()
                
                if subdomain and validate_domain_name(subdomain):
                    discovered_subdomains.append(subdomain)
                else:
                    logger.debug(f"Skipping invalid subdomain from subfinder: {subdomain}")
                    
            except json.JSONDecodeError as e:
                logger.debug(f"Failed to parse JSON line: {line[:100]} - {e}")
                continue
        
        logger.info(f"Subfinder discovered {len(discovered_subdomains)} subdomains for {domain}")
        
    except FileNotFoundError:
        logger.error(f"Subfinder binary not found at {SUBFINDER_PATH}")
        # Return empty list for graceful degradation
        return discovered_subdomains
    
    except Exception as e:
        logger.error(f"Unexpected error running subfinder: {e}")
        # Return empty list for graceful degradation
        return discovered_subdomains
    
    return discovered_subdomains


async def run_subfinder_safe(domain: str) -> List[str]:
    """
    Safe wrapper for run_subfinder that never raises exceptions.
    Returns empty list on any error for graceful degradation.
    
    Args:
        domain: The domain to scan
        
    Returns:
        List of discovered subdomains (empty on error)
    """
    try:
        return await run_subfinder(domain)
    except Exception as e:
        logger.error(f"Subfinder execution failed: {e}")
        return []

