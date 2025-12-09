"""
Secure Subfinder Wrapper Module

This module provides a secure interface for executing the subfinder binary
with strict input validation to prevent command injection attacks.

Supports optional SecurityTrails API integration for enhanced subdomain discovery.
"""

import asyncio
import json
import re
import os
import tempfile
import yaml
from typing import List, Optional
from pathlib import Path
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

# SecurityTrails API key from environment
SECURITYTRAILS_API_KEY = os.environ.get("SECURITYTRAILS_API_KEY", "")

# Directory for temporary provider configs
PROVIDER_CONFIG_DIR = Path(tempfile.gettempdir()) / "subfinder_configs"


def is_securitytrails_configured() -> bool:
    """
    Check if SecurityTrails API key is configured.
    
    Returns:
        True if API key is set, False otherwise
    """
    return bool(SECURITYTRAILS_API_KEY and SECURITYTRAILS_API_KEY.strip())


def create_provider_config(use_securitytrails: bool = False) -> Optional[str]:
    """
    Create a temporary provider config file for subfinder.
    
    Args:
        use_securitytrails: Whether to include SecurityTrails in the config
        
    Returns:
        Path to the created config file, or None if no config needed
    """
    if not use_securitytrails or not is_securitytrails_configured():
        return None
    
    # Ensure config directory exists
    PROVIDER_CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    
    # Create provider config
    config = {
        "securitytrails": [SECURITYTRAILS_API_KEY.strip()]
    }
    
    # Write config file
    config_path = PROVIDER_CONFIG_DIR / "provider-config.yaml"
    with open(config_path, 'w') as f:
        yaml.dump(config, f, default_flow_style=False)
    
    logger.info(f"Created provider config at {config_path} with SecurityTrails enabled")
    return str(config_path)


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


async def run_subfinder(
    domain: str, 
    timeout: int = SUBFINDER_TIMEOUT,
    use_securitytrails: bool = False
) -> List[str]:
    """
    Execute subfinder binary securely to discover subdomains.
    
    Args:
        domain: The domain to scan (must be validated first)
        timeout: Maximum execution time in seconds (default: 600 seconds / 10 minutes)
        use_securitytrails: Whether to use SecurityTrails as a source (requires API key)
        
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
    
    # Log SecurityTrails status
    if use_securitytrails:
        if is_securitytrails_configured():
            logger.info(f"Running subfinder for domain: {domain} (SecurityTrails: ENABLED)")
        else:
            logger.warning(f"SecurityTrails requested but API key not configured. Running without it.")
            use_securitytrails = False
    else:
        logger.info(f"Running subfinder for domain: {domain} (SecurityTrails: DISABLED)")
    
    discovered_subdomains = []
    
    # Create provider config if SecurityTrails is enabled
    provider_config_path = create_provider_config(use_securitytrails)
    
    # Build environment with provider config if needed
    env = os.environ.copy()
    if provider_config_path:
        env["SUBFINDER_PROVIDER_CONFIG"] = provider_config_path
        logger.info(f"Using provider config: {provider_config_path}")
    
    try:
        # Build command arguments
        cmd_args = [
            SUBFINDER_PATH,
            '-d', domain,          # Domain argument (safely passed as separate arg)
            '-json',               # JSON output format
            '-silent',             # Silent mode (no banner)
            '-t', '10',            # 10 threads for faster execution
            '-timeout', '5',       # 5 second timeout per source
        ]
        
        # Add all sources flag if using SecurityTrails to ensure it's included
        if use_securitytrails and provider_config_path:
            cmd_args.extend(['-all'])  # Use all sources including configured APIs
        
        # Execute subfinder with array arguments (no shell injection possible)
        # Using create_subprocess_exec instead of shell=True is critical
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env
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


async def run_subfinder_safe(domain: str, use_securitytrails: bool = False) -> List[str]:
    """
    Safe wrapper for run_subfinder that never raises exceptions.
    Returns empty list on any error for graceful degradation.
    
    Args:
        domain: The domain to scan
        use_securitytrails: Whether to use SecurityTrails as a source (requires API key)
        
    Returns:
        List of discovered subdomains (empty on error)
    """
    try:
        return await run_subfinder(domain, use_securitytrails=use_securitytrails)
    except Exception as e:
        logger.error(f"Subfinder execution failed: {e}")
        return []


def get_securitytrails_status() -> dict:
    """
    Get the current SecurityTrails configuration status.
    
    Returns:
        Dictionary with:
        - configured: Whether API key is set
        - available: Whether SecurityTrails can be used
    """
    configured = is_securitytrails_configured()
    return {
        "configured": configured,
        "available": configured
    }

