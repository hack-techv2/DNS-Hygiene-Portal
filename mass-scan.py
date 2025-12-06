#!/usr/bin/env python3
"""
DNS Hygiene Portal - Async Mass Scanner
Asynchronously scans multiple URLs and reports vulnerability counts
Usage: python mass-scan.py urls.txt
"""

import asyncio
import aiohttp
import json
import sys
import time
from typing import List, Dict, Optional
from pathlib import Path

# Configuration
API_BASE = "http://localhost:8000"
POLL_INTERVAL = 3  # seconds between status checks
MAX_CONCURRENT_SCANS = 10  # number of scans to run concurrently
REQUEST_TIMEOUT = 300  # timeout for each scan completion (5 minutes)


class ScanResult:
    """Container for scan results"""
    def __init__(self, url: str):
        self.url = url
        self.scan_id = None
        self.status = "pending"
        self.critical = 0
        self.medium = 0
        self.informational = 0
        self.error = None
        self.completed = False


async def initiate_scan(session: aiohttp.ClientSession, url: str) -> Optional[str]:
    """
    Initiate a scan for a given URL
    Returns: scan_id or None if failed
    """
    try:
        payload = {
            "url": url,
            "include_subdomains": False
        }
        
        async with session.post(
            f"{API_BASE}/api/scan",
            json=payload,
            timeout=aiohttp.ClientTimeout(total=30)
        ) as response:
            if response.status == 200:
                data = await response.json()
                return data.get("id")
            else:
                error_text = await response.text()
                print(f"  ✗ Failed to initiate scan for {url}: {response.status}")
                return None
    except Exception as e:
        print(f"  ✗ Error initiating scan for {url}: {str(e)}")
        return None


async def check_scan_status(session: aiohttp.ClientSession, scan_id: str) -> Dict:
    """
    Check the status of a scan
    Returns: scan status response
    """
    try:
        async with session.get(
            f"{API_BASE}/api/scan/{scan_id}",
            timeout=aiohttp.ClientTimeout(total=10)
        ) as response:
            if response.status == 200:
                return await response.json()
            else:
                return {"status": "error", "error": f"HTTP {response.status}"}
    except Exception as e:
        return {"status": "error", "error": str(e)}


async def wait_for_scan_completion(
    session: aiohttp.ClientSession,
    result: ScanResult,
    max_wait: int = REQUEST_TIMEOUT
) -> ScanResult:
    """
    Poll for scan completion and extract results
    """
    start_time = time.time()
    
    while time.time() - start_time < max_wait:
        status_data = await check_scan_status(session, result.scan_id)
        status = status_data.get("status", "unknown")
        
        if status == "completed":
            # Extract counts from the response
            result.critical = status_data.get("critical_count", 0)
            
            # Parse details JSON to get medium and informational counts
            details_str = status_data.get("details")
            if details_str:
                try:
                    details = json.loads(details_str)
                    
                    # Count medium (potential) vulnerabilities
                    grouped_potential = details.get("grouped_potential", [])
                    result.medium = sum(group.get("count", 0) for group in grouped_potential)
                    
                    # Count informational vulnerabilities
                    grouped_informational = details.get("grouped_informational", [])
                    result.informational = sum(group.get("count", 0) for group in grouped_informational)
                    
                except json.JSONDecodeError:
                    pass
            
            result.status = "completed"
            result.completed = True
            print(f"  ✓ {result.url} - Critical: {result.critical}, Medium: {result.medium}, Informational: {result.informational}")
            return result
            
        elif status == "failed":
            result.status = "failed"
            result.error = status_data.get("stage", "Unknown error")
            result.completed = True
            print(f"  ✗ {result.url} - Failed: {result.error}")
            return result
        
        # Still in progress - wait before next poll
        await asyncio.sleep(POLL_INTERVAL)
    
    # Timeout
    result.status = "timeout"
    result.error = "Scan timeout"
    result.completed = True
    print(f"  ⏱ {result.url} - Timeout")
    return result


async def scan_single_url(session: aiohttp.ClientSession, url: str) -> ScanResult:
    """
    Scan a single URL from start to finish
    """
    result = ScanResult(url)
    
    # Step 1: Initiate scan
    scan_id = await initiate_scan(session, url)
    if not scan_id:
        result.status = "failed"
        result.error = "Failed to initiate scan"
        result.completed = True
        return result
    
    result.scan_id = scan_id
    print(f"  → {url} (Scan ID: {scan_id[:8]}...)")
    
    # Step 2: Wait for completion
    return await wait_for_scan_completion(session, result)


async def scan_urls_batch(urls: List[str]) -> List[ScanResult]:
    """
    Scan multiple URLs concurrently with rate limiting
    """
    results = []
    
    async with aiohttp.ClientSession() as session:
        # Create semaphore to limit concurrent scans
        semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANS)
        
        async def limited_scan(url: str) -> ScanResult:
            async with semaphore:
                return await scan_single_url(session, url)
        
        # Create tasks for all URLs
        tasks = [limited_scan(url) for url in urls]
        
        # Execute all tasks concurrently
        results = await asyncio.gather(*tasks, return_exceptions=False)
    
    return results


def print_summary_table(results: List[ScanResult]):
    """
    Print a summary table of all scan results
    """
    print("\n" + "="*80)
    print("SCAN SUMMARY")
    print("="*80)
    print(f"{'URL':<40} {'Critical':<12} {'Medium':<12} {'Informational':<15}")
    print("-"*80)
    
    for result in results:
        if result.status == "completed":
            print(f"{result.url:<40} {result.critical:<12} {result.medium:<12} {result.informational:<15}")
        else:
            status_text = f"[{result.status.upper()}]"
            if result.error:
                status_text += f" {result.error}"
            print(f"{result.url:<40} {status_text}")
    
    print("-"*80)
    
    # Summary statistics
    completed = [r for r in results if r.status == "completed"]
    failed = [r for r in results if r.status in ["failed", "timeout"]]
    
    total_critical = sum(r.critical for r in completed)
    total_medium = sum(r.medium for r in completed)
    total_informational = sum(r.informational for r in completed)
    
    print(f"\nTotal URLs: {len(results)}")
    print(f"  ✓ Completed: {len(completed)}")
    print(f"  ✗ Failed: {len(failed)}")
    print(f"\nTotal Findings:")
    print(f"  Critical: {total_critical}")
    print(f"  Medium: {total_medium}")
    print(f"  Informational: {total_informational}")
    print("="*80)


def read_urls_from_file(filepath: str) -> List[str]:
    """
    Read URLs from a text file (one per line)
    """
    urls = []
    try:
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                # Skip empty lines and comments
                if line and not line.startswith('#'):
                    urls.append(line)
        return urls
    except FileNotFoundError:
        print(f"Error: File '{filepath}' not found")
        sys.exit(1)
    except Exception as e:
        print(f"Error reading file: {e}")
        sys.exit(1)


async def main():
    """
    Main entry point
    """
    # Check command line arguments
    if len(sys.argv) < 2:
        print("Usage: python mass-scan.py <urls_file>")
        print("Example: python mass-scan.py urls.txt")
        sys.exit(1)
    
    urls_file = sys.argv[1]
    
    # Check if file exists
    if not Path(urls_file).exists():
        print(f"Error: File '{urls_file}' not found")
        sys.exit(1)
    
    # Read URLs
    print(f"Reading URLs from {urls_file}...")
    urls = read_urls_from_file(urls_file)
    
    if not urls:
        print("Error: No URLs found in file")
        sys.exit(1)
    
    print(f"Found {len(urls)} URLs to scan")
    print(f"Backend API: {API_BASE}")
    print(f"Max concurrent scans: {MAX_CONCURRENT_SCANS}")
    print("\nStarting scans...\n")
    
    # Start scanning
    start_time = time.time()
    results = await scan_urls_batch(urls)
    elapsed_time = time.time() - start_time
    
    # Print results
    print_summary_table(results)
    print(f"\nTotal time: {elapsed_time:.2f} seconds")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n\nScan interrupted by user")
        sys.exit(1)

