#!/bin/bash

# DNS Hygiene Portal - Bulk Scanner
# Directly interacts with the backend API to mass scan domains from a text file
# Usage: ./bulk_scan.sh urls.txt

# Configuration
API_BASE="http://localhost:8000"
INPUT_FILE="${1:-urls.txt}"
OUTPUT_DIR="scan_results"
POLL_INTERVAL=5  # seconds between status checks

# Colors for output
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check if input file exists
if [ ! -f "$INPUT_FILE" ]; then
    echo -e "${RED}Error: Input file '$INPUT_FILE' not found${NC}"
    echo "Usage: $0 <urls_file>"
    echo "Example: $0 urls.txt"
    exit 1
fi

# Create output directory
mkdir -p "$OUTPUT_DIR"

echo "==================================="
echo "DNS Hygiene Portal - Bulk Scanner"
echo "==================================="
echo "API: $API_BASE"
echo "Input: $INPUT_FILE"
echo "Output: $OUTPUT_DIR"
echo ""

# Function to initiate scan
initiate_scan() {
    local url=$1
    local include_subdomains=${2:-false}
    
    response=$(curl -s -X POST "$API_BASE/api/scan" \
        -H "Content-Type: application/json" \
        -d "{\"url\": \"$url\", \"include_subdomains\": $include_subdomains}")
    
    echo "$response"
}

# Function to check scan status 
check_status() {
    local scan_id=$1
    
    response=$(curl -s "$API_BASE/api/scan/$scan_id")
    echo "$response"
}

# Function to get vulnerabilities
get_vulnerabilities() {
    local scan_id=$1
    
    response=$(curl -s "$API_BASE/api/scan/$scan_id/vulnerabilities")
    echo "$response"
}

# Function to wait for scan completion
wait_for_completion() {
    local scan_id=$1
    local url=$2
    
    echo -ne "  Scanning..."
    
    while true; do
        status_response=$(check_status "$scan_id")
        status=$(echo "$status_response" | jq -r '.status')
        stage=$(echo "$status_response" | jq -r '.stage')
        
        if [ "$status" == "completed" ]; then
            echo -e "\r  ${GREEN}✓ Completed${NC}"
            
            # Extract results
            critical=$(echo "$status_response" | jq -r '.critical_count')
            total=$(echo "$status_response" | jq -r '.total_subdomains')
            risk=$(echo "$status_response" | jq -r '.risk_level')
            
            echo "    ├─ Total Subdomains: $total"
            echo "    ├─ Critical Issues: $critical"
            echo "    └─ Risk Level: $risk"
            
            # Save full results
            echo "$status_response" | jq '.' > "$OUTPUT_DIR/${url//\//_}_scan.json"
            
            # Get vulnerabilities
            vulns=$(get_vulnerabilities "$scan_id")
            echo "$vulns" | jq '.' > "$OUTPUT_DIR/${url//\//_}_vulns.json"
            
            return 0
        elif [ "$status" == "failed" ]; then
            echo -e "\r  ${RED}✗ Failed: $stage${NC}"
            return 1
        else
            echo -ne "\r  ⏳ $stage..."
            sleep $POLL_INTERVAL
        fi
    done
}

# Main processing loop
total_urls=$(wc -l < "$INPUT_FILE")
current=0
success=0
failed=0

echo "Processing $total_urls URLs..."
echo ""

while IFS= read -r url || [ -n "$url" ]; do
    # Skip empty lines and comments
    [[ -z "$url" || "$url" =~ ^#.*$ ]] && continue
    
    current=$((current + 1))
    echo "[$current/$total_urls] Processing: $url"
    
    # Initiate scan
    scan_response=$(initiate_scan "$url" false)
    scan_id=$(echo "$scan_response" | jq -r '.id')
    
    if [ "$scan_id" == "null" ] || [ -z "$scan_id" ]; then
        echo -e "  ${RED}✗ Failed to initiate scan${NC}"
        echo "$scan_response" | jq '.'
        failed=$((failed + 1))
        continue
    fi
    
    echo "  Scan ID: $scan_id"
    
    # Wait for completion
    if wait_for_completion "$scan_id" "$url"; then
        success=$((success + 1))
    else
        failed=$((failed + 1))
    fi
    
    echo ""
done < "$INPUT_FILE"

# Summary
echo "==================================="
echo "Scan Summary"
echo "==================================="
echo -e "Total URLs: $total_urls"
echo -e "${GREEN}Successful: $success${NC}"
echo -e "${RED}Failed: $failed${NC}"
echo ""
echo "Results saved to: $OUTPUT_DIR/"

# Generate summary report
summary_file="$OUTPUT_DIR/summary_report.txt"
{
    echo "DNS Hygiene Portal - Bulk Scan Summary"
    echo "Generated: $(date)"
    echo "======================================"
    echo ""
    echo "Total URLs Scanned: $total_urls"
    echo "Successful: $success"
    echo "Failed: $failed"
    echo ""
    echo "Detailed Results:"
    echo "======================================"
    
    for json_file in "$OUTPUT_DIR"/*_scan.json; do
        if [ -f "$json_file" ]; then
            url=$(jq -r '.url' "$json_file")
            risk=$(jq -r '.risk_level' "$json_file")
            critical=$(jq -r '.critical_count' "$json_file")
            total=$(jq -r '.total_subdomains' "$json_file")
            
            echo ""
            echo "Domain: $url"
            echo "  Risk Level: $risk"
            echo "  Critical Issues: $critical"
            echo "  Total Subdomains: $total"
        fi
    done
} > "$summary_file"

echo "Summary report: $summary_file"