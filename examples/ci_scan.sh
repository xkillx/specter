#!/bin/bash
# CI/CD integration example
# This script demonstrates using Specter in a CI/CD pipeline
# Exit code indicates if vulnerabilities were found

set -e

TARGET="${1:-example.com}"
MIN_CONFIDENCE="${2:-0.7}"
MAX_CVES="${3:-0}"

echo "=== CI/CD Security Scan ==="
echo "Target: $TARGET"
echo "Min Confidence: $MIN_CONFIDENCE"
echo "Max Allowed CVEs: $MAX_CVES"
echo ""

# Run scan with JSON output
TEMP_JSON=$(mktemp)
specter scan "$TARGET" \
    --profile fast \
    --probes \
    --features \
    --fingerprint \
    --min-confidence "$MIN_CONFIDENCE" \
    --json > "$TEMP_JSON"

# Extract CVE count
if command -v jq &> /dev/null; then
    TOTAL_CVES=$(jq -r '.summary.total_cves' "$TEMP_JSON")
    HIGH_CVES=$(jq -r '.summary.high_severity_cves' "$TEMP_JSON")
    SERVICES=$(jq -r '.summary.services_detected | join(", ")' "$TEMP_JSON")
else
    echo "Error: jq is required for CI/CD integration"
    exit 1
fi

echo "=== Scan Results ==="
echo "Services detected: $SERVICES"
echo "Total CVEs: $TOTAL_CVES"
echo "High severity CVEs: $HIGH_CVES"
echo ""

# Check if CVEs exceed threshold
if [ "$TOTAL_CVES" -gt "$MAX_CVES" ]; then
    echo "❌ SECURITY SCAN FAILED"
    echo "Found $TOTAL_CVES CVE(s), maximum allowed: $MAX_CVES"

    # Show CVE details
    jq -r '.results | to_entries[] | select(.value.vulnerabilities != null) |
        "Port \(.key): \(.value.vulnerabilities | map(.cve_id) | join(", "))"' "$TEMP_JSON"

    rm -f "$TEMP_JSON"
    exit 1
fi

echo "✓ SECURITY SCAN PASSED"
echo "No critical vulnerabilities found"

rm -f "$TEMP_JSON"
exit 0
