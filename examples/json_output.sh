#!/bin/bash
# JSON output example for automation and CI/CD
# This demonstrates exporting results in JSON format

TARGET="${1:-example.com}"
OUTPUT_FILE="${2:-scan_results.json}"

echo "=== JSON Scan Output Example ==="
echo "Target: $TARGET"
echo "Output: $OUTPUT_FILE"
echo ""

# Scan with JSON output to file
specter scan "$TARGET" \
    --ports 1-1000 \
    --probes \
    --features \
    --fingerprint \
    --json \
    --json-output "$OUTPUT_FILE"

echo ""
echo "=== JSON Results ==="
if command -v jq &> /dev/null; then
    # Pretty print with jq if available
    cat "$OUTPUT_FILE" | jq '.'
else
    cat "$OUTPUT_FILE"
fi

echo ""
echo "=== CVE Summary ==="
if command -v jq &> /dev/null; then
    TOTAL_CVES=$(jq -r '.summary.total_cves' "$OUTPUT_FILE")
    echo "Total CVEs found: $TOTAL_CVES"

    if [ "$TOTAL_CVES" -gt 0 ]; then
        echo ""
        echo "Vulnerabilities:"
        jq -r '.results | to_entries[] | select(.value.vulnerabilities != null) | "Port \(.key): \(.value.vulnerabilities | length) CVE(s)"' "$OUTPUT_FILE"
    fi
else
    echo "Install jq for better JSON parsing"
fi

echo ""
echo "Results saved to: $OUTPUT_FILE"
