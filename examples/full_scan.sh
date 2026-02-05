#!/bin/bash
# Full scan example with all features enabled
# This demonstrates Specter's complete capabilities

TARGET="${1:-example.com}"

echo "=== Full Service Fingerprinting Scan ==="
echo "Target: $TARGET"
echo "This will scan all ports and identify services with CVE detection"
echo ""

# Full scan with probes, feature extraction, and fingerprinting
specter scan "$TARGET" \
    --ports 1-1000 \
    --probes \
    --features \
    --fingerprint \
    --min-confidence 0.5

echo ""
echo "=== Scan Complete ==="
echo ""
echo "For JSON output, try: ./examples/json_output.sh $TARGET"
