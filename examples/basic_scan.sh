#!/bin/bash
# Basic port scan example
# This script demonstrates the simplest use of Specter

echo "=== Basic Port Scan Example ==="
echo "Scanning common ports on example.com..."
echo ""

# Basic scan of common ports (1-1000)
specter scan example.com --ports 1-1000

echo ""
echo "=== Scan Complete ==="
echo "Try: ./examples/full_scan.sh for comprehensive scanning"
