#!/bin/bash
# Performance benchmarking script
# Compare scan performance with different concurrency settings

TARGET="${1:-example.com}"
PORT_RANGE="${2:-1-1000}"

echo "=== Specter Performance Benchmark ==="
echo "Target: $TARGET"
echo "Port Range: $PORT_RANGE"
echo ""

# Test different concurrency levels
CONCURRENCY_LEVELS=(10 50 100 200 500)

echo "Testing concurrency levels..."
echo ""
printf "%-10s %-15s %-15s %-10s\n" "Concurrency" "Time (s)" "Throughput" "Ports/sec"
echo "------------------------------------------------------------"

for concurrency in "${CONCURRENCY_LEVELS[@]}"; do
    # Measure time
    start=$(date +%s.%N)
    output=$(specter scan "$TARGET" --ports "$PORT_RANGE" --concurrency "$concurrency" 2>&1)
    end=$(date +%s.%N)

    # Calculate duration
    duration=$(echo "$end - $start" | bc)

    # Parse port count and calculate throughput
    port_count=$(echo "$PORT_RANGE" | tr '-' '\n' | wc -l)
    if [ "$port_count" -eq 2 ]; then
        # Range format: start-end
        start_port=$(echo "$PORT_RANGE" | cut -d'-' -f1)
        end_port=$(echo "$PORT_RANGE" | cut -d'-' -f2)
        port_count=$((end_port - start_port + 1))
    fi

    throughput=$(echo "scale=0; $port_count / $duration" | bc)

    printf "%-10s %-15s %-15s %-10s\n" "$concurrency" "$(printf "%.2f" $duration)" "$(printf "%.0f" $throughput)" "$(printf "%.0f" $throughput)"
done

echo ""
echo "=== Recommendations ==="
echo "• Use concurrency 10-50 for stealthy scans"
echo "• Use concurrency 100-200 for normal scans"
echo "• Use concurrency 500+ for fast scans on local networks"
echo ""
echo "Note: Higher concurrency may trigger IDS/IPS systems"
