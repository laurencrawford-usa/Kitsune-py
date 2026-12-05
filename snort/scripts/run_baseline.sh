#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")/../.."

DATA="$HOME/ids-datasets"
CONFIG="snort/config/baseline_benchmark.conf"
RUN_ID="$(date +%Y%m%d_%H%M%S)"

run_experiment() {
    local name="$1"
    local pcap="$2"
    local output="snort/results/$name/benchmark_baseline_$RUN_ID"

    mkdir -p "$output"

    echo "=================================="
    echo "Running baseline: $name"
    echo "=================================="

    sudo snort \
        -c "$CONFIG" \
        -r "$pcap" \
        -A fast \
        -l "$output" \
        > "$output/run.log" 2>&1

    echo "Completed: $name"

    sudo ls -lh "$output"

    if [[ -f "$output/alert" ]]; then
        sudo wc -l "$output/alert"
    fi
}

run_experiment syn_dos \
    "$DATA/syn_dos/SYN_DoS_pcap.pcap"

run_experiment os_scan \
    "$DATA/os_scan/OS_Scan_pcap.pcap"

run_experiment arp_mitm \
    "$DATA/arp_mitm/ARP_MitM_pcap.pcap"

run_experiment mirai \
    "$DATA/mirai/Mirai Botnet/Mirai_pcap.pcap"

echo "All baseline experiments completed."
