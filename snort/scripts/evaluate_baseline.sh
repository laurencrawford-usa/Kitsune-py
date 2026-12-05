#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")/../.."

DATA="$HOME/ids-datasets"
RUN_ID="20261204_201518"

evaluate() {
    local name="$1"
    local pcap="$2"
    local labels="$3"
    local output="snort/results/$name/benchmark_baseline_$RUN_ID"

    echo "========== Evaluating $name =========="

    if [[ ! -f "$output/alert" || -s "$output/alert" ]]; then
        echo "Missing or nonempty alert file. Review required."
        return 1
    fi

    python3 snort/scripts/evaluate.py \
        --pcap "$pcap" \
        --labels "$labels" \
        --output "$output/metrics.json"
}

evaluate syn_dos \
    "$DATA/syn_dos/SYN_DoS_pcap.pcap" \
    "$DATA/syn_dos/SYN_DoS_labels.csv"

evaluate os_scan \
    "$DATA/os_scan/OS_Scan_pcap.pcap" \
    "$DATA/os_scan/OS Scan/OS_Scan_labels.csv"

evaluate arp_mitm \
    "$DATA/arp_mitm/ARP_MitM_pcap.pcap" \
    "$DATA/arp_mitm/ARP MitM/ARP_MitM_labels.csv"

evaluate mirai \
    "$DATA/mirai/Mirai Botnet/Mirai_pcap.pcap" \
    "$DATA/mirai/Mirai_labels_normalized.csv"

echo "All baseline evaluations completed."
