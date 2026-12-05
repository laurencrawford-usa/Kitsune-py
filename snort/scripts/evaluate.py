import argparse
import csv
import json
import subprocess
from collections import Counter
from pathlib import Path


def packet_stream(path):
    fields = [
        "frame.number",
        "frame.time_epoch",
        "frame.len",
        "eth.src",
        "eth.dst",
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
        "tcp.flags",
        "tcp.seq_raw",
        "tcp.ack_raw",
        "arp.src.proto_ipv4",
        "arp.dst.proto_ipv4",
    ]

    cmd = [
        "tshark", "-n", "-r", str(path),
        "-T", "fields",
        "-E", "separator=/t",
    ]

    for field in fields:
        cmd.extend(["-e", field])

    process = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, text=True
    )

    for line in process.stdout:
        parts = line.rstrip("\n").split("\t")
        yield int(parts[0]), tuple(parts[1:])

    if process.wait() != 0:
        raise RuntimeError(f"TShark failed: {path}")


parser = argparse.ArgumentParser()
parser.add_argument("--pcap", required=True)
parser.add_argument("--labels", required=True)
parser.add_argument("--detected")
parser.add_argument("--output", required=True)
args = parser.parse_args()

labels = {}

with open(args.labels) as f:
    reader = csv.reader(f)
    next(reader)

    for row in reader:
        index, label = int(row[0]), int(row[1])
        if index in labels or label not in (0, 1):
            raise ValueError("Invalid ground truth labels")
        labels[index] = label

detected = Counter()

if args.detected:
    print("Reading detected packets...", flush=True)
    for _, key in packet_stream(args.detected):
        detected[key] += 1

logged_packets = sum(detected.values())
tp = fp = tn = fn = 0
packet_count = 0

print("Matching original packets...", flush=True)

for index, key in packet_stream(args.pcap):
    actual = labels[index]
    predicted = detected[key] > 0

    if predicted:
        detected[key] -= 1

    if actual and predicted:
        tp += 1
    elif actual and not predicted:
        fn += 1
    elif not actual and predicted:
        fp += 1
    else:
        tn += 1

    packet_count += 1

    if packet_count % 500000 == 0:
        print(f"Processed {packet_count:,} packets",
              flush=True)

if packet_count != len(labels):
    raise ValueError("PCAP and label counts differ")

unmatched = sum(detected.values())

accuracy = (tp + tn) / packet_count
precision = tp / (tp + fp) if tp + fp else None
recall = tp / (tp + fn) if tp + fn else None
f1 = 2 * tp / (2 * tp + fp + fn) if (
    2 * tp + fp + fn
) else None

results = {
    "total_packets": packet_count,
    "logged_packets": logged_packets,
    "matched_packets": tp + fp,
    "unmatched_packets": unmatched,
    "true_positives": tp,
    "false_positives": fp,
    "true_negatives": tn,
    "false_negatives": fn,
    "accuracy": accuracy,
    "precision": precision,
    "recall": recall,
    "f1_score": f1,
    "matching_complete": unmatched == 0
}

output = Path(args.output)
output.parent.mkdir(parents=True, exist_ok=True)

with open(output, "w") as f:
    json.dump(results, f, indent=4)

print(json.dumps(results, indent=4))

if unmatched:
    print("WARNING: Unmatched packets. Review before reporting.")
