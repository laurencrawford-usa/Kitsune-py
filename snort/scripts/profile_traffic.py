import argparse
import csv
import subprocess
from collections import Counter

parser = argparse.ArgumentParser()
parser.add_argument("--pcap", required=True)
parser.add_argument("--labels", required=True)
args = parser.parse_args()

with open(args.labels) as f:
    reader = csv.reader(f)
    next(reader)
    labels = {int(r[0]): int(r[1]) for r in reader}

fields = [
    "frame.number",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "tcp.flags",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "arp.opcode",
    "frame.len"
]

stats = {
    label: {field: Counter() for field in fields[1:]}
    for label in (0, 1)
}

cmd = [
    "tshark", "-n", "-r", args.pcap,
    "-T", "fields", "-E", "separator=/t"
]

for field in fields:
    cmd.extend(["-e", field])

process = subprocess.Popen(
    cmd, stdout=subprocess.PIPE, text=True
)

processed = 0

for line in process.stdout:
    parts = line.rstrip("\n").split("\t")
    index = int(parts[0])
    label = labels[index]

    for field, value in zip(fields[1:], parts[1:]):
        if value:
            stats[label][field][value] += 1

    processed += 1

if process.wait() != 0:
    raise RuntimeError("TShark failed")

assert processed == len(labels)

print("Total packets:", processed)

for label in (0, 1):
    print("\n" + "=" * 45)
    print("NORMAL TRAFFIC" if label == 0 else "ATTACK TRAFFIC")
    print("=" * 45)

    for field in fields[1:]:
        print(f"\n{field}:")
        for value, count in stats[label][field].most_common(10):
            print(f"  {value}: {count:,}")
