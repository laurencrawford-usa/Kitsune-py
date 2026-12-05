from pathlib import Path
from collections import Counter

source = Path("snort/scripts/evaluate.py").read_text()
namespace = {}
exec(source.split("parser=argparse.ArgumentParser()")[0]
     .split("parser = argparse.ArgumentParser()")[0], namespace)

packet_stream = namespace["packet_stream"]

data = Path.home() / "ids-datasets"

captures = {
    "syn_dos": data / "syn_dos/SYN_DoS_pcap.pcap",
    "os_scan": data / "os_scan/OS_Scan_pcap.pcap",
    "mirai": data / "mirai/Mirai Botnet/Mirai_pcap.pcap"
}

for name, pcap in captures.items():
    detected = Path(
        f"snort/results/{name}/benchmark_custom/detected.pcap"
    )

    print(f"\n=== {name} ===", flush=True)

    logged = Counter(
        key for _, key in packet_stream(detected)
    )

    original = Counter(
        key for _, key in packet_stream(pcap)
        if key in logged
    )

    print("Logged packets:", sum(logged.values()))
    print("Unique logged keys:", len(logged))
    print("Duplicate logged keys:",
          sum(v - 1 for v in logged.values()))
    print("Ambiguous original keys:",
          sum(v > 1 for v in original.values()))
    print("Unmatched logged keys:",
          sum(k not in original for k in logged))
