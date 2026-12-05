# Snort Intrusion Detection Experiments

## Project Overview

This project compares signature-based intrusion detection
using Snort against anomaly-based intrusion detection
using Kitsune.

The Snort experiments evaluate both an existing installed
ruleset and customized detection configurations across
four network attack datasets.

## Environment

- Snort 2.9.20
- Linux virtual machine
- TShark 4.6.4
- Python 3
- Matplotlib
- Offline packet capture analysis

## Datasets

Source:
https://www.kaggle.com/datasets/ymirsky/network-attack-dataset-kitsune

| Dataset | Total Packets | Normal | Malicious |
|---|---:|---:|---:|
| SYN DoS | 2771276 | 2764238 | 7038 |
| OS Scan | 1697851 | 1632151 | 65700 |
| ARP MitM | 2504267 | 1358995 | 1145272 |
| Mirai | 764137 | 121621 | 642516 |
| Total | 7737531 | 5877005 | 1860526 |

Raw datasets are excluded from this repository due to
their size.

## Methodology

Each dataset was evaluated using two configurations:

1. Baseline Snort with the installed detection ruleset.
2. Customized Snort with attack-specific detection logic.

The baseline configuration reported 10,759 detection
rules. HOME_NET and EXTERNAL_NET were configured as any
for broad offline inspection.

OS Scan and ARP MitM captures were converted from PCAPNG
to PCAP while preserving packet counts.

Mirai labels were normalized into an indexed CSV format.

Detected packets were matched against the original
captures and evaluated using packet-level ground truth.

## Customized Detection

- SYN DoS: TCP SYN-ACK flag signature.
- OS Scan: TCP SYN-only flag signature.
- Mirai: TCP traffic involving Telnet ports 23 and 2323.
- ARP MitM: ARP spoofing preprocessor with an expected
  IP-to-MAC binding inferred from the capture.

## Results

All metrics are percentages.

| Dataset | Configuration | Accuracy | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|
| SYN DoS | Baseline | 99.75 | N/A | 0.00 | 0.00 |
| SYN DoS | Custom | 99.81 | 100.00 | 24.52 | 39.39 |
| OS Scan | Baseline | 96.13 | N/A | 0.00 | 0.00 |
| OS Scan | Custom | 99.99 | 100.00 | 99.76 | 99.88 |
| ARP MitM | Baseline | 54.27 | N/A | 0.00 | 0.00 |
| ARP MitM | Custom | 54.27 | N/A | 0.00 | 0.00 |
| Mirai | Baseline | 15.92 | N/A | 0.00 | 0.00 |
| Mirai | Custom | 18.26 | 100.00 | 2.78 | 5.42 |

Precision is undefined when no positive predictions
are produced.

## Findings

The baseline configuration generated no alerts across
the four datasets despite reporting successful analysis
of all packets.

Customized detection substantially improved OS Scan
performance because malicious traffic exhibited a
distinctive TCP flag pattern.

The SYN DoS signature detected only one component of
the malicious traffic.

The Mirai signature detected Telnet-related activity
but missed most malicious packets, including substantial
ARP activity.

The ARP spoofing preprocessor generated no alerts.
The preprocessor rules directory was empty and its rule includes were disabled. This may explain the absence of alerts, but the precise cause remains unresolved.

Accuracy alone was misleading because of substantial
class imbalance across the datasets.

## Limitations

- Custom signatures were developed using the evaluation
  datasets and were not independently validated.
- Results do not represent every possible Snort
  configuration or ruleset.
- Some installed rules reported duplicate SID and
  flowbit dependency warnings.
- Packet-level metrics may not fully represent
  attack-event detection.
- Simple TCP flag and Telnet signatures may generate
  false positives in other network environments.
- Configuration files depend on the local Snort
  installation and external rulesets.
- Packet matching validation confirmed zero duplicate, ambiguous, or unmatched detection keys.

## Repository Structure

- config/: Snort configuration snapshots
- rules/: Custom detection signatures
- scripts/: Experiment and evaluation scripts
- results/: Performance metrics and traffic profiles
- confusion_matrices/: Generated visualizations

## Results Files

The consolidated experimental results are available in:

results/summary.csv

Individual confusion matrices are available in:

confusion_matrices/

## Reproducibility

Install Snort 2.9.20, TShark, Python and Matplotlib.

Download the corresponding packet captures and labels
from the dataset source.

Adjust configuration paths to match the local Snort
installation before executing the experiment scripts.

The configuration snapshots require the corresponding
external Snort rulesets and supporting configuration
files. They are not standalone installations.

Run the scripts from the repository root.
