# Network Traffic Investigation with Wireshark

## Project Overview

This project documents a hands-on network traffic investigation using Wireshark and publicly available sample packet captures. The goal is to practice identifying protocols, examining HTTP communications, and interpreting TCP analysis warnings while distinguishing observed evidence from assumptions.

## Objectives

- Identify network protocols in packet captures.
- Inspect NetBIOS Name Service (NBNS) queries and response indicators.
- Analyze HTTP requests and responses.
- Follow TCP streams to examine application-layer communications.
- Investigate TCP segment warnings and incomplete conversations.
- Document evidence, findings, and investigative limitations.

## Tools and Data

- **Tool:** Wireshark
- **Data source:** Wireshark Sample Captures collection
- **Capture format:** Packet capture files (`.cap` and `.CAP`)
- **Environment:** Local analysis using a desktop version of Wireshark

The included captures are sample network data, not traffic collected from a production network.

## Project Structure

```text
network-traffic-investigation/
├── README.md
├── captures/
│   ├── DAAP-mDNS.CAP
│   ├── More-mDNS.cap
│   └── mDNS3.cap
├── evidence/
│   └── investigation-notes.md
└── reports/
```

## Investigation Findings

### 1. NBNS Name Query

In `mDNS3.cap`, Frame 1 contains a NetBIOS Name Service query for `NEWCRACKS.NET`. The observed transaction ID was `0x8072`.

The display filter `nbns.flags.response == 1` returned no matching packets during the initial response check.

**Limitation:** This result does not establish whether a response occurred outside the captured traffic or why no packets matched the filter.

### 2. HTTP Request and Response

In `More-mDNS.cap`, Frame 16 contains an HTTP GET request for `/` with the Host header `localhost:3689`. The observed IP endpoints were both `127.0.0.1`.

Frame 17 contains an HTTP `400 Bad Request` response. The TCP ports were reversed between the request and response, consistent with a request-response exchange.

**Limitation:** The response does not establish why the request was rejected or whether the activity was malicious.

### 3. TCP Segment Warning

Frame 18 in `More-mDNS.cap` displays `TCP Previous segment not captured`. Wireshark also reports an incomplete conversation.

**Limitation:** The warning does not independently establish the cause of the missing segment or prove packet loss or malicious activity.

## Evidence Handling

The captures are public Wireshark samples and contain a sample session cookie.

Detailed packet observations are recorded in `evidence/investigation-notes.md`.

Raw cookie values and other potentially sensitive session data should not be published in screenshots, reports, or repository files.

## Skills Demonstrated

- Wireshark packet inspection
- Display-filter usage
- NBNS and HTTP protocol analysis
- TCP stream investigation
- Basic interpretation of TCP sequence information and flags
- Evidence documentation and cautious incident interpretation

## Conclusion

This exercise demonstrates a structured approach to inspecting packet captures, validating protocol behavior, and documenting limitations. The observations are preliminary and do not establish that a security incident occurred.

## Disclaimer

This is an educational investigation using sample packet captures. It is not a forensic assessment of a live production environment.
