# Network Traffic Investigation — Evidence Notes

## Observation 1: NBNS Name Query

- **Capture file:** `mDNS3.cap`
- **Packet number:** 1
- **Frame length:** 92 bytes
- **Protocol:** NBNS
- **Observed query name:** `NEWCRACKS.NET`
- **Transaction ID:** `0x8072`
- **Observed behavior:** A NetBIOS name query was present in the capture.

## Observation 2: Response Verification

- **Filter used:** `nbns.flags.response == 1`
- **Result:** No packets matched the filter.
- **Finding:** No NBNS response packets were observed using this filter in the supplied capture.
- **Limitation:** This does not establish whether a response occurred elsewhere on the network or whether the query was unanswered.
## Observation 3: Local HTTP Request and Response

- **Capture file:** `More-mDNS.cap`
- **Request frame:** 16
- **Response frame:** 17
- **Protocol:** HTTP over TCP
- **Request:** `GET / HTTP/1.1`
- **Host header:** `localhost:3689`
- **Observed IP endpoints:** `127.0.0.1` to `127.0.0.1`
- **Request TCP ports:** source `1994`, destination `3689`
- **Response TCP ports:** source `3689`, destination `1994`
- **Response status:** `400 Bad Request`
- **Response server header:** `Hughes Technologies Embedded Server (persistent patch)`
- **Response content length:** `0`
- **Finding:** The TCP stream displays a local HTTP GET request followed by an HTTP 400 response. The reversed port directions are consistent with a response over the same connection.
- **Limitation:** The available evidence does not establish why the request was rejected or whether the exchange was malicious.
- **Data handling:** Do not publish the raw cookie observed in the request.

## Observation 4: TCP Segment Warning

- **Capture file:** `More-mDNS.cap`
- **Frame:** 18
- **TCP stream index:** 0
- **Stream packet number:** 6
- **Source port:** 1994
- **Destination port:** 3689
- **TCP segment length:** 401 bytes
- **Sequence number:** 1476460544
- **Next sequence number:** 1476460945
- **Acknowledgment number:** 0
- **TCP flags:** `0x00 (None)`
- **Conversation completeness:** Incomplete
- **Wireshark Info:** `TCP Previous segment not captured`
- **Finding:** Wireshark reports a missing previous segment in the captured TCP stream.
- **Limitation:** The capture alone does not establish why the segment is missing or whether the condition indicates a network issue or malicious activity.
