# SOC Case 01: Investigating an Unexpected IPv6 Packet

**Date:** 2 January 2027 (UTC+7)  
**Environment:** Personal Windows endpoint, Wi-Fi capture  
**Tools:** Wireshark, Windows Command Prompt, IETF RFCs  
**Disposition:** Likely benign — no containment required based on the available evidence

## 1. Initial observation

While examining network traffic from my own Windows computer, I noticed an IPv6 packet highlighted in red by Wireshark. Its Info column showed `IPv6 no next header`. Instead of assuming it was malicious, I inspected its encapsulation, header fields, timing, and originating process.

This is a personal traffic-analysis exercise, not an assessment of a client or production system.

## 2. Packet evidence

The selected frame was captured on the Wi-Fi interface. Identifying IP and MAC addresses have been omitted; the standard protocol multicast addresses are retained.

| Field | Observed value |
|---|---|
| Frame number | 34 |
| Capture time (UTC+7) | 01:45:13.8867 |
| Frame length | 82 bytes |
| Encapsulation | Ethernet → IPv4 → UDP → Teredo → IPv6 |
| Outer IPv4 destination | `224.0.0.253` (Teredo discovery multicast) |
| Outer IPv4 TTL | 1 |
| UDP destination port | 3544 |
| UDP length | 48 bytes (8-byte UDP header + 40-byte payload) |
| Inner IPv6 destination | `ff02::1` (link-local all-nodes multicast) |
| Inner IPv6 Payload Length | 0 |
| Inner IPv6 Next Header | 59 (`0x3b`, No Next Header) |
| Inner IPv6 Hop Limit | 21 (`0x15`) |
| Originating process reported by capture | `svchost.exe`, PID 5168 |

![Outer IPv4 header, source redacted](evidence/01-ipv4-header.png)

*Figure 1. Outer IPv4 multicast destination and TTL 1. The private source address is obscured.*

![UDP header](evidence/02-udp-header.png)

*Figure 2. UDP/3544 and 40 bytes of encapsulated payload.*

The 40-byte UDP payload consists of an IPv6 base header without an application payload. RFC 8200 §4.7 defines Next Header 59; it is not inherently an error.

The outer multicast destination, TTL, UDP port, and minimal inner IPv6 packet match the local discovery procedure in RFC 4380 §5.2.8. **The inner Hop Limit does not match:** the RFC specifies 1, but the captured value is 21. This is an observed deviation, not proof of an exploit. Wireshark's unexpected-hop-limit coloring is a plausible explanation for the red frame; the exact active coloring rule was not directly inspected.

![IPv6 header bytes at offset 0x30](evidence/03-hex-fields.png)

*Figure 3. Cropped byte-view evidence: 0x3b (Next Header 59) and 0x15 (Hop Limit 21). Other header bytes are excluded to avoid disclosing network identifiers.*

## 3. Correlating repeated traffic

I applied the following Wireshark display filter:

```wireshark
ipv6.hlim == 21
```

Initially, two matching frames appeared. When I let the capture continue, two additional frames appeared with the same displayed destination, frame length and protocol description, for a total of four.

| Observation | Relative time (s) | Interval since previous matching frame (s) |
|---|---:|---:|
| Frame 34 | 2.0873353 | — |
| Frame 18785 | 257.9554689 | 255.8681336 |
| Later matching frame | 516.4253573 | 258.4698884 |
| Later matching frame | 774.1370304 | 257.7116731 |

![Four matching IPv6 frames, source addresses redacted](evidence/04-repeated-traffic.png)

*Figure 4. Four matching Wireshark observations. The Source column is obscured. The later frame numbers are shortened by the original column width, so I have not guessed them.*

All three intervals were between 200 and 300 seconds, consistent with the randomized discovery interval in RFC 4380. This strengthens the periodic local-discovery hypothesis, rather than suggesting an escalating attack simply because the red rows increased in number.

I inspected the process metadata of the first two frames. Both were attributed to `svchost.exe`, PID 5168. The later two frames were compared by their displayed packet fields and timing; their individual process metadata was not separately verified. Four observations do not establish a complete long-term baseline.

## 4. Endpoint process verification

Packet metadata identified the same Windows process in the first two frames.

![Frame 18785 and frame 34 process metadata](evidence/05-process-correlation.png)

*Figure 5. The two separately opened frames show the same process/PID and confirm the recorded timing. Interface identifiers are obscured.*

To determine which service was running under that process, I executed a read-only command on the endpoint:

```cmd
tasklist /svc /fi "PID eq 5168"
```

The observed result:

```text
Image Name       PID    Services
svchost.exe      5168   iphlpsvc
```

![Read-only tasklist result](evidence/06-service-verification.png)

*Figure 6. The observed command and matching service; the user-directory prompt is obscured.*

`iphlpsvc` is the Windows IP Helper service, which is associated with IPv6 transition technologies such as Teredo. This process-to-service correlation supports the protocol interpretation. The PID was checked during the same investigation; a PID alone is not a permanent identifier.

## 5. Triage decision

**Likely benign (medium-high confidence within the examined traffic).**

The captured protocol structure, repeating interval, and endpoint service all support the hypothesis that the traffic is Teredo local discovery. The examined traffic does not provide evidence of malicious application content or an attack. The inner Hop Limit of 21 remains unexplained, and this investigation does not establish that the entire endpoint or network is uncompromised.

I did not disable Windows services, block ports, or perform active testing. There was no evidence requiring containment or remediation in this case. If this were a managed environment, I would check the organization's policy on IPv6 tunneling before recommending any configuration change.

## 6. What I learned

- A red packet is an investigation lead, not a confirmed security incident.
- Encapsulation and both outer and inner header fields matter.
- Protocol specifications can help distinguish expected traffic from unusual values.
- Correlating packet observations with endpoint service information improves triage confidence.
- Evidence and inference should be separated, especially when closing a finding as likely benign.

I performed the packet inspection, display filtering, and endpoint command myself, with AI-assisted guidance and interpretation. This report is a learning artifact, not a claim of professional incident-response experience.

## References

- [IETF RFC 4380, §5.2.8 — Optional Local Client Discovery Procedure](https://www.rfc-editor.org/rfc/rfc4380.html#section-5.2.8)
- [IETF RFC 8200, §4.7 — No Next Header](https://datatracker.ietf.org/doc/html/rfc8200#section-4.7)
- [Wireshark User's Guide — Packet Colorization](https://www.wireshark.org/docs/wsug_html_chunked/ChCustColorizationSection)

## Evidence handling

The values above were transcribed from the original Wireshark and Command Prompt screenshots captured during the exercise. The included images are those actual screenshots, cropped and/or permanently redacted with opaque rectangles to remove private IP and MAC addresses, interface identifiers, unrelated raw bytes and the user-directory prompt. No packet values, timestamps, or command output have been generated or altered. No raw PCAP or unredacted image is included in this public-ready package.
