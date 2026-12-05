# Operation Shadow DNS

## Challenge information

**Description**

A university SOC raised an alert for anomalous activity from a lab subnet. By the time an analyst looked, the session had ended and the machine was powered off, so no host-based forensics are available. Participants receive a day of telemetry from four sensors and must reconstruct the intrusion from network evidence alone: an external SSH brute force, a successful login to a service account, HTTP command-and-control check-ins, and finally data exfiltration hidden inside DNS queries.

**Provided file(s)**

- `4d80436d-b95c-45de-926c-19a91633a4ee.pcap`

## Flag

```text
isfcr{9ff1ca29a087}
```

## Executive summary

The capture deliberately interleaves several sensor-like conversations and Base64-wrapped decoys. An initial hint exchange identifies UDP through the phrase “Urban Development Plan.” Among the UDP telemetry, the port-53 stream contains resolver-status noise, while the repeated UDP/7777 messages contain flag candidates. Four are the explicit decoy `isfcr{N0T_TH1S_ON3}`; frame 105 is the sole differing message and contains the genuine flag.

The capture also contains the narrative stages expected in network-only incident reconstruction: a remote login/Telnet-like authentication flow, HTTP heartbeat/check-in traffic, and UDP/DNS-like traffic. The payload evidence is Base64-wrapped, so every candidate must be decoded before classification.

## 1. Decode the protocol hint

The early TCP/443 exchange includes:

```text
R2l2ZSBtZSBhIGhpbnQgdG8gd2hpY2ggcHJvdG9jb2wgaGFzIHRoZSBmbGFnPw==
```

which decodes to:

```text
Give me a hint to which protocol has the flag?
```

After two `Ping` requests, the response is:

```text
VXJiYW4gRGV2ZWxvcG1lbnQgUGxhbg==
```

which decodes to:

```text
Urban Development Plan
```

Its initials are `UDP`. A later response says the hint was above.

## 2. Review incident-related streams

Useful filters:

```text
# Login/Telnet-like sensor flows
tcp.port == 23

# HTTP check-in candidates
tcp.port == 8080 || tcp.port == 8443 || tcp.port == 9090

# UDP and DNS-like telemetry
udp
```

The port-23 streams contain Base64 login and session-status text. The HTTP streams contain heartbeat, sync, queue, or policy-decoy messages. These help establish that the capture is intentionally noisy.

## 3. Inspect UDP candidates

Apply:

```text
udp && udp.length > 8
```

The UDP/53 flow from `192.0.2.5` contains Base64 strings such as:

```text
query type A
no such record
timeout, retrying
cache miss
resolver busy
still nothing
lease renewed
no answer
```

A second UDP flow from `192.0.2.16:47821` to `203.0.113.47:7777` contains repeated Base64 flag candidates.

Filter it directly:

```text
ip.src == 192.0.2.16 && udp.dstport == 7777
```

## 4. Distinguish the genuine payload

Frames 96, 99, 102, and 107 contain:

```text
aXNmY3J7TjBUX1RIMVNfT04zfQ==
```

which decodes to:

```text
isfcr{N0T_TH1S_ON3}
```

Frame 105 differs:

```text
aXNmY3J7OWZmMWNhMjlhMDg3fQ==
```

Decode it:

```bash
echo 'aXNmY3J7OWZmMWNhMjlhMDg3fQ==' | base64 -d
```

Result:

```text
isfcr{9ff1ca29a087}
```

## Manual Wireshark workflow

1. Add `ip.src`, `ip.dst`, `udp.srcport`, `udp.dstport`, and `data.data` columns.
2. Follow the initial TCP/443 stream and Base64-decode the hints.
3. Filter to UDP/7777.
4. Copy each UDP payload value.
5. Hex-decode the Wireshark field if necessary, then Base64-decode the resulting text.
6. Compare all decoded candidates instead of accepting the repeated decoy.

## TShark alternative

```bash
tshark -r 4d80436d-b95c-45de-926c-19a91633a4ee.pcap \
  -Y 'ip.src == 192.0.2.16 && udp.dstport == 7777' \
  -T fields -e frame.number -e data.data
```

## Analyst note

The challenge description names SSH and DNS exfiltration, while this compact PCAP represents the evidence with Telnet-like port-23 flows and Base64 data in UDP sensor records. The defensible extraction path is dictated by the in-capture UDP hint and the unique non-decoy packet at frame 105.
