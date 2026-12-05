# Dead Air

## Challenge information

**Description**

Analyze the provided network telemetry to identify the compromised workstation, trace its external communication, and recover the hidden message concealed within the timing of the network activity. Flag Format: ISFCR{...}

**Provided file(s)**

- `e70fcda5-8666-4846-a056-d9f64e5cedb9.pcap`

## Flag

```text
ISFCR{ecca6bd872cf}
```

## Executive summary

The compromised workstation is `10.21.22.134`. It resolves `static15-io.duckdns.org` and repeatedly connects to `162.101.86.200:8080`, issuing HTTP requests to `/api/v1/ping`. The query parameter is random noise. The delay between consecutive requests, rounded to the nearest second and interpreted as decimal ASCII, contains the hidden message.

## Indicators

| Item | Value |
|---|---|
| Workstation | `10.21.22.134` |
| C2 IP | `162.101.86.200` |
| C2 port | TCP/8080 |
| Host header | `static15-io.duckdns.org` |
| URI | `/api/v1/ping?s=<random>` |
| Encoding | Inter-arrival delay in seconds → ASCII |

## Manual solution in Wireshark

Apply:

```text
ip.src == 10.21.22.134 &&
ip.dst == 162.101.86.200 &&
tcp.dstport == 8080 &&
http.request.method == "GET"
```

There are 20 matching requests. The first establishes the time origin, leaving 19 inter-request delays.

1. Select **View → Time Display Format → Seconds Since Previous Displayed Packet**.
2. Expand **Frame**.
3. Right-click **Time delta from previous displayed frame** and select **Apply as Column**.
4. Round every delay to the nearest integer.
5. Convert each integer from decimal ASCII.

| Frame | Delay | Rounded | Character |
|---:|---:|---:|:---:|
| 136 | 105.029642 | 105 | i |
| 153 | 114.911942 | 115 | s |
| 162 | 102.071045 | 102 | f |
| 171 | 99.008472 | 99 | c |
| 182 | 113.979412 | 114 | r |
| 191 | 123.025014 | 123 | { |
| 200 | 100.955304 | 101 | e |
| 211 | 99.000838 | 99 | c |
| 222 | 99.019641 | 99 | c |
| 235 | 97.042774 | 97 | a |
| 246 | 53.971674 | 54 | 6 |
| 255 | 97.951603 | 98 | b |
| 286 | 100.048776 | 100 | d |
| 295 | 55.952399 | 56 | 8 |
| 306 | 55.040837 | 55 | 7 |
| 315 | 49.987865 | 50 | 2 |
| 324 | 99.013862 | 99 | c |
| 337 | 101.956178 | 102 | f |
| 348 | 125.013548 | 125 | } |

The raw timing message is `isfcr{ecca6bd872cf}`. The required submission format uses an uppercase prefix: `ISFCR{ecca6bd872cf}`.

## TShark-assisted workflow

```bash
tshark -r e70fcda5-8666-4846-a056-d9f64e5cedb9.pcap \
  -Y 'ip.src == 10.21.22.134 && ip.dst == 162.101.86.200 && tcp.dstport == 8080 && http.request.method == "GET"' \
  -T fields -e frame.number -e frame.time_epoch -e http.request.uri
```

Subtract each timestamp from the next, round, and convert with `chr()`.

## Why this is suspicious

Ordinary application polling generally uses a stable interval. These intervals vary around values that map precisely to printable ASCII, including braces at 123 and 125. The complete valid flag is strong confirmation of a timing channel.
