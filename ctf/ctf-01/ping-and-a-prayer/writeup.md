# Ping and a Prayer

## Challenge information

**Description**

One of our machines keeps pinging a server out on the internet. Over and over. Ping is harmless... right? We captured its traffic. Figure out what it is really sending. Flag format: isfcr{...}

**Provided file(s)**

- `7845b9b1-d733-47b4-9573-3abb01e33bf1.pcap`

## Flag

```text
isfcr{431b6ffd90fa}
```

## Executive summary

Nineteen ICMP echo requests travel from `10.0.2.15` to `203.0.113.66`. Every request carries 48 bytes of apparently random data. The first byte of each payload is one character; the remaining 47 bytes are random padding. Sorting by ICMP sequence number and extracting the first data byte reconstructs the flag.

## Indicators

- Source: `10.0.2.15`
- Destination: `203.0.113.66`
- ICMP type: 8, echo request
- Identifier: 4919
- Sequences: 1-19
- Data length: 48 bytes

## Manual solution in Wireshark

1. Apply:

   ```text
   icmp.type == 8 && ip.src == 10.0.2.15 && ip.dst == 203.0.113.66
   ```

2. Expand **Internet Control Message Protocol**.
3. Right-click `Sequence Number` and choose **Apply as Column**.
4. Sort ascending by sequence.
5. In Packet Bytes, move past the IPv4 header and eight-byte ICMP header. Record the first byte of ICMP data.
6. Translate each hexadecimal byte to ASCII.

| Sequence | First byte | Character |
|---:|---:|:---:|
| 1 | `69` | i |
| 2 | `73` | s |
| 3 | `66` | f |
| 4 | `63` | c |
| 5 | `72` | r |
| 6 | `7b` | { |
| 7 | `34` | 4 |
| 8 | `33` | 3 |
| 9 | `31` | 1 |
| 10 | `62` | b |
| 11 | `36` | 6 |
| 12 | `66` | f |
| 13 | `66` | f |
| 14 | `64` | d |
| 15 | `39` | 9 |
| 16 | `30` | 0 |
| 17 | `66` | f |
| 18 | `61` | a |
| 19 | `7d` | } |

The ordered characters spell `isfcr{431b6ffd90fa}`.

## TShark alternative

```bash
tshark -r 7845b9b1-d733-47b4-9573-3abb01e33bf1.pcap \
  -Y 'icmp.type == 8 && ip.src == 10.0.2.15 && ip.dst == 203.0.113.66' \
  -T fields -e icmp.seq -e data.data
```

Take the first byte from every `data.data` field after sorting by `icmp.seq`.

## Security interpretation

ICMP is often permitted for diagnostics. The attacker exploits that trust as a low-bandwidth covert channel, transmitting one meaningful byte per ping and camouflaging it with random padding.
