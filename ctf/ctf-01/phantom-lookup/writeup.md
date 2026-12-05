# Phantom Lookup

## Challenge information

**Description**

A thousand messengers cry out to the open sky, each carrying the name of a place well known. But one among them speaks not to the sky, it whispers to a keeper hidden within the walls. The crowd is loud but the secret is silent. The exiled tool holds the tongue of the encoder. Without its voice, the whisper is noise. Without the whisper, the voice has nothing to say. Only together do they form a word worth hearing. The message was clothed for the journey. What it wore is not what it carried. The seal bears no crown of kings, only the mark of those who walked the quiet path. Claim it.

**Provided file(s)**

- `2dc0a27d-bfd6-4807-b865-976bea9b7b98.pcap`
- `client.py`

## Flag

```text
isfcr{c1124a3da10e}
```

## Executive summary

The PCAP contains 101 DNS requests from `192.168.1.105`. One hundred go to the public resolver `8.8.8.8`; frame 41 alone goes to internal resolver `10.10.0.1`. Its labels contain transformed data. The supplied `client.py` defines a custom 16-character nibble alphabet and a position-dependent XOR byte. Reversing that encoder reveals the flag.

## Indicators

| Item | Value |
|---|---|
| Workstation | `192.168.1.105` |
| Public resolver | `8.8.8.8` |
| Internal keeper | `10.10.0.1` |
| Suspicious frame | 41 |
| Source port | 54321 |
| DNS transaction ID | `0xbeef` |
| Session ID | `cafe` |
| Suffix | `r3s0lv3r.corp` |

## Find the whisper in Wireshark

Apply:

```text
dns.flags.response == 0 && ip.src == 192.168.1.105 && ip.dst != 8.8.8.8
```

The only result is:

```text
HWGNWHSM.CSRSKXWN.YWGDDNNA.CCCWGRBV.NHMMXR.cafe.r3s0lv3r.corp
```

Copy **Domain Name System → Queries → Name**. Remove `.cafe.r3s0lv3r.corp` and join the remaining labels:

```text
HWGNWHSMCSRSKXWNYWGDDNNACCCWGRBVNHMMXR
```

## Reverse `client.py`

The malware alphabet is:

```text
NRYWSKMBVDHXACGT
```

For plaintext byte `b` at index `i`, the encoder calculates:

```python
k = ((0x4b ^ i) * 55 + 173) & 0xff
x = b ^ k
```

It then maps the high and low nibbles of `x` through the custom alphabet. Reverse those steps:

```python
alphabet = 'NRYWSKMBVDHXACGT'
encoded = 'HWGNWHSMCSRSKXWNYWGDDNNACCCWGRBVNHMMXR'
lookup = {char: index for index, char in enumerate(alphabet)}
plaintext = bytearray()

for offset in range(0, len(encoded), 2):
    index = offset // 2
    transformed = ((lookup[encoded[offset]] << 4)
                   | lookup[encoded[offset + 1]])
    key_byte = ((0x4b ^ index) * 55 + 173) & 0xff
    plaintext.append(transformed ^ key_byte)

print(plaintext.decode())
```

Output:

```text
isfcr{c1124a3da10e}
```

## Wireshark tips

- Use **Statistics → Endpoints → IPv4** to notice the single internal DNS destination.
- Right-click `dns.qry.name` and choose **Apply as Column**.
- The filter `dns.qry.name contains "r3s0lv3r.corp"` isolates the malware query directly.

## TShark alternative

```bash
tshark -r 2dc0a27d-bfd6-4807-b865-976bea9b7b98.pcap \
  -Y 'dns.flags.response == 0 && ip.dst == 10.10.0.1' \
  -T fields -e frame.number -e ip.src -e ip.dst -e udp.srcport -e dns.qry.name
```

## Why both files are required

The PCAP provides the ciphertext but not its alphabet or keystream. `client.py` provides the transformation but not the transmitted `_CFG` value. Combining the unique internal DNS query with the recovered encoder is necessary to recover the message.
