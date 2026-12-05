# Dr. Sheldon Cooper's Fun with Flags -  The Lost Episode

## Challenge information

**Description**

“A flag is never merely cloth. It is a message that has agreed to look like a decoration.” The finest episode is wrapped inside another capture and then another. Seven heralds, each encoded in a different alphabet or cryptosystem, reveal a cyclic sequence of TCP ports. At each threshold only one stream is genuine; the others carry decorative false flags. The final layer is written in a language of eight symbols and must be executed to hear the complete secret.

**Provided file(s)**

- `2d1b3db3-d636-430c-ac92-35bf27ef9fb9.pcap`

## Flag

```text
isfcr{7c93795b0c67}
```

## Executive summary

Seven clues decode to TCP ports `73, 2311, 1701, 42, 1337, 8086, 2048`. At each PCAP layer, follow the TCP flow matching the next port, save its raw payload as another PCAP, and reopen it. The seven-port ring repeats for 21 selections. The final port-2048 stream is a 606-character Brainfuck program that prints the flag.

## Decode the heralds

| Clue | Encoding | Decoded phrase | Port |
|---|---|---|---:|
| `... . ...- . -. - -.-- / - .... .-. . .` | Morse | SEVENTY THREE | 73 |
| `VFdP...` | Base64 | TWO THOUSAND THREE HUNDRED ELEVEN | 2311 |
| `LMV GSLFHZMW...` | Atbash | ONE THOUSAND SEVEN HUNDRED ONE | 1701 |
| `6 15 18 20 25 / 20 23 15` | A1Z26 | FORTY TWO | 42 |
| `BAR GUBHFNAQ...` | ROT13 | ONE THOUSAND THREE HUNDRED THIRTY SEVEN | 1337 |
| `IVEUOSCUEB...` | Base32 | EIGHT THOUSAND EIGHTY SIX | 8086 |
| RSA values | RSA | 2048 | 2048 |

### RSA calculation

```text
n = 5401230013 = 60013 × 90001
e = 65537
c = 4786341259
φ(n) = (60013 - 1)(90001 - 1)
d = e⁻¹ mod φ(n)
m = c^d mod n = 2048
```

The repeating ring is:

```text
73 → 2311 → 1701 → 42 → 1337 → 8086 → 2048 → repeat
```

## Manual Wireshark unwrapping

For every layer:

1. Open the current PCAP.
2. Apply the next port, for example:

   ```text
   tcp.port == 73
   ```

3. Right-click a matching packet and choose **Follow → TCP Stream**.
4. Select the data direction containing binary content.
5. Set **Show data as: Raw**.
6. Save it as `layer-01.pcap`.
7. Open that file and use the next port.

Do not follow streams that expose immediate flag-looking strings. They contain false “Fun with Flags” prizes.

## Layer map

| Depth | Port | Child size |
|---:|---:|---:|
| 0 | 73 | 1,890,762 |
| 1 | 2311 | 1,772,506 |
| 2 | 1701 | 1,670,008 |
| 3 | 42 | 1,560,999 |
| 4 | 1337 | 1,465,129 |
| 5 | 8086 | 1,360,442 |
| 6 | 2048 | 1,264,682 |
| 7 | 73 | 1,169,506 |
| 8 | 2311 | 1,068,623 |
| 9 | 1701 | 964,032 |
| 10 | 42 | 869,079 |
| 11 | 1337 | 769,810 |
| 12 | 8086 | 672,402 |
| 13 | 2048 | 586,852 |
| 14 | 73 | 497,570 |
| 15 | 2311 | 409,395 |
| 16 | 1701 | 323,439 |
| 17 | 42 | 238,119 |
| 18 | 1337 | 159,280 |
| 19 | 8086 | 85,003 |
| 20 | 2048 | 606-byte program |

## Execute the final payload

The final stream uses only `+`, `-`, and `.` - valid Brainfuck instructions. Save it as `final.bf`. This challenge’s program has no loops, so a minimal interpreter is enough:

```python
code = open('final.bf', 'rb').read()
cell = 0
out = bytearray()
for op in code:
    if op == ord('+'):
        cell = (cell + 1) & 0xff
    elif op == ord('-'):
        cell = (cell - 1) & 0xff
    elif op == ord('.'):
        out.append(cell)
print(out.decode())
```

Output:

```text
isfcr{7c93795b0c67}
```

## Practical automation

Manual extraction proves the mechanism but is intentionally tedious. A script can parse each PCAP, reassemble the TCP flow whose source or destination port matches the current herald, locate the PCAP magic `d4 c3 b2 a1`, save the child, and cycle to the next port.

## Verification

Every selected child is a valid little-endian PCAP. The final Brainfuck output is a complete flag, confirming both the port ring and extraction direction.
