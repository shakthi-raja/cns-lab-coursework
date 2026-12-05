# A Needle in a Needle Factory

## Challenge information

**Description**

Follow the path...

**Provided file(s)**

- `4e530421-feb5-4378-8a5f-0ddb3f41fc97.pcap`

## Flag

```text
isfcr{ccc3e780ab1e}
```

## Executive summary

The capture contains one TCP conversation between `192.168.1.10:12345` and `192.168.1.20:4444`. Frames 4-15 carry text. Each message points to another absolute frame number, creating a linked list through the capture. Following that list reaches frame 11, which contains the genuine flag.

## Evidence

- Frames 1-3: TCP three-way handshake.
- Frames 4-15: 59-byte text payloads.
- Frames 16-18: TCP shutdown.
- Relevant destination port: TCP `4444`.

The correct path is:

```text
04 → 07 → 08 → 06 → 09 → 12 → 15 → 14 → 05 → 10 → 13 → 11
```

| Frame | Message result |
|---:|---|
| 4 | Next packet is 07 |
| 7 | Next packet is 08 |
| 8 | Next packet is 06 |
| 6 | Next packet is 09 |
| 9 | Next packet is 12 |
| 12 | Next packet is 15 |
| 15 | Next packet is 14 |
| 14 | Next packet is 05 |
| 5 | Next packet is 10 |
| 10 | Next packet is 13 |
| 13 | Next packet is 11 |
| 11 | `Trace complete. Your flag is: isfcr{ccc3e780ab1e}` |

## Manual solution in Wireshark

1. Open the supplied PCAP.
2. Apply:

   ```text
   tcp.port == 4444 && tcp.len > 0
   ```

3. Select frame 4 and inspect **TCP payload** in Packet Details or the ASCII pane in Packet Bytes.
4. Read the next frame number from the text.
5. Press `Ctrl+G`, enter that number, and repeat.
6. Frame 11 supplies the final flag.

A helpful custom column is `tcp.payload`. Right-click the field in Packet Details and choose **Apply as Column**.

## TShark alternative

```bash
tshark -r 4e530421-feb5-4378-8a5f-0ddb3f41fc97.pcap \
  -Y 'tcp.port == 4444 && tcp.len > 0' \
  -T fields -e frame.number -e tcp.payload
```

Decode a hex payload with `xxd -r -p`. A plain `strings` search exposes the text, but following the pointers is the intended solution.

## Verification

The destination reached by every pointer is another payload-bearing frame, no frame repeats, and the terminal message matches the required flag syntax.
