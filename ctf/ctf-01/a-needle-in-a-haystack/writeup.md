# A Needle in a Haystack

## Challenge information

**Description**

A needle is lost in a bundle of hay. Do you dare to sift through till you find it? Eavesdrop on the gossiping duo for a hint. And if you need help in knowing where to start, do ask Julie Andrews!

**Provided file(s)**

- `f564b035-4b35-4f5d-a73b-c8a98e9b1b9e.pcap`

## Flag

```text
isfcr{2c98a68b8395}
```

## Executive summary

An HTTP conversation contains Base64 hints. One response deliberately capitalizes “Traditional Chinese Patients,” whose initials identify TCP. The Julie Andrews clue references “Let’s start at the very beginning,” so the earliest TCP payloads are examined. Frame 7 on TCP/8080 contains a unique Base64 value among repeated decoys.

## Decode the HTTP hints

Filter:

```text
http
```

Follow the first TCP stream. The request body:

```text
R2l2ZSBtZSBhIGhpbnQgdG8gd2hpY2ggcHJvdG9jb2wgaGFzIHRoZSBmbGFnPw==
```

decodes to:

```text
Give me a hint to which protocol has the flag?
```

Subsequent responses say the hint is three pings away and then two pings away. The important long response contains:

```text
Traditional Chinese Patients
```

The initials are `TCP`. A later reply says the hint was above.

## Interpret Julie Andrews

The clue points to the lyric “Let’s start at the very beginning, a very good place to start.” Therefore, inspect the earliest TCP data rather than later noise.

## Manual Wireshark solution

1. Apply:

   ```text
   tcp.dstport == 8080 && tcp.len > 0
   ```

2. Compare the first few payloads.
3. Most contain:

   ```text
   aXNmY3J7TjBUX1RIMVNfT04zfQ==
   ```

   which decodes to `isfcr{N0T_TH1S_ON3}`.
4. Frame 7 contains:

   ```text
   aXNmY3J7MmM5OGE2OGI4Mzk1fQ==
   ```

5. Decode it:

   ```bash
   echo 'aXNmY3J7MmM5OGE2OGI4Mzk1fQ==' | base64 -d
   ```

6. The result is `isfcr{2c98a68b8395}`.

## Useful Wireshark actions

- **Follow → TCP Stream** for the HTTP hints.
- **Edit → Find Packet → String** and search for `aXNm` to locate Base64 flag candidates.
- Apply `tcp.payload` as a column to spot the one payload that differs.

## TShark alternative

```bash
tshark -r f564b035-4b35-4f5d-a73b-c8a98e9b1b9e.pcap \
  -Y 'tcp.dstport == 8080 && tcp.len > 0' \
  -T fields -e frame.number -e tcp.payload
```

## Conclusion

The “gossiping duo” provides a protocol hint, while Julie Andrews provides the search direction. The unique early TCP payload is the needle.
