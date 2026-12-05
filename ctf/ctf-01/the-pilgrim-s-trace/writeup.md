# The Pilgrim's Trace

## Challenge information

**Description**

The road through the wire is wide, loud, and paved with a thousand wandering voices. Impatient travelers search for quick treasures and find only gilded mirrors. Remember: The river does not shout to the sea; it whispers through the silent carrier. Follow the breadcrumbs where the quiet protocol marks each step, for shortcuts lead only to illusions, and only the one who walks the true path shall claim the genuine seal.

**Provided file(s)**

- `4e6c6473-fe3c-44d9-827d-51ad322d8523.pcap`

## Flag

```text
isfcr{2654834f319a}
```

## Executive summary

The capture contains obvious false flags in FTP, HTTP, and ICMP unreachable traffic. ICMP echo requests from `192.168.1.105` form the quiet breadcrumb trail. Related HTTP metadata reveals the vault key `k3y_tr4c3_99` and directs the analyst to UDP/9999 payload blocks. Selecting only the exact UDP flow and applying continuous repeating-key XOR reveals the genuine flag amid random padding.

## Step 1 -  reject the gilded mirrors

A byte search for `isfcr{` reveals decoys such as:

```text
isfcr{cl34rt3xt_ftp_1s_4_tr4p_l0l}
isfcr{icmp_unreach_f4k3_2026}
isfcr{g37_f4k3_url_2026}
isfcr{d0wnl04d_m0r3_r4m_plz_2026}
```

Their wording confirms that they are traps.

## Step 2 -  follow the quiet carrier

Apply:

```text
icmp.type == 8 && ip.src == 192.168.1.105
```

The echo requests use the constant payload `DiagnosticPingData` and sequence numbers 1-34. This identifies `192.168.1.105` as the breadcrumb endpoint.

## Step 3 -  recover the vault instructions

Search for `X-Vault`:

```text
frame contains "X-Vault"
```

The relevant HTTP response to the breadcrumb host contains:

```text
X-Vault-Key: k3y_tr4c3_99
X-Vault-Channel: 2548
X-Vault-Target: UDP/9999 Payload Blocks
```

Other keys and channels are decoys.

## Step 4 -  select exact UDP blocks

Apply:

```text
ip.src == 192.168.1.200 && udp.srcport == 9999 && udp.dstport == 9999
```

This excludes source port 9998 and traffic from `192.168.1.248`. Copy the UDP payloads in capture order:

```text
c75c33b9970114265a2c5f
5a19484b6941460c500739
0a085252047ca14e551e
2aaa90a7997ea9c8125c
```

Concatenated:

```text
c75c33b9970114265a2c5f5a19484b6941460c5007390a085252047ca14e551e2aaa90a7997ea9c8125c
```

## Step 5 -  decrypt

Use continuous repeating-key XOR with ASCII key `k3y_tr4c3_99`. In CyberChef:

1. **From Hex**.
2. **XOR** with key `k3y_tr4c3_99` using UTF-8/ASCII key mode.
3. Do not restart the key at datagram boundaries.

The output has padding around the intact flag:

```text
isfcr{2654834f319a}
```

## Manual Wireshark workflow

- **Edit → Find Packet → String** is useful for checking false flags and locating `X-Vault`.
- Add `icmp.seq`, `udp.srcport`, `udp.dstport`, and `udp.payload` as columns.
- Copy a payload by right-clicking the UDP data field and choosing **Copy → Value**.

## TShark extraction

```bash
tshark -r 4e6c6473-fe3c-44d9-827d-51ad322d8523.pcap \
  -Y 'ip.src == 192.168.1.200 && udp.srcport == 9999 && udp.dstport == 9999' \
  -T fields -e frame.number -e udp.payload
```

## Conclusion

ICMP identifies the correct host, the HTTP vault message gives the key and target, and precise filtering separates genuine UDP blocks from deliberate decoys.
