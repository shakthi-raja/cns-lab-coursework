#!/usr/bin/env python3
"""
MAVLink drone honeypot - low interaction decoy
Lab: Honeypot + Snort IDS/IPS
Student: Shakthi Raja G P   SRN: PES1UG25CS843

Listens on the two ports a real drone / autopilot normally exposes:
    UDP 14550  -> the link a ground control station (QGroundControl, MAVProxy) uses
    TCP 5760   -> the serial-over-TCP link that ArduPilot SITL and many companion
                  computers expose

Everything that arrives is written to a log file: when it arrived, who sent it,
which port it hit and the raw bytes. If the bytes look like MAVLink the header is
decoded so the log says which message the attacker sent.

The honeypot answers with a real MAVLink HEARTBEAT so that a scanner or a GCS
believes a quadrotor running ArduPilot is sitting there. It never executes any
command it receives, it only records it.
"""

import argparse
import binascii
import datetime
import os
import socket
import struct
import threading
import time

# ---------------------------------------------------------------- MAVLink bits

MAVLINK_V1_MAGIC = 0xFE          # start byte of a MAVLink 1 frame
MAVLINK_V2_MAGIC = 0xFD          # start byte of a MAVLink 2 frame

# msgid -> human readable name, only the ones that matter for this lab
MSG_NAMES = {
    0:   "HEARTBEAT",
    1:   "SYS_STATUS",
    4:   "PING",
    11:  "SET_MODE",
    20:  "PARAM_REQUEST_READ",
    21:  "PARAM_REQUEST_LIST",
    22:  "PARAM_VALUE",
    23:  "PARAM_SET",
    24:  "GPS_RAW_INT",
    30:  "ATTITUDE",
    33:  "GLOBAL_POSITION_INT",
    76:  "COMMAND_LONG",
    77:  "COMMAND_ACK",
    253: "STATUSTEXT",
}

# every MAVLink message has a per-message "CRC_EXTRA" byte that is mixed into the
# checksum, it stops a receiver from accepting a message whose definition differs
CRC_EXTRA = {0: 50, 76: 152}

# values used in the fake HEARTBEAT we send back
MAV_TYPE_QUADROTOR = 2
MAV_AUTOPILOT_ARDUPILOTMEGA = 3
MAV_MODE_FLAG_SAFETY_ARMED = 128
MAV_STATE_STANDBY = 3


def mavlink_crc(data, crc_extra):
    """CRC-16/MCRF4XX over the frame, with the message specific CRC_EXTRA byte
    appended at the end. This is exactly what the real protocol does, so a real
    ground station accepts the frames this honeypot produces."""
    crc = 0xFFFF
    for byte in bytes(data) + bytes([crc_extra]):
        tmp = byte ^ (crc & 0xFF)
        tmp = (tmp ^ (tmp << 4)) & 0xFF
        crc = ((crc >> 8) ^ (tmp << 8) ^ (tmp << 3) ^ (tmp >> 4)) & 0xFFFF
    return crc


def build_heartbeat(seq, sysid=1, compid=1):
    """Build one MAVLink 1 HEARTBEAT frame announcing a disarmed ArduPilot quad.

    Frame layout: FE | len | seq | sysid | compid | msgid | payload | crc_lo crc_hi
    The payload of HEARTBEAT is 9 bytes: custom_mode(4) type autopilot base_mode
    system_status mavlink_version.
    """
    payload = struct.pack(
        "<IBBBBB",
        0,                              # custom_mode
        MAV_TYPE_QUADROTOR,             # type
        MAV_AUTOPILOT_ARDUPILOTMEGA,    # autopilot
        0,                              # base_mode, 0 means disarmed
        MAV_STATE_STANDBY,              # system_status
        3,                              # mavlink_version
    )
    header = struct.pack("<BBBBB", len(payload), seq & 0xFF, sysid, compid, 0)
    crc = mavlink_crc(header + payload, CRC_EXTRA[0])
    return bytes([MAVLINK_V1_MAGIC]) + header + payload + struct.pack("<H", crc)


def decode_mavlink(data):
    """Pull the header fields out of whatever arrived. Returns a short string for
    the log. If the first byte is not a MAVLink magic byte we say so, because a
    port scanner sending junk is just as interesting as a valid frame."""
    if len(data) < 6:
        return "non-MAVLink (too short, %d bytes)" % len(data)

    magic = data[0]
    if magic == MAVLINK_V1_MAGIC and len(data) >= 8:
        plen, seq, sysid, compid, msgid = struct.unpack("<BBBBB", data[1:6])
        name = MSG_NAMES.get(msgid, "msgid %d" % msgid)
        return ("MAVLink v1 %s sysid=%d compid=%d seq=%d paylen=%d"
                % (name, sysid, compid, seq, plen))

    if magic == MAVLINK_V2_MAGIC and len(data) >= 12:
        plen, incompat, compat, seq, sysid, compid = struct.unpack("<BBBBBB", data[1:7])
        msgid = data[7] | (data[8] << 8) | (data[9] << 16)
        name = MSG_NAMES.get(msgid, "msgid %d" % msgid)
        return ("MAVLink v2 %s sysid=%d compid=%d seq=%d paylen=%d"
                % (name, sysid, compid, seq, plen))

    printable = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:40])
    return "non-MAVLink data, first bytes as text: %s" % printable


# ------------------------------------------------------------------- logging

class Logger:
    """One shared log file, written line by line and flushed immediately so the
    file is always current when we take a screenshot of it."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.fh = open(path, "a", buffering=1)

    def write(self, line):
        stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        text = "%s %s" % (stamp, line)
        with self.lock:
            self.fh.write(text + "\n")
            self.fh.flush()
        print(text, flush=True)


# ------------------------------------------------------------------ services

def udp_service(log, bind_ip, port, stop):
    """UDP 14550. A GCS just starts sending to this port, there is no handshake,
    so the first packet we see is already the attacker's traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_ip, port))
    sock.settimeout(1.0)
    log.write("[udp/%d] honeypot listening on %s:%d" % (port, bind_ip, port))

    peers = {}   # peer address -> sequence counter for the heartbeats we send it
    while not stop.is_set():
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            break

        log.write("[udp/%d] %d bytes from %s:%d | %s | hex=%s"
                  % (port, len(data), addr[0], addr[1],
                     decode_mavlink(data),
                     binascii.hexlify(data[:48]).decode()))

        # answer like a drone would, this is what makes the decoy convincing
        seq = peers.get(addr, 0)
        try:
            sock.sendto(build_heartbeat(seq), addr)
            peers[addr] = (seq + 1) & 0xFF
            log.write("[udp/%d] sent HEARTBEAT decoy reply to %s:%d"
                      % (port, addr[0], addr[1]))
        except OSError as exc:
            log.write("[udp/%d] reply to %s failed: %s" % (port, addr[0], exc))
    sock.close()


def tcp_client(log, conn, addr, port, stop):
    """One attacker connection on TCP 5760. We stream heartbeats at 1 Hz, the
    rate ArduPilot uses, and log every byte the attacker pushes at us."""
    conn.settimeout(1.0)
    seq = 0
    last_beat = 0.0
    log.write("[tcp/%d] connection opened from %s:%d" % (port, addr[0], addr[1]))
    try:
        while not stop.is_set():
            now = time.time()
            if now - last_beat >= 1.0:
                try:
                    conn.sendall(build_heartbeat(seq))
                except OSError:
                    break
                seq = (seq + 1) & 0xFF
                last_beat = now
            try:
                data = conn.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                break
            log.write("[tcp/%d] %d bytes from %s:%d | %s | hex=%s"
                      % (port, len(data), addr[0], addr[1],
                         decode_mavlink(data),
                         binascii.hexlify(data[:48]).decode()))
    finally:
        conn.close()
        log.write("[tcp/%d] connection closed from %s:%d" % (port, addr[0], addr[1]))


def tcp_service(log, bind_ip, port, stop):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_ip, port))
    srv.listen(8)
    srv.settimeout(1.0)
    log.write("[tcp/%d] honeypot listening on %s:%d" % (port, bind_ip, port))
    while not stop.is_set():
        try:
            conn, addr = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=tcp_client,
                         args=(log, conn, addr, port, stop),
                         daemon=True).start()
    srv.close()


def main():
    ap = argparse.ArgumentParser(description="MAVLink drone honeypot")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--udp-port", type=int, default=14550)
    ap.add_argument("--tcp-port", type=int, default=5760)
    ap.add_argument("--log", default="/home/seed/Downloads/cns/logs/honeypot.log")
    args = ap.parse_args()

    log = Logger(args.log)
    log.write("=" * 78)
    log.write("MAVLink honeypot starting | SRN PES1UG25CS843 | Shakthi Raja G P")
    log.write("decoy identity: ArduPilot quadrotor, system id 1, disarmed")
    log.write("=" * 78)

    stop = threading.Event()
    threads = [
        threading.Thread(target=udp_service,
                         args=(log, args.bind, args.udp_port, stop), daemon=True),
        threading.Thread(target=tcp_service,
                         args=(log, args.bind, args.tcp_port, stop), daemon=True),
    ]
    for t in threads:
        t.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log.write("honeypot shutting down on operator request")
        stop.set()
        time.sleep(1.5)


if __name__ == "__main__":
    main()
