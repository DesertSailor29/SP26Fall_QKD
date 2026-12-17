"""Eve on the classical channel: a man-in-the-middle proxy that understands the framing.

Alice connects to eve:5000 instead of bob:5000. Eve opens her own connection to bob:5000 and
forwards every frame in both directions. She serves one session and then exits.

The wire format (see app/krb.py): every frame is a 4-byte big-endian length and the bytes.
In each direction the first frame is the Kerberos handshake token (AP-REQ from Alice, AP-REP
from Bob). After that every signed message is two frames: the JSON data and its MIC.
Messages are counted per direction from 0:

    a2b 0 = bases       b2a 0 = Bob's bases
    a2b 1 = sample      b2a 1 = QBER and ACCEPT/ABORT decision
    a2b 2 = fingerprint b2a 2 = Bob's fingerprint and match

One message, chosen with --dir and --index, is attacked:

    none         forward everything (counts the frames)
    tamper-data  flip one bit in the JSON data
    tamper-mic   flip one bit in the MIC
    length       flip the lowest bit of the data frame's 4-byte length prefix
    replay       forward the message, then send it a second time
    reflect      send the message back to its sender instead of forwarding it
    drop         never forward it (the connection stays open)

    python3 /tests/eve_proxy.py --mode replay --dir a2b --index 0
"""

import argparse
import socket
import struct
import threading

MODES = ["none", "tamper-data", "tamper-mic", "length", "replay", "reflect", "drop"]


def log(text):
    print(f"[eve] {text}", flush=True)


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        try:
            chunk = sock.recv(n - len(data))
        except OSError:
            return None
        if not chunk:
            return None
        data += chunk
    return data


def read_frame(sock):
    header = recv_exact(sock, 4)
    if header is None:
        return None
    (length,) = struct.unpack("!I", header)
    return recv_exact(sock, length)


def flip_bit(data):
    """Flip the lowest bit of the middle byte."""
    i = len(data) // 2
    return data[:i] + bytes([data[i] ^ 0x01]) + data[i + 1:]


class Eve:
    def __init__(self, alice, bob, mode, direction, index):
        self.ends = {"a2b": (alice, bob), "b2a": (bob, alice)}
        self.mode, self.direction, self.index = mode, direction, index
        self.lock = threading.Lock()
        self.messages = {"a2b": 0, "b2a": 0}

    def send(self, sock, data, bad_length=False):
        length = len(data) ^ 1 if bad_length else len(data)
        with self.lock:
            try:
                sock.sendall(struct.pack("!I", length) + data)
            except OSError:
                pass

    def pump(self, d):
        src, dst = self.ends[d]
        token = read_frame(src)
        if token is not None:
            log(f"{d} handshake token, {len(token)} bytes, forwarded")
            self.send(dst, token)
            k = 0
            while True:
                data = read_frame(src)
                mic = read_frame(src) if data is not None else None
                if mic is None:
                    break
                self.handle(d, k, data, mic, src, dst)
                k += 1
            self.messages[d] = k
        # The sender closed: pass the close on, so the receiver sees it too.
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def handle(self, d, k, data, mic, src, dst):
        what = f"{d} message {k} ({len(data)} + {len(mic)} bytes)"
        if self.mode == "none" or (d, k) != (self.direction, self.index):
            log(f"{what} forwarded")
            self.send(dst, data)
            self.send(dst, mic)
        elif self.mode == "tamper-data":
            log(f"{what} ATTACK: one bit of the data flipped")
            self.send(dst, flip_bit(data))
            self.send(dst, mic)
        elif self.mode == "tamper-mic":
            log(f"{what} ATTACK: one bit of the MIC flipped")
            self.send(dst, data)
            self.send(dst, flip_bit(mic))
        elif self.mode == "length":
            log(f"{what} ATTACK: length prefix {len(data)} sent as {len(data) ^ 1}")
            self.send(dst, data, bad_length=True)
            self.send(dst, mic)
        elif self.mode == "replay":
            log(f"{what} ATTACK: forwarded, then sent again")
            for _ in range(2):
                self.send(dst, data)
                self.send(dst, mic)
        elif self.mode == "reflect":
            log(f"{what} ATTACK: sent back to its sender")
            self.send(src, data)
            self.send(src, mic)
        elif self.mode == "drop":
            log(f"{what} ATTACK: dropped")


def main():
    parser = argparse.ArgumentParser(description="Eve: MITM on the classical channel")
    parser.add_argument("--mode", choices=MODES, default="none")
    parser.add_argument("--dir", choices=["a2b", "b2a"], default="a2b")
    parser.add_argument("--index", type=int, default=0)
    parser.add_argument("--listen", type=int, default=5000)
    parser.add_argument("--bob", default="bob:5000")
    args = parser.parse_args()

    with socket.create_server(("", args.listen)) as server:
        log(f"listening on port {args.listen}, mode {args.mode} {args.dir} {args.index}")
        alice, _ = server.accept()
    host, port = args.bob.rsplit(":", 1)
    bob = socket.create_connection((host, int(port)))
    eve = Eve(alice, bob, args.mode, args.dir, args.index)
    threads = [threading.Thread(target=eve.pump, args=(d,)) for d in ("a2b", "b2a")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    alice.close()
    bob.close()
    log(f"SUMMARY signed messages a2b={eve.messages['a2b']} b2a={eve.messages['b2a']}")


if __name__ == "__main__":
    main()
