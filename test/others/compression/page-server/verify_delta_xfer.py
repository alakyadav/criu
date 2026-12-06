#!/usr/bin/env python3
"""End-to-end wire protocol test for XOR-delta compressed blocks over criu page-server."""

import base64
import ctypes
import ctypes.util
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

PAGE_SIZE = 4096

PS_IOV_OPEN2 = 4
PS_IOV_STREAMS_INIT = 10
PS_IOV_STREAMS_SYNC = 11
PS_IOV_ADD_F_COMPRESSED_DELTA = 12
PS_IOV_CLOSE = 0x1023

PS_CMD_BITS = 16
PS_TYPE_BITS = 8
PS_TYPE_PID = 1

PE_PRESENT = 1 << 2
PE_PAYLOAD_ALIGNED = 1 << 3

PS_STREAM_MAGIC = 0x43525053
PS_STREAM_VERSION = 1
PS_DATA_SEQ_EOF = (1 << 64) - 1
PS_FRAME_COMPRESSED_LZ4_DELTA = 2


def encode_ps_cmd(cmd, flags=0):
    return (flags << PS_CMD_BITS) | cmd


def encode_pm(pid):
    return (pid << PS_TYPE_BITS) | PS_TYPE_PID


def load_lz4():
    libname = ctypes.util.find_library("lz4")
    if not libname:
        raise RuntimeError("liblz4 shared library not found")
    lib = ctypes.CDLL(libname)
    lib.LZ4_compress_fast.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
    ]
    lib.LZ4_compress_fast.restype = ctypes.c_int
    lib.LZ4_decompress_safe.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_int,
    ]
    lib.LZ4_decompress_safe.restype = ctypes.c_int
    return lib


def xor_bytes(a, b):
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))


def lz4_compress_block(lib, data):
    n = len(data)
    if all(b == 0 for b in data):
        return b"", 0
    cap = n + (n // 255) + 16
    dst = ctypes.create_string_buffer(cap)
    ret = lib.LZ4_compress_fast(data, dst, n, cap, 1)
    if ret <= 0 or ret >= (n * 7) // 8:
        return data, n
    return dst.raw[:ret], ret


def lz4_decompress_block(lib, payload, uncompressed_size):
    if len(payload) == 0:
        return b"\x00" * uncompressed_size
    if len(payload) == uncompressed_size:
        return payload
    dst = ctypes.create_string_buffer(uncompressed_size)
    ret = lib.LZ4_decompress_safe(payload, dst, len(payload), uncompressed_size)
    if ret != uncompressed_size:
        raise AssertionError(f"LZ4_decompress_safe failed: {ret} != {uncompressed_size}")
    return dst.raw


def prng_bytes(length, seed):
    out = bytearray(length)
    state = seed & 0xFFFFFFFF
    for i in range(length):
        state ^= (state << 13) & 0xFFFFFFFF
        state ^= (state >> 17) & 0xFFFFFFFF
        state ^= (state << 5) & 0xFFFFFFFF
        out[i] = (state >> 24) & 0xFF
    return bytes(out)


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"Short recv: got {len(buf)} of {n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def send_psi(sock, cmd, nr_pages, vaddr, dst_id):
    sock.sendall(struct.pack("=IxxxxQQQ", cmd, nr_pages, vaddr, dst_id))


def connect_with_retry(port):
    for _ in range(50):
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=10)
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"Timed out connecting to criu page-server on port {port}")


def read_pagemap_img(path):
    import pycriu.images as images

    with open(path, "rb") as f:
        return images.load(f)


def decode_delta_bitmap(val):
    if isinstance(val, bytes):
        return val
    if isinstance(val, str):
        return base64.b64decode(val)
    raise TypeError(f"Unexpected delta_bitmap type: {type(val)}")


def make_delta_blocks(lz4, parent_blocks, child_blocks):
    nr_blocks = len(child_blocks)
    bmap = bytearray((nr_blocks + 7) // 8)
    sizes = []
    payloads = []
    for i, (pblk, cblk) in enumerate(zip(parent_blocks, child_blocks)):
        plain_p, plain_cs = lz4_compress_block(lz4, cblk)
        xored = xor_bytes(cblk, pblk)
        delta_p, delta_cs = lz4_compress_block(lz4, xored)
        if delta_cs == 0 or (delta_cs < plain_cs and delta_cs <= (plain_cs * 7) // 8):
            bmap[i // 8] |= 1 << (i % 8)
            sizes.append(delta_cs)
            payloads.append(delta_p)
        else:
            sizes.append(plain_cs)
            payloads.append(plain_p)
    return bytes(bmap), sizes, payloads


def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <criu-bin> <port>", file=sys.stderr)
        return 2

    criu_bin = sys.argv[1]
    port = int(sys.argv[2])
    lz4 = load_lz4()

    # Build 3 blocks (pages_per_block=8, total 20 pages: 8 + 8 + 4):
    # - Block 0: 16 bytes mutated in high-entropy parent -> XOR+LZ4 wins huge!
    # - Block 1: identical to high-entropy parent -> 0-byte XOR delta!
    # - Block 2: completely overwritten unrelated high-entropy -> non-delta raw!
    ppb = 8
    p0 = prng_bytes(8 * PAGE_SIZE, 0x11111111)
    p1 = prng_bytes(8 * PAGE_SIZE, 0x22222222)
    p2 = prng_bytes(4 * PAGE_SIZE, 0x33333333)
    parent_blocks = [p0, p1, p2]

    c0 = bytearray(p0)
    for k in range(16):
        c0[4096 + k] ^= 0xAA
    c0 = bytes(c0)
    c1 = p1
    c2 = prng_bytes(4 * PAGE_SIZE, 0x99999999)
    child_blocks = [c0, c1, c2]

    bmap, sizes, payloads = make_delta_blocks(lz4, parent_blocks, child_blocks)
    assert bmap == bytes([0b011]), f"Expected delta bitmap 0b011, got {bmap!r}"
    assert 0 < sizes[0] < 1024, f"Expected tiny XOR+LZ4 delta for block 0, got {sizes[0]}"
    assert sizes[1] == 0, f"Expected 0-byte XOR delta for identical block 1, got {sizes[1]}"
    assert sizes[2] == 4 * PAGE_SIZE, f"Expected raw fallback for unrelated block 2, got {sizes[2]}"

    with tempfile.TemporaryDirectory(prefix="ps-delta-test-") as imgdir:
        ps_log = os.path.join(imgdir, "ps.log")
        proc = subprocess.Popen(
            [criu_bin, "page-server", "--no-default-config", "-D", imgdir, "--port", str(port), "-o", ps_log, "-v4"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ctrl = connect_with_retry(port)

            # Initialize 2 multi-stream data channels too so we verify BOTH single-stream
            # PS_IOV_ADD_F_COMPRESSED_DELTA and multi-stream PS_FRAME_COMPRESSED_LZ4_DELTA!
            session_id = 0x55667788AABBCCDD
            send_psi(ctrl, PS_IOV_STREAMS_INIT, 2, session_id, 0)
            assert struct.unpack("=i", recv_exact(ctrl, 4))[0] == 0
            s0 = connect_with_retry(port)
            s0.sendall(struct.pack("<IIQII", PS_STREAM_MAGIC, PS_STREAM_VERSION, session_id, 0, 0))
            s1 = connect_with_retry(port)
            s1.sendall(struct.pack("<IIQII", PS_STREAM_MAGIC, PS_STREAM_VERSION, session_id, 1, 0))
            assert struct.unpack("=i", recv_exact(ctrl, 4))[0] == 0

            pid = 400
            dst_id = encode_pm(pid)
            send_psi(ctrl, PS_IOV_OPEN2, 0, 0, dst_id)
            assert recv_exact(ctrl, 1) == b"\x00"

            # Entry 1: Single-stream PS_IOV_ADD_F_COMPRESSED_DELTA over control socket
            vaddr1 = 0x40000000
            send_psi(ctrl, encode_ps_cmd(PS_IOV_ADD_F_COMPRESSED_DELTA, PE_PRESENT), 20, vaddr1, dst_id)
            ctrl.sendall(struct.pack("=II", ppb, 3) + bmap)
            for cs, pl in zip(sizes, payloads):
                ctrl.sendall(struct.pack("=I", cs) + pl)

            # Barrier so the server finishes committing Entry 1 before multi-stream frames start
            send_psi(ctrl, PS_IOV_STREAMS_SYNC, 0, 0, 0)
            assert struct.unpack("=i", recv_exact(ctrl, 4))[0] == 0

            # Entry 2 (seq 0 on s0) & Entry 3 (seq 1 on s1, sent first!) via PS_FRAME_COMPRESSED_LZ4_DELTA
            vaddr2 = 0x41000000
            vaddr3 = 0x42000000
            ms_payload = struct.pack("<3I", *sizes) + bmap + b"".join(payloads)
            hdr1 = struct.pack(
                "<QQQQIIIIQ",
                1,
                dst_id,
                vaddr3,
                20,
                PE_PRESENT,
                ppb,
                3,
                PS_FRAME_COMPRESSED_LZ4_DELTA,
                len(ms_payload),
            )
            hdr0 = struct.pack(
                "<QQQQIIIIQ",
                0,
                dst_id,
                vaddr2,
                20,
                PE_PRESENT,
                ppb,
                3,
                PS_FRAME_COMPRESSED_LZ4_DELTA,
                len(ms_payload),
            )
            s1.sendall(hdr1 + ms_payload)
            time.sleep(0.02)
            s0.sendall(hdr0 + ms_payload)

            send_psi(ctrl, PS_IOV_STREAMS_SYNC, 2, 0, 0)
            assert struct.unpack("=i", recv_exact(ctrl, 4))[0] == 0

            eof = struct.pack("<QQQQIIIIQ", PS_DATA_SEQ_EOF, 0, 0, 0, 0, 0, 0, 0, 0)
            s0.sendall(eof)
            s1.sendall(eof)
            s0.close()
            s1.close()

            send_psi(ctrl, PS_IOV_CLOSE, 0, 0, 0)
            assert struct.unpack("=i", recv_exact(ctrl, 4))[0] == 0
            ctrl.close()

            rc = proc.wait(timeout=10)
            if rc != 0:
                log_txt = open(ps_log).read() if os.path.exists(ps_log) else ""
                raise AssertionError(f"criu page-server exited with {rc}\n{log_txt}")

            pm = read_pagemap_img(os.path.join(imgdir, f"pagemap-{pid}.img"))
            entries = pm["entries"]
            assert len(entries) == 4, f"Expected head + 3 entries, got {len(entries)}"
            pages_id = entries[0]["pages_id"]
            with open(os.path.join(imgdir, f"pages-{pages_id}.img"), "rb") as pf:
                pages_data = pf.read()

            off = 0
            for pe, exp_vaddr in zip(entries[1:], (vaddr1, vaddr2, vaddr3)):
                assert pe["vaddr"] == exp_vaddr
                assert pe["nr_pages"] == 20
                blks = pe["blocks"]
                assert blks["pages_per_block"] == ppb
                assert list(blks["block_sizes"]) == sizes
                got_bmap = decode_delta_bitmap(blks["delta_bitmap"])
                assert got_bmap == bmap, f"delta_bitmap mismatch: {got_bmap!r} != {bmap!r}"

                for bi, (pblk, cblk, cs) in enumerate(zip(parent_blocks, child_blocks, sizes)):
                    dec = lz4_decompress_block(lz4, pages_data[off : off + cs], len(cblk))
                    if got_bmap[bi // 8] & (1 << (bi % 8)):
                        dec = xor_bytes(dec, pblk)
                    assert dec == cblk, f"Reconstructed block {bi} mismatch!"
                    off += cs

            assert off == len(pages_data)
            print("verify_delta_xfer: OK (single-stream & multi-stream XOR-delta metadata + reconstruction verified)")
            return 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    sys.exit(main())
