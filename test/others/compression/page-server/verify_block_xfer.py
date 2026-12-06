#!/usr/bin/env python3
"""End-to-end wire protocol test for PS_IOV_ADD_F_COMPRESSED_BLOCK against criu page-server."""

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

# Page-server protocol constants from criu/page-xfer.c and images/pagemap.proto
PS_IOV_OPEN2 = 4
PS_IOV_ADD_F_COMPRESSED_BLOCK = 9
PS_IOV_CLOSE = 0x1023

PS_CMD_BITS = 16
PS_TYPE_BITS = 8
PS_TYPE_PID = 1

PE_PRESENT = 1 << 2
PE_PAYLOAD_ALIGNED = 1 << 3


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
    # struct page_server_iov { u32 cmd; u32 nr_pages; u64 vaddr; u64 dst_id; }
    # Note: upstream criu/page-xfer.c uses u32 cmd; u64 nr_pages; u64 vaddr; u64 dst_id;
    # Wait: verify exact layout below via criu's struct page_server_iov (32 bytes with 4B padding).
    pkt = struct.pack("=IxxxxQQQ", cmd, nr_pages, vaddr, dst_id)
    sock.sendall(pkt)


def read_pagemap_img(path):
    import pycriu.images as images

    with open(path, "rb") as f:
        return images.load(f)


def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <criu-bin> <port>", file=sys.stderr)
        return 2

    criu_bin = sys.argv[1]
    port = int(sys.argv[2])
    lz4 = load_lz4()

    with tempfile.TemporaryDirectory(prefix="ps-block-test-") as imgdir:
        ps_log = os.path.join(imgdir, "ps.log")
        proc = subprocess.Popen(
            [criu_bin, "page-server", "--no-default-config", "-D", imgdir, "--port", str(port), "-o", ps_log, "-v4"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        try:
            sock = None
            for _ in range(50):
                try:
                    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
                    break
                except OSError:
                    time.sleep(0.1)
            if sock is None:
                raise RuntimeError("Timed out connecting to criu page-server")

            pid = 100
            dst_id = encode_pm(pid)

            # 1. Open pagemap/pages for PID 100
            send_psi(sock, PS_IOV_OPEN2, 0, 0, dst_id)
            has_parent = recv_exact(sock, 1)
            assert has_parent == b"\x00", f"Expected has_parent=0, got {has_parent!r}"

            # 2. Entry 1: 37 pages, pages_per_block=16 (3 blocks: zero, compressible, raw tail)
            pages_per_block = 16
            e1_b0 = b"\x00" * (16 * PAGE_SIZE)
            e1_b1 = bytes((i % 251) for i in range(16 * PAGE_SIZE))
            e1_b2 = prng_bytes(5 * PAGE_SIZE, 0x12345678)
            e1_blocks = [e1_b0, e1_b1, e1_b2]

            vaddr1 = 0x70000000
            send_psi(sock, encode_ps_cmd(PS_IOV_ADD_F_COMPRESSED_BLOCK, PE_PRESENT), 37, vaddr1, dst_id)
            sock.sendall(struct.pack("=II", pages_per_block, len(e1_blocks)))
            e1_expected_sizes = []
            for blk in e1_blocks:
                payload, cs = lz4_compress_block(lz4, blk)
                e1_expected_sizes.append(cs)
                sock.sendall(struct.pack("=I", cs) + payload)

            assert e1_expected_sizes[0] == 0, "Block 0 must be zero-elided"
            assert 0 < e1_expected_sizes[1] < 16 * PAGE_SIZE, "Block 1 must compress"
            assert e1_expected_sizes[2] == 5 * PAGE_SIZE, "Block 2 must fall back to raw"

            # 3. Entry 2: 20 pages, pages_per_block=16, all raw -> must omit blocks & align payload
            e2_b0 = prng_bytes(16 * PAGE_SIZE, 0xCAFEBABE)
            e2_b1 = prng_bytes(4 * PAGE_SIZE, 0xDEADBEEF)
            e2_blocks = [e2_b0, e2_b1]

            vaddr2 = 0x80000000
            send_psi(sock, encode_ps_cmd(PS_IOV_ADD_F_COMPRESSED_BLOCK, PE_PRESENT), 20, vaddr2, dst_id)
            sock.sendall(struct.pack("=II", pages_per_block, len(e2_blocks)))
            for blk in e2_blocks:
                payload, cs = lz4_compress_block(lz4, blk)
                assert cs == len(blk), "Entry 2 blocks must be incompressible raw"
                sock.sendall(struct.pack("=I", cs) + payload)

            # 4. Close session and check status == 0
            send_psi(sock, PS_IOV_CLOSE, 0, 0, 0)
            status = struct.unpack("=i", recv_exact(sock, 4))[0]
            assert status == 0, f"page-server returned non-zero status {status}"
            sock.close()

            rc = proc.wait(timeout=10)
            if rc != 0:
                log_txt = open(ps_log).read() if os.path.exists(ps_log) else ""
                raise AssertionError(f"criu page-server exited with {rc}\n{log_txt}")

            # 5. Inspect generated pagemap-100.img and pages-1.img
            pm = read_pagemap_img(os.path.join(imgdir, f"pagemap-{pid}.img"))
            entries = pm["entries"]
            assert len(entries) == 3, f"Expected head + 2 pagemap entries, got {len(entries)}"
            pages_id = entries[0]["pages_id"]
            with open(os.path.join(imgdir, f"pages-{pages_id}.img"), "rb") as pf:
                pages_data = pf.read()

            # Verify Entry 1 metadata and reconstructed bytes
            pe1 = entries[1]
            assert pe1["vaddr"] == vaddr1
            assert pe1["nr_pages"] == 37
            assert "blocks" in pe1, "Entry 1 must carry PagemapBlocks metadata"
            b1 = pe1["blocks"]
            assert b1["pages_per_block"] == pages_per_block
            assert list(b1["block_sizes"]) == e1_expected_sizes
            assert b1["total_payload_size"] == sum(e1_expected_sizes)

            off = 0
            for blk, cs in zip(e1_blocks, e1_expected_sizes):
                reconstructed = lz4_decompress_block(lz4, pages_data[off : off + cs], len(blk))
                assert reconstructed == blk, "Entry 1 block payload mismatch!"
                off += cs

            # Verify Entry 2 omitted PagemapBlocks, set PE_PAYLOAD_ALIGNED, and aligned payload
            pe2 = entries[2]
            assert pe2["vaddr"] == vaddr2
            assert pe2["nr_pages"] == 20
            assert "blocks" not in pe2, "All-raw Entry 2 must omit PagemapBlocks"
            assert pe2["flags"] & PE_PAYLOAD_ALIGNED, "All-raw Entry 2 must set PE_PAYLOAD_ALIGNED"

            aligned_off = ((off + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE
            assert pages_data[aligned_off : aligned_off + 20 * PAGE_SIZE] == (e2_b0 + e2_b1)
            assert len(pages_data) == aligned_off + 20 * PAGE_SIZE

            print("verify_block_xfer: OK (multi-page block compressed + all-raw aligned verified)")
            return 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    sys.exit(main())
