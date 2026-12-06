#!/usr/bin/env python3
"""End-to-end wire protocol test for multi-stream page-server (TCP + TLS + error propagation)."""

import ctypes
import ctypes.util
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

PAGE_SIZE = 4096

# Control socket commands
PS_IOV_OPEN2 = 4
PS_IOV_ADD_F = 6
PS_IOV_STREAMS_INIT = 10
PS_IOV_STREAMS_SYNC = 11
PS_IOV_CLOSE = 0x1023

PS_CMD_BITS = 16
PS_TYPE_BITS = 8
PS_TYPE_PID = 1

PE_LAZY = 1 << 1
PE_PRESENT = 1 << 2
PE_PAYLOAD_ALIGNED = 1 << 3

# Multi-stream wire constants
PS_STREAM_MAGIC = 0x43525053
PS_STREAM_VERSION = 1
PS_DATA_SEQ_EOF = (1 << 64) - 1
PS_FRAME_COMPRESSED_NONE = 0
PS_FRAME_COMPRESSED_LZ4 = 1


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
    pkt = struct.pack("=IxxxxQQQ", cmd, nr_pages, vaddr, dst_id)
    sock.sendall(pkt)


def pack_stream_hello(session_id, stream_id):
    return struct.pack("<IIQII", PS_STREAM_MAGIC, PS_STREAM_VERSION, session_id, stream_id, 0)


def pack_frame_hdr(seq_no, dst_id, vaddr, nr_pages, flags, pages_per_block, nr_blocks, compressed, payload_bytes):
    return struct.pack(
        "<QQQQIIIIQ",
        seq_no,
        dst_id,
        vaddr,
        nr_pages,
        flags,
        pages_per_block,
        nr_blocks,
        compressed,
        payload_bytes,
    )


def build_compressed_frame(lz4, seq_no, dst_id, vaddr, raw_data, pages_per_block):
    assert len(raw_data) % PAGE_SIZE == 0
    nr_pages = len(raw_data) // PAGE_SIZE
    nr_blocks = (nr_pages + pages_per_block - 1) // pages_per_block
    sizes = []
    chunks = []
    for b in range(nr_blocks):
        start = b * pages_per_block * PAGE_SIZE
        end = min(len(raw_data), start + pages_per_block * PAGE_SIZE)
        comp, cs = lz4_compress_block(lz4, raw_data[start:end])
        sizes.append(cs)
        if cs > 0:
            chunks.append(comp)
    payload = struct.pack(f"<{nr_blocks}I", *sizes) + b"".join(chunks)
    hdr = pack_frame_hdr(
        seq_no,
        dst_id,
        vaddr,
        nr_pages,
        PE_PRESENT,
        pages_per_block,
        nr_blocks,
        PS_FRAME_COMPRESSED_LZ4,
        len(payload),
    )
    return hdr + payload, sizes


def build_raw_frame(seq_no, dst_id, vaddr, raw_data):
    assert len(raw_data) % PAGE_SIZE == 0
    nr_pages = len(raw_data) // PAGE_SIZE
    hdr = pack_frame_hdr(
        seq_no,
        dst_id,
        vaddr,
        nr_pages,
        PE_PRESENT,
        0,
        0,
        PS_FRAME_COMPRESSED_NONE,
        len(raw_data),
    )
    return hdr + raw_data


def build_eof_frame():
    return pack_frame_hdr(PS_DATA_SEQ_EOF, 0, 0, 0, 0, 0, 0, 0, 0)


def read_pagemap_img(path):
    import pycriu.images as images

    with open(path, "rb") as f:
        return images.load(f)


def connect_with_retry(port, ssl_ctx=None):
    for _ in range(60):
        try:
            raw = socket.create_connection(("127.0.0.1", port), timeout=10)
            if ssl_ctx is not None:
                return ssl_ctx.wrap_socket(raw, server_hostname="127.0.0.1")
            return raw
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"Timed out connecting to criu page-server on port {port}")


def make_tls_client_ctx(pki_dir):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=os.path.join(pki_dir, "cacert.pem"))
    ctx.load_cert_chain(
        certfile=os.path.join(pki_dir, "cert.pem"),
        keyfile=os.path.join(pki_dir, "key.pem"),
    )
    return ctx


def run_multistream_roundtrip(criu_bin, port, lz4, pki_dir=None):
    use_tls = pki_dir is not None
    label = "TLS" if use_tls else "TCP"
    ssl_ctx = make_tls_client_ctx(pki_dir) if use_tls else None

    with tempfile.TemporaryDirectory(prefix=f"ps-ms-{label.lower()}-") as imgdir:
        ps_log = os.path.join(imgdir, "ps.log")
        cmd = [
            criu_bin,
            "page-server",
            "--no-default-config",
            "-D",
            imgdir,
            "--port",
            str(port),
            "-o",
            ps_log,
            "-v4",
        ]
        if use_tls:
            cmd += [
                "--tls",
                "--tls-cacert",
                os.path.join(pki_dir, "cacert.pem"),
                "--tls-cert",
                os.path.join(pki_dir, "cert.pem"),
                "--tls-key",
                os.path.join(pki_dir, "key.pem"),
                "--tls-no-cn-verify",
            ]

        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            ctrl = connect_with_retry(port, ssl_ctx)

            nr_streams = 4
            session_id = 0x1122334455667788 if not use_tls else 0x8877665544332211
            send_psi(ctrl, PS_IOV_STREAMS_INIT, nr_streams, session_id, 0)
            ack = struct.unpack("=i", recv_exact(ctrl, 4))[0]
            assert ack == 0, f"[{label}] STREAMS_INIT ack failed: {ack}"

            # Connect K streams registering stream IDs out-of-order: [3, 1, 0, 2]
            data_socks = [None] * nr_streams
            for sid in (3, 1, 0, 2):
                s = connect_with_retry(port, ssl_ctx)
                s.sendall(pack_stream_hello(session_id, sid))
                data_socks[sid] = s

            ready = struct.unpack("=i", recv_exact(ctrl, 4))[0]
            assert ready == 0, f"[{label}] STREAMS_INIT ready failed: {ready}"

            pid = 200
            dst_id = encode_pm(pid)
            send_psi(ctrl, PS_IOV_OPEN2, 0, 0, dst_id)
            assert recv_exact(ctrl, 1) == b"\x00"

            # Build 8 frames (seq 0..7): mix of LZ4 multi-page, all-raw LZ4, and uncompressed
            base_vaddr = 0x50000000
            expected = []  # list of dicts describing expected pagemap entries in order
            packets_by_stream = [[] for _ in range(nr_streams)]

            for seq in range(8):
                vaddr = base_vaddr + seq * 0x100000
                if seq % 3 == 0:
                    # Multi-page compressed: zero + compressible + raw tail (21 pages, block=8)
                    raw = (
                        b"\x00" * (8 * PAGE_SIZE)
                        + bytes(((i + seq) % 241) for i in range(8 * PAGE_SIZE))
                        + prng_bytes(5 * PAGE_SIZE, 0x1000 + seq)
                    )
                    pkt, sizes = build_compressed_frame(lz4, seq, dst_id, vaddr, raw, 8)
                    expected.append(
                        {"kind": "lz4", "vaddr": vaddr, "raw": raw, "ppb": 8, "sizes": sizes, "all_raw": False}
                    )
                elif seq % 3 == 1:
                    # All-raw compressed -> must omit PagemapBlocks and set PE_PAYLOAD_ALIGNED
                    raw = prng_bytes(10 * PAGE_SIZE, 0x2000 + seq)
                    pkt, sizes = build_compressed_frame(lz4, seq, dst_id, vaddr, raw, 8)
                    assert all(sz == min(8, 10 - b * 8) * PAGE_SIZE for b, sz in enumerate(sizes))
                    expected.append(
                        {"kind": "lz4", "vaddr": vaddr, "raw": raw, "ppb": 8, "sizes": sizes, "all_raw": True}
                    )
                else:
                    # Uncompressed frame
                    raw = prng_bytes(6 * PAGE_SIZE, 0x3000 + seq)
                    pkt = build_raw_frame(seq, dst_id, vaddr, raw)
                    expected.append({"kind": "raw", "vaddr": vaddr, "raw": raw})

                packets_by_stream[seq % nr_streams].append((seq, pkt))

            # Deliberately send higher seq numbers BEFORE lower ones across concurrent threads!
            errors = []

            def sender(sid):
                try:
                    # Delay stream 0 slightly so seq 1,2,3,5,6,7 arrive before seq 0 & 4!
                    if sid == 0:
                        time.sleep(0.05)
                    for _, pkt in reversed(packets_by_stream[sid]):
                        data_socks[sid].sendall(pkt)
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=sender, args=(sid,)) for sid in range(nr_streams)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            assert not errors, f"[{label}] sender thread failed: {errors}"

            # Sync all 8 frames
            send_psi(ctrl, PS_IOV_STREAMS_SYNC, 8, 0, 0)
            sync_st = struct.unpack("=i", recv_exact(ctrl, 4))[0]
            assert sync_st == 0, f"[{label}] STREAMS_SYNC(8) failed: {sync_st}"

            # Interleave a control-channel lazy-only non-present entry
            lazy_vaddr = base_vaddr + 8 * 0x100000
            send_psi(ctrl, encode_ps_cmd(PS_IOV_ADD_F, PE_LAZY), 4, lazy_vaddr, dst_id)
            expected.append({"kind": "lazy", "vaddr": lazy_vaddr, "nr_pages": 4})

            # Send 2 more frames (seq 8, 9) out of order (9 on stream 3, then 8 on stream 2)
            raw8 = bytes((i % 199) for i in range(4 * PAGE_SIZE))
            pkt8, sizes8 = build_compressed_frame(lz4, 8, dst_id, base_vaddr + 9 * 0x100000, raw8, 4)
            raw9 = prng_bytes(3 * PAGE_SIZE, 0x9999)
            pkt9 = build_raw_frame(9, dst_id, base_vaddr + 10 * 0x100000, raw9)

            data_socks[3].sendall(pkt9)
            time.sleep(0.02)
            data_socks[2].sendall(pkt8)
            expected.append(
                {
                    "kind": "lz4",
                    "vaddr": base_vaddr + 9 * 0x100000,
                    "raw": raw8,
                    "ppb": 4,
                    "sizes": sizes8,
                    "all_raw": False,
                }
            )
            expected.append({"kind": "raw", "vaddr": base_vaddr + 10 * 0x100000, "raw": raw9})

            # Sync to 10
            send_psi(ctrl, PS_IOV_STREAMS_SYNC, 10, 0, 0)
            sync_st = struct.unpack("=i", recv_exact(ctrl, 4))[0]
            assert sync_st == 0, f"[{label}] STREAMS_SYNC(10) failed: {sync_st}"

            # Send EOF on all K streams and close them
            eof_pkt = build_eof_frame()
            for s in data_socks:
                s.sendall(eof_pkt)
                s.close()

            # Close control session
            send_psi(ctrl, PS_IOV_CLOSE, 0, 0, 0)
            close_st = struct.unpack("=i", recv_exact(ctrl, 4))[0]
            assert close_st == 0, f"[{label}] PS_IOV_CLOSE failed: {close_st}"
            ctrl.close()

            rc = proc.wait(timeout=10)
            if rc != 0:
                log_txt = open(ps_log).read() if os.path.exists(ps_log) else ""
                raise AssertionError(f"[{label}] criu page-server exited with {rc}\n{log_txt}")

            # Verify pagemap-200.img + pages-*.img in exact committed order
            pm = read_pagemap_img(os.path.join(imgdir, f"pagemap-{pid}.img"))
            entries = pm["entries"]
            assert len(entries) == 1 + len(expected), (
                f"[{label}] Expected {1 + len(expected)} entries, got {len(entries)}"
            )
            pages_id = entries[0]["pages_id"]
            with open(os.path.join(imgdir, f"pages-{pages_id}.img"), "rb") as pf:
                pages_data = pf.read()

            off = 0
            for idx, (pe, exp) in enumerate(zip(entries[1:], expected)):
                assert pe["vaddr"] == exp["vaddr"], (
                    f"[{label}] Entry {idx} vaddr mismatch: {hex(pe['vaddr'])} != {hex(exp['vaddr'])}"
                )
                if exp["kind"] == "lazy":
                    assert pe["nr_pages"] == exp["nr_pages"]
                    assert pe["flags"] == PE_LAZY
                    continue

                raw = exp["raw"]
                nr_pages = len(raw) // PAGE_SIZE
                assert pe["nr_pages"] == nr_pages

                if pe.get("flags", 0) & PE_PAYLOAD_ALIGNED:
                    off = ((off + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE

                if exp["kind"] == "raw":
                    assert "blocks" not in pe
                    assert pages_data[off : off + len(raw)] == raw, f"[{label}] Raw entry {idx} mismatch"
                    off += len(raw)
                elif exp["all_raw"]:
                    assert "blocks" not in pe, f"[{label}] All-raw entry {idx} should omit PagemapBlocks"
                    assert pe["flags"] & PE_PAYLOAD_ALIGNED
                    assert pages_data[off : off + len(raw)] == raw, f"[{label}] All-raw entry {idx} mismatch"
                    off += len(raw)
                else:
                    assert "blocks" in pe, f"[{label}] Compressed entry {idx} missing PagemapBlocks"
                    blks = pe["blocks"]
                    assert blks["pages_per_block"] == exp["ppb"]
                    assert list(blks["block_sizes"]) == exp["sizes"]
                    rebuilt = bytearray()
                    for b_idx, cs in enumerate(exp["sizes"]):
                        b_pages = min(exp["ppb"], nr_pages - b_idx * exp["ppb"])
                        rebuilt.extend(lz4_decompress_block(lz4, pages_data[off : off + cs], b_pages * PAGE_SIZE))
                        off += cs
                    assert bytes(rebuilt) == raw, f"[{label}] Compressed entry {idx} payload mismatch"

            assert off == len(pages_data), f"[{label}] Trailing bytes in pages image: {off} != {len(pages_data)}"
            print(f"verify_multistream ({label}, K=4 out-of-order + sync + lazy): OK")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def run_disconnect_error_test(criu_bin, port):
    """Verify abrupt data-stream disconnect fails STREAMS_SYNC cleanly without hanging."""
    with tempfile.TemporaryDirectory(prefix="ps-ms-err-") as imgdir:
        ps_log = os.path.join(imgdir, "ps.log")
        proc = subprocess.Popen(
            [
                criu_bin,
                "page-server",
                "--no-default-config",
                "-D",
                imgdir,
                "--port",
                str(port),
                "-o",
                ps_log,
                "-v4",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ctrl = connect_with_retry(port)
            session_id = 0xDEADBEEF00001234
            send_psi(ctrl, PS_IOV_STREAMS_INIT, 2, session_id, 0)
            assert struct.unpack("=i", recv_exact(ctrl, 4))[0] == 0

            s0 = connect_with_retry(port)
            s0.sendall(pack_stream_hello(session_id, 0))
            s1 = connect_with_retry(port)
            s1.sendall(pack_stream_hello(session_id, 1))
            assert struct.unpack("=i", recv_exact(ctrl, 4))[0] == 0

            dst_id = encode_pm(300)
            send_psi(ctrl, PS_IOV_OPEN2, 0, 0, dst_id)
            assert recv_exact(ctrl, 1) == b"\x00"

            # Send seq 1 on s1, omit seq 0, and drop s0 abruptly!
            s1.sendall(build_raw_frame(1, dst_id, 0x60000000, b"\x55" * PAGE_SIZE))
            s0.close()

            send_psi(ctrl, PS_IOV_STREAMS_SYNC, 2, 0, 0)
            ctrl.settimeout(5)
            try:
                status = struct.unpack("=i", recv_exact(ctrl, 4))[0]
                assert status != 0, "Expected non-zero sync status after stream disconnect"
            except EOFError:
                pass
            s1.close()
            ctrl.close()

            rc = proc.wait(timeout=10)
            assert rc != 0, f"Expected non-zero page-server exit code after abrupt stream drop, got {rc}"
            print("verify_multistream (mid-transfer disconnect error propagation): OK")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def main():
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <criu-bin> <base-port> <pki-dir>", file=sys.stderr)
        return 2

    criu_bin = sys.argv[1]
    base_port = int(sys.argv[2])
    pki_dir = sys.argv[3]
    lz4 = load_lz4()

    run_multistream_roundtrip(criu_bin, base_port, lz4, pki_dir=None)
    run_multistream_roundtrip(criu_bin, base_port + 1, lz4, pki_dir=pki_dir)
    run_disconnect_error_test(criu_bin, base_port + 2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
