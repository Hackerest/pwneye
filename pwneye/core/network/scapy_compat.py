from __future__ import annotations


def ensure_bpf_recursion_safe() -> None:
    """
    Work around Scapy's recursive BPF frame extraction.

    On macOS/BSD, L2bpfListenSocket.extract_frames() recursively calls itself
    once per packet in the captured BPF buffer. A burst of small frames can
    therefore hit Python's recursion limit and close the sniffer socket
    ("maximum recursion depth exceeded"). Replace it with an iterative version
    once per process.
    """
    try:
        import scapy.arch.bpf.supersocket as bpf_supersocket
    except Exception:
        return

    socket_class = getattr(bpf_supersocket, "L2bpfListenSocket", None)
    if socket_class is None:
        return
    current = getattr(socket_class, "extract_frames", None)
    if current is None or getattr(current, "_pwneye_iterative", False):
        return

    header_len = getattr(bpf_supersocket, "_bpf_hdr_len", 20)

    def extract_frames(self, bpf_buffer) -> None:
        data = bytes(bpf_buffer)
        total = len(data)
        offset = 0
        while total - offset >= header_len:
            bh_hdr = bpf_supersocket.bpf_hdr.from_buffer_copy(
                data[offset:offset + header_len]
            )
            if bh_hdr.bh_datalen == 0:
                break
            frame_start = offset + bh_hdr.bh_hdrlen
            frame_end = frame_start + bh_hdr.bh_caplen
            frame_str = data[frame_start:frame_end]
            if bpf_supersocket._NANOTIME:
                ts = bh_hdr.bh_tstamp.tv_sec + 1e-9 * bh_hdr.bh_tstamp.tv_nsec
            else:
                ts = bh_hdr.bh_tstamp.tv_sec + 1e-6 * bh_hdr.bh_tstamp.tv_usec
            self.received_frames.append((self.guessed_cls, frame_str, ts))
            end = self.bpf_align(bh_hdr.bh_hdrlen, bh_hdr.bh_caplen)
            offset += end
            if total - offset < header_len:
                break

    extract_frames._pwneye_iterative = True  # type: ignore[attr-defined]
    socket_class.extract_frames = extract_frames
