import io
import ipaddress
import queue
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from scapy.all import IP, TCP, UDP, Raw

from pwneye.cli.parser import parse_args
from pwneye.core import engine
from pwneye.core.network import arp, rtsp_mitm
from pwneye.core.types import ExitCode, RtspAttempt
from pwneye.core.storage import media


def parse_intercept(*options):
    with patch("sys.argv", ["pwneye", *options]):
        return parse_args(Mock())


class InterceptionParserTests(unittest.TestCase):
    def test_intercept_options(self):
        args = parse_intercept(
            "-t", "192.0.2.5", "--intercept", "--viewer", "*", "-i", "en0", "--mirror"
        )
        self.assertTrue(args.intercept)
        self.assertEqual(args.viewer, "*")
        self.assertEqual(args.interface, "en0")

    def test_intercept_requires_target_and_viewer(self):
        for options in (
            ("--intercept", "--viewer", "*"),
            ("-t", "192.0.2.5", "--intercept"),
            ("-t", "192.0.2.5", "--viewer", "*"),
            ("-t", "192.0.2.5", "--intercept", "--viewer", "not a host"),
        ):
            with self.assertRaises(SystemExit), patch("sys.stdout", io.StringIO()), patch(
                "sys.stderr", io.StringIO()
            ):
                parse_intercept(*options)

    def test_interface_requires_intercept(self):
        with self.assertRaises(SystemExit), patch("sys.stdout", io.StringIO()), patch(
            "sys.stderr", io.StringIO()
        ):
            parse_intercept("-t", "192.0.2.5", "-i", "en0")

    def test_force_reconnect_requires_intercept(self):
        args = parse_intercept(
            "-t", "192.0.2.5", "--intercept", "--viewer", "*", "--mirror",
            "--force-reconnect",
        )
        self.assertTrue(args.force_reconnect)
        with self.assertRaises(SystemExit), patch("sys.stdout", io.StringIO()), patch(
            "sys.stderr", io.StringIO()
        ):
            parse_intercept(
                "-t", "192.0.2.5", "--viewer", "*", "--mirror", "--force-reconnect"
            )

    def test_capture_and_mirror_options(self):
        capture = parse_intercept(
            "-t", "192.0.2.5", "--intercept", "--viewer", "*", "--capture-creds"
        )
        self.assertTrue(capture.capture_creds)
        self.assertFalse(capture.mirror)
        mirror = parse_intercept(
            "-t", "192.0.2.5", "--intercept", "--viewer", "*", "--mirror"
        )
        self.assertTrue(mirror.mirror)
        self.assertFalse(mirror.capture_creds)

    def test_unquoted_viewer_star_shell_expansion_is_normalized(self):
        import os
        from pathlib import Path as PathType
        with tempfile.TemporaryDirectory() as directory:
            entries = []
            for name in ("README.md", "pwneye.py", "tests"):
                path = PathType(directory) / name
                if name == "tests":
                    path.mkdir()
                else:
                    path.write_text("x", encoding="utf-8")
                entries.append(name)
            previous = os.getcwd()
            try:
                os.chdir(directory)
                with patch(
                    "sys.argv",
                    ["pwneye", "-t", "192.0.2.5", "--intercept", "--viewer", *entries, "--mirror"],
                ):
                    args = parse_args(Mock())
            finally:
                os.chdir(previous)
        self.assertEqual(args.viewer, "*")

    def test_capture_creds_and_mirror_validation(self):
        invalid_options = (
            ("-t", "192.0.2.5", "--capture-creds"),
            ("-t", "192.0.2.5", "--mirror"),
            ("-t", "192.0.2.5", "--viewer", "*", "--capture-creds"),
            ("-t", "192.0.2.5", "--viewer", "*", "--mirror"),
            (
                "-t", "192.0.2.5", "--intercept", "--viewer", "*",
                "--capture-creds", "--mirror",
            ),
            (
                "-t", "192.0.2.5", "--intercept", "--viewer", "*",
                "--capture-creds", "--snapshot",
            ),
            ("-t", "192.0.2.5", "--intercept", "--viewer", "*"),
            ("-t", "192.0.2.5", "--intercept", "--viewer", "*", "-p", "admin"),
            ("-t", "192.0.2.5", "--intercept", "--viewer", "*", "-u", "admin"),
        )
        for options in invalid_options:
            with self.assertRaises(SystemExit), patch("sys.stdout", io.StringIO()), patch(
                "sys.stderr", io.StringIO()
            ):
                parse_intercept(*options)


class ArpTests(unittest.TestCase):
    def setUp(self):
        self.interface = arp.ArpInterface(
            name="en0",
            ipv4="192.0.2.10",
            prefixlen=24,
            mac="aa:aa:aa:aa:aa:aa",
            subnet=ipaddress.IPv4Network("192.0.2.0/24"),
        )

    def test_build_pair_entries_is_full_duplex(self):
        entries = arp.build_pair_entries(
            [self.interface],
            "192.0.2.5",
            "bb:bb:bb:bb:bb:bb",
            "192.0.2.9",
            "cc:cc:cc:cc:cc:cc",
        )
        self.assertEqual(len(entries), 2)
        self.assertIn(
            arp.ArpPoisonEntry(
                "en0", "192.0.2.9", "cc:cc:cc:cc:cc:cc",
                "192.0.2.5", "bb:bb:bb:bb:bb:bb",
            ),
            entries,
        )
        self.assertIn(
            arp.ArpPoisonEntry(
                "en0", "192.0.2.5", "bb:bb:bb:bb:bb:bb",
                "192.0.2.9", "cc:cc:cc:cc:cc:cc",
            ),
            entries,
        )

    def test_all_viewer_entries_skip_camera_and_self(self):
        entries = arp.build_all_viewer_entries(
            self.interface,
            "192.0.2.5",
            "bb:bb:bb:bb:bb:bb",
            {
                "192.0.2.5": "bb:bb:bb:bb:bb:bb",
                "192.0.2.10": "aa:aa:aa:aa:aa:aa",
                "192.0.2.9": "cc:cc:cc:cc:cc:cc",
            },
        )
        self.assertEqual(len(entries), 2)

    def test_neighbor_cache_lookup_is_used_by_resolve_mac(self):
        with patch.object(arp, "lookup_neighbor_mac", return_value="bb:bb:bb:bb:bb:bb"), \
             patch.object(arp, "srp1") as probe:
            self.assertEqual(
                arp.resolve_mac(self.interface, "192.0.2.5"),
                "bb:bb:bb:bb:bb:bb",
            )
        probe.assert_not_called()

    def test_normalize_mac_pads_short_groups(self):
        self.assertEqual(
            arp._normalize_mac("0:1a:2b:3c:4d:5e"),
            "00:1a:2b:3c:4d:5e",
        )
        self.assertIsNone(arp._normalize_mac("00:00:00:00:00:00"))

    def test_send_tcp_reset_builds_spoofed_rst(self):
        with patch.object(arp, "sendp") as sendp:
            self.assertTrue(arp.send_tcp_reset(
                interface_name="en0",
                src_mac="aa:aa:aa:aa:aa:aa",
                dst_mac="cc:cc:cc:cc:cc:cc",
                src_ip="192.0.2.5",
                dst_ip="192.0.2.9",
                src_port=554,
                dst_port=50000,
                seq=1234,
            ))
        sendp.assert_called_once()
        packet = sendp.call_args.args[0]
        self.assertEqual(packet[arp.IP].src, "192.0.2.5")
        self.assertEqual(packet[arp.TCP].flags, "R")
        self.assertEqual(packet[arp.TCP].seq, 1234)

    def test_spoofer_set_entries_restores_removed_entries(self):
        spoofer = arp.ArpSpoofer([self.interface])
        first = arp.ArpPoisonEntry(
            "en0", "192.0.2.9", "cc:cc:cc:cc:cc:cc",
            "192.0.2.5", "bb:bb:bb:bb:bb:bb",
        )
        second = arp.ArpPoisonEntry(
            "en0", "192.0.2.5", "bb:bb:bb:bb:bb:bb",
            "192.0.2.9", "cc:cc:cc:cc:cc:cc",
        )
        third = arp.ArpPoisonEntry(
            "en0", "192.0.2.20", "dd:dd:dd:dd:dd:dd",
            "192.0.2.5", "bb:bb:bb:bb:bb:bb",
        )
        with patch.object(arp, "sendp") as sendp, patch.object(arp.time, "sleep"):
            spoofer.set_entries([first, second, third])
            sendp.reset_mock()
            spoofer.set_entries([first, second])
        restored_packets = [call.args[0] for call in sendp.call_args_list]
        self.assertTrue(
            any(
                packet[arp.ARP].hwsrc == "bb:bb:bb:bb:bb:bb"
                and packet[arp.ARP].psrc == "192.0.2.5"
                for packet in restored_packets
            )
        )
        # Background restoration of unrelated hosts uses only our station
        # Ethernet source (no forged-source frames that could confuse AP/switch
        # MAC learning). Full restore also sends targeted legitimate-source
        # frames for clients that validate Ethernet src == ARP sender MAC.
        for packet in restored_packets:
            if packet.haslayer(arp.ARP):
                self.assertEqual(packet[arp.Ether].src, self.interface.mac)
        with patch.object(arp, "sendp") as sendp:
            spoofer._restore_entries([first], repeats=1)
        sources = {
            call.args[0][arp.Ether].src
            for call in sendp.call_args_list
        }
        self.assertIn(self.interface.mac, sources)
        self.assertIn("bb:bb:bb:bb:bb:bb", sources)


    def test_arp_watcher_answers_requests_even_for_known_entries(self):
        spoofer = arp.ArpSpoofer([self.interface])
        first = arp.ArpPoisonEntry(
            "en0", "192.0.2.9", "cc:cc:cc:cc:cc:cc",
            "192.0.2.5", "bb:bb:bb:bb:bb:bb",
        )
        second = arp.ArpPoisonEntry(
            "en0", "192.0.2.5", "bb:bb:bb:bb:bb:bb",
            "192.0.2.9", "cc:cc:cc:cc:cc:cc",
        )
        spoofer.set_entries([first, second])
        spoofer._watch_camera_ip = "192.0.2.5"
        spoofer._watch_camera_mac = "bb:bb:bb:bb:bb:bb"
        spoofer._watch_viewer_ip = "192.0.2.9"
        spoofer._watch_viewer_mac = "cc:cc:cc:cc:cc:cc"
        request = (
            arp.Ether(src="cc:cc:cc:cc:cc:cc", dst="ff:ff:ff:ff:ff:ff")
            / arp.ARP(
                op=1,
                hwsrc="cc:cc:cc:cc:cc:cc",
                psrc="192.0.2.9",
                hwdst="00:00:00:00:00:00",
                pdst="192.0.2.5",
            )
        )
        with patch.object(arp, "sendp") as sendp:
            spoofer._handle_arp_packet(request)
        self.assertGreaterEqual(sendp.call_count, 2)
        poisons = [call.args[0] for call in sendp.call_args_list]
        self.assertTrue(any(
            packet[arp.ARP].psrc == "192.0.2.5"
            and packet[arp.ARP].hwsrc == self.interface.mac
            and packet[arp.Ether].dst == "cc:cc:cc:cc:cc:cc"
            for packet in poisons
        ))


class RtspMitmTests(unittest.TestCase):
    def test_digest_authorization_emits_captured_material_only(self):
        interceptor, events = self._make_interceptor()
        interceptor._handle_authorization(
            authorization=(
                'Digest username="admin", realm="cam", nonce="abc", '
                'uri="rtsp://192.0.2.5:554/live", response="deadbeef", '
                'algorithm="MD5"'
            ),
            method="DESCRIBE",
            url="rtsp://192.0.2.5:554/live",
            stream_url="rtsp://192.0.2.5:554/live",
            headers={},
            client_ip="192.0.2.9",
        )
        captured = []
        while not events.empty():
            captured.append(events.get())
        self.assertEqual([event["type"] for event in captured], ["digest_captured"])
        event = captured[0]
        self.assertEqual(event["username"], "admin")
        self.assertEqual(event["realm"], "cam")
        self.assertEqual(event["nonce"], "abc")
        self.assertEqual(event["response"], "deadbeef")
        self.assertEqual(event["uri"], "rtsp://192.0.2.5:554/live")
        self.assertEqual(event["viewer_ip"], "192.0.2.9")

    def test_local_sdp_rewrites_address_and_ports(self):
        sdp = (
            "v=0\r\no=- 0 0 IN IP4 192.0.2.5\r\ns=test\r\nt=0 0\r\n"
            "c=IN IP4 192.0.2.5\r\nm=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\na=control:track1\r\n"
        )
        local = rtsp_mitm.build_local_sdp(sdp, [40000])
        self.assertEqual(local.count("c=IN IP4 127.0.0.1"), 1)
        self.assertIn("m=video 40000 RTP/AVP 96", local)
        self.assertNotIn("a=control", local)

    def _make_interceptor(self):
        events = queue.Queue()
        interceptor = rtsp_mitm.RtspInterceptor(
            interface_names=["en0"],
            camera_ip="192.0.2.5",
            viewer_ip="192.0.2.9",
            events=events,
        )
        return interceptor, events

    @staticmethod
    def _tcp(src, dst, sport, dport, seq, payload):
        return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, seq=seq, flags="PA") / Raw(load=payload)

    @staticmethod
    def _rtp_h264(payload=b"video", *, timestamp=0, nal_type=5, marker=True):
        rtp_header = (
            bytes([0x80, 96 | (0x80 if marker else 0), 0, 1])
            + int(timestamp).to_bytes(4, "big")
            + b"\x00\x00\x00\x01"
        )
        return rtp_header + bytes([nal_type]) + payload

    def test_force_disconnect_tracks_pure_ack_reverse_flow(self):
        interceptor, _events = self._make_interceptor()
        # Camera->viewer interleaved media starts midstream.
        rtp = self._rtp_h264(b"video", timestamp=1, nal_type=5)
        frame = b"$" + bytes([0]) + len(rtp).to_bytes(2, "big") + rtp
        interceptor._on_packet(
            self._tcp("192.0.2.5", "192.0.2.9", 554, 50000, 100, frame)
        )
        # Viewer->camera pure ACK carries no payload but tracks its TCP seq.
        ack = IP(src="192.0.2.9", dst="192.0.2.5") / TCP(
            sport=50000, dport=554, seq=9000, ack=100 + len(frame), flags="A"
        )
        interceptor._on_packet(ack)
        resets = interceptor.force_disconnect("192.0.2.9")
        by_src = {item["src_ip"]: item for item in resets}
        self.assertIn("192.0.2.5", by_src)
        self.assertIn("192.0.2.9", by_src)
        self.assertEqual(by_src["192.0.2.5"]["seq"], 100 + len(frame))
        self.assertEqual(by_src["192.0.2.9"]["seq"], 9000)

    def test_new_syn_emits_connect_event_and_protects_reconnect(self):
        interceptor, events = self._make_interceptor()
        syn = IP(src="192.0.2.9", dst="192.0.2.5") / TCP(
            sport=50123, dport=554, seq=700, flags="S"
        )
        interceptor._on_packet(syn)
        captured = []
        while not events.empty():
            captured.append(events.get())
        self.assertTrue(any(
            event.get("type") == "connect"
            and event.get("client_ip") == "192.0.2.9"
            and event.get("camera_ip") == "192.0.2.5"
            for event in captured
        ))
        self.assertTrue(interceptor.handshake_in_progress("192.0.2.9"))
        self.assertEqual(interceptor.force_disconnect("192.0.2.9"), [])

    def test_force_disconnect_does_not_clobber_active_handshake(self):
        interceptor, _events = self._make_interceptor()
        request = b"DESCRIBE rtsp://192.0.2.5:554/live RTSP/1.0\r\nCSeq: 1\r\n\r\n"
        interceptor._on_packet(
            self._tcp("192.0.2.9", "192.0.2.5", 50000, 554, 1, request)
        )
        self.assertEqual(interceptor.force_disconnect("192.0.2.9"), [])
        self.assertIn(("192.0.2.9", "192.0.2.5", 50000), interceptor._sessions)

    def test_udp_session_mirrors_rtp_and_emits_stream_event(self):
        interceptor, events = self._make_interceptor()
        url = "rtsp://192.0.2.5:554/live"
        sdp = (
            "v=0\r\no=- 0 0 IN IP4 192.0.2.5\r\ns=test\r\nt=0 0\r\n"
            "c=IN IP4 192.0.2.5\r\nm=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\na=control:track1\r\n"
        )
        body = sdp.encode()
        interceptor._on_packet(self._tcp(
            "192.0.2.9", "192.0.2.5", 50000, 554, 1,
            f"DESCRIBE {url} RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode(),
        ))
        response = (
            f"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: {len(body)}\r\n\r\n"
        ).encode() + body
        interceptor._on_packet(self._tcp(
            "192.0.2.5", "192.0.2.9", 554, 50000, 1, response,
        ))
        setup = (
            f"SETUP {url}/track1 RTSP/1.0\r\nCSeq: 2\r\n"
            "Transport: RTP/AVP;unicast;client_port=6000-6001\r\n\r\n"
        ).encode()
        interceptor._on_packet(self._tcp(
            "192.0.2.9", "192.0.2.5", 50000, 554, 1 + len(response), setup,
        ))
        setup_response = (
            "RTSP/1.0 200 OK\r\nCSeq: 2\r\n"
            "Transport: RTP/AVP;unicast;client_port=6000-6001;"
            "server_port=7000-7001;ssrc=1234\r\n\r\n"
        ).encode()
        interceptor._on_packet(self._tcp(
            "192.0.2.5", "192.0.2.9", 554, 50000, 1 + len(response), setup_response,
        ))
        rtp = self._rtp_h264(b"video", timestamp=0, nal_type=5)
        interceptor._on_packet(
            IP(src="192.0.2.5", dst="192.0.2.9") / UDP(sport=7000, dport=6000) / Raw(load=rtp)
        )
        session = list(interceptor._sessions.values())[0]
        self.assertIsNotNone(session.sdp_path)
        self.assertTrue(Path(session.sdp_path).exists())
        event_types = []
        stream_event = None
        while not events.empty():
            event = events.get()
            event_types.append(event["type"])
            if event["type"] == "stream":
                stream_event = event
        self.assertIn("stream", event_types)
        self.assertIsNotNone(stream_event)
        self.assertEqual(stream_event["viewer_ip"], "192.0.2.9")
        self.assertIn(f"m=video {session.tracks[0].local_port}", Path(session.sdp_path).read_text())
        self.assertFalse(session.mirror_active)
        self.assertEqual(len(session.prebuffer), 1)

        import socket
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.settimeout(0.1)
        receiver.bind(("127.0.0.1", session.tracks[0].local_port))
        rtp2 = self._rtp_h264(b"video2", timestamp=3000, nal_type=1)
        interceptor._on_packet(
            IP(src="192.0.2.5", dst="192.0.2.9") / UDP(sport=7000, dport=6000) / Raw(load=rtp2)
        )
        with self.assertRaises(socket.timeout):
            receiver.recvfrom(2048)
        self.assertEqual(len(session.prebuffer), 2)

        self.assertTrue(interceptor.activate_mirror(session.key))
        buffered = [receiver.recvfrom(2048)[0] for _ in range(2)]
        self.assertEqual(buffered, [rtp, rtp2])
        rtp3 = self._rtp_h264(b"video3", timestamp=6000, nal_type=1)
        interceptor._on_packet(
            IP(src="192.0.2.5", dst="192.0.2.9") / UDP(sport=7000, dport=6000) / Raw(load=rtp3)
        )
        self.assertEqual(receiver.recvfrom(2048)[0], rtp3)
        receiver.close()
        interceptor.shutdown()

    def test_consumer_source_fans_out_to_additional_local_port(self):
        interceptor, events = self._make_interceptor()
        url = "rtsp://192.0.2.5:554/live"
        sdp = (
            "v=0\r\no=- 0 0 IN IP4 192.0.2.5\r\ns=test\r\nt=0 0\r\n"
            "c=IN IP4 192.0.2.5\r\nm=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\na=control:track1\r\n"
        )
        req_seq = 1
        resp_seq = 1

        def send_tcp(src, dst, sport, dport, seq, payload):
            interceptor._on_packet(self._tcp(src, dst, sport, dport, seq, payload))

        describe = f"DESCRIBE {url} RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode()
        send_tcp("192.0.2.9", "192.0.2.5", 50000, 554, req_seq, describe)
        req_seq += len(describe)
        body = sdp.encode()
        response = (
            f"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: {len(body)}\r\n\r\n"
        ).encode() + body
        send_tcp("192.0.2.5", "192.0.2.9", 554, 50000, resp_seq, response)
        resp_seq += len(response)
        setup = (
            f"SETUP {url}/track1 RTSP/1.0\r\nCSeq: 2\r\n"
            "Transport: RTP/AVP;unicast;client_port=6000-6001\r\n\r\n"
        ).encode()
        send_tcp("192.0.2.9", "192.0.2.5", 50000, 554, req_seq, setup)
        req_seq += len(setup)
        setup_response = (
            "RTSP/1.0 200 OK\r\nCSeq: 2\r\n"
            "Transport: RTP/AVP;unicast;client_port=6000-6001;"
            "server_port=7000-7001;ssrc=1234\r\n\r\n"
        ).encode()
        send_tcp("192.0.2.5", "192.0.2.9", 554, 50000, resp_seq, setup_response)
        resp_seq += len(setup_response)

        rtp = bytes([0x80, 96, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1]) + b"video"
        interceptor._on_packet(
            IP(src="192.0.2.5", dst="192.0.2.9") / UDP(sport=7000, dport=6000) / Raw(load=rtp)
        )
        session = list(interceptor._sessions.values())[0]
        aux_path = interceptor.create_consumer_source(session.key, "snapshot0")
        self.assertIsNotNone(aux_path)
        self.assertTrue(Path(aux_path).exists())
        aux_sink = session.sinks[-1]
        aux_port = aux_sink.ports[0]
        self.assertNotEqual(aux_port, session.tracks[0].local_port)

        receiver = __import__("socket").socket(__import__("socket").AF_INET, __import__("socket").SOCK_DGRAM)
        receiver.settimeout(1)
        receiver.bind(("127.0.0.1", aux_port))
        interceptor._on_packet(
            IP(src="192.0.2.5", dst="192.0.2.9") / UDP(sport=7000, dport=6000) / Raw(load=rtp)
        )
        self.assertEqual(receiver.recvfrom(2048)[0], rtp)
        receiver.close()
        interceptor.shutdown()
        self.assertFalse(Path(aux_path).exists())

    def test_external_peer_midstream_media_is_ignored(self):
        events = queue.Queue()
        interceptor = rtsp_mitm.RtspInterceptor(
            interface_names=["en0"],
            camera_ip="192.0.2.5",
            viewer_ip=None,
            local_subnet="192.0.2.0/24",
            ignored_ips={"192.0.2.1", "192.0.2.10"},
            events=events,
        )
        rtp = self._rtp_h264(b"cloud", timestamp=1, nal_type=5)
        frame = b"$" + bytes([0]) + len(rtp).to_bytes(2, "big") + rtp
        interceptor._on_packet(
            self._tcp("192.0.2.5", "203.0.113.108", 554, 54000, 1, frame)
        )
        # Peer in the local subnet but matching the gateway/ignored IP is
        # filtered as well.
        interceptor._on_packet(
            self._tcp("192.0.2.5", "192.0.2.1", 554, 54001, 1, frame)
        )
        captured = []
        while not events.empty():
            captured.append(events.get())
        self.assertEqual(captured, [])

    def test_activation_flushes_buffered_rtp_without_delay(self):
        interceptor, events = self._make_interceptor()
        url = "rtsp://192.0.2.5:554/live"
        sdp = (
            "v=0\r\no=- 0 0 IN IP4 192.0.2.5\r\ns=test\r\nt=0 0\r\n"
            "c=IN IP4 192.0.2.5\r\nm=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\na=control:track1\r\n"
        )
        def tcp(src, dst, sport, dport, seq, payload):
            interceptor._on_packet(self._tcp(src, dst, sport, dport, seq, payload))
        req_seq = 1
        resp_seq = 1
        describe = f"DESCRIBE {url} RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode()
        tcp("192.0.2.9", "192.0.2.5", 50000, 554, req_seq, describe)
        req_seq += len(describe)
        body = sdp.encode()
        response = (
            f"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: {len(body)}\r\n\r\n"
        ).encode() + body
        tcp("192.0.2.5", "192.0.2.9", 554, 50000, resp_seq, response)
        resp_seq += len(response)
        setup = (
            f"SETUP {url}/track1 RTSP/1.0\r\nCSeq: 2\r\n"
            "Transport: RTP/AVP;unicast;client_port=6000-6001;server_port=7000-7001\r\n\r\n"
        ).encode()
        tcp("192.0.2.9", "192.0.2.5", 50000, 554, req_seq, setup)
        req_seq += len(setup)
        setup_response = (
            "RTSP/1.0 200 OK\r\nCSeq: 2\r\n"
            "Transport: RTP/AVP;unicast;client_port=6000-6001;"
            "server_port=7000-7001;ssrc=1234\r\n\r\n"
        ).encode()
        tcp("192.0.2.5", "192.0.2.9", 554, 50000, resp_seq, setup_response)
        resp_seq += len(setup_response)
        import socket

        def send_udp(payload):
            interceptor._on_packet(
                IP(src="192.0.2.5", dst="192.0.2.9")
                / UDP(sport=7000, dport=6000)
                / Raw(load=payload)
            )

        idr = self._rtp_h264(b"idr", timestamp=0, nal_type=5)
        late = self._rtp_h264(b"p", timestamp=900000, nal_type=1)
        send_udp(idr)
        send_udp(late)
        session = list(interceptor._sessions.values())[0]
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.settimeout(0.5)
        receiver.bind(("127.0.0.1", session.tracks[0].local_port))
        try:
            self.assertTrue(interceptor.activate_mirror(session.key))
            self.assertEqual(receiver.recvfrom(2048)[0], idr)
            self.assertEqual(receiver.recvfrom(2048)[0], late)
            live = self._rtp_h264(b"live", timestamp=900300, nal_type=1)
            send_udp(live)
            self.assertEqual(receiver.recvfrom(2048)[0], live)
        finally:
            receiver.close()
            interceptor.shutdown()

    def test_mirror_sink_exposes_only_active_video_track(self):
        interceptor, _events = self._make_interceptor()
        sdp = (
            "v=0\r\no=- 0 0 IN IP4 192.0.2.5\r\ns=test\r\nt=0 0\r\n"
            "c=IN IP4 192.0.2.5\r\nm=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\na=control:track1\r\n"
            "m=video 0 RTP/AVP 98\r\n"
            "a=rtpmap:98 H265/90000\r\na=control:track2\r\n"
        )
        session = rtsp_mitm.RtspSession(
            key=("192.0.2.9", "192.0.2.5", 50000),
            client_ip="192.0.2.9",
            camera_ip="192.0.2.5",
            client_port=50000,
            sdp=sdp,
            tracks=rtsp_mitm._parse_sdp_tracks(sdp),
        )
        path = interceptor._create_sink(session, "active", track_index=1)
        try:
            self.assertIsNotNone(path)
            self.assertEqual(session.sinks[0].ports[0], 0)
            self.assertGreater(session.sinks[0].ports[1], 0)
            local = Path(path).read_text(encoding="utf-8")
            self.assertEqual(local.count("m=video"), 1)
            self.assertIn(f"m=video {session.sinks[0].ports[1]} RTP/AVP 98", local)
            self.assertIn("H265/90000", local)
            self.assertNotIn("H264/90000", local)
        finally:
            session.close_mirror()

    def test_multi_track_sink_allocates_distinct_ports(self):
        interceptor, _events = self._make_interceptor()
        sdp = (
            "v=0\r\no=- 0 0 IN IP4 192.0.2.5\r\ns=test\r\nt=0 0\r\n"
            "c=IN IP4 192.0.2.5\r\nm=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\nm=audio 0 RTP/AVP 97\r\n"
            "a=rtpmap:97 MPEG4-GENERIC/44100\r\n"
        )
        session = rtsp_mitm.RtspSession(
            key=("192.0.2.9", "192.0.2.5", 50000),
            client_ip="192.0.2.9",
            camera_ip="192.0.2.5",
            client_port=50000,
            sdp=sdp,
            tracks=rtsp_mitm._parse_sdp_tracks(sdp),
        )
        path = interceptor._create_sink(session, "multi")
        try:
            self.assertIsNotNone(path)
            self.assertEqual(len(session.sinks[0].ports), 2)
            self.assertEqual(len(set(session.sinks[0].ports)), 2)
        finally:
            session.close_mirror()

    def test_prepare_mirror_aux_sources_writes_sidecar(self):
        with tempfile.TemporaryDirectory() as directory:
            sdp_path = str(Path(directory) / "stream.sdp")
            Path(sdp_path).write_text("v=0\r\n", encoding="utf-8")
            interceptor = Mock()
            interceptor.create_consumer_source.side_effect = [
                f"{sdp_path}.snap0.sdp",
                f"{sdp_path}.snap1.sdp",
                f"{sdp_path}.rec.sdp",
            ]
            sources, sidecar = engine._prepare_mirror_aux_sources(
                interceptor,
                {"session_key": ("192.0.2.9", "192.0.2.5", 50000), "sdp_path": sdp_path},
                snapshot_count=2,
                include_record=True,
            )
            self.assertEqual(len(sources["snapshot"]), 2)
            self.assertEqual(sources["record"], f"{sdp_path}.rec.sdp")
            self.assertIsNotNone(sidecar)
            self.assertTrue(Path(sidecar).exists())
            self.assertIn("snap0.sdp", Path(sidecar).read_text())

    def test_basic_authorization_emits_credentials(self):
        interceptor, events = self._make_interceptor()
        token = __import__("base64").b64encode(b"admin:secret").decode()
        request = (
            "DESCRIBE rtsp://192.0.2.5:554/live RTSP/1.0\r\nCSeq: 1\r\n"
            f"Authorization: Basic {token}\r\n\r\n"
        ).encode()
        interceptor._on_packet(self._tcp(
            "192.0.2.9", "192.0.2.5", 50000, 554, 1, request,
        ))
        event = None
        while not events.empty():
            candidate = events.get()
            if candidate["type"] == "credentials":
                event = candidate
        self.assertIsNotNone(event)
        self.assertEqual(event["username"], "admin")
        self.assertEqual(event["password"], "secret")
        self.assertEqual(event["url"], "rtsp://192.0.2.5:554/live")

    def test_interleaved_tcp_session_mirrors_rtp(self):
        interceptor, events = self._make_interceptor()
        url = "rtsp://192.0.2.5:554/live"
        sdp = (
            "v=0\r\no=- 0 0 IN IP4 192.0.2.5\r\ns=test\r\nt=0 0\r\n"
            "c=IN IP4 192.0.2.5\r\nm=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\na=control:track1\r\n"
        )
        request_seq = 1
        response_seq = 1

        def send(src, dst, sport, dport, seq, payload):
            interceptor._on_packet(self._tcp(src, dst, sport, dport, seq, payload))

        describe = f"DESCRIBE {url} RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode()
        send("192.0.2.9", "192.0.2.5", 50000, 554, request_seq, describe)
        request_seq += len(describe)
        body = sdp.encode()
        response = (
            f"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: {len(body)}\r\n\r\n"
        ).encode() + body
        send("192.0.2.5", "192.0.2.9", 554, 50000, response_seq, response)
        response_seq += len(response)
        setup = (
            f"SETUP {url}/track1 RTSP/1.0\r\nCSeq: 2\r\n"
            "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
        ).encode()
        send("192.0.2.9", "192.0.2.5", 50000, 554, request_seq, setup)
        request_seq += len(setup)
        setup_response = (
            "RTSP/1.0 200 OK\r\nCSeq: 2\r\n"
            "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
        ).encode()
        send("192.0.2.5", "192.0.2.9", 554, 50000, response_seq, setup_response)
        response_seq += len(setup_response)
        rtp = bytes([0x80, 96, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1]) + b"video"
        frame = b"$" + bytes([0]) + len(rtp).to_bytes(2, "big") + rtp
        send("192.0.2.5", "192.0.2.9", 554, 50000, response_seq, frame)
        session = list(interceptor._sessions.values())[0]
        self.assertIsNotNone(session.sdp_path)
        event_types = []
        while not events.empty():
            event_types.append(events.get()["type"])
        self.assertIn("stream", event_types)
        interceptor.shutdown()

    def test_tcp_flow_resyncs_after_missing_segment(self):
        interceptor, events = self._make_interceptor()
        url = "rtsp://192.0.2.5:554/live"
        sdp = (
            "v=0\r\no=- 0 0 IN IP4 192.0.2.5\r\ns=test\r\nt=0 0\r\n"
            "c=IN IP4 192.0.2.5\r\nm=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\na=control:track1\r\n"
        )
        req_seq = 1
        resp_seq = 1

        def send_tcp(src, dst, sport, dport, seq, payload):
            interceptor._on_packet(self._tcp(src, dst, sport, dport, seq, payload))

        describe = f"DESCRIBE {url} RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode()
        send_tcp("192.0.2.9", "192.0.2.5", 50000, 554, req_seq, describe)
        req_seq += len(describe)
        body = sdp.encode()
        response = (
            f"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: {len(body)}\r\n\r\n"
        ).encode() + body
        send_tcp("192.0.2.5", "192.0.2.9", 554, 50000, resp_seq, response)
        resp_seq += len(response)
        setup = (
            f"SETUP {url}/track1 RTSP/1.0\r\nCSeq: 2\r\n"
            "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
        ).encode()
        send_tcp("192.0.2.9", "192.0.2.5", 50000, 554, req_seq, setup)
        req_seq += len(setup)
        setup_response = (
            "RTSP/1.0 200 OK\r\nCSeq: 2\r\n"
            "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
        ).encode()
        send_tcp("192.0.2.5", "192.0.2.9", 554, 50000, resp_seq, setup_response)
        resp_seq += len(setup_response)
        rtp1 = bytes([0x80, 96, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1]) + b"one"
        rtp2 = bytes([0x80, 96, 0, 2, 0, 0, 0, 2, 0, 0, 0, 2]) + b"two"
        frame1 = b"$" + bytes([0]) + len(rtp1).to_bytes(2, "big") + rtp1
        frame2 = b"$" + bytes([0]) + len(rtp2).to_bytes(2, "big") + rtp2
        # First frame is delivered normally.
        send_tcp("192.0.2.5", "192.0.2.9", 554, 50000, resp_seq, frame1)
        seq_after_frame1 = resp_seq + len(frame1)
        # Simulate a lost TCP segment; the second subsequent segment triggers
        # gap recovery and resumes the interleaved stream.
        rtp3 = bytes([0x80, 96, 0, 3, 0, 0, 0, 3, 0, 0, 0, 3]) + b"tre"
        frame3 = b"$" + bytes([0]) + len(rtp3).to_bytes(2, "big") + rtp3
        seq_after_gap = seq_after_frame1 + 40
        send_tcp("192.0.2.5", "192.0.2.9", 554, 50000, seq_after_gap, frame2)
        send_tcp(
            "192.0.2.5", "192.0.2.9", 554, 50000,
            seq_after_gap + len(frame2), frame3,
        )
        event_types = []
        while not events.empty():
            event_types.append(events.get()["type"])
        self.assertIn("stream", event_types)
        session = list(interceptor._sessions.values())[0]
        self.assertIsNotNone(session.sdp_path)
        interceptor.shutdown()

    def test_midstream_interleaved_media_warns_about_missing_handshake(self):
        interceptor, events = self._make_interceptor()
        rtp = bytes([0x80, 96, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1]) + b"video"
        frame = b"$" + bytes([0]) + len(rtp).to_bytes(2, "big") + rtp
        interceptor._on_packet(
            self._tcp("192.0.2.5", "192.0.2.9", 554, 50000, 1, frame)
        )
        warnings = []
        while not events.empty():
            event = events.get()
            if event["type"] == "warning":
                warnings.append(event["message"])
        self.assertEqual(len(warnings), 1)
        self.assertIn("SDP", warnings[0])
        self.assertNotIn("restart playback", warnings[0])
        resets = interceptor.force_disconnect("192.0.2.9")
        self.assertEqual(len(resets), 1)
        self.assertEqual(resets[0]["src_ip"], "192.0.2.5")
        self.assertEqual(resets[0]["dst_ip"], "192.0.2.9")
        self.assertEqual(resets[0]["src_port"], 554)
        self.assertEqual(resets[0]["dst_port"], 50000)
        self.assertEqual(resets[0]["seq"], 1 + len(frame))
        self.assertEqual(interceptor.force_disconnect("192.0.2.9"), [])
        interceptor.shutdown()

    def test_interleaved_resync_skips_partial_frame_bytes(self):
        buffer = bytearray(b"garbage" + b"$" + bytes([0]) + (12).to_bytes(2, "big") + bytes([0x80]) + b"x" * 20)
        moved = rtsp_mitm.RtspInterceptor._resync_interleaved_buffer(buffer)
        self.assertTrue(moved)
        self.assertEqual(buffer[:1], b"$")

class CapturedCredentialOutputTests(unittest.TestCase):
    def test_basic_credentials_block(self):
        tui = Mock()
        engine._display_captured_credentials(
            {
                "source": "basic",
                "viewer_ip": "192.0.2.9",
                "camera_ip": "192.0.2.5",
                "url": "rtsp://192.0.2.5:554/live",
                "username": "admin",
                "password": "secret",
                "raw": "Basic YWRtaW46c2VjcmV0",
            },
            tui,
        )
        tui.success.assert_called_once_with("RTSP credentials captured")
        block = tui.block.call_args.args[0]
        self.assertEqual(block["Username"], "admin")
        self.assertEqual(block["Password"], "secret")
        self.assertEqual(block["Scheme"], "Basic")

    def test_digest_credentials_block_shows_hash_material(self):
        tui = Mock()
        engine._display_captured_credentials(
            {
                "source": "digest",
                "viewer_ip": "192.0.2.9",
                "camera_ip": "192.0.2.5",
                "url": "rtsp://192.0.2.5:554/live",
                "method": "DESCRIBE",
                "username": "admin",
                "realm": "cam",
                "nonce": "abc",
                "uri": "rtsp://192.0.2.5:554/live",
                "response": "deadbeefdeadbeefdeadbeefdeadbeef",
                "qop": "auth",
                "nc": "00000001",
                "cnonce": "1234",
                "algorithm": "MD5",
                "raw": "Digest username=\"admin\"",
            },
            tui,
        )
        block = tui.block.call_args.args[0]
        self.assertEqual(block["Scheme"], "Digest")
        self.assertEqual(block["Response"], "deadbeefdeadbeefdeadbeefdeadbeef")
        self.assertEqual(block["Nonce"], "abc")
        self.assertEqual(block["QOP"], "auth")
        self.assertIn("Hashcat", block)
        self.assertIn("$sip$", block["Hashcat"])
        self.assertIn("[yellow]", block["Hashcat"])
        self.assertEqual(tui.block.call_args.kwargs.get("soft_wrap"), True)

    def test_tui_block_soft_wrap_keeps_long_line_intact(self):
        from rich.console import Console
        from pwneye.cli.tui import TUI

        stream = io.StringIO()
        tui = TUI(Console(file=stream, width=40))
        long_line = "$sip$" + "a" * 120
        tui.block({"Hashcat": f"[yellow]{long_line}[/]"}, soft_wrap=True)
        output = stream.getvalue()
        lines = [line for line in output.splitlines() if "$sip$" in line]
        self.assertEqual(len(lines), 1)
        self.assertIn(long_line, lines[0])

    def test_interrupted_output_has_no_blank_gap(self):
        from rich.console import Console
        from pwneye.cli.tui import TUI

        stream = io.StringIO()
        tui = TUI(Console(file=stream, force_terminal=False, color_system=None, width=120))
        tui.interrupted()
        tui.warning("Restoring ARP tables and IPv4 forwarding...")
        tui.info("ARP tables and IPv4 forwarding restored")
        lines = [line for line in stream.getvalue().replace("\r", "").splitlines()]
        self.assertEqual(len(lines), 3)
        self.assertIn("CTRL-C detected. Aborting execution...", lines[0])
        self.assertIn("Restoring ARP tables and IPv4 forwarding...", lines[1])
        self.assertIn("ARP tables and IPv4 forwarding restored", lines[2])

    def test_hashcat_digest_line_formats_rtsp_and_qop_variants(self):
        from pwneye.core.utils.hashcat import build_hashcat_digest_line

        line = build_hashcat_digest_line(
            username="admin",
            realm="Test Realm",
            nonce="0123456789abcdef0123456789abcdef",
            method="SETUP",
            uri="rtsp://192.0.2.5/live?channel=1/",
            response="fedcba9876543210fedcba9876543210",
            algorithm="MD5",
        )
        self.assertEqual(
            line,
            "$sip$***admin*Test Realm*SETUP**"
            "rtsp://192.0.2.5/live?channel=1/**"
            "0123456789abcdef0123456789abcdef****MD5*"
            "fedcba9876543210fedcba9876543210",
        )
        qop_line = build_hashcat_digest_line(
            username="admin",
            realm="cam",
            nonce="abc",
            method="DESCRIBE",
            uri="/live",
            response="0123456789abcdef0123456789abcdef",
            qop="auth",
            nc="00000001",
            cnonce="1234",
            algorithm="MD5-sess",
        )
        self.assertIsNotNone(qop_line)
        self.assertIn("*admin*cam*DESCRIBE**/live**abc*1234*00000001*auth*MD5-sess*", qop_line)
        self.assertIsNone(build_hashcat_digest_line(
            username="admin", realm="cam", nonce="abc", method="DESCRIBE",
            uri="/live", response="0" * 64, algorithm="SHA-256",
        ))


class InterceptionEngineTests(unittest.TestCase):
    def _args(self, *extra):
        with patch(
            "sys.argv",
            ["pwneye", "-t", "192.0.2.5", "--intercept", "--viewer", "192.0.2.9", "--mirror", *extra],
        ):
            return parse_args(Mock())

    def test_mirror_opens_managed_viewer_and_restores_arp(self):
        args = self._args()
        tui = Mock()
        interface = arp.ArpInterface(
            name="en0", ipv4="192.0.2.10", prefixlen=24,
            mac="aa:aa:aa:aa:aa:aa", subnet=ipaddress.IPv4Network("192.0.2.0/24"),
        )
        tmp_dir = tempfile.TemporaryDirectory()
        sdp_path = str(Path(tmp_dir.name) / "stream.sdp")
        Path(sdp_path).write_text("v=0\r\n", encoding="utf-8")

        fake_spoofer = Mock()
        fake_spoofer.set_entries = Mock()
        fake_spoofer.start = Mock()
        fake_spoofer.restore_all = Mock()

        instances = []

        class FakeInterceptor:
            def __init__(self, *, events, **kwargs):
                self.events = events
                self.shutdown_called = False
                self.activated = False
                instances.append(self)

            def start(self):
                self.events.put({
                    "type": "stream",
                    "camera_ip": "192.0.2.5",
                    "camera_port": 554,
                    "viewer_ip": "192.0.2.9",
                    "sdp_path": sdp_path,
                    "session_key": ("192.0.2.9", "192.0.2.5", 50000),
                    "transport": "RTP/AVP;unicast;client_port=6000-6001;server_port=7000-7001",
                    "codec": "H264/90000",
                })

            def create_consumer_source(self, *args, **kwargs):
                return None

            def activate_mirror(self, session_key):
                self.activated = True
                return True

            def shutdown(self):
                self.shutdown_called = True

        process = Mock()
        process.wait.return_value = 0
        forwarding = arp.ForwardingState("linux", "0")
        with patch.object(arp, "check_privileges"), \
             patch.object(arp, "resolve_ipv4", side_effect=lambda value: value), \
             patch.object(arp, "resolve_interfaces", return_value=[interface]), \
             patch.object(arp, "resolve_mac", return_value="bb:bb:bb:bb:bb:bb"), \
             patch.object(arp, "ArpSpoofer", return_value=fake_spoofer), \
             patch.object(arp, "enable_ip_forwarding", return_value=forwarding), \
             patch.object(arp, "restore_ip_forwarding") as restore_forwarding, \
             patch.object(rtsp_mitm, "RtspInterceptor", FakeInterceptor), \
             patch.object(engine, "_wait_for_viewer_ready", return_value=True), \
             patch.object(engine.viewer, "open_preview_managed", return_value=(process, None, None)) as open_managed:
            result = engine._run_rtsp_interception(args, tui)

        self.assertEqual(result, ExitCode.SUCCESS)
        open_managed.assert_called_once()
        attempt = open_managed.call_args.args[0][0]
        self.assertEqual(attempt.input_kind, "sdp")
        self.assertEqual(attempt.url, sdp_path)
        fake_spoofer.restore_all.assert_called_once()
        restore_forwarding.assert_called_once_with(forwarding)
        self.assertTrue(instances[0].activated)
        tui.start_live.assert_called()
        tui.stop_live.assert_called()
        tmp_dir.cleanup()

    def test_force_reconnect_sends_tcp_reset_on_midstream_warning(self):
        with patch(
            "sys.argv",
            [
                "pwneye", "-t", "192.0.2.5", "--intercept", "--viewer", "192.0.2.9",
                "--mirror", "--no-video", "--force-reconnect",
            ],
        ):
            args = parse_args(Mock())
        tui = Mock()
        interface = arp.ArpInterface(
            name="en0", ipv4="192.0.2.10", prefixlen=24,
            mac="aa:aa:aa:aa:aa:aa", subnet=ipaddress.IPv4Network("192.0.2.0/24"),
        )
        fake_spoofer = Mock()
        fake_spoofer.set_entries = Mock()
        fake_spoofer.start = Mock()
        fake_spoofer.start_watcher = Mock()
        fake_spoofer.stop_watcher = Mock()
        fake_spoofer.restore_all = Mock()
        reset_mock = Mock(return_value=True)

        class FakeInterceptor:
            def __init__(self, *, events, **kwargs):
                self.events = events
                self.force_disconnect = Mock(return_value=[{
                    "src_ip": "192.0.2.5",
                    "dst_ip": "192.0.2.9",
                    "src_port": 554,
                    "dst_port": 50000,
                    "seq": 1234,
                }])

            def start(self):
                pending = [{
                    "type": "warning",
                    "message": "midstream session without SDP",
                    "midstream": True,
                    "client_ip": "192.0.2.9",
                    "camera_ip": "192.0.2.5",
                    "transport": "tcp",
                }]

                def get(*args, **kwargs):
                    if pending:
                        return pending.pop(0)
                    raise KeyboardInterrupt

                self.events.get = get

            def shutdown(self):
                pass

        forwarding = arp.ForwardingState("linux", "0")
        macs = {
            "192.0.2.5": "bb:bb:bb:bb:bb:bb",
            "192.0.2.9": "cc:cc:cc:cc:cc:cc",
        }
        with patch.object(arp, "check_privileges"), \
             patch.object(arp, "resolve_ipv4", side_effect=lambda value: value), \
             patch.object(arp, "resolve_interfaces", return_value=[interface]), \
             patch.object(arp, "resolve_mac", side_effect=lambda iface, ip: macs[ip]), \
             patch.object(arp, "ArpSpoofer", return_value=fake_spoofer), \
             patch.object(arp, "enable_ip_forwarding", return_value=forwarding), \
             patch.object(arp, "restore_ip_forwarding"), \
             patch.object(arp, "send_tcp_reset", reset_mock), \
             patch.object(rtsp_mitm, "RtspInterceptor", FakeInterceptor):
            with self.assertRaises(KeyboardInterrupt):
                engine._run_rtsp_interception(args, tui)

        self.assertEqual(reset_mock.call_count, 2)
        reset_mock.assert_any_call(
            interface_name="en0",
            src_mac="aa:aa:aa:aa:aa:aa",
            dst_mac="cc:cc:cc:cc:cc:cc",
            src_ip="192.0.2.5",
            dst_ip="192.0.2.9",
            src_port=554,
            dst_port=50000,
            seq=1234,
        )
        self.assertTrue(any(
            "Forcing viewer" in str(call)
            for call in tui.warning.call_args_list
        ))
        fake_spoofer.restore_all.assert_called_once()

    def test_all_viewer_narrows_arp_to_selected_host(self):
        with patch("sys.argv", ["pwneye", "-t", "192.0.2.5", "--intercept", "--viewer", "*", "--mirror"]):
            args = parse_args(Mock())
        args.no_video = True
        tui = Mock()
        interface = arp.ArpInterface(
            name="en0", ipv4="192.0.2.10", prefixlen=24,
            mac="aa:aa:aa:aa:aa:aa", subnet=ipaddress.IPv4Network("192.0.2.0/24"),
        )
        tmp_dir = tempfile.TemporaryDirectory()
        sdp_path = str(Path(tmp_dir.name) / "stream.sdp")
        Path(sdp_path).write_text("v=0\r\n", encoding="utf-8")

        fake_spoofer = Mock()
        fake_spoofer.set_entries = Mock()
        fake_spoofer.start = Mock()
        fake_spoofer.start_watcher = Mock()
        fake_spoofer.stop_watcher = Mock()
        fake_spoofer.restore_all = Mock()

        class FakeInterceptor:
            def __init__(self, *, events, **kwargs):
                self.events = events

            def start(self):
                self.events.put({
                    "type": "stream",
                    "camera_ip": "192.0.2.5",
                    "camera_port": 554,
                    "viewer_ip": "192.0.2.9",
                    "sdp_path": sdp_path,
                    "transport": "udp",
                    "codec": "H264/90000",
                })

            def shutdown(self):
                pass

        forwarding = arp.ForwardingState("linux", "0")
        with patch.object(arp, "check_privileges"), \
             patch.object(arp, "resolve_ipv4", side_effect=lambda value: value), \
             patch.object(arp, "resolve_interfaces", return_value=[interface]), \
             patch.object(arp, "resolve_mac", return_value="bb:bb:bb:bb:bb:bb"), \
             patch.object(arp, "discover_hosts", return_value={"192.0.2.9": "cc:cc:cc:cc:cc:cc"}), \
             patch.object(arp, "ArpSpoofer", return_value=fake_spoofer), \
             patch.object(arp, "enable_ip_forwarding", return_value=forwarding), \
             patch.object(arp, "restore_ip_forwarding"), \
             patch.object(rtsp_mitm, "RtspInterceptor", FakeInterceptor):
            result = engine._run_rtsp_interception(args, tui)

        self.assertEqual(result, ExitCode.SUCCESS)
        self.assertGreaterEqual(fake_spoofer.set_entries.call_count, 2)
        fake_spoofer.retarget_watcher.assert_called_with(
            "192.0.2.9", "cc:cc:cc:cc:cc:cc"
        )
        fake_spoofer.stop_watcher.assert_not_called()
        fake_spoofer.restore_all.assert_called_once()
        tmp_dir.cleanup()

    def test_capture_creds_keeps_running_and_prints_only_new_material(self):
        with patch(
            "sys.argv",
            [
                "pwneye", "-t", "192.0.2.5", "--intercept", "--viewer", "192.0.2.9",
                "--capture-creds", "--no-video",
            ],
        ):
            args = parse_args(Mock())
        tui = Mock()
        interface = arp.ArpInterface(
            name="en0", ipv4="192.0.2.10", prefixlen=24,
            mac="aa:aa:aa:aa:aa:aa", subnet=ipaddress.IPv4Network("192.0.2.0/24"),
        )
        fake_spoofer = Mock()
        fake_spoofer.set_entries = Mock()
        fake_spoofer.start = Mock()
        fake_spoofer.start_watcher = Mock()
        fake_spoofer.restore_all = Mock()

        class FakeInterceptor:
            def __init__(self, *, events, **kwargs):
                self.events = events

            def start(self):
                first = {
                    "type": "digest_captured",
                    "username": "admin",
                    "realm": "cam",
                    "nonce": "abc",
                    "method": "DESCRIBE",
                    "uri": "rtsp://192.0.2.5:554/live",
                    "response": "a" * 32,
                    "qop": "auth",
                    "nc": "00000001",
                    "cnonce": "1234",
                    "algorithm": "MD5",
                    "url": "rtsp://192.0.2.5:554/live",
                    "viewer_ip": "192.0.2.9",
                    "camera_ip": "192.0.2.5",
                    "raw": "Digest username=\"admin\"",
                }
                duplicate = dict(first)
                second = dict(
                    first,
                    nonce="def",
                    response="b" * 32,
                    method="SETUP",
                )
                pending = [first, duplicate, second]

                def get(*args, **kwargs):
                    if pending:
                        return pending.pop(0)
                    raise KeyboardInterrupt

                self.events.get = get

            def shutdown(self):
                pass

            def create_consumer_source(self, *args, **kwargs):
                return None

        forwarding = arp.ForwardingState("linux", "0")
        with patch.object(arp, "check_privileges"), \
             patch.object(arp, "resolve_ipv4", side_effect=lambda value: value), \
             patch.object(arp, "resolve_interfaces", return_value=[interface]), \
             patch.object(arp, "resolve_mac", return_value="bb:bb:bb:bb:bb:bb"), \
             patch.object(arp, "ArpSpoofer", return_value=fake_spoofer), \
             patch.object(arp, "enable_ip_forwarding", return_value=forwarding), \
             patch.object(arp, "restore_ip_forwarding"), \
             patch.object(rtsp_mitm, "RtspInterceptor", FakeInterceptor), \
             patch.object(engine.viewer, "open_preview_managed") as open_managed:
            with self.assertRaises(KeyboardInterrupt):
                engine._run_rtsp_interception(args, tui)

        open_managed.assert_not_called()
        fake_spoofer.restore_all.assert_called_once()
        blocks = [call.args[0] for call in tui.block.call_args_list if isinstance(call.args[0], dict)]
        self.assertEqual(len(blocks), 2)
        self.assertEqual([block["Response"] for block in blocks], ["a" * 32, "b" * 32])

    def test_interception_warning_event_does_not_collide_with_tui_signature(self):
        from pwneye.cli.tui import TUI
        from rich.console import Console

        with patch(
            "sys.argv",
            [
                "pwneye", "-t", "192.0.2.5", "--intercept", "--viewer", "192.0.2.9",
                "--mirror", "--no-video",
            ],
        ):
            args = parse_args(Mock())
        tui = TUI(Console(file=io.StringIO()))
        tui.confirm = Mock(return_value=True)
        interface = arp.ArpInterface(
            name="en0", ipv4="192.0.2.10", prefixlen=24,
            mac="aa:aa:aa:aa:aa:aa", subnet=ipaddress.IPv4Network("192.0.2.0/24"),
        )
        fake_spoofer = Mock()
        fake_spoofer.set_entries = Mock()
        fake_spoofer.start = Mock()
        fake_spoofer.start_watcher = Mock()
        fake_spoofer.restore_all = Mock()

        class FakeInterceptor:
            def __init__(self, *, events, **kwargs):
                self.events = events

            def start(self):
                self.events.put({"type": "warning", "message": "midstream warning"})
                self.events.put({"type": "stream", "camera_ip": "192.0.2.5",
                                 "camera_port": 554, "viewer_ip": "192.0.2.9",
                                 "sdp_path": "", "transport": "udp", "codec": "H264/90000"})

            def shutdown(self):
                pass

        forwarding = arp.ForwardingState("linux", "0")
        with patch.object(arp, "check_privileges"), \
             patch.object(arp, "resolve_ipv4", side_effect=lambda value: value), \
             patch.object(arp, "resolve_interfaces", return_value=[interface]), \
             patch.object(arp, "resolve_mac", return_value="bb:bb:bb:bb:bb:bb"), \
             patch.object(arp, "ArpSpoofer", return_value=fake_spoofer), \
             patch.object(arp, "enable_ip_forwarding", return_value=forwarding), \
             patch.object(arp, "restore_ip_forwarding"), \
             patch.object(rtsp_mitm, "RtspInterceptor", FakeInterceptor):
            result = engine._run_rtsp_interception(args, tui)
        self.assertEqual(result, ExitCode.SUCCESS)

    def test_ctrl_c_warning_precedes_arp_restore(self):
        with patch(
            "sys.argv",
            ["pwneye", "-t", "192.0.2.5", "--intercept", "--viewer", "192.0.2.9", "--mirror"],
        ):
            args = parse_args(Mock())
        tui = Mock()
        tui.confirm.return_value = True
        interface = arp.ArpInterface(
            name="en0", ipv4="192.0.2.10", prefixlen=24,
            mac="aa:aa:aa:aa:aa:aa", subnet=ipaddress.IPv4Network("192.0.2.0/24"),
        )
        order = Mock()
        tui.interrupted = order.interrupted

        class FakeInterceptor:
            def __init__(self, **kwargs):
                pass

            def start(self):
                raise KeyboardInterrupt

            def shutdown(self):
                pass

        fake_spoofer = Mock()
        fake_spoofer.set_entries = Mock()
        fake_spoofer.start = Mock()
        fake_spoofer.start_watcher = Mock()
        fake_spoofer.restore_all = order.restore_all
        forwarding = arp.ForwardingState("linux", "0")
        with patch.object(arp, "check_privileges"), \
             patch.object(arp, "resolve_ipv4", side_effect=lambda value: value), \
             patch.object(arp, "resolve_interfaces", return_value=[interface]), \
             patch.object(arp, "resolve_mac", return_value="bb:bb:bb:bb:bb:bb"), \
             patch.object(arp, "ArpSpoofer", return_value=fake_spoofer), \
             patch.object(arp, "enable_ip_forwarding", return_value=forwarding), \
             patch.object(arp, "restore_ip_forwarding"), \
             patch.object(rtsp_mitm, "RtspInterceptor", FakeInterceptor):
            with self.assertRaises(KeyboardInterrupt):
                engine._run_rtsp_interception(args, tui)

        names = [call[0] for call in order.mock_calls]
        self.assertEqual(names, ["interrupted", "restore_all"])

    def test_relay_command_forces_short_gop_for_mirrored_sdp(self):
        from pwneye.core.viewer.client import _build_ffmpeg_relay_cmd

        attempt = RtspAttempt("192.0.2.5", 554, "/", "", "", "udp", "/tmp/stream.sdp", "sdp")
        cmd = _build_ffmpeg_relay_cmd(attempt, 5000, compatibility_mode=True)
        self.assertIn("-force_key_frames", cmd)
        self.assertIn("expr:gte(t,n_forced*1)", cmd)

    def test_mirror_relay_does_not_map_unused_audio_track(self):
        from pwneye.core.viewer.client import _build_ffmpeg_relay_cmd

        attempt = RtspAttempt("192.0.2.5", 554, "/", "", "", "udp", "/tmp/stream.sdp", "sdp")
        cmd = _build_ffmpeg_relay_cmd(attempt, 5000, compatibility_mode=True)
        self.assertIn("0:v:0", cmd)
        self.assertNotIn("0:a:0?", cmd)

    def test_sdp_command_builders_use_local_protocol(self):
        attempt = RtspAttempt("192.0.2.5", 554, "/", "", "", "udp", "/tmp/stream.sdp", "sdp")
        capture = media.build_ffmpeg_capture_cmd(attempt, Path("/tmp/out.capture.mkv"))
        self.assertIn("file,udp,rtp", capture)
        self.assertNotIn("-rtsp_transport", capture)
        snapshot = engine._build_ffmpeg_snapshot_cmd(attempt, Path("/tmp/out.jpg"))
        self.assertIn("file,udp,rtp", snapshot)
        self.assertNotIn("-rtsp_transport", snapshot)


if __name__ == "__main__":
    unittest.main()
