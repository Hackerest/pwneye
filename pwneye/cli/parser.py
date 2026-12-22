import argparse
import os
import sys

from rich_argparse import RichHelpFormatter

from pwneye.core.utils.validators import validate_ip_or_domain, validate_port

# Custom configuration for the parser
RichHelpFormatter.styles.clear()

RichHelpFormatter.styles["argparse.groups"] = "bold"
RichHelpFormatter.styles["argparse.help"] = "default"
RichHelpFormatter.styles["argparse.metavar"] = "grey70"

class PwneyeArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args, logger, **kwargs):
        super().__init__(*args, **kwargs)
        self.logger = logger

    def error(self, message):
        """
        Print argparse error messages using the provided Logger.
        """
        self.print_usage()
        print()
        self.logger.debug(message)
        self.exit(2)

    def exit(self, status=0, message=None):
        """
        Add a blank line before exiting.
        """
        print()
        super().exit(status)

class PwneyeHelpFormatter(RichHelpFormatter):
    @staticmethod
    def group_name_formatter(group_name: str) -> str:
        formatted = group_name.title()
        formatted = formatted.replace("Onvif", "ONVIF")
        formatted = formatted.replace("Rtsp", "RTSP")
        return formatted

    def __init__(self, *args, **kwargs):
        kwargs["max_help_position"] = 40
        kwargs["width"] = 130
        super().__init__(*args, **kwargs)

def argparse_type(fn, *, name: str):
    def wrapper(value):
        try:
            return fn(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(
                f"invalid {name}: {exc}"
            )
    return wrapper


def _normalize_viewer_glob_expansion(argv: list[str]) -> list[str]:
    """
    Undo shell pathname expansion of an unquoted `--viewer *`.

    A shell expands `--viewer *` into the current directory entries before
    pwneye starts. When the arguments after --viewer exactly match those
    entries, restore the intended wildcard value.
    """
    try:
        viewer_index = argv.index("--viewer")
    except ValueError:
        return argv

    end = viewer_index + 1
    while end < len(argv) and not argv[end].startswith("-"):
        end += 1

    values = argv[viewer_index + 1:end]
    if len(values) <= 1:
        return argv

    try:
        entries = {name for name in os.listdir(".") if not name.startswith(".")}
    except OSError:
        return argv

    if len(values) == len(entries) and set(values) == entries:
        return argv[:viewer_index + 1] + ["*"] + argv[end:]

    return argv


def validate_intercept_viewer(value: str) -> str:
    """
    Validate the --viewer argument: "*" or an IP/hostname.
    """
    if value == "*":
        return value
    return validate_ip_or_domain(value)


def validate_ptz_move(value: str) -> tuple[str, float]:
    """
    Validate a PTZ move payload formatted as DIRECTION,DURATION.
    """
    parts = [segment.strip() for segment in value.split(",")]
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError("expected a move in the form DIRECTION,DURATION")

    direction = parts[0].lower()
    supported_directions = {
        "left",
        "right",
        "up",
        "down",
        "l",
        "r",
        "u",
        "d",
    }
    if direction not in supported_directions:
        raise ValueError("direction must be one of: left, right, up, down, l, r, u, d")

    try:
        duration = float(parts[1])
    except ValueError as exc:
        raise ValueError("duration must be numeric") from exc

    if duration <= 0:
        raise ValueError("duration must be greater than 0")

    normalized_direction = {
        "l": "left",
        "r": "right",
        "u": "up",
        "d": "down",
    }.get(direction, direction)

    return normalized_direction, duration

def parse_args(logger) -> argparse.Namespace:
    parser = PwneyeArgumentParser(
        prog = "pwneye",
        formatter_class=PwneyeHelpFormatter,
        logger=logger
    )

    # Target selection

    targeting = parser.add_argument_group(
        "Target Selection",
        "Choose either a single target or ONVIF discovery on the local network (optional with --intercept, which targets the whole local network when omitted)",
    )
    targeting_mode = targeting.add_mutually_exclusive_group(required=False)
    targeting_mode.add_argument(
        "-t", "--target",
        type=argparse_type(
            validate_ip_or_domain,
            name="target"
        ),
        metavar="TARGET",
        help="Target IP address or domain (camera IP for --intercept; omit to intercept the whole local network)",
    )
    targeting_mode.add_argument(
        "--discover",
        nargs="?",
        const="",
        default=None,
        metavar="INTERFACE|all",
        help="Continuously discover ONVIF cameras using INTERFACE, or cycle through all IPv4 interfaces",
    )

    # ONVIF options

    onvif = parser.add_argument_group("ONVIF (Optional)")
    onvif.add_argument(
        "-so",
        "--skip-onvif",
        action="store_true",
        help="Skip ONVIF detection and probing",
    )
    onvif.add_argument(
        "-oP", "--onvif-port",
        type=argparse_type(validate_port, name="ONVIF port"),
        metavar="PORT",
        help="ONVIF port (if not specified, common ONVIF ports are tested)",
    )
    onvif.add_argument(
        "-ou", "--onvif-username",
        metavar="USER",
        default=None,
        help="ONVIF username or file (omit for common usernames; use '' for an empty username)",
    )
    onvif.add_argument(
        "-op", "--onvif-password",
        metavar="PASS",
        default=None,
        help="ONVIF password or file (omit for common passwords; use '' for an empty password)",
    )
    onvif.add_argument(
        "--reboot",
        action="store_true",
        help="Reboot the camera via ONVIF and skip RTSP probing",
    )
    onvif.add_argument(
        "--reset",
        action="store_true",
        help="Factory-reset the camera via ONVIF and skip RTSP probing",
    )
    onvif.add_argument(
        "--deface",
        nargs="?",
        const="",
        default=None,
        metavar="MESSAGE",
        help="Darken the stream and place MESSAGE at the center via ONVIF, then skip RTSP probing",
    )
    onvif.add_argument(
        "--undeface",
        action="store_true",
        help="Restore the last saved ONVIF deface profile and skip RTSP probing",
    )
    onvif.add_argument(
        "--shell",
        action="store_true",
        help="Open an interactive ONVIF shell and skip RTSP probing",
    )
    onvif.add_argument(
        "--move",
        type=argparse_type(validate_ptz_move, name="PTZ move"),
        action="append",
        metavar="DIRECTION,DURATION",
        help="Move the camera via ONVIF using direction,duration (e.g. right,2). Can be specified multiple times and skips RTSP probing",
    )
    # RTSP options

    rtsp = parser.add_argument_group("RTSP (Optional)")
    rtsp.add_argument(
        "-sr",
        "--skip-rtsp",
        action="store_true",
        help="Skip RTSP detection and probing",
    )
    rtsp.add_argument(
        "-P", "--rtsp-port",
        type=argparse_type(
            validate_port,
            name="RTSP port"
        ),
        default=None,
        metavar="PORT",
        help="RTSP port (if not specified, common RTSP ports are tested)",
    )
    rtsp.add_argument(
        "-u", "--username",
        default=None,
        metavar="USER",
        help="RTSP username or file (omit for common usernames; use '' for an empty username)",
    )
    rtsp.add_argument(
        "-p", "--password",
        default=None,
        metavar="PASS",
        help="RTSP password or file (omit for common passwords; use '' for an empty password)",
    )
    rtsp.add_argument(
        "-cn", "--connection-string",
        default="",
        metavar="PATH",
        help="RTSP connection string or file with one connection string per line",
    )
    rtsp.add_argument(
        "--protocol",
        choices=["tcp", "udp"],
        default="tcp",
        help="Transport protocol for RTSP connections (default: tcp)",
    )
    rtsp.add_argument(
        "--timeout",
        type=int,
        default=None,
        metavar="SECONDS",
        help="Override RTSP timeouts (defaults: 5 seconds for port discovery, 10 for stream probes)",
    )
    rtsp.add_argument(
        "--vendor",
        metavar="VENDOR",
        help="Specify the RTSP vendor manually (otherwise automatic identification is attempted)",
    )
    rtsp.add_argument(
        "--banner",
        action="store_true",
        help="Fetch the RTSP banner and exit",
    )
    rtsp.add_argument(
        "--multi-channel",
        action="store_true",
        help="Prefer RTSP multi-channel connection strings when available",
    )
    rtsp.add_argument(
        "--legacy",
        action="store_true",
        help="Open live RTSP previews with ffplay instead of the dedicated client",
    )
    rtsp.add_argument(
        "--record",
        nargs="?",
        const="",
        default=None,
        metavar="FILENAME.mp4",
        help="Record the RTSP stream to FILENAME.mp4 (or auto-generate a timestamped filename)",
    )
    rtsp.add_argument(
        "--snapshot",
        nargs="?",
        const="",
        default=None,
        metavar="FILENAME.jpg",
        help="Save an RTSP snapshot to FILENAME.jpg (or auto-generate a timestamped filename)",
    )
    rtsp.add_argument(
        "--no-video",
        action="store_true",
        help="Do not attempt to fetch or decode video streams",
    )

    # RTSP Interception options

    interception = parser.add_argument_group("RTSP Interception (Optional)")
    interception.add_argument(
        "--intercept",
        action="store_true",
        help="Intercept live RTSP traffic via ARP spoofing (default: target whole local network, viewer *, capture credentials and mirror until CTRL-C; skips ONVIF and RTSP probing)",
    )
    interception.add_argument(
        "--viewer",
        type=argparse_type(
            validate_intercept_viewer,
            name="viewer",
        ),
        metavar="HOST|*",
        default=None,
        help="Viewer/client IP to intercept, or * for all hosts on the subnet (default with --intercept: *)",
    )
    interception.add_argument(
        "-i", "--interface",
        metavar="IFACE|all",
        default=None,
        help="Network interface for interception, or all (default: interface routing to TARGET, or the default interface when targeting the whole local network)",
    )
    interception.add_argument(
        "--only-creds",
        action="store_true",
        help="Capture credentials only without mirroring (keeps running until CTRL-C unless --exit-on-success)",
    )
    interception.add_argument(
        "--only-mirror",
        action="store_true",
        help="Mirror the intercepted live RTSP flow without capturing credentials (keeps running until CTRL-C unless --exit-on-success)",
    )
    interception.add_argument(
        "--exit-on-success",
        action="store_true",
        help="Exit after the first hit (captured credentials or mirrored stream) instead of continuing until CTRL-C",
    )
    interception.add_argument(
        "--force-reconnect",
        action="store_true",
        help="Force the viewer to reconnect with a TCP RST when an already-active RTSP session is detected",
    )

    # Cache options

    cache = parser.add_argument_group("Cache (Optional)")
    cache.add_argument(
        "--no-cache",
        action="store_true",
        help="Do not read from or write to cache",
    )
    cache.add_argument(
        "--fresh",
        action="store_true",
        help="Ignore cached results but update the cache with new findings",
    )
    cache.add_argument(
        "--clear-cache",
        action="store_true",
        help="Delete all cached target entries and exit",
    )

    # Misc options

    misc = parser.add_argument_group("Misc (optional)")
    misc.add_argument(
        "-srt", "--skip-reachability",
        action="store_true",
        help="Skip the initial target reachability check",
    )
    misc.add_argument(
        "--threads",
        type=int,
        default=1,
        metavar="N",
        help="Number of concurrent threads",
    )
    misc.add_argument(
        "-lv", "--list-vendors",
        action="store_true",
        help="List supported RTSP vendors and exit",
    )
    misc.add_argument(
        "--check-updates",
        action="store_true",
        help="Check whether a newer pwneye release is available and exit",
    )
    misc.add_argument(
        "--update",
        action="store_true",
        help="Update pwneye to the latest version",
    )

    args = parser.parse_args(_normalize_viewer_glob_expansion(sys.argv[1:]))
    viewer_specified = args.viewer is not None
    if args.timeout is not None and args.timeout <= 0:
        parser.error("--timeout must be greater than zero")
    args.rtsp_port_timeout = args.timeout if args.timeout is not None else 5
    args.timeout = args.timeout if args.timeout is not None else 10

    if args.update and (args.target or args.discover is not None or args.list_vendors or args.check_updates or args.clear_cache):
        parser.error("--update must be used as a standalone command")

    if args.viewer is not None and not args.intercept:
        parser.error("--viewer can only be used together with --intercept")
    if args.interface is not None and not args.intercept:
        parser.error("--interface can only be used together with --intercept")
    if args.force_reconnect and not args.intercept:
        parser.error("--force-reconnect can only be used together with --intercept")
    if args.only_creds and not args.intercept:
        parser.error("--only-creds can only be used together with --intercept")
    if args.only_mirror and not args.intercept:
        parser.error("--only-mirror can only be used together with --intercept")
    if args.exit_on_success and not args.intercept:
        parser.error("--exit-on-success can only be used together with --intercept")
    if args.only_creds and args.only_mirror:
        parser.error("--only-creds and --only-mirror cannot be used together")
    if args.only_creds and (args.record is not None or args.snapshot is not None):
        parser.error("--only-creds cannot be used together with --record or --snapshot")
    if args.intercept and args.password is not None:
        parser.error("--password cannot be used together with --intercept")
    if args.intercept and args.username is not None:
        parser.error("--username cannot be used together with --intercept")
    if args.intercept:
        if args.discover is not None:
            parser.error("--discover cannot be used together with --intercept")
        if args.viewer is None:
            args.viewer = "*"
        if not args.viewer:
            parser.error("--viewer requires an IP address or *")

    if not (args.intercept or args.target or args.discover is not None or args.list_vendors or args.check_updates or args.clear_cache or args.update):
        parser.error("one of --target or --discover is required")

    if args.record is not None and args.snapshot is not None:
        parser.error("--record and --snapshot cannot be used together")

    args.viewer_specified = viewer_specified
    return args
