import argparse
import sys

from lawsp import __version__
from lawsp.proxy import serve


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lawsp",
        description="Local API & Webhook Security Proxy — intercepts local HTTP traffic and "
        "flags leaked secrets, missing OWASP headers, weak JWTs, and verbose error leaks.",
    )
    parser.add_argument("--version", action="version", version=f"lawsp {__version__}")
    parser.add_argument(
        "-t", "--target", required=True,
        help="Base URL of the real endpoint to forward traffic to, e.g. https://api.example.com",
    )
    parser.add_argument(
        "-p", "--port", type=int, default=8080,
        help="Local port for the proxy to listen on (default: 8080)",
    )
    parser.add_argument(
        "-o", "--json-export", metavar="PATH", default=None,
        help="Append one JSON audit record per request to this file (JSON Lines format)",
    )
    parser.add_argument(
        "--insecure", action="store_true",
        help="Skip TLS certificate verification when forwarding to an HTTPS target",
    )
    parser.add_argument(
        "--gui", action="store_true",
        help="Show a live desktop dashboard (Tkinter) instead of printing findings to the terminal",
    )
    color_group = parser.add_mutually_exclusive_group()
    color_group.add_argument("--color", dest="color", action="store_true", default=None,
                              help="Force colorized output even when not attached to a TTY")
    color_group.add_argument("--no-color", dest="color", action="store_false",
                              help="Disable colorized output")
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.target.startswith(("http://", "https://")):
        parser.error("--target must start with http:// or https://")

    target = args.target.rstrip("/")

    if args.gui:
        try:
            from lawsp.gui import run_gui
        except ImportError:
            print(
                "lawsp: --gui requires tkinter, which is not installed.\n"
                "  Debian/Ubuntu:  sudo apt install python3-tk\n"
                "  Fedora:         sudo dnf install python3-tkinter\n"
                "  macOS/Windows:  reinstall Python from python.org (tkinter is bundled)",
                file=sys.stderr,
            )
            sys.exit(1)
        run_gui(target=target, port=args.port, export_path=args.json_export, insecure=args.insecure)
        return

    try:
        serve(
            target=target,
            port=args.port,
            export_path=args.json_export,
            insecure=args.insecure,
            use_color=args.color,
        )
    except OSError as e:
        print(f"lawsp: failed to start proxy: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
