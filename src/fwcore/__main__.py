"""fwctl: control the firewall from the command line."""
import argparse
import json
import logging
import os
import sys

from . import helper, web
from .compiler import compile_config
from .engine import DEFAULT_SECONDS, ApplyError, Engine
from .kernel import KernelError
from .model import ConfigError, loads
from .store import Store


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="fwctl", description=__doc__)
    parser.add_argument("--state", default="/var/lib/fwcore", help=argparse.SUPPRESS)
    parser.add_argument("--socket", default=helper.SOCKET, help=argparse.SUPPRESS)
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name, text):
        return commands.add_parser(name, help=text, description=text)

    add("preview", "print the rules for a configuration, without applying them").add_argument("config")
    apply = add("apply", "apply a configuration; it is undone unless you confirm it")
    apply.add_argument("config")
    apply.add_argument("--end-connections", action="store_true", help="also end open connections; others may see a brief interruption")
    restore = add("restore", "bring back an older version; it is undone unless you confirm it")
    restore.add_argument("version", nargs="?", type=int, help="default: the previous confirmed version")
    for command in (apply, restore):
        command.add_argument("--seconds", type=int, default=DEFAULT_SECONDS, help="time to confirm (default %(default)s)")
        command.add_argument("--port", type=int, default=8088, help="port of the confirm page (default %(default)s)")
    add("cancel", "undo the change that is waiting for a confirm")
    add("status", "show the active and pending versions")
    recover = add("recover", "console recovery: reload the last confirmed version, even if the service is down")
    recover.add_argument("--disable", action="store_true", help="remove all rules and stop routing traffic")
    add("boot", "used at startup: load the confirmed version")
    add("helper", "run the privileged service").add_argument("--group", help="group of the web app")
    add("web", "run the confirm page").add_argument("--port", type=int, default=8088)
    return parser


def _show_pending(result: dict, port: int) -> None:
    for warning in result["warnings"]:
        print(f"warning: {warning}")
    print(f"Version {result['version']} is active for {result['seconds']} seconds.")
    print("To keep it, open this link in your browser and press the button:")
    print(f"  http://<firewall address>:{port}/#{result['token']}")
    print("If you do nothing, the previous rules come back.")


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as file:
        return file.read()


def run(args) -> None:
    if args.command == "preview":
        print(compile_config(loads(_read(args.config))), end="")
    elif args.command == "apply":
        text = _read(args.config)
        if args.port not in _management_ports(text):
            # Without this the confirm page is unreachable and the change is always undone.
            raise ApplyError(f"add {args.port} to management.tcp_ports, or you cannot reach the confirm page")
        _show_pending(helper.ask("apply", args.socket, text=text, seconds=args.seconds, end_connections=args.end_connections), args.port)
    elif args.command == "restore":
        _show_pending(helper.ask("restore", args.socket, version=args.version, seconds=args.seconds), args.port)
    elif args.command == "cancel":
        print(f"Undone. Active version: {helper.ask('cancel', args.socket)['version'] or 'none'}")
    elif args.command == "status":
        print(json.dumps(helper.ask("status", args.socket), indent=2))
    elif args.command == "recover":
        version = Engine(Store(args.state)).recover(args.disable)["version"]
        print(f"Active version: {version}" if version else "No rules are active and traffic is not routed.")
    elif args.command == "boot":
        Engine(Store(args.state)).boot()
    elif args.command == "helper":
        helper.serve(Engine(Store(args.state)), args.socket, args.group)
    elif args.command == "web":
        web.serve(args.port, args.socket)


def _management_ports(text: str):
    return {port for low, high in loads(text).management_ports for port in range(low, high + 1)}


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = _parser().parse_args()
    if args.command != "preview" and args.command != "web" and os.geteuid() != 0:
        print("error: run this with sudo", file=sys.stderr)
        return 1
    try:
        run(args)
    except (ApplyError, ConfigError, KernelError, OSError, UnicodeDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
