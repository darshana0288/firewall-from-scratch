"""fwctl: control the firewall from the command line."""
import argparse
import json
import logging
import os
import sys
from pathlib import Path

from . import __version__, filter, flows, helper, intrusion, ipsec, kernel, local, monitor, nat64, openvpn, ovpnsites, page, pair, portal, portlogin, pppoe, programs, updates, reporter, routing, securedns, vlanserver, websites
from .audit import Audit
from .compiler import compile_config
from .engine import CONSOLE, DEFAULT_SECONDS, ApplyError, Engine
from .kernel import KernelError
from .model import ConfigError, loads
from .store import Store


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="fwctl", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--state", default="/var/lib/fwcore", help=argparse.SUPPRESS)
    parser.add_argument("--web-state", default="/var/lib/fwcore-web", help=argparse.SUPPRESS)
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
        command.add_argument("--port", type=int, default=443, help="port of the web interface (default %(default)s)")
    add("cancel", "undo the change that is waiting for a confirm")
    add("status", "show the active and pending versions")
    add("show", "print the configuration in use, or what the firewall sees").add_argument("what", nargs="?", choices=("config", "dns_filter", "devices", "dashboard", "activity"), default="config")
    recover = add("recover", "console recovery: reload the last confirmed version, even if the service is down")
    recover.add_argument("--disable", action="store_true", help="remove all rules and stop routing traffic")
    add("update", "install what the web page asked for (used by the service)")
    add("go-back", "go back to an older version of the program, with the settings it had").add_argument("program", nargs="?", help="default: what the web page asked for")
    add("boot", "used at startup: load the confirmed version")
    add("helper", "run the privileged service").add_argument("--group", help="group of the web app")
    add("web", "run the web interface").add_argument("--port", type=int, default=443)
    add("filter", "run the DNS filter")
    add("secure-dns", "send DNS lookups to the internet encrypted")
    add("page", "show the page for blocked sites")
    add("vlans", "tell switches and access points the VLAN of each device")
    add("local", "answer questions for the time, and pass on the announcements of devices")
    add("ipsec", "connect the sites with IPsec")
    add("routing", "talk with other routers about networks")
    add("websites", "pass websites on to servers inside")
    add("openvpn", "let devices with the OpenVPN app in")
    add("openvpn-sites", "connect with other sites through OpenVPN")
    add("flows", "send records of connections to another machine")
    add("pair", "work together with a second firewall")
    add("intrusion", "look into the traffic for known attacks")
    add("portal", "show the sign-in page for guests")
    add("nat64", "let devices without IPv4 reach servers that have only IPv4")
    add("port-login", "sign in at a network port")
    add("pppoe", "sign in at the internet provider")
    add("report", "keep public names on our address, and send notices")
    add("monitor", "run the measurements for the dashboard")
    add("setup-code", "print a one-time link to create an admin, or to replace the login of a user")
    add("unlock", "clear a login lockout")
    return parser


def _links(port: int, fragment: str, changed: dict | None = None) -> None:
    """Print a link for every address of this machine; one of them is the right one."""
    suffix = "" if port == 443 else f":{port}"
    for interface in kernel.interfaces():
        for address in [changed[interface["name"]]] if changed and interface["name"] in changed else interface["addresses"]:
            print(f"  https://{address.split('/')[0]}{suffix}/#{fragment}    ({interface['name']})")


def _show_pending(result: dict, port: int) -> None:
    for warning in result["warnings"]:
        print(f"warning: {warning}")
    print(f"Version {result['version']} is active for {result['seconds']} seconds.")
    print("To keep it, copy the whole link for your network into your browser and press the button:")
    _links(port, "confirm=" + result["token"], result["addresses"])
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
    elif args.command == "show":
        reader = monitor.Reader()
        found = {"config": lambda: helper.ask("overview", args.socket)["config"], "dashboard": lambda: {"live": reader.live(), **reader.series("hour")},
                 "activity": lambda: reader.activity(24)}.get(args.what, lambda: helper.ask(args.what, args.socket))()
        print(json.dumps(found, indent=2))
    elif args.command == "recover":
        version = _engine(args).recover(args.disable)["version"]
        print(f"Active version: {version}" if version else "No rules are active and traffic is not routed.")
    elif args.command == "go-back":
        engine, asked = _engine(args), {"version": args.program, "who": CONSOLE} if args.program else programs.wanted()
        programs.go_back(asked["version"], asked["who"], engine, Store(args.state), Audit(Path(args.state) / "audit.log").add)
        print(f"{asked['version']} is in use.")
    elif args.command == "update":
        print(updates.work(Store(args.state), Audit(Path(args.state) / "audit.log").add))
    elif args.command == "boot":
        _engine(args).boot()
    elif args.command == "helper":
        helper.serve(_engine(args), args.socket, args.group)
    elif args.command == "web":
        from . import web  # needs packages that recovery and boot must not depend on

        web.make_server(args.web_state, args.port, args.socket).serve_forever()
    elif args.command == "filter":
        sys.exit(filter.serve("/etc/fwcore/filter.json", "/var/lib/fwcore-filter", "/run/fwcore-filter"))
    elif args.command == "secure-dns":
        securedns.serve("/etc/fwcore/secure-dns.json")
    elif args.command == "vlans":
        vlanserver.serve("/etc/fwcore/vlans.json")
    elif args.command == "page":
        page.serve("/etc/fwcore/page.json")
    elif args.command == "ipsec":
        ipsec.serve("/etc/fwcore/ipsec.json")
    elif args.command == "routing":
        routing.serve("/etc/fwcore/routing.json")
    elif args.command == "websites":
        websites.serve("/etc/fwcore/websites.json")
    elif args.command == "openvpn":
        openvpn.serve("/etc/fwcore/openvpn.json")
    elif args.command == "openvpn-sites":
        ovpnsites.serve("/etc/fwcore/openvpn-sites.json")
    elif args.command == "flows":
        flows.serve("/etc/fwcore/flows.json")
    elif args.command == "pair":
        pair.serve("/etc/fwcore/pair.json")
    elif args.command == "intrusion":
        intrusion.serve("/etc/fwcore/intrusion.json")
    elif args.command == "portal":
        portal.serve("/etc/fwcore/portal.json")
    elif args.command == "local":
        local.serve("/etc/fwcore/local.json")
    elif args.command == "nat64":
        nat64.serve("/etc/fwcore/nat64.json")
    elif args.command == "port-login":
        portlogin.serve("/etc/fwcore/port-logins.json")
    elif args.command == "pppoe":
        pppoe.serve("/etc/fwcore/pppoe.json")
    elif args.command == "report":
        reporter.serve("/etc/fwcore/report.json")
    elif args.command == "monitor":
        monitor.serve("/etc/fwcore/activity.json", "/etc/fwcore/countries.json", "/etc/fwcore/failover.json", "/etc/fwcore/blocked.json", "/etc/fwcore/lists.json")
    elif args.command in ("setup-code", "unlock"):
        from .auth import Auth

        auth = Auth(args.web_state)
        if args.command == "unlock":
            print("Unlocked." if auth.unlock() else "There is no admin login yet. Run: sudo fwctl setup-code")
        else:
            code = auth.new_setup_code()
            print("Copy the whole link for your network into your browser. It works once, for 24 hours.")
            _links(443, "setup=" + code)


def _engine(args) -> Engine:
    store = Store(args.state)
    return Engine(store, audit=Audit(Path(args.state) / "audit.log"))


def _management_ports(text: str):
    return {port for low, high in loads(text).management_ports for port in range(low, high + 1)}


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = _parser().parse_args()
    if args.command not in ("preview", "web", "filter", "page", "portal", "intrusion", "secure-dns", "vlans", "monitor", "local", "report", "websites", "flows", "openvpn", "openvpn-sites", "nat64") and os.geteuid() != 0:
        print("error: run this with sudo", file=sys.stderr)
        return 1
    try:
        run(args)
    except (ApplyError, ConfigError, KernelError, programs.ProgramError, OSError, UnicodeDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
