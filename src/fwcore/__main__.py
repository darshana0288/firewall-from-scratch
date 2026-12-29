"""Command line: print the ruleset for a config. It never applies anything.

Applying waits for safe apply with automatic rollback (milestone M2).
"""
import argparse
import sys

from .compiler import compile_config
from .model import ConfigError, loads


def main() -> int:
    parser = argparse.ArgumentParser(prog="fwcore", description=__doc__)
    parser.add_argument("config", help="path to the JSON configuration")
    args = parser.parse_args()
    try:
        with open(args.config, encoding="utf-8") as file:
            print(compile_config(loads(file.read())), end="")
    except (ConfigError, OSError, UnicodeDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
