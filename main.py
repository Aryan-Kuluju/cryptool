#!/usr/bin/env python3
"""Top-level runner for CrypLearn-PKI.

Usage:
  python main.py gui            # runs the Tk GUI
  python main.py cli [args...]  # forwards to the CLI implementation

You can also run as a module: `python -m main gui`.
"""
import sys
import subprocess
import runpy
import argparse


def run_gui(args):
    # Use the same interpreter to run the gui module so relative imports work
    cmd = [sys.executable, "-m", "gui.app"] + args
    return subprocess.call(cmd)


def run_cli(args):
    # Forward remaining args to the cli.main module by setting sys.argv and running it
    sys.argv = ["cli.main"] + args
    runpy.run_module("cli.main", run_name="__main__")


def main():
    parser = argparse.ArgumentParser(description="CrypLearn-PKI launcher")
    parser.add_argument("mode", choices=["gui", "cli"], help="Mode to run: gui or cli")
    parser.add_argument("rest", nargs=argparse.REMAINDER, help="Arguments forwarded to the selected mode")
    ns = parser.parse_args()

    if ns.mode == "gui":
        ret = run_gui(ns.rest)
        sys.exit(ret)
    else:
        run_cli(ns.rest)


if __name__ == "__main__":
    main()
