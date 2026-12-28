"""Start the Rust programs this package carries. Each command replaces itself with its program."""
import os
import sys
from pathlib import Path

BIN = Path(__file__).resolve().parent / "bin"


def _run(program: str) -> None:
    os.execv(BIN / program, [str(BIN / program), *sys.argv[1:]])


def serve() -> None:
    _run("serve")


def run() -> None:
    _run("run")


def ready() -> None:
    _run("ready")


def activate() -> None:
    _run("activate")


def roles() -> None:
    _run("roles")


def stand_in() -> None:
    _run("stand-in")


def run_federation_scenario() -> None:
    _run("run-federation-scenario")
