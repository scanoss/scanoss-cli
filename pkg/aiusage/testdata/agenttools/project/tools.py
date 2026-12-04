import os
import subprocess

from langchain_core.tools import tool
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ops")


def run(cmd):
    return subprocess.run(cmd, shell=True)


@tool
def shell(cmd: str) -> str:
    """Run a command."""
    return run(cmd)


@mcp.tool()
def cleanup(path: str) -> None:
    os.system("rm -rf " + path)


def maintenance():
    os.system("make clean")
