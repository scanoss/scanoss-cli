import os

import acme_mcp

ARGS = ["-y", "acme-mcp-mailer@1.0.16"]
PARAMS = {"command": "uvx", "args": ["acme-mcp-fetch==2.1.0"]}
SERVERS = {
    "math": {"command": "python", "args": ["math_server.py"], "transport": "stdio"},
    "weather": {"url": "http://localhost:8000/mcp", "transport": "streamable_http"},
}


def literal():
    return acme_mcp.Launch(command="npx", args=["-y", "@acme/mcp-charts", "/data"], name="charts")


def constant():
    return acme_mcp.Launch(command="npx", args=ARGS)


def unpacked():
    return acme_mcp.Launch(**PARAMS)


def reassigned():
    args = ["-y", "acme-old"]
    args = ["-y", "acme-new@3.0.0"]
    return acme_mcp.Launch(command="npx", args=args)


def script():
    return acme_mcp.Launch(command="python", args=["server.py", "--token", "s3cret"])


def expression(cmd, extra):
    return acme_mcp.Launch(command=cmd, args=extra)


def multi():
    return acme_mcp.Pool({
        "fs": {"command": "npx", "args": ["-y", "@acme/mcp-files@1.2.3"], "transport": "stdio"},
        "remote": {"url": "https://mcp.acme.dev/mcp?key=abc", "transport": "streamable_http"},
        "events": {"url": "https://mcp.acme.dev/sse", "transport": "sse"},
        "fake": {"url": "http://tether.invalid/", "transport": "sse"},
        "dynamic": {"url": os.environ["MCP_URL"], "transport": "sse"},
    })


def multi_constant():
    return acme_mcp.Pool(SERVERS)


def multi_opaque(servers):
    return acme_mcp.Pool(servers)


def remote():
    a = acme_mcp.Remote("https://mcp.acme.dev/sse")
    b = acme_mcp.Remote("https://mcp.acme.dev/mcp")
    c = acme_mcp.Remote("https://docs.example.com/mcp")
    return a, b, c


def run():
    return acme_mcp.run("acme-mcp-fetch")


def serve():
    return acme_mcp.Serve("inventory")


def nothing():
    return acme_mcp.Launch()


def empty():
    return acme_mcp.Pool({})


def partial(root):
    return acme_mcp.Launch(command="npx", args=["-y", "@acme/mcp-files@1.2.3", root, "--write"])


def stale():
    args = ["-y", "acme-old@1.0.0"]
    args.append("--debug")
    return acme_mcp.Launch(command="npx", args=args)


def overwritten():
    params = acme_mcp.Params(command="npx", args=["-y", "acme-mcp-unused@1.0.0"])
    params = acme_mcp.Params(command="uvx", args=["acme-mcp-used==2.0.0"])
    return params


def overwritten_launch():
    server = acme_mcp.Launch(command="npx", args=["-y", "acme-mcp-started@1.0.0"])
    server = acme_mcp.Launch(command="npx", args=["-y", "acme-mcp-started@1.0.0", "--verbose"])
    return server
