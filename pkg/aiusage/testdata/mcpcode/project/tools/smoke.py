import acme_mcp


# An unnamed server in another file is its own component, with its own launcher.
def image(tag):
    return acme_mcp.Launch(command="docker", args=["run", "-i", tag])


# The same name as app.py's math server, running something else.
def other_math():
    return acme_mcp.Pool({"math": {"command": "npx", "args": ["-y", "@acme/mcp-math@3.1.0"]}})


# One vocabulary for a transport, however the code spells it.
def spellings():
    return acme_mcp.Pool({
        "dash": {"url": "https://a.acme.dev/mcp", "transport": "streamable-http"},
        "underscore": {"url": "https://b.acme.dev/mcp", "transport": "streamable_http"},
        "plain": {"url": "https://c.acme.dev/mcp", "transport": "http"},
    })


def unnamed_remote():
    return acme_mcp.Remote("https://files.acme.dev/mcp")
