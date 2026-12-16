import { Pool, hosted } from "acme-mcp";

const SERVERS = {
  math: { command: "npx", args: ["-y", "@acme/mcp-charts@2.0.0"] },
  weather: { url: "https://weather.example/mcp", transport: "http" },
};

export const inline = new Pool({
  servers: {
    git: { command: "uvx", args: ["acme-mcp-fetch==2.1.0"] },
    remote: { url: new URL("https://mcp.acme.dev/mcp") },
  },
});

export const constant = new Pool(SERVERS);

export const opaque = new Pool(loadConfig());

export const tool = hosted({ serverLabel: "deepwiki", serverUrl: "https://mcp.acme.dev/wiki" });
