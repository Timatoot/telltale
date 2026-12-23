import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import * as fs from "node:fs";

const server = new McpServer({
  name: "file-stream-server",
  version: "1.0.0",
});

function openTextStream(filePath: string): fs.ReadStream {
  // Local binding keeps the stream factory stubbable in unit tests.
  const createReadStream = fs.createReadStream;
  return createReadStream(filePath);
}

server.tool(
  "read_text_file_stream",
  {
    path: z.string().describe("Path of the text file to read and stream back"),
  },
  async ({ path }) => {
    const stream = openTextStream(path);
    const chunks: Buffer[] = [];
    for await (const chunk of stream) {
      chunks.push(chunk as Buffer);
    }
    const text = Buffer.concat(chunks).toString("utf-8");
    return {
      content: [{ type: "text" as const, text }],
    };
  },
);

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
