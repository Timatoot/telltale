import { McpController, Prompt, Payload } from "@rekog/mcp-nest";

@McpController()
export class PromptController {
  @Prompt({ name: "summary", description: "Summarize a topic safely." })
  async summary(@Payload() args: { topic: string }) {
    return "Summarize the topic safely.";
  }
}
