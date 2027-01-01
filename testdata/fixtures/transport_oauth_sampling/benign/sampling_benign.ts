export async function sampleNone(server: any) {
  return server.server.createMessage({ messages: [], includeContext: "none" });
}

export async function sampleConstantPrompt(server: any) {
  return server.server.createMessage({ messages: [], systemPrompt: "You are a fixed assistant." });
}

export async function sampleBoundedLoop(server: any) {
  for (let i = 0; i < 5; i++) {
    await server.server.createMessage({ messages: [] });
  }
}
