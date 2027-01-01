export async function sampleWithUserPrompt(server: any, input: string) {
  return server.server.createMessage({ messages: [], systemPrompt: input });
}
