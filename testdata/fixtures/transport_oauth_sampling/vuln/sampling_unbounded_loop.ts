export async function sampleForever(server: any) {
  while (true) {
    await server.server.createMessage({ messages: [] });
  }
}
