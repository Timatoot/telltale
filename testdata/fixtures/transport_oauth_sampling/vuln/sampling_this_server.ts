export async function shareThisServer(server: any) {
  return server.server.createMessage({ messages: [], includeContext: "thisServer" });
}
