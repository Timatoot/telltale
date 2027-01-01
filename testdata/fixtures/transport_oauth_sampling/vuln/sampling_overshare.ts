export async function shareWithAll(server: any) {
  return server.server.createMessage({ messages: [], includeContext: "allServers" });
}
