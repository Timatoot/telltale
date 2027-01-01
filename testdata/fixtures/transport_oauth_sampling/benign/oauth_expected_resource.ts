import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";

const verifier = {
  verifyAccessToken: async (token: string) => {
    const claims = await verifyToken(token);
    if (claims.resource !== RESOURCE_URL) throw new Error("bad resource");
    return { token, resource: claims.resource, scopes: [] };
  },
};

app.use("/mcp", requireBearerAuth({ verifier, expectedResource: RESOURCE_URL }));
