const verifier = {
  verifyAccessToken: async (token: string) => {
    const info = await introspectToken(token);
    if (!info.active || info.aud !== AUDIENCE) throw new Error("invalid token");
    return { token, clientId: info.client_id, scopes: [] };
  },
};

export default verifier;
