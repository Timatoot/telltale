import jwt from "jsonwebtoken";

export function verifyAudience(token: string) {
  return jwt.verify(token, SECRET, { audience: EXPECTED_AUDIENCE });
}

export function verifyManualAudience(token: string) {
  const payload = jwt.verify(token, SECRET);
  if ((payload as any).aud !== EXPECTED_AUDIENCE) throw new Error("bad audience");
  return payload;
}
