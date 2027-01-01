export function authenticates(req: any): boolean {
  const secret = process.env.SECRET ?? "";
  if (!secret) return true;
  return req.headers.authorization === secret;
}
