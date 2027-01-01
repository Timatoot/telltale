export function authorized(req: any): boolean {
  if (req.query.access_token !== EXPECTED) return false;
  return true;
}
