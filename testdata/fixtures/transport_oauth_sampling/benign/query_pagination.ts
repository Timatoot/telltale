export function paginate(req: any, url: URL) {
  const next = req.query.next_token;
  if (next !== EXPECTED) return false;
  const cursor = url.searchParams.get("cursor");
  const pageToken = url.searchParams.get("page_token");
  return verifyToken(cursor) || verifyToken(pageToken);
}
