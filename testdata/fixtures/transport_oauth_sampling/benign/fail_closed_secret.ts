export function gate(req: any, res: any, next: any) {
  const secret = process.env.SECRET ?? "";
  if (!secret) return res.status(401).end();
  if (req.headers.authorization !== secret) return res.status(401).end();
  return next();
}

export function gateNoFallback(req: any, res: any, next: any) {
  const expected = process.env.TOKEN;
  if (!expected || req.headers.authorization !== `Bearer ${expected}`) {
    res.status(401).end();
    return;
  }
  next();
}
