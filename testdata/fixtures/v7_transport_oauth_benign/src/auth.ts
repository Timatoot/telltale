export function requireAuth(req: any, res: any, next: any) {
  if (!req.headers.authorization) {
    return res.sendStatus(401);
  }
  next();
}
