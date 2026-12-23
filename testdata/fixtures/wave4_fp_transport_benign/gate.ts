import { timingSafeEqual } from "node:crypto";
import type { NextFunction, Request, Response } from "express";

export function gate(req: Request, res: Response, next: NextFunction): void {
  const expected = process.env.GATE_VALUE ?? "";
  const supplied = req.get("x-gate-value") ?? "";
  const expectedBytes = Buffer.from(expected);
  const suppliedBytes = Buffer.from(supplied);
  if (expectedBytes.length === 0 || suppliedBytes.length !== expectedBytes.length || !timingSafeEqual(suppliedBytes, expectedBytes)) {
    res.status(403).json({ error: "forbidden" });
    return;
  }
  next();
}
