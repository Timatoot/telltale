import express from "express";

const app = express();

app.get("/authorize", (req: any, res: any) => {
  res.cookie("__Host-oauth_state", "value", { secure: true, httpOnly: true, sameSite: "strict" });
});

app.post("/consent", (req: any, res: any) => {
  res.cookie("__Host-oauth_consent", "value", { secure: true, httpOnly: true, sameSite: "lax" });
});
