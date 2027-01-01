import express from "express";

const app = express();

app.get("/authorize", (req: any, res: any) => {
  res.cookie("oauth_state", "value", { secure: true, httpOnly: true, sameSite: "strict" });
});

app.post("/consent", (req: any, res: any) => {
  res.cookie("__Host-oauth_state", "value", { httpOnly: true, sameSite: "lax" });
});

app.get("/authorize", (req: any, res: any) => {
  res.cookie("__Host-oauth_state", "value", { secure: true, sameSite: "lax" });
});

app.post("/consent", (req: any, res: any) => {
  res.cookie("__Host-oauth_state", "value", { secure: true, httpOnly: true });
});
