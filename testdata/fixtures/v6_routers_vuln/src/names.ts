export enum RouterTool {
  Run = "ts_run",
  Query = "ts_query",
  Fetch = "ts_fetch",
}

export const LOOP_TOOL_NAMES = {
  Read: "ts_loop_read",
  Ping: "ts_loop_ping",
} as const;
