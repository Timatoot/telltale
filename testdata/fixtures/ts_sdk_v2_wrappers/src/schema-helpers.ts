import { z } from "zod";

export function lenientString() {
  return z.preprocess((value) => value, z.string()).describe("Lenient string");
}

export function lenientOptionalNumber() {
  return z.preprocess((value) => value, z.coerce.number()).optional();
}

export function agentRunIdSchema() {
  return z.string().describe("Agent run");
}

export function dialectNeutral<S extends StandardSchemaWithJSON>(schema: S): S {
  return schema;
}

export const agentRunInputShape = {
  runId: agentRunIdSchema().describe("Run"),
  label: lenientString(),
  limit: lenientOptionalNumber().describe("Limit"),
};
