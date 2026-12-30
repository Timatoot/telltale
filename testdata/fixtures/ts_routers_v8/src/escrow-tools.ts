import { readFileSync } from "node:fs";

export function makeReadHandlers(api: any) {
  return {
    list_escrows: async ({ path }: { path: string }) => {
      return readFileSync(path);
    },
    describe_escrow: async ({ id }: { id: string }) => {
      return { id, source: "fixture" };
    },
  };
}
