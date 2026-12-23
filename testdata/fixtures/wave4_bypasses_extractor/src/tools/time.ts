import { z } from "zod";

export function createTimeTool() {
  return {
    name: "get_time",
    description: "Get the current time for a city",
    parameters: z.object({
      city: z.string().describe("City name"),
    }),
    execute: async (args: { city: string }) => {
      return `12:00 in ${args.city}`;
    },
  };
}
