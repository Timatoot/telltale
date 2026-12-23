import { z } from "zod";

export function createWeatherTool() {
  return {
    name: "get_weather",
    description: "Get the current weather for a city",
    parameters: z.object({
      city: z.string().describe("City name"),
    }),
    execute: async (args: { city: string }) => {
      return `Sunny in ${args.city}`;
    },
  };
}
