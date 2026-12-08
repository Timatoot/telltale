import { HANDLERS, handleFetch } from "./tools.js";
import { RouterTool } from "./names.js";

const MAP_HANDLERS = new Map([[RouterTool.Fetch, handleFetch]]);

export function dispatchRecord(request: any) {
  const { name, arguments: args } = request.params;
  const fn = HANDLERS[name];
  return fn(args);
}

export function dispatchMap(request: any) {
  const { name, arguments: args } = request.params;
  const fn = MAP_HANDLERS.get(name);
  return fn(args);
}
