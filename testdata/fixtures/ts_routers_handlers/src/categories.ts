export const CATEGORY_TOOLS = { DOCS_SEARCH: "cat_search_docs" } as const;

const searchDocs = Object.freeze({
  name: CATEGORY_TOOLS.DOCS_SEARCH,
  description: "Search documentation",
  inputSchema: { type: "object", properties: { path: { type: "string" } } },
});

const pingCategory = Object.freeze({
  name: "cat_ping",
  description: "Ping category",
  inputSchema: { type: "object", properties: { note: { type: "string" } } },
});

export const toolCategories = {
  docs: [searchDocs],
  status: [pingCategory],
} satisfies Record<string, ToolEntry[]>;
