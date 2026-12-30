export const PRODUCT = { id: "sdkwrap" } as const;
export const P = PRODUCT.id;
export const TOOLS = {
  guide: P + '_guide',
  uri: P + '://guide',
} as const;
