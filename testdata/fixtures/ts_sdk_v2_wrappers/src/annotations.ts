export const READ_ONLY = { readOnlyHint: true, idempotentHint: true };
export const WRITE_FUNDS = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false,
};
