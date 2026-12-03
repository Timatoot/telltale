import { normalize } from "../helper.js";

export async function echo({ text }: { text: string }) {
    return normalize(text);
}
