import type { FillPlan, PageForm } from "./page.js";

/** DLOCK's answer to `fill`: which of the page's fields to fill, and with what. */
export interface FillAnswer {
  fields: { username: number | null; passwords: number[]; otp: number | null };
  values: { username: string; password: string; otp: string | null };
}

/** What to type where on the page; `null` when there is nothing to fill. */
export function fillPlan(form: PageForm, answer: FillAnswer): FillPlan | null {
  const items: FillPlan["items"] = [];
  const { fields, values } = answer;
  if (fields.username !== null && values.username) items.push({ index: fields.username, value: values.username });
  if (values.password) {
    for (const index of fields.passwords) items.push({ index, value: values.password });
  }
  if (fields.otp !== null && values.otp) items.push({ index: fields.otp, value: values.otp });
  return items.length > 0 ? { url: form.url, count: form.fields.length, items } : null;
}
