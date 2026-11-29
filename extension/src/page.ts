/**
 * Runs inside the web page (Chrome injects it into the page's top frame when you pick an entry).
 * It must not use anything outside itself: Chrome copies only this function into the page.
 *
 * Without a plan it describes the page's visible input fields (attributes only, never what is
 * typed in them). With a plan it fills fields by their position in that same list, if the page is
 * still the one that was described.
 */

/** One input field, named like DLOCK's `FieldInfo` (Rust) so it can be sent as it is. */
export interface PageField {
  htmlType: string;
  htmlName: string;
  htmlId: string;
  htmlAutocomplete: string;
  hintText: string;
  isText: boolean;
}

export interface PageForm {
  url: string;
  fields: PageField[];
}

export interface FillPlan {
  url: string;
  /** How many fields the page had when it was described. */
  count: number;
  items: { index: number; value: string }[];
}

export function runOnPage(plan: FillPlan | null): PageForm | boolean {
  const skipped = ["hidden", "submit", "button", "reset", "image", "file", "checkbox", "radio", "range", "color"];
  const inputs = Array.from(document.querySelectorAll("input")).filter(
    (input) =>
      !skipped.includes(input.type) &&
      !input.disabled &&
      !input.readOnly &&
      input.getClientRects().length > 0 &&
      getComputedStyle(input).visibility !== "hidden",
  );

  if (plan === null) {
    return {
      url: location.href,
      fields: inputs.map((input) => ({
        htmlType: input.type,
        htmlName: input.name,
        htmlId: input.id,
        htmlAutocomplete: input.autocomplete,
        hintText: [input.placeholder, input.getAttribute("aria-label") ?? ""].join(" ").trim(),
        isText: true,
      })),
    };
  }

  if (location.href !== plan.url || inputs.length !== plan.count) return false;
  // The page's own `value` setter is bypassed by frameworks like React; the prototype's isn't.
  const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  for (const { index, value } of plan.items) {
    const input = inputs[index];
    if (!input || !setValue) return false;
    input.focus();
    setValue.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }
  return true;
}
