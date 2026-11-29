/** Choices offered for "Lock after inactivity", in minutes (Rust allows 1–60). */
export const IDLE_LOCK_MINUTES = [1, 2, 5, 10, 15, 30, 60];

/** Choices for "Lock when DLOCK is in the background / minimised", in seconds (Rust allows 0–300). */
export const BACKGROUND_LOCK_SECONDS = [0, 30, 60, 300];

/** Choices offered for "Ask for the master password every", in days (Rust allows 1–30). */
export const MASTER_PASSWORD_DAYS = [1, 3, 7, 14, 30];

export function daysLabel(days: number): string {
  return days === 1 ? "Every day" : `Every ${days} days`;
}

export function minutesLabel(minutes: number): string {
  if (minutes === 60) return "1 hour";
  return minutes === 1 ? "1 minute" : `${minutes} minutes`;
}

export function secondsLabel(seconds: number): string {
  if (seconds === 0) return "Immediately";
  if (seconds % 60 === 0) return minutesLabel(seconds / 60);
  return seconds === 1 ? "1 second" : `${seconds} seconds`;
}

/**
 * The choices, plus the current value if it isn't one of them (e.g. a settings file edited by
 * hand), so the dropdown always shows what is really set.
 */
export function choicesWith(choices: number[], current: number): number[] {
  return choices.includes(current) ? choices : [...choices, current].sort((a, b) => a - b);
}
