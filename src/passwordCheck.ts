/**
 * Checks a new master password and its confirmation before creating a vault.
 * Returns an error message to show, or `null` if both are fine.
 */
export function checkNewPassword(password: string, confirm: string): string | null {
  if (password.length === 0) {
    return "Enter a master password.";
  }
  if (password !== confirm) {
    return "The passwords don't match.";
  }
  return null;
}
