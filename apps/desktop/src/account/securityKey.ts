import * as ipc from "@/ipc/commands";
import { isDesktopError } from "@/ipc/types";

/**
 * Answers the server's security-key challenge for sign-in or step-up: USB on Linux and macOS,
 * the Windows Security dialog on Windows, the browser's own dialog in Labterm Web. `pin` is only
 * used on the USB path; the other two ask for it themselves.
 */
export async function answerWithSecurityKey(
  challenge: () => Promise<unknown>,
  pin: string,
): Promise<unknown> {
  const options = await challenge();
  return ipc.accountSecurityKeyAssert(options, pin ? pin : null);
}

/** The key wants its PIN (none given, or a wrong one): show the PIN field. */
export const wantsPin = (e: unknown) =>
  isDesktopError(e) && (e.kind === "fido2_pin_required" || e.kind === "fido2_pin_invalid");
