// connection.ts | client/ui/frontend/src/lib/connection.ts | rev 1.0.0
import { Connection } from "@bindings/services";
import i18next from "@/lib/i18n";
import { errorDialogFor } from "@/lib/errors.ts";

export const EVENT_BROWSER_LOGIN_CANCEL = "browser-login:cancel";
export const EVENT_TRIGGER_LOGIN = "trigger-login";

let connectionInFlight = false;

// All credential input and IPC stay in the native desktop process.
export async function startConnection(onSettled?: () => void, signal?: AbortSignal): Promise<void> {
    if (connectionInFlight || signal?.aborted) {
        onSettled?.();
        return;
    }
    connectionInFlight = true;
    const login = Connection.Login({
        profileName: "",
        username: "",
        managementUrl: "",
        setupKey: "",
        preSharedKey: "",
        hostname: "",
        hint: "",
    });
    const abort = () => login.cancel?.();
    signal?.addEventListener("abort", abort, { once: true });
    try {
        const result = await login;
        if (result.needsSsoLogin) throw new Error("This daemon requires an unsupported login protocol.");
        if (!signal?.aborted) await Connection.Up({ profileName: "", username: "" });
    } catch (e) {
        if (!signal?.aborted) await errorDialogFor(i18next.t("connect.error.loginTitle"), e);
    } finally {
        signal?.removeEventListener("abort", abort);
        connectionInFlight = false;
        onSettled?.();
    }
    if (signal?.aborted) throw new DOMException("aborted", "AbortError");
}
