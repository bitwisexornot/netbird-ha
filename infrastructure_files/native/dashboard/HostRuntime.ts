// HostRuntime.ts|infrastructure_files/native/dashboard/HostRuntime.ts|rev 4.1.0

// Go.run tracks the lifetime of the module. It can yield before main has
// installed both bindings. Do not invoke either during partial initialization.
export function waitForHostRuntime(
  lifetime: Promise<void>,
  ready: () => boolean,
  timeoutMs = 30000,
): Promise<void> {
  const limit = performance.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    let timer: ReturnType<typeof setTimeout>;
    let done = false;
    function stop() {
      if (done) return;
      done = true;
      clearTimeout(timer);
      reject(new Error("Browser runtime failed to start."));
    }
    function check() {
      if (done) return;
      if (performance.now() >= limit) return stop();
      try {
        if (!ready()) {
          timer = setTimeout(check, 25);
          return;
        }
      } catch {
        return stop();
      }
      done = true;
      resolve();
    }
    // A normal exit also means this instance cannot service a host request.
    lifetime.then(stop, stop);
    timer = setTimeout(check, 0);
  });
}

// Show only reviewed messages. Network, Go and browser exceptions may contain
// private account data, full URLs or a reconciliation identifier.
const publicHostErrors = new Set([
  "Browser runtime failed to start.",
  "Cannot verify the browser runtime.",
  "Could not create a VNC session key.",
  "Host access unavailable.",
  "Sign in again to open a host session.",
  "Host access denied.",
  "Host session changed.",
  "Temporary peer login failed.",
]);

export function hostMessage(error: unknown, initialized: boolean): string {
  if (error instanceof Error && publicHostErrors.has(error.message)) return error.message;
  return initialized
    ? "Could not confirm temporary access. Check with the administrator before reconnecting."
    : "Could not load the verified browser client. Reload this page to try again.";
}
