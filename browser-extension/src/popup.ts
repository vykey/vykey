// Toolbar popup: logins for the active tab (fill, copy the 2FA code), or
// what to do when vykey cannot answer.

import type { ActionResult, LoginsResult, TotpResult } from "./messages.ts";
import { avatar, explain, h, lockedView, send, t } from "./ui.ts";

const app = document.getElementById("app")!;
const vaultLabel = document.getElementById("vault")!;
let poll: ReturnType<typeof setTimeout> | undefined;
/** Re-render only on change: keeps a half-typed password and the
 * fingerprint note while polling. */
let shown = "";

async function copyTotp(entry: string, button: HTMLButtonElement): Promise<void> {
  const r = await send<TotpResult>({ kind: "popup-totp", entry });
  if (r.state !== "ok") return;
  await navigator.clipboard.writeText(r.code);
  button.textContent = t("copied");
  setTimeout(() => window.close(), 700);
}

async function fill(entry: string): Promise<void> {
  const r = await send<ActionResult>({ kind: "popup-fill", entry });
  if (r.state === "ok") window.close();
  else void load();
}

function render(result: LoginsResult): void {
  clearTimeout(poll);
  // While locked, notice an unlock (by finger, or in vykey) by itself.
  if (result.state === "locked") poll = setTimeout(load, 1500);
  const key = JSON.stringify(result);
  if (key === shown) return;
  shown = key;
  app.replaceChildren();
  vaultLabel.textContent = result.state === "ok" ? (result.vault ?? "") : "";
  if (result.state === "ok" && result.logins.length > 0) {
    for (const l of result.logins) {
      const totp = l.has_totp
        ? h("button", { class: "small", type: "button", title: t("copyTotp") }, "2FA")
        : null;
      totp?.addEventListener("click", (e) => {
        e.stopPropagation();
        void copyTotp(l.id, totp);
      });
      app.append(
        h(
          "div",
          { class: "row" },
          h(
            "button",
            { class: "item", type: "button", onclick: () => fill(l.id), title: t("fill") },
            avatar(l.title),
            h(
              "span",
              { class: "text" },
              h("span", { class: "title" }, l.title),
              h("span", { class: "sub" }, l.username || t("noUsername")),
            ),
          ),
          totp,
        ),
      );
    }
    app.append(h("p", { class: "hint" }, t("popupHint")));
    return;
  }
  if (result.state === "locked") {
    app.append(...lockedView(result.unlock, true, load));
    return;
  }
  const state = result.state === "ok" ? "not_found" : result.state;
  const { text, action } = explain(state, result.site);
  app.append(h("p", { class: "note" }, text));
  if (action === "pair") {
    app.append(
      h(
        "button",
        {
          class: "action",
          type: "button",
          onclick: async () => {
            await send({ kind: "open-pairing" });
            window.close();
          },
        },
        t("connect"),
      ),
    );
  }
}

async function load(): Promise<void> {
  render(await send<LoginsResult>({ kind: "popup-logins" }));
}

void load();
