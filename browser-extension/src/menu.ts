// Inline menu under a login field: an extension page in an iframe, opened
// by the content script with a token (in the URL hash) that the background
// tied to that frame.

import type { ActionResult, LoginsResult } from "./messages.ts";
import { avatar, explain, h, lockedView, send, t } from "./ui.ts";

const token = location.hash.slice(1);
const list = document.getElementById("app")!;
let poll: ReturnType<typeof setTimeout> | undefined;
/** The last result shown: polling re-renders only when it changes, so a
 * "touch the reader" note stays. */
let shown = "";

function resize(): void {
  void send({ kind: "menu-resize", token, height: Math.ceil(document.documentElement.scrollHeight) });
}

function close(): void {
  void send({ kind: "menu-close", token });
}

async function fill(entry: string): Promise<void> {
  const r = await send<ActionResult>({ kind: "menu-fill", token, entry });
  if (r.state !== "ok") void load();
}

function render(result: LoginsResult): void {
  clearTimeout(poll);
  const key = JSON.stringify(result);
  if (key === shown) {
    if (result.state === "locked" || result.state === "not_running") poll = setTimeout(load, 1500);
    return;
  }
  shown = key;
  list.replaceChildren();
  if (result.state === "ok" && result.logins.length > 0) {
    const items = result.logins.map((l) =>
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
    );
    list.append(...items);
    items[0]?.focus();
  } else {
    const state = result.state === "ok" ? "not_found" : result.state;
    const { text, action } = explain(state, result.site);
    if (result.state === "locked") {
      list.append(...lockedView(result.unlock, false, load));
    } else {
      list.append(h("p", { class: "note" }, text));
    }
    if (action === "pair") {
      list.append(
        h("button", { class: "action", type: "button", onclick: () => send({ kind: "open-pairing" }) }, t("connect")),
      );
    }
    // Locked or not running: look again shortly, the user may be on it.
    if (state === "locked" || state === "not_running") poll = setTimeout(load, 1500);
  }
  resize();
}

async function load(): Promise<void> {
  render(await send<LoginsResult>({ kind: "menu-logins", token }));
}

document.addEventListener("keydown", (e) => {
  const items = [...list.querySelectorAll<HTMLButtonElement>("button")];
  const at = items.indexOf(document.activeElement as HTMLButtonElement);
  if (e.key === "Escape") close();
  else if (e.key === "ArrowDown") items[(at + 1) % items.length]?.focus();
  else if (e.key === "ArrowUp") items[(at - 1 + items.length) % items.length]?.focus();
  else return;
  e.preventDefault();
});

void load();
