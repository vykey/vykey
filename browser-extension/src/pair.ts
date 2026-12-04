// Pairing page: a tab, not the popup, because the user compares the code
// here with the one in vykey's dialog, and a popup closes when vykey takes
// the focus.

import type { PairStartResult, PairWaitResult } from "./messages.ts";
import { explain, h, send, t } from "./ui.ts";

const app = document.getElementById("app")!;

function show(...nodes: (Node | string)[]): void {
  app.replaceChildren(...nodes);
}

function retry(): HTMLButtonElement {
  return h("button", { class: "action", type: "button", onclick: start }, t("pairAgain"));
}

async function start(): Promise<void> {
  show(h("p", { class: "note" }, t("pairWaiting")));
  const started = await send<PairStartResult>({ kind: "pair-start" });
  if (started.state !== "ok") {
    show(h("p", { class: "note error" }, explain(started.state, "").text), retry());
    return;
  }
  show(
    h("p", {}, t("pairCompare")),
    h("p", { class: "code" }, started.code),
    h("p", { class: "note" }, t("pairWaiting")),
  );
  const done = await send<PairWaitResult>({ kind: "pair-wait" });
  switch (done.state) {
    case "ok":
      show(h("p", { class: "done" }, t("pairDone")));
      return;
    case "denied":
      show(h("p", { class: "note error" }, t("pairDenied")), retry());
      return;
    case "busy":
      show(h("p", { class: "note error" }, t("pairBusy")), retry());
      return;
    default:
      show(h("p", { class: "note error" }, explain(done.state, "").text), retry());
  }
}

document.getElementById("title")!.textContent = t("pairTitle");
document.title = t("pairTitle");
show(h("p", {}, t("pairIntro")), h("button", { class: "action", type: "button", onclick: start }, t("pairStart")));
