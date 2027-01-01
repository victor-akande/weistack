"use strict";
const form = $("answer"), typed = $("typed");
// What is typed is checked again by WeiStack.
const buttons = busy => { $("deny").disabled = busy; $("approve").disabled = busy || Boolean(typed) && typed.value !== $("type").textContent; };
const unknown = "Reload the page to see whether anything was decided. If WeiStack started again, nothing was: send the request again.";

async function answer(approve) {
  buttons(true);
  try {
    say("Asking WeiStack...");
    const ask = await post("challenge", { approve, shown: form.dataset.shown, typed: approve && typed ? typed.value : "" }, unknown);
    say(`Use your passkey to ${approve ? "approve" : "deny"}. You have 2 minutes.`);
    let signed;
    try {
      signed = await sign(ask);
    } catch {
      throw new Error("Your browser did not use a passkey: it was cancelled, took too long, or is not on this device. Nothing was decided.");
    }
    const { with: used } = await post("answer", signed, unknown);
    form.hidden = true;
    $("left").textContent = "It is answered";
    clearInterval(timer);
    say("");
    $(approve ? "approved" : "denied").hidden = false;
    $("with").textContent = used;
    $("used").hidden = false;
  } catch (e) {
    say(e.message);
    buttons(false);
  }
}

const today = new Date().toDateString();
for (const t of document.querySelectorAll("time")) {
  const d = new Date(t.dateTime);
  t.textContent = d.toDateString() === today ? d.toLocaleTimeString() : d.toLocaleString();
}

let timer;
if (form) {
  const until = new Date($("until").dateTime);
  const left = () => {
    const minutes = Math.ceil((until - Date.now()) / 60000);
    $("left").textContent = minutes > 0 ? `${minutes} ${minutes === 1 ? "minute" : "minutes"} left to decide` : "The time to decide is over";
  };
  left();
  timer = setInterval(left, 15000);
}

if (!form) {
  // Nothing to answer.
} else if (canUse()) {
  form.hidden = false;
  buttons(false);
  if (typed) typed.addEventListener("input", () => buttons(false));
  form.addEventListener("submit", e => e.preventDefault());
  $("deny").addEventListener("click", () => answer(false));
  $("approve").addEventListener("click", () => answer(true));
} else {
  say("This browser cannot use passkeys here. Open this page in another one.");
}
