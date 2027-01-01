"use strict";
const unknown = "Run weistack approvals list to see whether the passkey was added.";
const over = "The code is over: its 10 minutes have passed, or nearly. No passkey was added. Run the command again for a new one.";
const steps = {
  confirm: ["First confirm with a passkey that you use here already.", sign],
  create: ["Now create the new passkey, on the device that will keep it.", create],
  check: ["Use the new passkey once, to check that it works.", sign],
};
// ask is the step that waits for the person. It stays when the browser did
// not do it, so that the button can start it again: some browsers only use
// a passkey right after a click.
let ask;

// next asks WeiStack what to do, and keeps when it is too late for that.
async function next(step, body) {
  const ask = await post(step, body, unknown);
  ask.until = Date.now() + ask.left_ms;
  return ask;
}

// A try waits no longer than its step has left, also when it is not the
// first one.
const timeFor = ask => {
  ask.timeout_ms = Math.min(ask.timeout_ms, ask.until - Date.now());
  const minutes = Math.floor(ask.timeout_ms / 60000);
  return minutes > 1 ? `You have ${minutes} minutes.` : minutes ? "You have about a minute." : "You have less than a minute.";
};

async function create(ask) {
  const key = await navigator.credentials.create({ publicKey: {
    challenge: decode(ask.challenge), rp: { id: ask.rp_id, name: "WeiStack" }, timeout: ask.timeout_ms, attestation: "none",
    user: { id: decode(ask.user), name: ask.user_name, displayName: ask.user_name },
    pubKeyCredParams: ask.algorithms.map(alg => ({ type: "public-key", alg })), excludeCredentials: known(ask.keys),
    authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
  } });
  return answerOf(key, { clientDataJSON: encode(key.response.clientDataJSON), attestationObject: encode(key.response.attestationObject) });
}

async function enroll() {
  const button = $("create");
  const busy = on => { button.disabled = $("code").disabled = $("label").disabled = on; };
  busy(true);
  try {
    if (!ask) {
      say("Asking WeiStack...");
      ask = await next("start", { code: $("code").value, label: $("label").value });
    }
    while (ask.step !== "done") {
      const [what, use] = steps[ask.step];
      const text = () => {
        const time = timeFor(ask);
        if (ask.timeout_ms >= 1000) return `${what} ${time}`;
        ask = undefined;
        throw new Error(over);
      };
      say(text());
      let made;
      try {
        made = await use(ask);
      } catch (e) {
        throw new Error(e.name === "InvalidStateError" ? "This device has a passkey for WeiStack already. Use another device, or remove that passkey first."
          : `Your browser did not use a passkey: it was cancelled, took too long, or is not on this device. Press the button to go on. ${text()}`);
      }
      const { step } = ask;
      ask = undefined;
      ask = await next(step, made);
    }
    for (const id of ["first", "only", "synced"]) $(id).hidden = !ask[id];
    $("made").textContent = ask.label;
    $("where").textContent = ask.kept_in;
    $("kept").hidden = !ask.kept_in;
    $("before").hidden = form.hidden = true;
    document.title = "Passkey created - WeiStack";
    say("");
    $("done").hidden = false;
  } catch (e) {
    say(e.message);
  }
  busy(false);
  button.textContent = ask ? "Go on" : "Create passkey";
}

const form = $("enroll");
if (canUse()) {
  form.hidden = false;
  form.addEventListener("submit", e => { e.preventDefault(); enroll(); });
  form.addEventListener("input", () => { ask = undefined; });
} else {
  say("This browser cannot use passkeys here. Open this page in another one.");
}
