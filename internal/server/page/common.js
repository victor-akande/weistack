"use strict";
const $ = id => document.getElementById(id);
const say = text => { $("say").textContent = text; };
const encode = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
const decode = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));

// unknown says how to see what happened when no answer comes.
async function post(step, body, unknown) {
  let res, out;
  try {
    res = await fetch(`${location.pathname}/${step}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    out = await res.json();
  } catch {
    throw new Error(`WeiStack did not answer. ${unknown}`);
  }
  if (!res.ok) throw new Error(out.message);
  return out;
}

const known = ids => ids.map(id => ({ type: "public-key", id: decode(id) }));
const canUse = () => Boolean(window.PublicKeyCredential && navigator.credentials);
const answerOf = (key, response) => ({ id: key.id, rawId: encode(key.rawId), type: key.type, response,
  authenticatorAttachment: key.authenticatorAttachment || undefined });

// sign has one of ask.keys sign the challenge.
async function sign(ask) {
  const key = await navigator.credentials.get({ publicKey: {
    challenge: decode(ask.challenge), rpId: ask.rp_id, timeout: ask.timeout_ms, userVerification: "required", allowCredentials: known(ask.keys),
  } });
  const r = key.response, response = { clientDataJSON: encode(r.clientDataJSON), authenticatorData: encode(r.authenticatorData), signature: encode(r.signature) };
  if (r.userHandle) response.userHandle = encode(r.userHandle);
  return answerOf(key, response);
}
