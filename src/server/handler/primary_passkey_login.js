(() => {
  const form = document.querySelector("#primary-passkey-login");
  const result = document.querySelector("#primary-passkey-login-result");
  if (!form || !result) return;

  const encode = (buffer) => {
    let binary = "";
    for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
    return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  };
  const decode = (value) => {
    const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
    const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  };
  const post = async (url, values) => {
    const response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
      },
      body: new URLSearchParams(values),
    });
    const envelope = await response.json();
    if (!response.ok || !envelope.ok) throw new Error(form.dataset.error);
    return envelope.data;
  };
  const showError = (message) => {
    result.replaceChildren();
    const notice = document.createElement("p");
    notice.setAttribute("role", "alert");
    notice.textContent = message;
    result.append(notice);
  };

  if (!window.PublicKeyCredential || !navigator.credentials?.get) {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      showError(form.dataset.unsupported);
    });
    return;
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    result.replaceChildren();
    try {
      const csrf = form.querySelector('input[name="csrf_token"]')?.value || "";
      const started = await post(form.action, { csrf_token: csrf });
      const publicKey = started.options.publicKey;
      publicKey.challenge = decode(publicKey.challenge);
      const assertion = await navigator.credentials.get({ publicKey });
      if (!assertion) throw new Error(form.dataset.error);
      const credential = {
        id: assertion.id,
        rawId: encode(assertion.rawId),
        type: assertion.type,
        authenticatorAttachment: assertion.authenticatorAttachment,
        clientExtensionResults: assertion.getClientExtensionResults(),
        response: {
          authenticatorData: encode(assertion.response.authenticatorData),
          clientDataJSON: encode(assertion.response.clientDataJSON),
          signature: encode(assertion.response.signature),
          userHandle: assertion.response.userHandle ? encode(assertion.response.userHandle) : null,
        },
      };
      const completed = await post(form.dataset.verify, {
        csrf_token: csrf,
        challenge_id: started.challenge_id,
        credential: JSON.stringify(credential),
      });
      window.location.assign(completed.redirect_url);
    } catch {
      showError(form.dataset.error);
    }
  });
})();
