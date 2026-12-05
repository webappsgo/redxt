(() => {
  const form = document.querySelector("#passkey-login");
  const result = document.querySelector("#passkey-login-result");
  if (!form || !result) return;

  const base64url = (buffer) => {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  };
  const decodeBase64url = (value) => {
    const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
    const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  };
  const postForm = async (url, values) => {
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
    const button = form.querySelector('button[type="submit"]');
    if (button) button.disabled = true;
    showError(form.dataset.unsupported);
    return;
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector('button[type="submit"]');
    if (button) button.disabled = true;
    result.replaceChildren();
    try {
      const csrf = form.querySelector('input[name="csrf_token"]')?.value || "";
      const started = await postForm(form.action, { csrf_token: csrf });
      const publicKey = started.options.publicKey;
      publicKey.challenge = decodeBase64url(publicKey.challenge);
      publicKey.allowCredentials = (publicKey.allowCredentials || []).map((credential) => ({
        ...credential,
        id: decodeBase64url(credential.id),
      }));
      const assertion = await navigator.credentials.get({ publicKey });
      if (!assertion) throw new Error(form.dataset.error);
      const credential = {
        id: assertion.id,
        rawId: base64url(assertion.rawId),
        type: assertion.type,
        authenticatorAttachment: assertion.authenticatorAttachment,
        clientExtensionResults: assertion.getClientExtensionResults(),
        response: {
          authenticatorData: base64url(assertion.response.authenticatorData),
          clientDataJSON: base64url(assertion.response.clientDataJSON),
          signature: base64url(assertion.response.signature),
          userHandle: assertion.response.userHandle ? base64url(assertion.response.userHandle) : null,
        },
      };
      const completed = await postForm(form.dataset.verify, {
        csrf_token: csrf,
        challenge_id: started.challenge_id,
        credential: JSON.stringify(credential),
      });
      window.location.assign(completed.redirect_url);
    } catch {
      showError(form.dataset.error);
      if (button) button.disabled = false;
    }
  });
})();
