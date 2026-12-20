(() => {
  const encode = (buffer) => {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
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
    if (!response.ok || !envelope.ok) throw new Error();
    return envelope.data;
  };

  const recoveryForm = document.querySelector("#admin-recovery-regenerate");
  if (recoveryForm) {
    recoveryForm.addEventListener("submit", async (event) => {
      if (recoveryForm.dataset.passkeyVerified === "true") return;
      event.preventDefault();
      try {
        if (!window.PublicKeyCredential || !navigator.credentials?.get) {
          throw new Error();
        }
        const values = Object.fromEntries(new FormData(recoveryForm));
        const started = await post(recoveryForm.dataset.challenge, { csrf_token: values.csrf_token });
        const publicKey = started.options.publicKey;
        publicKey.challenge = decode(publicKey.challenge);
        publicKey.allowCredentials = (publicKey.allowCredentials || []).map((item) => ({
          ...item,
          id: decode(item.id),
        }));
        const assertion = await navigator.credentials.get({ publicKey });
        if (!assertion) throw new Error();
        const response = {
          authenticatorData: encode(assertion.response.authenticatorData),
          clientDataJSON: encode(assertion.response.clientDataJSON),
          signature: encode(assertion.response.signature),
        };
        if (assertion.response.userHandle) response.userHandle = encode(assertion.response.userHandle);
        recoveryForm.elements.challenge_id.value = started.challenge_id;
        recoveryForm.elements.credential.value = JSON.stringify({
          id: assertion.id,
          rawId: encode(assertion.rawId),
          type: assertion.type,
          authenticatorAttachment: assertion.authenticatorAttachment,
          clientExtensionResults: assertion.getClientExtensionResults(),
          response,
        });
        recoveryForm.dataset.passkeyVerified = "true";
        recoveryForm.dispatchEvent(new Event("submitcomplete", { bubbles: true }));
        recoveryForm.requestSubmit();
      } catch {
        const notice = document.createElement("p");
        notice.setAttribute("role", "alert");
        notice.textContent = recoveryForm.dataset.verificationFailed;
        recoveryForm.append(notice);
        recoveryForm.dispatchEvent(new Event("submiterror", { bubbles: true }));
      }
    });
  }

  for (const reauthForm of document.querySelectorAll("form[data-admin-passkey-reauth]")) {
    reauthForm.addEventListener("submit", async (event) => {
      if (reauthForm.dataset.passkeyVerified === "true" || reauthForm.dataset.adminPasskeyReauth !== "true" ||
          reauthForm.elements.totp_code?.value.trim()) return;
      event.preventDefault();
      try {
        if (!window.PublicKeyCredential || !navigator.credentials?.get) throw new Error("unsupported");
        const values = Object.fromEntries(new FormData(reauthForm));
        const started = await post(reauthForm.dataset.challenge, { csrf_token: values.csrf_token });
        const publicKey = started.options.publicKey;
        publicKey.challenge = decode(publicKey.challenge);
        publicKey.allowCredentials = (publicKey.allowCredentials || []).map((item) => ({
          ...item,
          id: decode(item.id),
        }));
        const assertion = await navigator.credentials.get({ publicKey });
        if (!assertion) throw new Error("cancelled");
        const response = {
          authenticatorData: encode(assertion.response.authenticatorData),
          clientDataJSON: encode(assertion.response.clientDataJSON),
          signature: encode(assertion.response.signature),
        };
        if (assertion.response.userHandle) response.userHandle = encode(assertion.response.userHandle);
        reauthForm.elements.challenge_id.value = started.challenge_id;
        reauthForm.elements.credential.value = JSON.stringify({
          id: assertion.id,
          rawId: encode(assertion.rawId),
          type: assertion.type,
          authenticatorAttachment: assertion.authenticatorAttachment,
          clientExtensionResults: assertion.getClientExtensionResults(),
          response,
        });
        reauthForm.dataset.passkeyVerified = "true";
        reauthForm.requestSubmit();
      } catch {
        const notice = document.createElement("p");
        notice.setAttribute("role", "alert");
        notice.textContent = reauthForm.dataset.passkeyUnsupported;
        reauthForm.append(notice);
      }
    });
  }

  const form = document.querySelector("#admin-passkey-registration");
  const result = document.querySelector("#admin-passkey-result");
  if (!form || !result) return;

  const showKeys = (data, csrf) => {
    result.replaceChildren();
    const notice = document.createElement("p");
    notice.textContent = form.dataset.saveKeysNow;
    result.append(notice);
    const list = document.createElement("ol");
    for (const key of data.recovery_keys) {
      const item = document.createElement("li");
      item.textContent = key;
      list.append(item);
    }
    result.append(list);
    const acknowledge = document.createElement("form");
    acknowledge.method = "post";
    acknowledge.action = form.dataset.ack;
    for (const [name, value] of [["csrf_token", csrf], ["acknowledgement_id", data.acknowledgement_id]]) {
      const input = document.createElement("input");
      input.type = "hidden";
      input.name = name;
      input.value = value;
      acknowledge.append(input);
    }
    const label = document.createElement("label");
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.name = "acknowledged";
    checkbox.value = "1";
    checkbox.required = true;
    const acknowledgmentText = document.createElement("span");
    acknowledgmentText.textContent = form.dataset.ackLabel;
    label.append(checkbox, acknowledgmentText);
    acknowledge.append(label);
    const button = document.createElement("button");
    button.type = "submit";
    button.textContent = form.dataset.continueLabel;
    acknowledge.append(button);
    result.append(acknowledge);
    form.hidden = true;
  };

  if (!window.PublicKeyCredential || !navigator.credentials?.create) {
    const notice = document.createElement("p");
    notice.textContent = form.dataset.passkeyUnsupported;
    result.append(notice);
    return;
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    result.replaceChildren();
    try {
      const values = Object.fromEntries(new FormData(form));
      const started = await post(form.action, values);
      const publicKey = started.options.publicKey;
      publicKey.challenge = decode(publicKey.challenge);
      publicKey.user.id = decode(publicKey.user.id);
      publicKey.excludeCredentials = (publicKey.excludeCredentials || []).map((item) => ({
        ...item,
        id: decode(item.id),
      }));
      const created = await navigator.credentials.create({ publicKey });
      if (!created) throw new Error();
      const credential = {
        id: created.id,
        rawId: encode(created.rawId),
        type: created.type,
        authenticatorAttachment: created.authenticatorAttachment,
        clientExtensionResults: created.getClientExtensionResults(),
        response: {
          attestationObject: encode(created.response.attestationObject),
          clientDataJSON: encode(created.response.clientDataJSON),
          transports: created.response.getTransports?.() || [],
        },
      };
      const completed = await post(form.dataset.register, {
        csrf_token: values.csrf_token,
        challenge_id: started.challenge_id,
        credential: JSON.stringify(credential),
      });
      form.dispatchEvent(new Event("submitcomplete", { bubbles: true }));
      showKeys(completed, values.csrf_token);
    } catch {
      const notice = document.createElement("p");
      notice.setAttribute("role", "alert");
      notice.textContent = form.dataset.registrationFailed;
      result.append(notice);
      form.dispatchEvent(new Event("submiterror", { bubbles: true }));
    }
  });
})();
