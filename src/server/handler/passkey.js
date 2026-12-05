(() => {
  const form = document.querySelector("#passkey-registration");
  const result = document.querySelector("#passkey-registration-result");
  if (!form || !result) return;

  const csrf = form.querySelector('input[name="csrf_token"]')?.value || "";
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
  const showRecoveryKeys = (data) => {
    result.replaceChildren();
    const notice = document.createElement("p");
    notice.textContent = form.dataset.recoveryNotice;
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
    checkbox.value = "true";
    checkbox.required = true;
    label.append(checkbox, document.createTextNode(` ${form.dataset.recoverySaved}`));
    acknowledge.append(label);
    const button = document.createElement("button");
    button.type = "submit";
    button.textContent = form.dataset.continue;
    acknowledge.append(button);
    result.append(acknowledge);
    form.hidden = true;
  };

  if (!window.PublicKeyCredential || !navigator.credentials?.create) {
    form.querySelector('button[type="submit"]').disabled = true;
    const message = document.createElement("p");
    message.setAttribute("role", "alert");
    message.textContent = form.dataset.unsupported;
    result.append(message);
    return;
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    result.replaceChildren();
    try {
      const values = Object.fromEntries(new FormData(form));
      const started = await postForm(form.action, values);
      const publicKey = started.options.publicKey;
      publicKey.challenge = decodeBase64url(publicKey.challenge);
      publicKey.user.id = decodeBase64url(publicKey.user.id);
      publicKey.excludeCredentials = (publicKey.excludeCredentials || []).map((credential) => ({
        ...credential,
        id: decodeBase64url(credential.id),
      }));
      const created = await navigator.credentials.create({ publicKey });
      if (!created) throw new Error(form.dataset.error);
      const credential = {
        id: created.id,
        rawId: base64url(created.rawId),
        type: created.type,
        authenticatorAttachment: created.authenticatorAttachment,
        clientExtensionResults: created.getClientExtensionResults(),
        response: {
          attestationObject: base64url(created.response.attestationObject),
          clientDataJSON: base64url(created.response.clientDataJSON),
          transports: created.response.getTransports?.() || [],
        },
      };
      const completed = await postForm(form.dataset.complete, {
        csrf_token: csrf,
        challenge_id: started.challenge_id,
        credential: JSON.stringify(credential),
        name: values.name,
      });
      showRecoveryKeys(completed);
    } catch {
      const message = document.createElement("p");
      message.setAttribute("role", "alert");
      message.textContent = form.dataset.error;
      result.append(message);
      button.disabled = false;
    }
  });
})();
