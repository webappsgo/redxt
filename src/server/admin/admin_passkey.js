(() => {
  const form = document.querySelector("#admin-passkey-registration");
  const result = document.querySelector("#admin-passkey-result");
  if (!form || !result) return;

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
    if (!response.ok || !envelope.ok) throw new Error("The passkey operation failed.");
    return envelope.data;
  };
  const showKeys = (data, csrf) => {
    result.replaceChildren();
    const notice = document.createElement("p");
    notice.textContent = "Save these recovery keys now. They will not be shown again.";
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
    label.append(checkbox, document.createTextNode(" I have saved my recovery keys"));
    acknowledge.append(label);
    const button = document.createElement("button");
    button.type = "submit";
    button.textContent = "Continue";
    acknowledge.append(button);
    result.append(acknowledge);
    form.hidden = true;
  };

  if (!window.PublicKeyCredential || !navigator.credentials?.create) {
    const notice = document.createElement("p");
    notice.textContent = "This browser does not support passkeys.";
    result.append(notice);
    return;
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector('button[type="submit"]');
    if (button) button.disabled = true;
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
      if (!created) throw new Error("Passkey creation was canceled.");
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
      showKeys(completed, values.csrf_token);
    } catch {
      const notice = document.createElement("p");
      notice.setAttribute("role", "alert");
      notice.textContent = "The passkey could not be registered. Check your password and try again.";
      result.append(notice);
      if (button) button.disabled = false;
    }
  });
})();
