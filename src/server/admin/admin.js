(() => {
  if (!navigator.clipboard || !navigator.clipboard.writeText) return;

  document.querySelectorAll(".admin-code-block .copy-btn[data-js-copy]").forEach((button) => {
    button.hidden = false;
  });

  document.addEventListener("click", async (event) => {
    const button = event.target.closest(".admin-code-block .copy-btn[data-js-copy]");
    if (!button) return;

    const value = button.closest(".admin-code-block")?.querySelector(".copy-value");
    if (!value) return;
    const label = button.querySelector(".copy-text");
    try {
      await navigator.clipboard.writeText(value.textContent.trim());
      button.classList.add("copied");
      if (label) label.textContent = button.dataset.copiedLabel;
    } catch {
      if (label) label.textContent = button.dataset.copyErrorLabel;
    }
  });
})();

(() => {
  const escapeHTML = (value) => value.replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[character]);

  document.querySelectorAll("[data-template-editor]").forEach((editor) => {
    const input = editor.querySelector("[data-template-input]");
    const output = editor.querySelector("[data-template-highlight]");
    if (!input || !output) return;

    editor.dataset.highlight = "active";
    const render = () => {
      output.innerHTML = escapeHTML(input.value).replace(
        /\{[A-Za-z_][A-Za-z0-9_]*\}/g,
        '<span class="admin-template-variable">$&</span>',
      );
      output.parentElement.style.transform = `translate(${-input.scrollLeft}px, ${-input.scrollTop}px)`;
    };
    input.addEventListener("input", render);
    input.addEventListener("scroll", render);
    render();
  });

  document.querySelectorAll("[data-template-variable]").forEach((button) => {
    button.hidden = false;
  });

  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-template-variable]");
    if (!button) return;
    const input = document.querySelector("[data-template-input]");
    if (!input) return;
    const start = input.selectionStart;
    const end = input.selectionEnd;
    input.setRangeText(button.dataset.templateVariable, start, end, "end");
    input.focus();
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
})();
