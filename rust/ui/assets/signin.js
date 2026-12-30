// SPDX-License-Identifier: MIT
document.querySelectorAll(".signin-secret button[aria-controls]").forEach(button => {
  const field = document.getElementById(button.getAttribute("aria-controls"));
  const showLabel = button.getAttribute("aria-label");
  const hideLabel = button.dataset.hide;

  function reveal(visible) {
    field.type = visible ? "text" : "password";
    button.title = visible ? hideLabel : showLabel;
    button.setAttribute("aria-label", button.title);
  }

  function conceal() {
    if (field.type !== "password") reveal(false);
  }

  button.addEventListener("mousedown", event => {
    if (document.activeElement === field) event.preventDefault();
  });
  button.addEventListener("click", () => reveal(field.type === "password"));
  field.form.addEventListener("keydown", event => {
    if (event.key === "Escape") conceal();
  });
  field.form.addEventListener("submit", conceal);
  field.form.addEventListener("reset", conceal);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) conceal();
  });
  window.addEventListener("pagehide", conceal);
  window.addEventListener("pageshow", conceal);
  reveal(false);
  button.hidden = false;
});
