// SPDX-License-Identifier: AGPL-3.0-only
(() => {
  const locator = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
  if (!/^[0-9a-f]{64}$/.test(locator)) return;
  const form = document.querySelector("form");
  form.elements.namedItem("locator").value = locator;
  document.getElementById("missing").hidden = true;
  document.getElementById("review").hidden = false;
})();
