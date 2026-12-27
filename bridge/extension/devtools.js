"use strict";

if (typeof browser !== "undefined" && browser.devtools && browser.devtools.panels) {
  browser.devtools.panels.create(
    "Hagibis AI",
    "icons/icon-48.png",
    "devtools_panel.html"
  );
}
