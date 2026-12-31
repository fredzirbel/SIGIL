// Light or dark: what the device is set to, until the visitor chooses. SOC Box has the same file with another key.
// It runs in the head, before anything is drawn, so nothing flashes.
"use strict";
(() => {
    const KEY = "sigil-theme";
    const root = document.documentElement;
    const device = matchMedia("(prefers-color-scheme: dark)");
    let choice = null;
    try { choice = localStorage.getItem(KEY); } catch { /* storage is blocked: go by the device */ }
    const wanted = () => choice === "dark" || choice === "light" ? choice : device.matches ? "dark" : "light";
    const show = () => { root.dataset.theme = wanted(); };
    const fade = () => {
        if (wanted() === root.dataset.theme) return;
        if (document.startViewTransition) document.startViewTransition(show).ready.catch(() => {}); else show();
    };
    show();
    device.addEventListener("change", fade);
    addEventListener("storage", (event) => { // another tab changed it
        if (event.key === KEY) { choice = event.newValue; fade(); }
    });
    document.addEventListener("click", (event) => {
        if (!event.target.closest("#theme-toggle")) return;
        choice = wanted() === "dark" ? "light" : "dark";
        try { localStorage.setItem(KEY, choice); } catch { /* it holds for this page */ }
        fade();
    });
})();
