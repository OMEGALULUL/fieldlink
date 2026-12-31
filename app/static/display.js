// Runs before the page is drawn, so the chosen look never flickers in.
const Display = {
  get() { try { return JSON.parse(localStorage.getItem("fieldlink-display")) || {}; } catch { return {}; } },
  set(change) { const v = { ...Display.get(), ...change }; try { localStorage.setItem("fieldlink-display", JSON.stringify(v)); } catch { /* private browsing: lasts until reload */ } Display.apply(v); },
  apply(v = Display.get()) {
    const r = document.documentElement;
    r.dataset.theme = ["light", "dark"].includes(v.theme) ? v.theme : "auto";
    r.dataset.size = ["large", "largest"].includes(v.size) ? v.size : "normal";
    r.dataset.contrast = v.contrast === "high" ? "high" : "normal";
  },
};
Display.apply();
