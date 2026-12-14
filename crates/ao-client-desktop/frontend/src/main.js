import { createApp } from "vue";
import App from "./App.vue";
import { applySavedAppearance } from "./appearance.js";
import "./style.css";

// Theme, text size and language are applied to the document root before the
// first paint, so a stored choice never flashes the default palette.
applySavedAppearance();

createApp(App).mount("#app");
