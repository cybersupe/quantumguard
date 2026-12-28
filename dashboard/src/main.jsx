import "@fontsource-variable/archivo/wdth.css";
import "@fontsource-variable/public-sans";
import "./styles.css";
import { createRoot, hydrateRoot } from "react-dom/client";
import { BrowserRouter } from "react-router";
import App from "./App.jsx";

const root = document.getElementById("root"), page = <BrowserRouter><App /></BrowserRouter>;
if (root.firstElementChild) hydrateRoot(root, page); else createRoot(root).render(page);
