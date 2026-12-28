import { renderToString } from "react-dom/server";
import { StaticRouter } from "react-router";
import App from "./App.jsx";
export { META } from "./site/meta.js";
export const render = (path) => renderToString(<StaticRouter location={path}><App /></StaticRouter>);
