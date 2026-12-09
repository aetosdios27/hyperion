import { renderToStaticMarkup } from "react-dom/server";
import { HomePage } from "./HomePage";
import { SecurityPage } from "./security/SecurityPage";

export function renderHome(): string {
  return renderToStaticMarkup(<HomePage />);
}

export function renderSecurity(): string {
  return renderToStaticMarkup(<SecurityPage />);
}
