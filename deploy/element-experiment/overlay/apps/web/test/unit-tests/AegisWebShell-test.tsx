import React from "react";
import { render, screen, fireEvent } from "@testing-library/react";
import AegisWebShell from "../../src/components/structures/AegisWebShell";

describe("Aegis shell style boundary",()=>{
 afterEach(()=>{window.aegisWeb=false;document.querySelector("#sdk-control-style")?.remove();});
 it("preserves the embedded Element controls and styles only Aegis buttons",()=>{
  window.aegisWeb=true;
  const style=document.createElement("style");style.id="sdk-control-style";style.textContent=".sdk-control{background:rgb(21, 22, 23);padding:0px;border:0px;}";document.head.append(style);
  render(<AegisWebShell><button data-testid="sdk-button" className="sdk-control">Element icon</button></AegisWebShell>);
  const embedded=screen.getByTestId("sdk-button");
  expect(getComputedStyle(embedded).backgroundColor).toBe("rgb(21, 22, 23)");
  expect(getComputedStyle(embedded).padding).toBe("0px");
  expect(embedded.classList.contains("aegis-control")).toBe(false);
  fireEvent.click(screen.getByRole("tab",{name:"Налаштування"}));
  expect(screen.getByText("Доступ цього браузера до Aegis")).toBeInTheDocument();
  expect(screen.getByTestId("sdk-button")).toBe(embedded);
 });
 it("does not wrap the desktop Element client",()=>{
  window.aegisWeb=false;const {container}=render(<AegisWebShell><button>Native Element</button></AegisWebShell>);
  expect(container.querySelector(".aegis-shell")).toBeNull();
 });
});
