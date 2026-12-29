import { render } from "@testing-library/react";
import { expect, it } from "vitest";
import { CountryFlag } from "./CountryFlag";

it("omits the TW flag without a placeholder when switching proxies", () => {
  const { container, rerender } = render(<CountryFlag countryCode="US" />);
  expect(container.querySelector('[data-country-flag="us"]')).toBeInTheDocument();
  for (const code of ["TW", "tw", " Tw "]) {
    rerender(<CountryFlag countryCode={code} />);
    expect(container).toBeEmptyDOMElement();
  }
  rerender(<CountryFlag countryCode={null} />);
  expect(container.querySelector("svg")).toBeInTheDocument();
});
