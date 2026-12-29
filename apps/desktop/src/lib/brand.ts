import type { BrandConfig } from "./bindings";

/**
 * Fallback brand metadata aligned verbatim with root `brand.toml`.
 * Runtime UI prefers `bootstrap.brand` returned by `get_app_bootstrap`.
 */
export const DEFAULT_BRAND: BrandConfig = {
  app_name: "Onigiri",
  app_id: "app.onigiri.browser",
  product_slug: "onigiri",
  binary_name: "onigiri",
  data_dir_name: "Onigiri",
  archive_ext: "onp",
  protocol_scheme: "onigiri",
  upstream_kernel_repo: "daijro/camoucat",
  upstream_kernel_legacy_repos: ["daijro/camoufox"],
  upstream_chromium_repo: "heretic-tech/apostate",
  upstream_chromium_alt_repo: "aliasmode/aliasmode-chromium",
  license: "Onigiri Community License 1.0",
  repository_url: "https://github.com/yuammi/onigiri",
};
