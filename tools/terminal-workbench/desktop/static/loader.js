/* Feature: WS-UX-3 — Hybrid Desktop Runtime (WS-UX-4c, #184) */
/* Same-origin Unkernel asset bundle loader placeholder (replaced at image build time when
 * DESKTOP_ASSET_BUNDLE_DIR supplies the SHA-256-verified Wasm kernel and rootfs chunks).
 */
(function () {
  "use strict";
  self.__nexusDesktopStaticBundle = {
    originPolicy: "same-origin-only",
    externalFetches: false,
  };
})();
