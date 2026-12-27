# Upstream

This plugin is a vendored copy of
[jpawlowski/opnsense-openid-connect](https://github.com/jpawlowski/opnsense-openid-connect)
at commit `5ec882170b986b8964e2781effa1cf88ba5e07fe` (2026-09-08), after
release `v1.0.0-beta5`.

- Upstream license: BSD-2-Clause, with Apache-2.0 provider icons; see
  `LICENSE` and `src/opnsense/mvc/app/library/OPNsense/OpenIDConnect/assets/provider-icons/LICENSE.apache-2.0`.
- Local changes for the SWOCTS plugins tree: added `Makefile`, `pkg-descr`,
  `+POST_INSTALL.post`, and `+POST_DEINSTALL.post` so the upstream source
  tree and its watchdog/cron files build with `Mk/plugins.mk`. The files under
  `src/opnsense/` are unchanged from upstream.
- Version `1.0.0.20260908` is the SWOCTS packaging version for this snapshot.
- Rebase procedure: replace `src/opnsense/` and `src/sbin/openid-connect-*`
  / `src/etc/cron.d/openid-connect.cron` from the new upstream commit, rerun
  the upstream test suite (`./tests/run.sh`, PHP 8.5), then rebuild the
  package in the FreeBSD builder and verify login with Authentik.
