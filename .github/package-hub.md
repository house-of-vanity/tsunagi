# Package Hub pilot

The existing release jobs remain authoritative and unchanged. After a complete
public GitHub release, the optional package-hub-publish job calls the shared
workflow in [Package Hub](https://github.com/house-of-vanity/package-hub) using
short-lived GitHub Actions OIDC; no permanent publishing token is required.

Enable the pilot only after the Package Hub v0.1.0 workflow exists and
https://pkg.hexor.cy is deployed with this repository's publisher trust policy:

- GitHub repository Settings > Secrets and variables > Actions > Variables.
- Set PACKAGE_HUB_ENABLED to true.
- Publish a normal release tag. The hub independently verifies the completed
  release and imports matching public assets. A failed hub notification does
  not replace or block the existing distribution methods.
- To pause the pilot set the variable to false or remove it.

Historical releases may be imported by the Package Hub operator's ConfigMap,
without rebuilding or retagging this repository.

The pilot catalogs the existing complete release set (desktop archives,
installer, Arch/Debian/FreeBSD packages and signed Android APK). The current
Arch, Homebrew and F-Droid publishers stay enabled until migration is verified.
