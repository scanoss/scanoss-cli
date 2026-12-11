Fixtures for the closure's version choice (exploratory defect D9, 2026-12-11).

- `pygoat/`: the manifests of adeyosemanputra/pygoat that disagree, cut to the packages
  that matter. The project installs `requirements.txt` (Django 4.2, Pillow 12.1.0); two labs
  under `dockerized_labs/` pin Django 3.2.18 and Pillow 8.0.0 for their own containers.
- `npm-nested/`: a package-lock.json where `qs` is installed three times. The hoisted copy
  (`node_modules/qs`, 2.4.2) is what `require('qs')` loads from the project and from
  body-parser; express and request carry nested copies. Modeled on snyk/goof, with the hoisted
  version chosen so that neither the lowest nor the highest version string is the right one.
