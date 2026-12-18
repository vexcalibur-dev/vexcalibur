# CSAF 2.0 conformance harness

This directory contains Vexcalibur's CI-only semantic validator for CSAF 2.0
VEX output. It is deliberately separate from the Python package: installing or
running Vexcalibur does not install Node.js or a CSAF library.

The harness runs every function exported by the validator's `basic.js` suite
through `validateStrict`. The pinned suite contains 42 named mandatory tests
plus strict schema validation. Test 6.1.8 is covered by the strict schema test,
so the expected export count is 43 rather than 44.

## Pins

- Node.js: the `nodejs` version in the repository `.tool-versions`. The
  `engines` range in `package.json` names the same major version.
- Validator: the exact [`@secvisogram/csaf-validator-lib`](https://github.com/secvisogram/csaf-validator-lib)
  version in `package.json`.

`package-lock.json` records the validator's integrity and pins every transitive
dependency. npm lifecycle scripts are disabled in `.npmrc` and explicitly
disabled by the install command.

## Run the checks

From the repository root, with the versions in `.tool-versions` active:

```console
make csaf-validator-install
make csaf-interop
make installed-csaf-check
```

`make csaf-interop` first verifies the vendored OASIS schema checksum, then
validates the checked-in CSAF golden. `make installed-csaf-check` builds a wheel
when `VEXCALIBUR_WHEEL` is unset, installs it in an isolated environment,
generates a named CSAF document, and validates that output with this harness.

A successful semantic check ends with output shaped like:

```text
tests/golden/csaf-vex-all-analysis-states.json: valid (42 mandatory tests + strict schema)
```

The official schema fixture and its provenance are documented in
[`tests/fixtures/schemas/README.md`](../../fixtures/schemas/README.md). Both
layers matter: the OASIS schema cannot express every mandatory VEX profile
rule.

## Update the validator

Renovate opens pull requests for validator and Node.js updates. It merges a
validator minor or patch update by itself once the release is 14 days old and
CI passes. `validate.mjs` fails CI if the basic suite no longer exports 42
mandatory tests and the strict schema test. Validator major updates and every
Node.js update wait for review.

Review a validator major update as a conformance change, not routine
formatting:

1. Confirm that the version in `package.json` matches an upstream
   [release](https://github.com/secvisogram/csaf-validator-lib/releases), and
   that its `resolved` URL in `package-lock.json` is on `registry.npmjs.org`.
2. Run all three commands from the previous section.
3. If `make csaf-interop` reports an unexpected basic suite, compare the new
   exports with the applicable OASIS mandatory tests before you change the
   expected counts in `validate.mjs`.

To update the validator by hand, activate the Node.js version in
`.tool-versions`, then run this from the repository root with the exact release
in place of `VERSION`:

```console
npm --prefix tests/integration/csaf-validator install --save-dev --save-exact --ignore-scripts "@secvisogram/csaf-validator-lib@VERSION"
```

That command updates `package.json` and `package-lock.json`. Then follow the
review steps above.
