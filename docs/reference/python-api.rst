Python API
==========

``vexcalibur.api`` is the supported Python interface. Import application and
extension code from this module rather than from implementation modules such as
``vexcalibur.generate`` or ``vexcalibur.sources.osv``.

For a 1.x release, the compatibility contract covers exported names,
call signatures and defaults, documented return types and behavior, documented
exceptions, public dataclass fields, protocol methods, and enum names and
values. Modules and names outside this facade may change in any release.

Pin an exact package version in automation. The :doc:`compatibility policy
<compatibility>` defines release-series guarantees; these do not apply
retroactively to 0.x releases.

A minor release may add an export, add an optional keyword argument with a
default to a caller-facing function or constructor, or add a more specific
exception beneath a documented base class. Protocol method signatures remain
fixed throughout 1.x. Vexcalibur may extend a protocol behind an adapter only
when existing implementations still receive the original call. Deprecations
are identified in the API reference and release notes, emit
``DeprecationWarning`` when practical, and remain available until the next
major release. A security fix may reject input that was previously accepted as
unsafe; release notes call out that change.

The :doc:`compatibility policy <compatibility>` also covers CLI behavior,
generated documents, execution reports, and integration versioning.

The installation metadata accepts Python 3.10 or later within Python 3. CI
currently tests Python 3.10 through 3.14. Other Python 3 versions are
unverified. Dropping a tested Python version changes the installation contract
and is announced in release notes.

Runnable example
----------------

The :doc:`Python API how-to <../how-to/use-python-api>` runs against committed
fixtures, handles documented failures, writes a real CycloneDX VEX document,
and verifies the result.

.. currentmodule:: vexcalibur.api

Scanning
--------

Both scan functions return a frozen ``ScanResult``. A partial scan returns
normally, so check ``result.complete`` before interpreting ``result.matches``.
The :ref:`scan reference <scan-cli>` describes the fields and limits.
JSON arrays correspond to tuples in Python and ``null`` to ``None``.
See :doc:`../how-to/scan-sbom` for examples with local findings.

.. autofunction:: scan_sbom

.. autofunction:: scan_github_sbom

.. autoclass:: ScanResult
   :members: to_json

.. autoclass:: ScanMatch

.. autoclass:: SkippedComponent

.. autofunction:: parse_scan_result

.. autodata:: SCAN_RESULT_SCHEMA_VERSION

.. autodata:: MAX_SCAN_RESULT_BYTES

.. autoexception:: ScanOutputError

.. autoexception:: ScanResultParseError

Snapshot verification
---------------------

Authenticate the expected SHA-256 digest and source timestamp separately
before calling ``verify_snapshot``. It requires no database and never fetches
or updates a snapshot. Pass the digest as 64 hexadecimal digits in either case.

The frozen ``SnapshotReceipt`` records the lowercase ``sha256``, ``size_bytes``,
and two UTC timestamps. The age at verification is
``receipt.checked_at - receipt.snapshot_at``. The receipt covers only the
bytes read during that check, not later reads of the same path.

.. autofunction:: verify_snapshot

.. autoclass:: SnapshotReceipt

.. autoexception:: SnapshotVerificationError

Generation
----------

Generation functions without a ``_result`` suffix return serialized JSON as
``str``. CycloneDX 1.6 is the default output. Pass ``OpenVexJsonRenderer``,
``Csaf20VexJsonRenderer``, or ``Spdx3JsonRenderer`` to select another format.

``generate_vex_from_source`` and ``generate_vex_from_components`` accept a
custom ``VulnerabilitySource``. A source receives immutable component values
and returns immutable findings. ``VexRenderer`` defines the corresponding
output extension contract.

.. autofunction:: generate_vex_from_components

.. autofunction:: generate_vex_from_source

.. autofunction:: generate_vex_from_sbom

.. autofunction:: generate_vex_from_github_sbom

.. autofunction:: generate_vex_from_local_findings

Reconcile reviewed matches
--------------------------

Use :doc:`the two-release example <../how-to/reconcile-releases>` to compare
advisory IDs and installed package URLs with a local :doc:`triage` file.
Pass the actual coverage of the input, not just whether any matches exist.

.. autofunction:: reconcile_matches

.. autoclass:: ReconciliationResult
   :members:

.. autoclass:: ReconciledMatch

.. autoclass:: ReviewedDecision

.. autoclass:: MatchOutcome
   :members:

.. autoclass:: ScanCoverage
   :members:

.. autoexception:: ReconciliationError

Report-aware generation
-----------------------

Each supported generation path has a ``*_result`` variant. These functions
return ``GenerationResult`` instead of ``str``. The result retains the exact
rendered bytes and the normalized values needed to build a versioned execution
report, so callers do not need to parse VEX output to calculate counts or a
digest.

Built-in sources and renderers supply their execution-report categories. When
a result uses a custom source or renderer, pass ``GenerationExecutionContext``
with the corresponding ``custom`` category before calling
``GenerationResult.execution_report()``. Generation can succeed without that
context, but the result cannot produce an execution report and the method
raises ``ValueError``.

``EXECUTION_REPORT_SCHEMA_VERSION`` is the feature-detection constant for this
contract. Require the exact integer value your application supports. A missing,
mistyped, or different value means the installed package does not provide that
report contract.

.. autofunction:: generate_vex_from_components_result

.. autofunction:: generate_vex_from_source_result

.. autofunction:: generate_vex_from_sbom_result

.. autofunction:: generate_vex_from_github_sbom_result

.. autofunction:: generate_vex_from_github_source_result

.. autofunction:: generate_vex_from_local_findings_result

.. autodata:: EXECUTION_REPORT_SCHEMA_VERSION

.. autoclass:: GenerationResult
   :members:

.. autoclass:: GenerationExecutionContext

.. autoclass:: GenerationSourcePreflight
   :members:

.. autoclass:: GenerationExecutionReport
   :members:

.. autoclass:: GeneratedDocumentMetadata

.. autoclass:: GeneratedDocumentMetadataDict

.. autoclass:: GenerationExecutionReportDict

The typed dictionaries expose these required fields:

.. list-table:: Execution-report dictionary fields
   :header-rows: 1

   * - Type
     - Field
     - Value
   * - ``GeneratedDocumentMetadataDict``
     - ``sha256``
     - Lowercase SHA-256 digest text for the exact UTF-8 document bytes
   * - ``GeneratedDocumentMetadataDict``
     - ``bytes``
     - UTF-8 document byte count as an integer
   * - ``GenerationExecutionReportDict``
     - ``schema_version``
     - Report schema integer
   * - ``GenerationExecutionReportDict``
     - ``command``
     - Literal ``generate``
   * - ``GenerationExecutionReportDict``
     - ``vexcalibur_version``
     - Installed package version text
   * - ``GenerationExecutionReportDict``
     - ``inventory_source``
     - Serialized ``InventorySourceCategory`` value
   * - ``GenerationExecutionReportDict``
     - ``finding_source``
     - Serialized ``FindingSourceCategory`` value
   * - ``GenerationExecutionReportDict``
     - ``output_format``
     - Serialized ``ExecutionReportOutputFormat`` value
   * - ``GenerationExecutionReportDict``
     - ``component_count``
     - Normalized component count as an integer
   * - ``GenerationExecutionReportDict``
     - ``finding_count``
     - Normalized finding count as an integer
   * - ``GenerationExecutionReportDict``
     - ``analysis_state_counts``
     - Mapping from serialized analysis-state values to positive integer counts
   * - ``GenerationExecutionReportDict``
     - ``document``
     - ``GeneratedDocumentMetadataDict`` value

.. autoclass:: InventorySourceCategory
   :members:

.. autoclass:: FindingSourceCategory
   :members:

.. autoclass:: ExecutionReportOutputFormat
   :members:

.. autofunction:: parse_generation_execution_report

The :doc:`execution-report reference <execution-report>` defines the serialized
fields, category values, size limit, and security boundary. This checked-in
example writes matching VEX and report bytes without replacing existing files:

.. literalinclude:: ../examples/generate_execution_report.py
   :language: python
   :linenos:

Run it from Bash or PowerShell at the repository root with a new output
directory::

   uv run --frozen python docs/examples/generate_execution_report.py vexcalibur-python-api

Success prints both output paths. The two writes are independent and can leave
partial files. On Windows, their privacy depends on the ACL of the existing
parent directory. Python embeddings do not receive the CLI's coordinated
publication transaction.

SBOM ingest and GitHub
----------------------

``load_cyclonedx_sbom`` reads CycloneDX JSON or XML 1.4, 1.5, or 1.6.
``load_spdx2_sbom`` reads SPDX 2.3 JSON, and ``load_spdx3_sbom`` reads SPDX
3.0.1 JSON-LD. ``load_sbom`` selects the parser
from the file's content: XML is CycloneDX, and a JSON document picks its format
from one top-level marker: ``bomFormat`` for CycloneDX, ``spdxVersion`` for
SPDX 2, or ``@graph`` for SPDX 3. Mixed markers are rejected.
Each loader returns component identities sorted by package URL and
reference. Components without package URLs are omitted.

SPDX 2.3 input extracts package-manager purl references from the ``packages``
array. It uses the same identity rules as the GitHub adapter but keeps local
repository packages. This is not full SPDX validation. See
:doc:`SPDX 2.3 input fields <../how-to/use-spdx2-sbom-input>`.

SPDX 3 input supports package-identity extraction from the compact JSON form,
not full SPDX validation or general JSON-LD processing. It requires the exact
SPDX 3.0.1 context string and a string ``type`` on every graph node. It does
not expand contexts or fetch referenced documents. See the
:doc:`supported SPDX input fields <../how-to/use-spdx3-sbom-input>`.
Package definitions must be top-level graph entries, and external identifier
references must resolve locally. Duplicate identifier node IDs are rejected.
The sum of canonical package URL bytes across accepted packages is limited
to 10 MiB, counting repeated references once per package.

The loaders open their path once in nonblocking mode and require the opened
target to be a regular file. A symbolic link to a regular file works. Each
loader reads at most 10 MiB, accepts at most 10,000 components, and rejects
duplicate returned references. CycloneDX input also limits component nesting
to 50 levels. JSON input
rejects duplicate keys, more than 100 nested arrays or objects, and integer
literals longer than 1,000 decimal digits. XML input rejects DTD, entity, and
external-reference declarations.

``generate_vex_from_github_sbom`` requests a repository's Dependency Graph
SBOM. Public repositories may work without a token, subject to GitHub's rate
limits. Token-backed requests need read access to the repository. Set
``github_token_env`` to read a named environment variable. Otherwise,
Vexcalibur checks ``GH_TOKEN`` and then ``GITHUB_TOKEN`` for GitHub.com before
falling back to ``gh auth token``. Pass ``use_gh_auth=False`` to disable that
fallback. GitHub Enterprise requires either ``github_token_env`` or credentials
available to ``gh`` for the configured host. Token text must be printable ASCII
without whitespace.

``generate_vex_from_github_source_result`` is the supported owner for a custom
finding source and GitHub inventory. It runs the source's optional
``GenerationSourcePreflight`` once, before GitHub authentication. The
:py:func:`vexcalibur.api.generate_vex_from_github_source_result` reference above
defines the complete order and exception contract.

The CLI uses this same function. Built-in public and private OSV sources use
the same internal sequence. A local findings file is different: Vexcalibur
loads the GitHub inventory first because the file can refer to component
references from that inventory. It does not send those components to a finding
service.

.. autofunction:: load_cyclonedx_sbom

.. autofunction:: load_sbom

.. autofunction:: load_spdx3_sbom

.. autofunction:: load_spdx2_sbom

Sources and renderers
---------------------

The local-findings generation helper reads Vexcalibur's local findings format.
The built-in OSV helpers deny public OSV unless the caller passes
``allow_public_osv=True``; fetching an SBOM from GitHub does not supply that
consent. Low-level OSV clients remain outside the supported facade so callers
cannot bypass this check through a built-in helper.

A custom ``VulnerabilitySource`` is trusted application code. It owns consent,
authentication, redirect handling, resource limits, and disclosure policy for
every service it contacts. The supported facade does not inspect or constrain
that provider's I/O.

Pass ``osv_headers`` when a private mirror needs application authentication.
Vexcalibur sends those headers only to the configured endpoint and does not
follow redirects. Header names use HTTP token characters. Values accept
printable ASCII and horizontal tabs.

One client operation has independent limits for each response and for all
responses combined. It also bounds elapsed time, pages, page-token length,
queries, vulnerability IDs, vulnerabilities per query, and total
vulnerabilities. Requests don't follow redirects. Generation adds a 25 MiB
limit for serialized UTF-8 output; built-in renderers also apply a conservative
estimate before they allocate their document structures.

.. autoclass:: ComponentIdentity

``ComponentIdentity.purl`` uses :class:`packageurl.PackageURL`. Construct it
with the third-party ``packageurl`` package::

   from packageurl import PackageURL

   purl = PackageURL.from_string("pkg:pypi/example@1.0.0")

.. autoclass:: packageurl.PackageURL

.. autoclass:: VulnerabilityFinding

.. autoclass:: VexAnalysisState
   :members:

.. autoclass:: VexJustification
   :members:

   Only findings with ``analysis_state=VexAnalysisState.NOT_AFFECTED``
   accept a ``justification``. For the CycloneDX mappings, see
   :ref:`justifications`.

.. autoclass:: VexRemediationCategory
   :members:

.. autoclass:: VulnerabilitySource
   :members:

.. autoclass:: VexRenderer
   :members:

.. autoclass:: CycloneDxJsonRenderer
   :members:

.. autoclass:: OpenVexJsonRenderer
   :members:

The keyword-only arguments ``document_id`` and ``previous`` default to
``None``. Set ``document_id`` to an absolute IRI for a new document.
For a revision, pass the previous JSON **text** (at most 25 MiB in UTF-8),
not a path or a parsed dictionary:

.. code-block:: python

   from pathlib import Path

   from vexcalibur.api import OpenVexJsonRenderer

   renderer = OpenVexJsonRenderer(
       author="Example Security Team",
       role="VEX document producer",
       previous=Path("published.json").read_text(encoding="utf-8"),
   )

Construction raises ``OpenVexRenderError`` for an unsupported document or
a conflicting ``document_id``. Pass ``renderer=renderer`` to generation.
The requested timestamp dates a change, not the original issue. Construct
a new renderer for each published revision; rendering doesn't replace
``previous``. See :doc:`OpenVEX output <openvex-output>`.

.. autoclass:: Csaf20DocumentMetadata

.. autoclass:: Csaf20VexJsonRenderer
   :members:

.. autoclass:: CsafDocumentStatus
   :members:

.. autoclass:: CsafPublisherCategory
   :members:

.. autoclass:: Spdx3JsonRenderer
   :members:

Enumeration values
------------------

.. list-table:: Public enum values
   :header-rows: 1

   * - Enum
     - Member
     - Serialized value
   * - ``MatchOutcome``
     - ``NEW``
     - ``new``
   * - ``MatchOutcome``
     - ``REVIEWED``
     - ``reviewed``
   * - ``MatchOutcome``
     - ``EXPIRED``
     - ``expired``
   * - ``MatchOutcome``
     - ``AMBIGUOUS``
     - ``ambiguous``
   * - ``MatchOutcome``
     - ``IN_TRIAGE``
     - ``in_triage``
   * - ``ScanCoverage``
     - ``COMPLETE``
     - ``complete``
   * - ``ScanCoverage``
     - ``INCOMPLETE``
     - ``incomplete``
   * - ``ScanCoverage``
     - ``UNKNOWN``
     - ``unknown``
   * - ``InventorySourceCategory``
     - ``SBOM_FILE``
     - ``sbom_file``
   * - ``InventorySourceCategory``
     - ``GITHUB_DEPENDENCY_GRAPH``
     - ``github_dependency_graph``
   * - ``InventorySourceCategory``
     - ``CUSTOM``
     - ``custom``
   * - ``FindingSourceCategory``
     - ``LOCAL_FILE``
     - ``local_file``
   * - ``FindingSourceCategory``
     - ``PUBLIC_OSV``
     - ``public_osv``
   * - ``FindingSourceCategory``
     - ``CUSTOM_OSV``
     - ``custom_osv``
   * - ``FindingSourceCategory``
     - ``CUSTOM``
     - ``custom``
   * - ``ExecutionReportOutputFormat``
     - ``CYCLONEDX``
     - ``cyclonedx``
   * - ``ExecutionReportOutputFormat``
     - ``OPENVEX``
     - ``openvex``
   * - ``ExecutionReportOutputFormat``
     - ``CSAF``
     - ``csaf``
   * - ``ExecutionReportOutputFormat``
     - ``SPDX3``
     - ``spdx3``
   * - ``ExecutionReportOutputFormat``
     - ``CUSTOM``
     - ``custom``
   * - ``VexAnalysisState``
     - ``RESOLVED``
     - ``resolved``
   * - ``VexAnalysisState``
     - ``EXPLOITABLE``
     - ``exploitable``
   * - ``VexAnalysisState``
     - ``IN_TRIAGE``
     - ``in_triage``
   * - ``VexAnalysisState``
     - ``FALSE_POSITIVE``
     - ``false_positive``
   * - ``VexAnalysisState``
     - ``NOT_AFFECTED``
     - ``not_affected``
   * - ``VexJustification``
     - ``COMPONENT_NOT_PRESENT``
     - ``component_not_present``
   * - ``VexJustification``
     - ``VULNERABLE_CODE_NOT_PRESENT``
     - ``vulnerable_code_not_present``
   * - ``VexJustification``
     - ``VULNERABLE_CODE_NOT_IN_EXECUTE_PATH``
     - ``vulnerable_code_not_in_execute_path``
   * - ``VexJustification``
     - ``VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY``
     - ``vulnerable_code_cannot_be_controlled_by_adversary``
   * - ``VexJustification``
     - ``INLINE_MITIGATIONS_ALREADY_EXIST``
     - ``inline_mitigations_already_exist``
   * - ``VexRemediationCategory``
     - ``MITIGATION``
     - ``mitigation``
   * - ``VexRemediationCategory``
     - ``NO_FIX_PLANNED``
     - ``no_fix_planned``
   * - ``VexRemediationCategory``
     - ``NONE_AVAILABLE``
     - ``none_available``
   * - ``VexRemediationCategory``
     - ``VENDOR_FIX``
     - ``vendor_fix``
   * - ``VexRemediationCategory``
     - ``WORKAROUND``
     - ``workaround``
   * - ``CsafDocumentStatus``
     - ``DRAFT``
     - ``draft``
   * - ``CsafDocumentStatus``
     - ``FINAL``
     - ``final``
   * - ``CsafDocumentStatus``
     - ``INTERIM``
     - ``interim``
   * - ``CsafPublisherCategory``
     - ``COORDINATOR``
     - ``coordinator``
   * - ``CsafPublisherCategory``
     - ``DISCOVERER``
     - ``discoverer``
   * - ``CsafPublisherCategory``
     - ``OTHER``
     - ``other``
   * - ``CsafPublisherCategory``
     - ``USER``
     - ``user``
   * - ``CsafPublisherCategory``
     - ``VENDOR``
     - ``vendor``

Exceptions
----------

Catch the most specific exception when the recovery action differs. The base
classes support broader boundaries:

* ``SbomError`` covers local and GitHub SBOM input failures.
* ``VulnerabilitySourceError`` covers provider failures. ``OsvClientError``
  and ``LocalFindingsError`` add provider-specific detail.
* ``VexRenderError`` covers invalid or oversized output. Format-specific
  renderers raise its ``OpenVexRenderError``, ``CsafRenderError``, or
  ``Spdx3RenderError`` subclasses.
* ``ComponentVersionError`` reports contradictory explicit and package URL
  versions when an application constructs ``ComponentIdentity`` directly.
* ``GenerationReportMetadataError`` means package metadata cannot prove which
  Vexcalibur code produced a report.
* ``GenerationExecutionReportParseError`` rejects oversized, malformed,
  noncanonical, or schema-incompatible report bytes.

The API does not wrap unexpected exceptions raised by custom providers or
renderers. Their implementations own those failures.

.. autoexception:: ComponentVersionError

.. autoexception:: GenerationReportMetadataError

.. autoexception:: GenerationExecutionReportParseError

.. autoexception:: SbomError

.. autoexception:: GithubSbomError

.. autoexception:: GithubSbomConfigurationError

.. autoexception:: GithubSbomClientError

.. autoexception:: VulnerabilitySourceError

.. autoexception:: VulnerabilitySourceInputError

.. autoexception:: LocalFindingsError

.. autoexception:: OsvClientError

.. autoexception:: OsvConfigurationError

.. autoexception:: OsvResponseError

.. autoexception:: VexRenderError

.. autoexception:: OpenVexRenderError

.. autoexception:: CsafRenderError

.. autoexception:: Spdx3RenderError

Supported names
---------------

``vexcalibur.api.__all__`` is the machine-readable public surface. This page is
generated from docstrings beside the implementation. Names omitted from
``__all__`` are implementation details even when Python can import them.
