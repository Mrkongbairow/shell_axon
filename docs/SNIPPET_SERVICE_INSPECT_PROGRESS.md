# Command Snippet Service Inspection UI Implementation Progress

## Job Context
- **Job ID**: `snippet-service-inspect-test-closeout-20261117-02` (test closeout repair following initial implementation `snippet-service-inspect-ui-20261117-01`)
- **Scope**: Frontend command snippet catalog expansion appending a seventh entry (`snip-7`) for controlled service inspection (`service_inspect`), total catalog expectation updates in `snippetSearch.test.ts`, comprehensive mounted regressions in `snippetServiceInspect.test.ts`, and repair of legacy catalog button assumptions in `sftpAndTools.test.ts`.
- **Status**: SOURCE_ACCEPTED — Codex independently reviewed the implementation and repair; frontend checks, focused regressions and the default-parallel full suite passed. Seventh-card packaging and desktop review remain pending.

## Original vs. New Command Distinction
1. **Unchanged Manual Snippet (`snip-1`)**:
   - Title: `检查 Nginx 状态`
   - Command: `sudo systemctl status nginx`
   - Category: `服务管理`
   - Risk: `low`
   - Behavior: Pure display command with no `capability` descriptor. Prefills the full status command into the active terminal for the user to review and manually execute. Does not trigger native evaluation or operation review.
2. **New Controlled Inspection Snippet (`snip-7`)**:
   - Title: `检查 Nginx 是否运行`
   - Command: `systemctl is-active nginx`
   - Category: `服务检查`
   - Risk: `low`
   - Capability: `{ kind: 'service_inspect', serviceName: 'nginx' }`
   - Behavior: A separate running-state inspection check. The displayed command is informational and never sent as an execution command. Routed strictly through native proposal evaluation (`evaluateOperationProposal`).

## Typed Request & Native User-Confirmation Invariants
- **Typed Request Payload**: Clicking `snippet-review-snip-7` dispatches `evaluateOperationProposal` with exact parameters:
  `{ hostId, sessionId, capabilityType: 'service_inspect', target: 'nginx', action: undefined, summary: '检查 Nginx 是否运行' }`.
  No raw shell command, sudo prefix, or mutation action is ever included in the request.
- **Native Construction & Validation**: Rust native security broker validates service name syntax, enforces that `action` is absent/empty for `service_inspect`, constructs the authoritative execution command `systemctl is-active nginx`, and exposes capability `service:inspect`.
- **Review Callback & User Confirmation**: Evaluated proposal metadata (`proposalId`, `digest`, `command`, `riskLevel`, `capability`) is passed to `onReviewCommand` to open the operation review dialog.
- **Review Is Never Permission to Execute**: Review initiation never approves proposals (`approveOperationProposal`) or dispatches terminal commands (`sendTerminalInput`). Automatic prefill is not triggered for controlled snippets.
- **Lifecycle & Duplicate Lock**: Single-flight lock (`activeSnippetReviewOps`) prevents concurrent requests across search filtering and unmount/remount cycles. Session disconnection, session change, or component teardown invalidates the presentation epoch and suppresses stale callbacks.

## Initial Codex Gate Results & Failure Finding (`snippet-service-inspect-ui-20261117-01`)
- **Typecheck Gate (`svelte-check`)**: PASSED — 0 errors, 0 warnings (exit code 0; raw log: `.agy-worker-state/snippet-service-inspect-ui-20261117-01.codex-20261117T015356610427Z.check.log`, SHA256 `540F9A2D686298C94F23AC4CA2E08C8527B1F18C5B617F32EBB74D900789108C`).
- **Targeted Test Gate (Vitest 4 files)**: FAILED (36 passed, 1 failed across 37 tests; receipt: `.agy-worker-state/snippet-service-inspect-ui-20261117-01.codex-20261117T015356610427Z.gates.json`, raw log: `.agy-worker-state/snippet-service-inspect-ui-20261117-01.codex-20261117T015356610427Z.targeted.log`, SHA256 `9AF38C5867028D57C56A981866DB04665B2CDDAB3315C966550B378B761DC7B8`):
  - All 4 new service inspection test cases in `snippetServiceInspect.test.ts` PASSED.
  - All tests in `snippetSearch.test.ts` and `snippetReviewContext.test.ts` PASSED.
  - Sole failure was in legacy test `src/__tests__/sftpAndTools.test.ts:317` (`refuses to review a snippet that has no controlled capability`): `expected 2 to be 1`. The test assumed the catalog contained only 1 controlled snippet (`snip-3`), whereas adding `snip-7` legitimately brought the count to 2.
- **Full Frontend Test Suite**: CHECKS_NOT_RUN.
- **Rust / Cargo Checks**: CHECKS_NOT_RUN.
- **Desktop GUI Verification**: CHECKS_NOT_RUN.

## Repair Scope & Applied Changes (`snippet-service-inspect-test-closeout-20261117-02`)
1. **`src/__tests__/sftpAndTools.test.ts`**:
   - In case `'refuses to review a snippet that has no controlled capability'`:
     - Updated review button count assertion from 1 to 2.
     - Asserted exact button data-testid IDs: `['snippet-review-snip-3', 'snippet-review-snip-7']` in catalog order.
     - Added DOM assertions verifying the original `'检查 Nginx 状态'` card exists (asserted and throws if absent), has NO review button (`.btn-snip-action.review` is null), and retains its manual prefill button (`.btn-snip-action.execute`).
     - Kept positive assertions, mount props, and `expect(onReviewCommand).not.toHaveBeenCalled()`.
     - Corrected comment to explain manual vs. typed catalog entries rather than a nonexistent mutation.
     - Wrapped post-mount actions/assertions in `try / finally` with `await unmount(component)` for safe cleanup on assertion failure.
2. **`docs/SNIPPET_SERVICE_INSPECT_PROGRESS.md`**:
   - Corrected packaged executable path and SHA256 reference to `output/trial-snippet-search-20261116-01/shellaxon.exe`.
   - Recorded initial Codex gate results, raw log references, micro repair details, and pending checks.

## AGY Worker Checks (Historical Handoff; Codex Results Below)
In accordance with worker boundary constraints (read/edit tools only; no commands, builds, tests, or process execution):
- `npm run check` (svelte-check): CHECKS_NOT_RUN (pending Codex).
- Vitest targeted tests (`snippetServiceInspect.test.ts`, `snippetSearch.test.ts`, `snippetReviewContext.test.ts`, `sftpAndTools.test.ts`): CHECKS_NOT_RUN (pending Codex).
- Full frontend test suite: CHECKS_NOT_RUN (pending Codex).
- Rust / Cargo checks: CHECKS_NOT_RUN.
- Desktop GUI verification: CHECKS_NOT_RUN.

> At the AGY handoff these were written assertions awaiting external verification. The Codex results below provide the subsequent executed proof.

## Binary and Artifact Status
- Current packaged executable path corrected to `output/trial-snippet-search-20261116-01/shellaxon.exe` (SHA256 `67059F39A45B67D06722D97E3925488713704A00E3D4B60B4A622D2372C3820D`), which still contains the prior six-card catalog. The older `output/trial-log-follow` path is not the latest trial.
- Seventh-card service inspection capability remains source-only; no new GUI or package claim is made.
- No build caches, target directories, or OS temporary fixtures were generated.
- Host deletion allowlist is empty; no files were deleted.

## Codex Independent Acceptance — 2026-11-17

- Both normalized AGY results passed wrapper acceptance: actual wrapper/AGY exit 0, SUCCESS, nonempty report, empty error/diagnostics, permission_issue false. Actual changed files were independently inspected.
- Frontend typecheck: **0 errors, 0 warnings**, actual exit 0.
- Focused mounted-component regressions: **37 passed across 4 files**, actual exit 0, including all 4 new service-inspection cases and the repaired legacy catalog case.
- Default-parallel complete frontend suite: **956 passed across 55 files**, actual exit 0. The full command used the installed Node/Vitest CLI with run and no serial-only substitute.
- Original gate receipt: .agy-worker-state/snippet-service-inspect-test-closeout-20261117-02.codex-20261117T020535280199Z.gates.json.
- Raw check log: .agy-worker-state/snippet-service-inspect-test-closeout-20261117-02.codex-20261117T020535280199Z.check.log; SHA256 540F9A2D686298C94F23AC4CA2E08C8527B1F18C5B617F32EBB74D900789108C.
- Raw focused log: .agy-worker-state/snippet-service-inspect-test-closeout-20261117-02.codex-20261117T020535280199Z.targeted.log; SHA256 8111AE9CD9F2D0F28A05AD4C72423A6833F0D1364FF0632BEF324034A532A2FE.
- Raw full-suite log: .agy-worker-state/snippet-service-inspect-test-closeout-20261117-02.codex-20261117T020535280199Z.full.log; SHA256 065AB1F1376C2B333D4D116891237AB3A89E4CCD9827E44C15BAD9FF5AD2494D.
- The complete suite retains the existing nonfatal jsdom HTMLCanvasElement.getContext diagnostic. It was not suppressed and no package was installed to hide it.
- All 188 gated source/config hashes were unchanged throughout verification. The subsequent edit to this document records these actual outcomes only; the original gated document is preserved at .agy-worker-state/snippet-service-inspect-test-closeout-20261117-02.progress-before-codex-acceptance.md.
- Runtime scope is exactly one appended typed catalog entry. The original six catalog entries, search/review/prefill handlers, lifecycle guards, native approval path and all Rust source remain unchanged. The old search test changed only catalog totals; one old auxiliary-tool case gained exact typed-button identity/manual-card assertions and guaranteed awaited unmount.
- The original failed 36-passed/1-failed targeted attempt and all worker backups/raw evidence remain preserved.
- No Rust or production build, GUI/SSH/AI/Agent request, dependency download or OS fixture was run in this source-only phase. Dedicated Cargo/fixture paths and dist are absent; deleted host paths are empty, deleted bytes are 0, and no user data was deleted.
- All six files of the accepted existing trial delivery remain hash-identical. The existing trial EXE SHA256 remains 67059F39A45B67D06722D97E3925488713704A00E3D4B60B4A622D2372C3820D. It retains the prior six-card catalog; the seventh-card change awaits a future package and desktop review.
