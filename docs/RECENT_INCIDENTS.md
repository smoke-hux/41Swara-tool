# Recent incident knowledge

Reviewed **2026-12-28**. This is a curated snapshot, not a live feed or an exhaustive
list. Incident dates are distinct from disclosure dates; amounts are reported
estimates, not verified net losses. New records live in
[`data/recent-incidents.json`](../data/recent-incidents.json) and are embedded at
build time. Scanning remains offline.

| Incident | Incident date | Scanner coverage | Source |
| --- | --- | --- | --- |
| Sifi Diamond | 2026-12-25 | Related approval-spending pattern, 41S-108. Does **not** detect the reported assembly memory-write root cause. | [Revoke.cash](https://revoke.cash/exploits/sifi), [technical reporting and uncertainty](https://finance.yahoo.com/markets/crypto/articles/sifi-users-seven-chains-urged-080859735.html) |
| Butter Network Router | 2026-12-24 | Related approval-spending pattern, 41S-108; exact router exploit not reproduced. | [Revoke.cash](https://revoke.cash/exploits/butter-network) |
| PoolTogether legacy Pods | 2026-12-15 | Context only: key compromise followed by malicious upgrades. No detector mapping. | [Revoke.cash](https://revoke.cash/exploits/pooltogether) |
| Hegic | 2026-12-06 | Context only: compromised admin credentials. No detector mapping. | [SlowMist](https://hacked.slowmist.io/?c=Arbitrum&page=1) |
| Superfluid Optimism | 2026-11-26; further drains December 3–4 | Protocol-specific callback solvency gap; requires manual invariant review. | [Security Council report](https://forum.superfluid.org/t/security-council-incident-report-super-token-reserves-drained-on-optimism/1791) |
| Superfluid Celo | 2026-09-03; GoodDollar losses September 4 | Unbounded callback return-data copying, 41S-109. | [Technical report](https://forum.superfluid.org/t/security-council-preliminary-disclosure-of-a-security-incident-that-impacted-g-liquidity-on-celo-network/1743), [GoodDollar impact](https://discourse.gooddollar.org/t/gooddollar-incident-post-mortem-september-4-attack/9164) |

Only `pattern` and `related_pattern` records enrich findings. Reports put the
recent records first, include source links, and label related patterns explicitly.
Unmapped incidents remain available through `exploit_db::recent_incidents()`;
they do not imply missing source-level access checks. Older, pre-existing
references have not all been revalidated by this refresh.

## Return-data copy detection (41S-109)

The rule replaces the single-line return-bomb regex. It checks full `bytes memory`
captures from low-level calls, including multiline tuples, casts and gas options,
and assembly `returndatacopy` using `returndatasize()` or a simple local alias.
It requires an earlier external call in the same assembly block. A stipend on
the callee does not cap copying or later encoding in the caller. Checking a
captured buffer's length after allocation is too late.

Existing return-bomb findings now serialize as `UnboundedReturndataCopy` rather
than `LowLevelCalls`; use `41S-109` when filtering this rule. The accuracy baseline
migrates only the three existing Medium return-data warnings in
`04_safe_erc20.sol`, `13_timelock.sol`, and `21_p256_result_validated.sol` to that
category. Counts, severity, and all other baseline entries remain unchanged.

Comments and strings cannot trigger or suppress the rule. Fixed-size copies,
discarded return data, immediately preceding literal size checks that revert,
and exact terminal proxy return/revert bubbling are excluded. These exclusions
are local heuristics, not proof that an entire function is safe. Size propagation
between functions or assembly blocks, complex Yul branches, predeclared Solidity
tuple assignments, and dynamic ABI decoding are not modeled. Target trust and
protocol impact must be assessed by the reviewer.

Use a zero-sized EVM call output buffer, bound the returned size **before**
allocation/copying, and define how critical operations continue after a bad
callback. Synthetic regression cases exercise both unsafe copies and bounded
alternatives without invoking live contracts.

## Refreshing the snapshot

Verify each incident against project reports or named security researchers,
preserve uncertainty in amounts and root causes, and set coverage independently
of whether a theft happened. Add a category only when its actual detector covers
the stated local pattern. Keep key theft, front-end compromise, and non-Solidity
runtime bugs separate. Update `reviewed_on`, add regression cases for detection
changes, and rebuild; the executable fingerprint invalidates old scan caches.

```bash
cargo test --locked --test recent_incidents_tests
```
