// SPDX-License-Identifier: MIT
// EXPECT: CompilerBug
// VULN CORPUS CASE - exact compiler pin inside a published advisory range AND the
// advisory's source trigger in the same file (`delete` on a `bytes memory` element,
// SOL-2026-5). A range-only match is an Info note; the trigger makes it a finding.
pragma solidity 0.8.36;

contract Scrubber {
    function scrub(bytes memory data) external pure returns (bytes memory) {
        delete data[0];
        return data;
    }
}
