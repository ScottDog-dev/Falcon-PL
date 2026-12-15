// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {StarkVerifierW2} from "./StarkVerifierW2.sol";

/// Round 10: one transaction for stageHeaders + verifyTx (stageInner goes first, on its own).
/// verifyTx's large proof calldata then shares a transaction with stageHeaders' on-chain SHAKE work, so the calldata floor
/// (charged per transaction) is covered by computation that is paid for anyway. The verifier runs exactly the same checks;
/// this contract only forwards the two calls in order and bubbles any revert. It holds no state and has no owner.
contract StarkW2Batch {

    function stageAndVerify(address verifier, bytes calldata stageCall, bytes calldata verifyCall) external {
        require(bytes4(stageCall[:4]) == StarkVerifierW2.stageHeaders.selector && bytes4(verifyCall[:4]) == StarkVerifierW2.verifyTx.selector, "sel");
        _call(verifier, stageCall);
        _call(verifier, verifyCall);
    }

    function _call(address t, bytes calldata data) internal {
        (bool ok, bytes memory r) = t.call(data);
        if (!ok) assembly { revert(add(r, 32), mload(r)) }
    }
}
