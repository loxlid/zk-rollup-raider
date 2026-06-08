// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import { IVerifier } from "./interfaces/IVerifier.sol";

/**
 * @title Rollup (INTENTIONALLY VULNERABLE)
 * @author Loxee
 * @notice A minimal zk-rollup that batches transfers off-chain and posts a
 *         validity proof to transition a Poseidon Merkle state root from
 *         `oldRoot` to `newRoot`.
 *
 * @dev ⚠️  THIS CONTRACT IS DELIBERATELY BROKEN FOR EDUCATIONAL PURPOSES. ⚠️
 *
 *      A correct rollup must enforce two bindings that this contract omits:
 *
 *        1. **State continuity.** The batch's `oldRoot` must equal the chain's
 *           `currentRoot`. Otherwise an operator can apply a valid-looking
 *           transition on top of a root that isn't the live state.
 *
 *        2. **Data binding.** The `batchHash` public signal proven by the
 *           circuit must equal the hash of the transfer data actually posted
 *           on-chain (`keccak/Poseidon(txs)`). Otherwise the proof attests to
 *           *some* batch, not *the posted* batch.
 *
 *      `Rollup` verifies the Groth16 proof and then blindly trusts the
 *      caller-supplied `oldRoot`. Because it never checks `oldRoot ==
 *      currentRoot`, an attacker can take ANY valid (oldRoot, newRoot, proof)
 *      triple — even one they generated against a throwaway sandbox state in
 *      which they minted themselves a huge balance — and "apply" it to the
 *      live rollup. The chain's `currentRoot` jumps to the attacker's chosen
 *      `newRoot`, finalizing a state the live rollup never produced.
 *
 *      See {SecureRollup} for the fix and {test/Raid.t.sol} for the exploit.
 */
contract Rollup {
    /// @notice Groth16 verifier generated from the trusted setup.
    IVerifier public immutable verifier;

    /// @notice The live state root. Account balances live in the tree under it.
    bytes32 public currentRoot;

    /// @notice Number of batches finalized. Doubles as a batch index.
    uint256 public batchCount;

    event BatchSubmitted(
        uint256 indexed batchIndex, bytes32 indexed oldRoot, bytes32 indexed newRoot, bytes32 batchHash
    );

    error ZeroAddress();
    error InvalidProof();

    /**
     * @param _verifier   Address of the deployed Groth16 verifier.
     * @param _genesisRoot Initial state root (the funded-accounts tree).
     */
    constructor(IVerifier _verifier, bytes32 _genesisRoot) {
        if (address(_verifier) == address(0)) revert ZeroAddress();
        verifier = _verifier;
        currentRoot = _genesisRoot;
    }

    /**
     * @notice Submit a batched state transition.
     * @param oldRoot   State root the batch claims to start from.
     * @param newRoot   State root the batch transitions to.
     * @param batchHash Commitment to the transfers in the batch.
     * @param pA        Groth16 proof element A.
     * @param pB        Groth16 proof element B.
     * @param pC        Groth16 proof element C.
     *
     * @dev VULN: `oldRoot` is NOT bound to `currentRoot`. The contract proves
     *      the transition is internally consistent (oldRoot -> newRoot) but
     *      never checks that `oldRoot` is the live state, so any valid proof —
     *      including one built against an attacker-fabricated starting state —
     *      finalizes `newRoot` over the real rollup.
     *
     *      VULN: `batchHash` is accepted from the caller and forwarded to the
     *      verifier, but the contract never ties it to posted transfer data,
     *      so it provides no data-availability / inclusion guarantee.
     */
    function submitBatch(
        bytes32 oldRoot,
        bytes32 newRoot,
        bytes32 batchHash,
        uint256[2] calldata pA,
        uint256[2][2] calldata pB,
        uint256[2] calldata pC
    ) external {
        uint256[3] memory pubSignals;
        pubSignals[0] = uint256(oldRoot);
        pubSignals[1] = uint256(newRoot);
        pubSignals[2] = uint256(batchHash);

        if (!verifier.verifyProof(pA, pB, pC, pubSignals)) revert InvalidProof();

        // VULN: no `oldRoot == currentRoot` check. The live root is overwritten
        // with the caller's `newRoot` regardless of what state it was built on.
        currentRoot = newRoot;

        emit BatchSubmitted(batchCount++, oldRoot, newRoot, batchHash);
    }
}
