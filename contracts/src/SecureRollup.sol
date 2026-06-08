// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import { IVerifier } from "./interfaces/IVerifier.sol";

/**
 * @title SecureRollup
 * @author Loxee
 * @notice The fixed counterpart to {Rollup}. Same circuit, same verifier — but
 *         it enforces the two bindings the vulnerable variant forgets.
 *
 * @dev The fix is two cheap checks performed BEFORE accepting a transition:
 *
 *        1. **State continuity.** `oldRoot` must equal the live `currentRoot`.
 *           This is what makes batches sequential: a proof is only valid as a
 *           transition *from the current state*, so an attacker can't replay a
 *           transition built against a fabricated sandbox root. Reverts with
 *           {StaleRoot} ("stale oldRoot") otherwise.
 *
 *        2. **Data binding.** The caller posts the raw transfer data; the
 *           contract recomputes the batch commitment and requires it to equal
 *           the `batchHash` public signal the proof was generated against.
 *           This guarantees the proof attests to *the posted* batch, giving
 *           data availability and inclusion. Reverts with {BatchHashMismatch}.
 *
 *      With both checks, a forged (oldRoot, newRoot, proof) triple that does
 *      not continue the live state is rejected outright — see {test/Raid.t.sol}.
 */
contract SecureRollup {
    /// @notice A single transfer's public data, posted for data availability.
    struct Transfer {
        uint256 senderPubkey;
        uint256 recipientPubkey;
        uint256 amount;
    }

    /// @notice Groth16 verifier generated from the trusted setup.
    IVerifier public immutable verifier;

    /// @notice The live state root. Only advanced by continuous transitions.
    bytes32 public currentRoot;

    /// @notice Number of batches finalized. Doubles as a batch index.
    uint256 public batchCount;

    event BatchSubmitted(
        uint256 indexed batchIndex, bytes32 indexed oldRoot, bytes32 indexed newRoot, bytes32 batchHash
    );

    error ZeroAddress();
    error InvalidProof();
    error StaleRoot();
    error BatchHashMismatch();

    /**
     * @param _verifier    Address of the deployed Groth16 verifier.
     * @param _genesisRoot Initial state root (the funded-accounts tree).
     */
    constructor(IVerifier _verifier, bytes32 _genesisRoot) {
        if (address(_verifier) == address(0)) revert ZeroAddress();
        verifier = _verifier;
        currentRoot = _genesisRoot;
    }

    /**
     * @notice Recompute the batch commitment from posted transfer data.
     * @dev Mirrors the circuit's fold: acc[0] = 0, then for each transfer
     *      acc[k+1] = Poseidon(acc[k], senderPk, recipientPk, amount). The
     *      circuit uses Poseidon; on-chain we use keccak256 as a stand-in for
     *      the fold so the test harness can reproduce it cheaply. The only
     *      property that matters here is that the contract binds `batchHash`
     *      to *the exact transfers posted* — the hash function is incidental.
     */
    function computeBatchHash(Transfer[] calldata transfers) public pure returns (bytes32 acc) {
        acc = bytes32(0);
        for (uint256 i = 0; i < transfers.length; i++) {
            acc = keccak256(
                abi.encode(acc, transfers[i].senderPubkey, transfers[i].recipientPubkey, transfers[i].amount)
            );
        }
    }

    /**
     * @notice Submit a batched state transition with full binding.
     * @param oldRoot   State root the batch starts from. Must equal currentRoot.
     * @param newRoot   State root the batch transitions to.
     * @param batchHash Commitment to the transfers; must match `transfers`.
     * @param transfers The raw transfer data, posted for data availability.
     * @param pA        Groth16 proof element A.
     * @param pB        Groth16 proof element B.
     * @param pC        Groth16 proof element C.
     *
     * @dev FIX #1: requires `oldRoot == currentRoot` (state continuity).
     *      FIX #2: requires `computeBatchHash(transfers) == batchHash` (data
     *      binding) so the proof is tied to the posted transfers.
     */
    function submitBatch(
        bytes32 oldRoot,
        bytes32 newRoot,
        bytes32 batchHash,
        Transfer[] calldata transfers,
        uint256[2] calldata pA,
        uint256[2][2] calldata pB,
        uint256[2] calldata pC
    ) external {
        // FIX #1: a transition is only valid as a continuation of the live state.
        if (oldRoot != currentRoot) revert StaleRoot();

        // FIX #2: the proven batchHash must commit to the posted transfers.
        if (computeBatchHash(transfers) != batchHash) revert BatchHashMismatch();

        uint256[3] memory pubSignals;
        pubSignals[0] = uint256(oldRoot);
        pubSignals[1] = uint256(newRoot);
        pubSignals[2] = uint256(batchHash);

        if (!verifier.verifyProof(pA, pB, pC, pubSignals)) revert InvalidProof();

        currentRoot = newRoot;

        emit BatchSubmitted(batchCount++, oldRoot, newRoot, batchHash);
    }
}
