// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title IVerifier
 * @notice Minimal interface for a Groth16 verifier as emitted by snarkjs'
 *         `snarkjs zkey export solidityverifier`.
 * @dev The concrete `Verifier` contract is generated from the proving/
 *      verification key produced by the trusted setup. Its `verifyProof`
 *      signature is fixed by snarkjs:
 *
 *        - `_pA`  : Groth16 proof element A  (G1 point)
 *        - `_pB`  : Groth16 proof element B  (G2 point)
 *        - `_pC`  : Groth16 proof element C  (G1 point)
 *        - `_pubSignals` : the circuit's public inputs, in declaration order
 *
 *      For `state_transition.circom` the public-signal array has 3 entries:
 *        [0] oldRoot     state root the batch starts from
 *        [1] newRoot     state root the batch transitions to
 *        [2] batchHash   commitment to the batched transfers
 */
interface IVerifier {
    function verifyProof(
        uint256[2] calldata _pA,
        uint256[2][2] calldata _pB,
        uint256[2] calldata _pC,
        uint256[3] calldata _pubSignals
    ) external view returns (bool);
}
