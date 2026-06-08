// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import { Test } from "forge-std/Test.sol";
import { Rollup } from "../src/Rollup.sol";
import { SecureRollup } from "../src/SecureRollup.sol";
import { IVerifier } from "../src/interfaces/IVerifier.sol";

/**
 * @title MockVerifier
 * @notice Test double for the Groth16 verifier.
 * @dev The real proof system is exercised off-chain (snarkjs in
 *      scripts/build.sh). These contract tests focus on the rollup's
 *      state-continuity and data-binding logic, so we swap in a verifier whose
 *      result we can steer. By default it accepts; toggle `shouldVerify` to
 *      simulate a bad proof.
 *
 *      The crucial point this harness models: a Groth16 proof for the
 *      state-transition circuit only attests that "(oldRoot, newRoot,
 *      batchHash) is an internally consistent transition." An attacker who can
 *      pick any starting state (e.g. a local sandbox where they minted
 *      themselves balance) can produce a perfectly VALID proof for an
 *      (oldRoot, newRoot) pair of their choosing. So `verifyProof` returning
 *      true is exactly the real-world condition — the bug is purely in what
 *      the *contract* fails to bind around that valid proof.
 */
contract MockVerifier is IVerifier {
    bool public shouldVerify = true;

    function setShouldVerify(bool v) external {
        shouldVerify = v;
    }

    function verifyProof(uint256[2] calldata, uint256[2][2] calldata, uint256[2] calldata, uint256[3] calldata)
        external
        view
        returns (bool)
    {
        return shouldVerify;
    }
}

contract RaidTest is Test {
    MockVerifier internal verifier;
    Rollup internal vulnerable;
    SecureRollup internal secure;

    address internal operator = address(this);
    address internal attacker = address(0xBAD);

    // The honest genesis state root (some funded set of accounts).
    bytes32 internal constant GENESIS = bytes32(uint256(0x1111));

    // Roots produced by honest sequential batches.
    bytes32 internal constant ROOT_AFTER_B1 = bytes32(uint256(0x2222));
    bytes32 internal constant ROOT_AFTER_B2 = bytes32(uint256(0x3333));

    // The root the attacker WANTS to finalize — a state in which they minted
    // themselves a fortune. They built it (and a valid proof for it) against a
    // throwaway sandbox starting root, NOT the live genesis.
    bytes32 internal constant ATTACKER_SANDBOX_ROOT = bytes32(uint256(0xDEAD0000));
    bytes32 internal constant ATTACKER_RICH_ROOT = bytes32(uint256(0xC0FFEE));

    // Dummy Groth16 proof components — content is irrelevant under MockVerifier.
    uint256[2] internal pA = [uint256(1), uint256(2)];
    uint256[2][2] internal pB = [[uint256(1), uint256(2)], [uint256(3), uint256(4)]];
    uint256[2] internal pC = [uint256(5), uint256(6)];

    event BatchSubmitted(
        uint256 indexed batchIndex, bytes32 indexed oldRoot, bytes32 indexed newRoot, bytes32 batchHash
    );

    function setUp() public {
        verifier = new MockVerifier();
        vulnerable = new Rollup(IVerifier(address(verifier)), GENESIS);
        secure = new SecureRollup(IVerifier(address(verifier)), GENESIS);
    }

    // ------------------------------------------------------------------ //
    //                              Helpers                               //
    // ------------------------------------------------------------------ //

    function _oneTransfer(uint256 from, uint256 to, uint256 amount)
        internal
        pure
        returns (SecureRollup.Transfer[] memory transfers)
    {
        transfers = new SecureRollup.Transfer[](1);
        transfers[0] = SecureRollup.Transfer({ senderPubkey: from, recipientPubkey: to, amount: amount });
    }

    // ================================================================== //
    //                         THE ATTACK (Rollup)                        //
    // ================================================================== //

    /**
     * @notice Invalid-state-transition attack: a forged batch finalizes a root
     *         the live rollup never produced, because `oldRoot` is not bound to
     *         `currentRoot`.
     */
    function test_Attack_VulnerableAcceptsForgedTransition() public {
        assertEq(vulnerable.currentRoot(), GENESIS, "starts at genesis");

        // Attacker submits a transition built on their OWN sandbox root, whose
        // newRoot credits them a fortune. The proof verifies (it's internally
        // consistent for the sandbox), and the contract never checks that the
        // sandbox root is the live state.
        vm.prank(attacker);
        vulnerable.submitBatch(
            ATTACKER_SANDBOX_ROOT, // oldRoot — NOT the live currentRoot
            ATTACKER_RICH_ROOT, // newRoot — attacker is rich here
            bytes32(uint256(0xFA15E)), // batchHash — unbound, attacker-chosen
            pA,
            pB,
            pC
        );

        // The live root has jumped to the attacker's fabricated state. Funds
        // are effectively stolen / minted.
        assertEq(vulnerable.currentRoot(), ATTACKER_RICH_ROOT, "VULN: forged root finalized");
        assertEq(vulnerable.batchCount(), 1);
    }

    /**
     * @notice Even when there IS legitimate live state, the attacker can
     *         overwrite it with a forged transition.
     */
    function test_Attack_VulnerableOverwritesLiveState() public {
        // Operator finalizes an honest batch first.
        vulnerable.submitBatch(GENESIS, ROOT_AFTER_B1, bytes32(uint256(0xAAA)), pA, pB, pC);
        assertEq(vulnerable.currentRoot(), ROOT_AFTER_B1);

        // Attacker ignores the live root entirely and forces their own.
        vm.prank(attacker);
        vulnerable.submitBatch(
            ATTACKER_SANDBOX_ROOT, ATTACKER_RICH_ROOT, bytes32(uint256(0xFA15E)), pA, pB, pC
        );
        assertEq(vulnerable.currentRoot(), ATTACKER_RICH_ROOT, "VULN: live state clobbered");
    }

    // ================================================================== //
    //                    THE FIX (SecureRollup blocks it)                //
    // ================================================================== //

    /**
     * @notice The same forged submit REVERTS on SecureRollup because oldRoot
     *         does not equal the live currentRoot ("stale oldRoot").
     */
    function test_Defense_SecureRejectsForgedTransition() public {
        SecureRollup.Transfer[] memory transfers = _oneTransfer(1, uint256(uint160(attacker)), 1_000_000);
        bytes32 batchHash = secure.computeBatchHash(transfers);

        vm.prank(attacker);
        vm.expectRevert(SecureRollup.StaleRoot.selector); // stale oldRoot
        secure.submitBatch(
            ATTACKER_SANDBOX_ROOT, ATTACKER_RICH_ROOT, batchHash, transfers, pA, pB, pC
        );

        // Live state untouched.
        assertEq(secure.currentRoot(), GENESIS, "secure root unchanged");
        assertEq(secure.batchCount(), 0);
    }

    /**
     * @notice Data-binding defense: posting transfers whose hash doesn't match
     *         the proven `batchHash` reverts, even with the correct oldRoot.
     */
    function test_Defense_SecureRejectsBatchHashMismatch() public {
        SecureRollup.Transfer[] memory transfers = _oneTransfer(1, 2, 50);

        vm.expectRevert(SecureRollup.BatchHashMismatch.selector);
        secure.submitBatch(
            GENESIS, // correct oldRoot this time
            ROOT_AFTER_B1,
            bytes32(uint256(0xBADC0FFEE)), // batchHash that does NOT commit to `transfers`
            transfers,
            pA,
            pB,
            pC
        );

        assertEq(secure.currentRoot(), GENESIS, "secure root unchanged");
    }

    /**
     * @notice An invalid proof reverts on SecureRollup even when both bindings
     *         are satisfied.
     */
    function test_Defense_SecureRejectsInvalidProof() public {
        SecureRollup.Transfer[] memory transfers = _oneTransfer(1, 2, 50);
        bytes32 batchHash = secure.computeBatchHash(transfers);

        verifier.setShouldVerify(false);
        vm.expectRevert(SecureRollup.InvalidProof.selector);
        secure.submitBatch(GENESIS, ROOT_AFTER_B1, batchHash, transfers, pA, pB, pC);
    }

    // ================================================================== //
    //                          HONEST PATH                               //
    // ================================================================== //

    /**
     * @notice Honest sequential batches succeed on SecureRollup and chain the
     *         root forward.
     */
    function test_Honest_SecureSequentialBatchesSucceed() public {
        SecureRollup.Transfer[] memory b1 = _oneTransfer(1, 2, 10);
        bytes32 h1 = secure.computeBatchHash(b1);

        vm.expectEmit(true, true, true, true);
        emit BatchSubmitted(0, GENESIS, ROOT_AFTER_B1, h1);
        secure.submitBatch(GENESIS, ROOT_AFTER_B1, h1, b1, pA, pB, pC);
        assertEq(secure.currentRoot(), ROOT_AFTER_B1, "root advanced after b1");

        // The next batch must start from the new live root.
        SecureRollup.Transfer[] memory b2 = _oneTransfer(2, 3, 5);
        bytes32 h2 = secure.computeBatchHash(b2);
        secure.submitBatch(ROOT_AFTER_B1, ROOT_AFTER_B2, h2, b2, pA, pB, pC);
        assertEq(secure.currentRoot(), ROOT_AFTER_B2, "root advanced after b2");
        assertEq(secure.batchCount(), 2, "two batches finalized");
    }

    /**
     * @notice A second honest batch that reuses the stale genesis root (instead
     *         of the post-b1 root) is rejected — proving continuity is enforced.
     */
    function test_Honest_SecureRejectsStaleSequentialBatch() public {
        SecureRollup.Transfer[] memory b1 = _oneTransfer(1, 2, 10);
        bytes32 h1 = secure.computeBatchHash(b1);
        secure.submitBatch(GENESIS, ROOT_AFTER_B1, h1, b1, pA, pB, pC);

        // Operator mistakenly submits the next batch against GENESIS again.
        SecureRollup.Transfer[] memory b2 = _oneTransfer(2, 3, 5);
        bytes32 h2 = secure.computeBatchHash(b2);
        vm.expectRevert(SecureRollup.StaleRoot.selector);
        secure.submitBatch(GENESIS, ROOT_AFTER_B2, h2, b2, pA, pB, pC);
    }

    /**
     * @notice Honest batches also succeed on the vulnerable rollup (it isn't
     *         broken for honest use — it just fails to reject forgeries).
     */
    function test_Honest_VulnerableSequentialBatchesSucceed() public {
        vulnerable.submitBatch(GENESIS, ROOT_AFTER_B1, bytes32(uint256(0xAAA)), pA, pB, pC);
        assertEq(vulnerable.currentRoot(), ROOT_AFTER_B1);

        vulnerable.submitBatch(ROOT_AFTER_B1, ROOT_AFTER_B2, bytes32(uint256(0xBBB)), pA, pB, pC);
        assertEq(vulnerable.currentRoot(), ROOT_AFTER_B2);
        assertEq(vulnerable.batchCount(), 2);
    }

    function test_Vulnerable_RejectsInvalidProof() public {
        verifier.setShouldVerify(false);
        vm.expectRevert(Rollup.InvalidProof.selector);
        vulnerable.submitBatch(GENESIS, ROOT_AFTER_B1, bytes32(uint256(0xAAA)), pA, pB, pC);
    }

    // ------------------------------------------------------------------ //
    //                          Constructor guards                        //
    // ------------------------------------------------------------------ //

    function test_Constructor_RejectsZeroVerifier() public {
        vm.expectRevert(Rollup.ZeroAddress.selector);
        new Rollup(IVerifier(address(0)), GENESIS);

        vm.expectRevert(SecureRollup.ZeroAddress.selector);
        new SecureRollup(IVerifier(address(0)), GENESIS);
    }
}
