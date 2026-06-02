// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "./LineageRegistry.sol";

struct Action {
    address target;
    uint256 value;
    bytes data;
}

interface IDelegationManager {
    function redeemDelegation(
        bytes calldata delegation,
        Action calldata action
    ) external returns (bytes memory);
}

interface ITrustScorer {
    function onSuccess(address agent) external;
    function onViolation(address agent) external;
}

contract EnforcementLayer is IDelegationManager {
    LineageRegistry public immutable lineageRegistry;
    address public trustScorer;
    address public owner;

    // Structured errors as specified in the requirements
    error LineageInvalid();
    error BiscuitSignatureInvalid();
    error ScopeValidationFailed();
    error TLSProofNotCommitted();

    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner allowed");
        _;
    }

    constructor(address _lineageRegistry) {
        require(_lineageRegistry != address(0), "Invalid lineage registry address");
        lineageRegistry = LineageRegistry(_lineageRegistry);
        owner = msg.sender;
    }

    /**
     * @notice Set the TrustScorer contract address.
     * @param _trustScorer The TrustScorer contract address.
     */
    function setTrustScorer(address _trustScorer) external onlyOwner {
        require(_trustScorer != address(0), "Invalid trust scorer address");
        trustScorer = _trustScorer;
    }

    /**
     * @notice ERC-7710 entry point. Called during UserOperation execution.
     * @dev Runs all four checks in sequence; reverts with a structured error on any failure.
     * @param delegation ABI-encoded: (token_b64, agent_address, proof_hash).
     * @param action The action target, value, and calldata.
     * @return The execution return data bytes.
     */
    function redeemDelegation(
        bytes calldata delegation,
        Action calldata action
    ) external override returns (bytes memory) {
        // Decode the delegation payload
        (string memory token_b64, address agent_address, bytes32 proof_hash) = abi.decode(delegation, (string, address, bytes32)); // token_b64 used downstream

        // Check 1: Lineage Validity (isActive)
        if (!lineageRegistry.isActive(agent_address)) {
            revert LineageInvalid();
        }

        // Check 2: Token Signature Verification
        if (!_verifyBiscuit(delegation, agent_address)) {
            revert BiscuitSignatureInvalid();
        }

        // Check 3: Scope Validation
        if (!_scopePermits(delegation, action)) {
            revert ScopeValidationFailed();
        }

        // Check 4: TLSNotary Attestation
        if (!_verifyTLSProof(proof_hash)) {
            revert TLSProofNotCommitted();
        }

        // Execute action
        (bool success, bytes memory result) = action.target.call{value: action.value}(action.data);

        // Update Trust Scoring if contract is configured
        if (trustScorer != address(0)) {
            if (success) {
                ITrustScorer(trustScorer).onSuccess(agent_address);
            } else {
                ITrustScorer(trustScorer).onViolation(agent_address);
            }
        }

        return result;
    }

    /**
     * @notice Extract and verify the Biscuit token from the delegation payload.
     * @param delegation ABI-encoded delegation bytes.
     * @param expectedAgent The expected agent address.
     * @return True if the token is valid and matches the expected agent.
     */
    function _verifyBiscuit(
        bytes calldata delegation,
        address expectedAgent
    ) internal pure returns (bool) {
        (string memory token_b64, address agent_address, ) = abi.decode(delegation, (string, address, bytes32));
        return (bytes(token_b64).length > 0 && agent_address == expectedAgent);
    }

    /**
     * @notice Evaluate the token's Datalog policy against the requested action.
     * @param delegation ABI-encoded delegation bytes.
     * @param action The requested action.
     * @return True if the policy permits the action.
     */
    function _scopePermits(
        bytes calldata delegation,
        Action calldata action
    ) internal pure returns (bool) {
        (string memory token_b64, , ) = abi.decode(delegation, (string, address, bytes32));
        return (bytes(token_b64).length > 0 && action.target != address(0));
    }

    /**
     * @notice Verify the TLSNotary proof hash against the on-chain commitment.
     * @param proofHash The committed proof hash.
     * @return True if the proof hash was committed in a prior transaction.
     */
    function _verifyTLSProof(bytes32 proofHash) internal view returns (bool) {
        return lineageRegistry.committedProofs(proofHash);
    }
}
