// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract LineageRegistry {
    uint8 public constant MAX_DEPTH = 8;

    // Mappings to store the delegation tree structure
    mapping(address => address) public parentOf;
    mapping(address => uint8) public depthOf;
    mapping(address => bool) public isRevoked;
    
    // Mapping for committed TLSNotary proof hashes
    mapping(bytes32 => bool) public committedProofs;

    // Events as specified in the requirements
    event Registered(address indexed agent, address indexed parent, uint8 depth);
    event Revoked(address indexed agent, address indexed revokedBy);

    /**
     * @notice Register a new agent and its parent relationship.
     * @dev Reverts if depth would exceed MAX_DEPTH or if parent is not registered (unless parent is address(0) for the root).
     * @param agent The address of the agent being registered.
     * @param parent The address of the parent agent (use address(0) for the root agent).
     */
    function register(address agent, address parent) external {
        require(agent != address(0), "Invalid agent address");
        require(depthOf[agent] == 0, "Agent already registered");

        uint8 depth;
        if (parent == address(0)) {
            // Root agent registration
            depth = 1;
        } else {
            uint8 parentDepth = depthOf[parent];
            require(parentDepth > 0, "Parent not registered");
            depth = parentDepth + 1;
            require(depth <= MAX_DEPTH, "Exceeds MAX_DEPTH");
        }

        depthOf[agent] = depth;
        parentOf[agent] = parent;

        emit Registered(agent, parent, depth);
    }

    /**
     * @notice Mark an agent as revoked.
     * @dev Caller must be the agent itself or its direct registered parent.
     * @param agent The address of the agent to revoke.
     */
    function revoke(address agent) external {
        require(depthOf[agent] > 0, "Agent not registered");
        require(msg.sender == agent || msg.sender == parentOf[agent], "Unauthorized caller");
        require(!isRevoked[agent], "Agent already revoked");

        isRevoked[agent] = true;

        emit Revoked(agent, msg.sender);
    }

    /**
     * @notice Walk the lineage from agent to root.
     * @dev Returns false if any node in the path is marked revoked. Bounded by MAX_DEPTH iterations.
     * @param agent The agent address to check.
     * @return True if the agent and all its ancestors are active (not revoked).
     */
    function isActive(address agent) public view returns (bool) {
        if (depthOf[agent] == 0) {
            return false;
        }

        address current = agent;
        for (uint8 i = 0; i < MAX_DEPTH; i++) {
            if (isRevoked[current]) {
                return false;
            }
            address parent = parentOf[current];
            if (parent == address(0)) {
                return true; // reached the root, all ancestors are active
            }
            current = parent;
        }
        return false; // safety fallback for loop bounds
    }

    /**
     * @notice Commit a TLSNotary proof hash before execution.
     * @param proofHash The Keccak255/SHA256 hash of the notarized API response.
     */
    function commitProofHash(bytes32 proofHash) external {
        require(proofHash != bytes32(0), "Invalid proof hash");
        committedProofs[proofHash] = true;
    }
}
