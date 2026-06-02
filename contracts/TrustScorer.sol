// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract TrustScorer {
    address public immutable enforcer;

    uint256 public constant BASE_SCORE = 100;
    uint256 public constant SUCCESS_DELTA = 100;
    uint256 public constant LOG_SCALE = 1000;
    uint256 public constant VIOLATION_SLASH = 500;

    mapping(address => uint256) private scores;

    modifier onlyEnforcer() {
        require(msg.sender == enforcer, "Only enforcer allowed");
        _;
    }

    constructor(address _enforcer) {
        require(_enforcer != address(0), "Invalid enforcer address");
        enforcer = _enforcer;
    }

    /**
     * @notice Return the current score for an agent.
     * @param agent The agent address.
     * @return The raw score (scaled by 1000).
     */
    function scoreOf(address agent) public view returns (uint256) {
        uint256 score = scores[agent];
        return score == 0 ? BASE_SCORE : score;
    }

    /**
     * @notice Return the maximum delegation depth the agent is currently permitted to initiate.
     * @param agent The agent address.
     * @return The permitted depth (1, 3, 5, or 8).
     */
    function maxDelegationDepth(address agent) external view returns (uint8) {
        uint256 score = scoreOf(agent);
        if (score < 500) {
            return 1;
        } else if (score < 1000) {
            return 3;
        } else if (score < 2000) {
            return 5;
        } else {
            return 8;
        }
    }

    /**
     * @notice Increment agent score using logarithmic growth.
     * @dev Only callable by the Enforcement Layer.
     * @param agent The agent address.
     */
    function onSuccess(address agent) external onlyEnforcer {
        uint256 currentScore = scoreOf(agent);
        uint256 delta = (SUCCESS_DELTA * log2_1000(currentScore + 1)) / LOG_SCALE;
        if (delta == 0) {
            delta = 1; // ensure some growth
        }
        scores[agent] = currentScore + delta;
    }

    /**
     * @notice Decrement agent score by flat slash.
     * @dev Only callable by the Enforcement Layer.
     * @param agent The agent address.
     */
    function onViolation(address agent) external onlyEnforcer {
        uint256 currentScore = scoreOf(agent);
        if (currentScore > VIOLATION_SLASH) {
            scores[agent] = currentScore - VIOLATION_SLASH;
        } else {
            scores[agent] = 1; // Floor at 1 to distinguish from unregistered/new (which return BASE_SCORE)
        }
    }

    /**
     * @notice Computes log2(x) * 1000 in fixed-point.
     * @dev x is the raw integer (score + 1). Uses a highly optimized binary search algorithm with 15 bits of fractional precision.
     * @param x The input value (must be >= 1).
     * @return The log2 value scaled by 1000.
     */
    function log2_1000(uint256 x) public pure returns (uint256) {
        if (x == 0) return 0;
        
        uint256 msb = 0;
        uint256 temp = x;
        if (temp >= 2**128) { temp >>= 128; msb += 128; }
        if (temp >= 2**64) { temp >>= 64; msb += 64; }
        if (temp >= 2**32) { temp >>= 32; msb += 32; }
        if (temp >= 2**16) { temp >>= 16; msb += 16; }
        if (temp >= 2**8) { temp >>= 8; msb += 8; }
        if (temp >= 2**4) { temp >>= 4; msb += 4; }
        if (temp >= 2**2) { temp >>= 2; msb += 2; }
        if (temp >= 2**1) { msb += 1; }
        
        uint256 val = (x << 64) >> msb;
        uint256 fractionBits = 0;
        for (uint256 i = 0; i < 15; i++) {
            val = (val * val) >> 64;
            if (val >= (2 << 64)) {
                fractionBits = (fractionBits << 1) | 1;
                val >>= 1;
            } else {
                fractionBits = fractionBits << 1;
            }
        }
        
        return (msb * 1000) + ((fractionBits * 1000) >> 15);
    }
}
