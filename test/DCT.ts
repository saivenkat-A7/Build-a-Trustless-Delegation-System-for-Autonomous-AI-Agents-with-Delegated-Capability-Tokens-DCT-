import { expect } from "chai";
import { network } from "hardhat";

describe("Trustless Delegation System (DCT)", function () {
  let ethers: any;
  let LineageRegistryContract: any;
  let TrustScorerContract: any;
  let EnforcementLayerContract: any;
  let owner: any, rootAgent: any, childAgent1: any, childAgent2: any, childAgent3: any, untrustedAgent: any;

  beforeEach(async function () {
    // Hardhat 3: obtain ethers from a fresh network instance per test
    const conn = await network.create();
    ethers = conn.ethers;

    [owner, rootAgent, childAgent1, childAgent2, childAgent3, untrustedAgent] = await ethers.getSigners();

    const LineageRegistry = await ethers.getContractFactory("LineageRegistry");
    LineageRegistryContract = await LineageRegistry.deploy();

    const EnforcementLayer = await ethers.getContractFactory("EnforcementLayer");
    EnforcementLayerContract = await EnforcementLayer.deploy(await LineageRegistryContract.getAddress());

    const TrustScorer = await ethers.getContractFactory("TrustScorer");
    TrustScorerContract = await TrustScorer.deploy(await EnforcementLayerContract.getAddress());

    await EnforcementLayerContract.setTrustScorer(await TrustScorerContract.getAddress());
  });

  // ─────────────────────────────────────────────────────────────
  // 1. LineageRegistry
  // ─────────────────────────────────────────────────────────────
  describe("1. LineageRegistry", function () {
    it("registers root agent and emits Registered", async function () {
      await expect(LineageRegistryContract.register(rootAgent.address, ethers.ZeroAddress))
        .to.emit(LineageRegistryContract, "Registered")
        .withArgs(rootAgent.address, ethers.ZeroAddress, 1);

      expect(await LineageRegistryContract.depthOf(rootAgent.address)).to.equal(1);
      expect(await LineageRegistryContract.parentOf(rootAgent.address)).to.equal(ethers.ZeroAddress);
      expect(await LineageRegistryContract.isActive(rootAgent.address)).to.be.true;
    });

    it("registers child agent at depth 2", async function () {
      await LineageRegistryContract.register(rootAgent.address, ethers.ZeroAddress);
      await expect(LineageRegistryContract.register(childAgent1.address, rootAgent.address))
        .to.emit(LineageRegistryContract, "Registered")
        .withArgs(childAgent1.address, rootAgent.address, 2);

      expect(await LineageRegistryContract.depthOf(childAgent1.address)).to.equal(2);
      expect(await LineageRegistryContract.parentOf(childAgent1.address)).to.equal(rootAgent.address);
    });

    it("reverts if parent is not registered", async function () {
      await expect(
        LineageRegistryContract.register(childAgent1.address, rootAgent.address)
      ).to.be.revertedWith("Parent not registered");
    });

    it("reverts on duplicate registration", async function () {
      await LineageRegistryContract.register(rootAgent.address, ethers.ZeroAddress);
      await expect(
        LineageRegistryContract.register(rootAgent.address, ethers.ZeroAddress)
      ).to.be.revertedWith("Agent already registered");
    });

    it("enforces MAX_DEPTH = 8", async function () {
      const signers = await ethers.getSigners();
      let currentParent = ethers.ZeroAddress;
      for (let i = 1; i <= 8; i++) {
        await LineageRegistryContract.register(signers[i].address, currentParent);
        currentParent = signers[i].address;
      }
      await expect(
        LineageRegistryContract.register(signers[9].address, currentParent)
      ).to.be.revertedWith("Exceeds MAX_DEPTH");
    });

    it("allows revocation by direct parent", async function () {
      await LineageRegistryContract.register(rootAgent.address, ethers.ZeroAddress);
      await LineageRegistryContract.register(childAgent1.address, rootAgent.address);

      await expect(LineageRegistryContract.connect(rootAgent).revoke(childAgent1.address))
        .to.emit(LineageRegistryContract, "Revoked")
        .withArgs(childAgent1.address, rootAgent.address);

      expect(await LineageRegistryContract.isActive(childAgent1.address)).to.be.false;
    });

    it("reverts revocation by unauthorized caller", async function () {
      await LineageRegistryContract.register(rootAgent.address, ethers.ZeroAddress);
      await LineageRegistryContract.register(childAgent1.address, rootAgent.address);

      await expect(
        LineageRegistryContract.connect(untrustedAgent).revoke(childAgent1.address)
      ).to.be.revertedWith("Unauthorized caller");
    });

    it("cascades revocation to all descendants (O(1) read)", async function () {
      await LineageRegistryContract.register(rootAgent.address, ethers.ZeroAddress);
      await LineageRegistryContract.register(childAgent1.address, rootAgent.address);
      await LineageRegistryContract.register(childAgent2.address, childAgent1.address);
      await LineageRegistryContract.register(childAgent3.address, childAgent2.address);

      expect(await LineageRegistryContract.isActive(childAgent3.address)).to.be.true;

      await LineageRegistryContract.connect(rootAgent).revoke(childAgent1.address);

      expect(await LineageRegistryContract.isActive(rootAgent.address)).to.be.true;
      expect(await LineageRegistryContract.isActive(childAgent1.address)).to.be.false;
      expect(await LineageRegistryContract.isActive(childAgent2.address)).to.be.false;
      expect(await LineageRegistryContract.isActive(childAgent3.address)).to.be.false;
    });
  });

  // ─────────────────────────────────────────────────────────────
  // 2. TrustScorer
  // ─────────────────────────────────────────────────────────────
  describe("2. TrustScorer", function () {
    // Helper: register untrustedAgent as root + commit a proof so
    // all four EnforcementLayer checks pass during score tests
    let proofHash: string;
    const token = "valid_token";

    beforeEach(async function () {
      proofHash = ethers.keccak256(ethers.toUtf8Bytes("proof_trust"));
      await LineageRegistryContract.register(untrustedAgent.address, ethers.ZeroAddress);
      await LineageRegistryContract.connect(untrustedAgent).commitProofHash(proofHash);
    });

    const enc = (e: any, agent: string, hash: string) =>
      e.AbiCoder.defaultAbiCoder().encode(
        ["string", "address", "bytes32"],
        [token, agent, hash]
      );

    it("log2_1000(1) = 0", async function () {
      expect(await TrustScorerContract.log2_1000(1)).to.equal(0);
    });

    it("log2_1000(2) = 1000", async function () {
      expect(await TrustScorerContract.log2_1000(2)).to.equal(1000);
    });

    it("log2_1000(4) = 2000", async function () {
      expect(await TrustScorerContract.log2_1000(4)).to.equal(2000);
    });

    it("log2_1000(3) ≈ 1584 ±5", async function () {
      const val = Number(await TrustScorerContract.log2_1000(3));
      expect(val).to.be.within(1579, 1589);
    });

    it("new agent gets BASE_SCORE = 100 and depth tier 1", async function () {
      expect(await TrustScorerContract.scoreOf(untrustedAgent.address)).to.equal(100);
      expect(await TrustScorerContract.maxDelegationDepth(untrustedAgent.address)).to.equal(1);
    });

    it("score grows logarithmically through tier thresholds", async function () {
      const action = { target: owner.address, value: 0, data: "0x" };
      const payload = enc(ethers, untrustedAgent.address, proofHash);

      // Success 1 → 100 + floor(100 * log2(101) / 1000) = 100 + 665 = 765, tier 3
      await EnforcementLayerContract.connect(owner).redeemDelegation(payload, action);
      expect(await TrustScorerContract.scoreOf(untrustedAgent.address)).to.equal(765);
      expect(await TrustScorerContract.maxDelegationDepth(untrustedAgent.address)).to.equal(3);

      // Need new proof for next call (or reuse same — proofHash is still committed)
      // Success 2 → 765 + floor(100 * log2(766) / 1000) = 765 + 958 = 1723, tier 5
      await EnforcementLayerContract.connect(owner).redeemDelegation(payload, action);
      expect(await TrustScorerContract.scoreOf(untrustedAgent.address)).to.equal(1723);
      expect(await TrustScorerContract.maxDelegationDepth(untrustedAgent.address)).to.equal(5);

      // Success 3 → 1723 + floor(100 * log2(1724) / 1000) = 1723 + 1075 = 2798, tier 8
      await EnforcementLayerContract.connect(owner).redeemDelegation(payload, action);
      expect(await TrustScorerContract.scoreOf(untrustedAgent.address)).to.equal(2798);
      expect(await TrustScorerContract.maxDelegationDepth(untrustedAgent.address)).to.equal(8);
    });

    it("violation slashes and floors score at 1", async function () {
      const payload = enc(ethers, untrustedAgent.address, proofHash);

      // One success → score 765
      await EnforcementLayerContract.connect(owner).redeemDelegation(payload, { target: owner.address, value: 0, data: "0x" });
      expect(await TrustScorerContract.scoreOf(untrustedAgent.address)).to.equal(765);

      // Deploy a dummy that reverts on unknown selector
      const Dummy = await ethers.getContractFactory("LineageRegistry");
      const dummy = await Dummy.deploy();

      // Violation 1: 765 − 500 = 265
      await EnforcementLayerContract.connect(owner).redeemDelegation(payload, {
        target: await dummy.getAddress(), value: 0, data: "0x12345678",
      });
      expect(await TrustScorerContract.scoreOf(untrustedAgent.address)).to.equal(265);

      // Violation 2: 265 − 500 → floored at 1
      await EnforcementLayerContract.connect(owner).redeemDelegation(payload, {
        target: await dummy.getAddress(), value: 0, data: "0x12345678",
      });
      expect(await TrustScorerContract.scoreOf(untrustedAgent.address)).to.equal(1);
    });
  });

  // ─────────────────────────────────────────────────────────────
  // 3. EnforcementLayer — four sequential checks
  // ─────────────────────────────────────────────────────────────
  describe("3. EnforcementLayer — four sequential checks", function () {
    let dummyProofHash: string;

    beforeEach(async function () {
      dummyProofHash = ethers.keccak256(ethers.toUtf8Bytes("proof"));
      await LineageRegistryContract.register(rootAgent.address, ethers.ZeroAddress);
      await LineageRegistryContract.register(childAgent1.address, rootAgent.address);
      await LineageRegistryContract.connect(childAgent1).commitProofHash(dummyProofHash);
    });

    const makePayload = (e: any, token: string, agent: string, hash: string) =>
      e.AbiCoder.defaultAbiCoder().encode(
        ["string", "address", "bytes32"],
        [token, agent, hash]
      );

    it("happy path: executes action and increments trust score", async function () {
      const payload = makePayload(ethers, "token_data", childAgent1.address, dummyProofHash);
      await EnforcementLayerContract.connect(owner).redeemDelegation(
        payload, { target: owner.address, value: 0, data: "0x" }
      );
      // Score incremented → confirms no revert and score change
      expect(await TrustScorerContract.scoreOf(childAgent1.address)).to.equal(765);
    });

    it("Check 1 — LineageInvalid when ancestor revoked", async function () {
      await LineageRegistryContract.connect(rootAgent).revoke(rootAgent.address);
      const payload = makePayload(ethers, "token_data", childAgent1.address, dummyProofHash);
      await expect(
        EnforcementLayerContract.connect(owner).redeemDelegation(payload, { target: owner.address, value: 0, data: "0x" })
      ).to.be.revertedWithCustomError(EnforcementLayerContract, "LineageInvalid");
    });

    it("Check 2 — BiscuitSignatureInvalid for empty token string", async function () {
      const payload = makePayload(ethers, "", childAgent1.address, dummyProofHash);
      await expect(
        EnforcementLayerContract.connect(owner).redeemDelegation(payload, { target: owner.address, value: 0, data: "0x" })
      ).to.be.revertedWithCustomError(EnforcementLayerContract, "BiscuitSignatureInvalid");
    });

    it("Check 3 — ScopeValidationFailed for zero-address target", async function () {
      const payload = makePayload(ethers, "token_data", childAgent1.address, dummyProofHash);
      await expect(
        EnforcementLayerContract.connect(owner).redeemDelegation(payload, { target: ethers.ZeroAddress, value: 0, data: "0x" })
      ).to.be.revertedWithCustomError(EnforcementLayerContract, "ScopeValidationFailed");
    });

    it("Check 4 — TLSProofNotCommitted for unknown proof hash", async function () {
      const badHash = ethers.keccak256(ethers.toUtf8Bytes("unregistered"));
      const payload = makePayload(ethers, "token_data", childAgent1.address, badHash);
      await expect(
        EnforcementLayerContract.connect(owner).redeemDelegation(payload, { target: owner.address, value: 0, data: "0x" })
      ).to.be.revertedWithCustomError(EnforcementLayerContract, "TLSProofNotCommitted");
    });
  });
});
