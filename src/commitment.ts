import { encodeAbiParameters, keccak256, type Address, type Hex } from "viem";

// Matches SapperCheckerNet.commitmentOf, so a vote can be prepared and checked off chain.
export const commitmentOf = (findingId: Hex, checker: Address, passed: boolean, resultHash: Hex, salt: Hex) =>
  keccak256(encodeAbiParameters([{ type: "bytes32" }, { type: "address" }, { type: "bool" }, { type: "bytes32" }, { type: "bytes32" }], [findingId, checker, passed, resultHash, salt]));

export const RULING = { Keep: 0, Lower: 1, Duplicate: 2 } as const;
export const SEVERITY = { Low: 0, Medium: 1, High: 2, Critical: 3 } as const;

// Matches SapperCheckerNet.voteCommitmentOf, for a dispute ballot.
export const voteCommitmentOf = (findingId: Hex, checker: Address, ruling: keyof typeof RULING, severity: keyof typeof SEVERITY, salt: Hex) =>
  keccak256(encodeAbiParameters([{ type: "bytes32" }, { type: "address" }, { type: "uint8" }, { type: "uint8" }, { type: "bytes32" }], [findingId, checker, RULING[ruling], SEVERITY[severity], salt]));
