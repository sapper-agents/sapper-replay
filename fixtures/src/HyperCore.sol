// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// Pays out at a price read from HyperCore's oracle precompile. On a fork the precompile is an empty account, so the
// read comes back empty and the contract falls back to its stored price: exactly the case the lab labels EVM only.
contract CorePriced {
    address constant ORACLE_PX = 0x0000000000000000000000000000000000000807;
    address constant CORE_WRITER = 0x3333333333333333333333333333333333333333;
    uint256 public fallbackPrice = 1 ether;

    constructor() payable {}

    function price() public view returns (uint256) {
        (bool ok, bytes memory out) = ORACLE_PX.staticcall(abi.encode(uint32(0)));
        return ok && out.length == 32 ? abi.decode(out, (uint64)) : fallbackPrice;
    }

    // Anyone can draw one unit at the oracle price.
    function draw() external {
        payable(msg.sender).transfer(price());
    }

    // Same bug, no HyperCore involved.
    function drawFixed() external {
        payable(msg.sender).transfer(fallbackPrice);
    }

    function hedge(bytes calldata action) external {
        (bool ok, ) = CORE_WRITER.call(abi.encodeWithSignature("sendRawAction(bytes)", action));
        require(ok, "core writer");
    }
}
