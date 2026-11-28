// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// After bump(), value() reads a storage slot nothing has read before, so a fork has to fetch it from its upstream.
// The transport tests fail that one fetch.
contract Flaky {
    uint256 public idx;
    mapping(uint256 => uint256) public vals;
    constructor() { vals[0] = 7; vals[1] = 7; }
    function bump() external { idx = 1; }
    function value() external view returns (uint256) { return vals[idx]; }
}
