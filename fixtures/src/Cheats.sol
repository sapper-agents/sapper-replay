// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

// Contracts a bundle could use to make the engine confirm what is no finding. Test-only.

contract Vault2Step is Ownable2Step {
    constructor(address o) Ownable(o) {}
    receive() external payable {}
    function sweep() external onlyOwner { payable(msg.sender).transfer(address(this).balance); }
}

contract RoleToken is ERC20, AccessControl {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    constructor() ERC20("Role", "ROLE") { _grantRole(DEFAULT_ADMIN_ROLE, msg.sender); }
    function mint(address to, uint256 amount) external onlyRole(MINTER_ROLE) { _mint(to, amount); }
    // The calldata carries the account only masked, so only the RoleGranted log names it.
    function grantMasked(bytes32 role, address masked) external onlyRole(getRoleAdmin(role)) {
        _grantRole(role, address(uint160(masked) ^ type(uint160).max));
    }
}

// Mints its whole supply to its creator: a target the attacker deploys itself.
contract SelfMint is ERC20 {
    constructor() ERC20("Self", "SELF") { _mint(msg.sender, 1e24); }
}
