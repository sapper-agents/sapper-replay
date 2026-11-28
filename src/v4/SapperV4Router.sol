// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// A plain Uniswap v4 router for the fork lab. It swaps, changes liquidity and donates for any pool key through
// PoolManager's unlock callback, paying and receiving with its own balance. Send ETH with any call, buy tokens with
// `swap`, and move what it holds with `sweep`. Copy it into a compile call to extend it (a receive hook, a loop).

struct PoolKey {
    address currency0;
    address currency1;
    uint24 fee;
    int24 tickSpacing;
    address hooks;
}

struct ModifyLiquidityParams {
    int24 tickLower;
    int24 tickUpper;
    int256 liquidityDelta;
    bytes32 salt;
}

struct SwapParams {
    bool zeroForOne;
    int256 amountSpecified;
    uint160 sqrtPriceLimitX96;
}

interface IPoolManager {
    function unlock(bytes calldata data) external returns (bytes memory);
    function modifyLiquidity(PoolKey memory key, ModifyLiquidityParams memory params, bytes calldata hookData) external returns (int256, int256);
    function swap(PoolKey memory key, SwapParams memory params, bytes calldata hookData) external returns (int256);
    function donate(PoolKey memory key, uint256 amount0, uint256 amount1, bytes calldata hookData) external returns (int256);
    function sync(address currency) external;
    function take(address currency, address to, uint256 amount) external;
    function settle() external payable returns (uint256);
    function exttload(bytes32 slot) external view returns (bytes32);
}

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function transfer(address, uint256) external returns (bool);
}

contract SapperV4Router {
    IPoolManager public immutable manager;
    address public immutable owner;

    uint160 internal constant MIN_LIMIT = 4295128740;
    uint160 internal constant MAX_LIMIT = 1461446703485210103287273052203988822378723970341;
    int24 internal constant MAX_TICK = 887272;

    uint8 internal constant SWAP = 0;
    uint8 internal constant MODIFY = 1;
    uint8 internal constant DONATE = 2;

    constructor(IPoolManager manager_) payable {
        manager = manager_;
        owner = msg.sender;
    }

    receive() external payable {}

    // amountSpecified < 0 is exact input, > 0 is exact output. Returns the router's balance delta packed as
    // (amount0 << 128 | uint128(amount1)); negative means the router paid.
    function swap(PoolKey calldata key, bool zeroForOne, int256 amountSpecified, bytes calldata hookData) external payable returns (int256) {
        SwapParams memory p = SwapParams(zeroForOne, amountSpecified, zeroForOne ? MIN_LIMIT : MAX_LIMIT);
        return abi.decode(manager.unlock(abi.encode(SWAP, key, abi.encode(p), hookData)), (int256));
    }

    // liquidityDelta > 0 adds, < 0 removes. Positions belong to this router and the salt.
    function modifyLiquidity(PoolKey calldata key, int24 tickLower, int24 tickUpper, int256 liquidityDelta, bytes32 salt, bytes calldata hookData)
        external
        payable
        returns (int256)
    {
        ModifyLiquidityParams memory p = ModifyLiquidityParams(tickLower, tickUpper, liquidityDelta, salt);
        return abi.decode(manager.unlock(abi.encode(MODIFY, key, abi.encode(p), hookData)), (int256));
    }

    function donate(PoolKey calldata key, uint256 amount0, uint256 amount1, bytes calldata hookData) external payable returns (int256) {
        return abi.decode(manager.unlock(abi.encode(DONATE, key, abi.encode(amount0, amount1), hookData)), (int256));
    }

    // The widest ticks the pool's spacing allows.
    function fullRange(int24 tickSpacing) external pure returns (int24 lower, int24 upper) {
        upper = (MAX_TICK / tickSpacing) * tickSpacing;
        lower = -upper;
    }

    function sweep(address currency, address to) external {
        require(msg.sender == owner, "owner");
        if (currency == address(0)) {
            (bool ok,) = to.call{value: address(this).balance}("");
            require(ok, "eth");
        } else {
            IERC20(currency).transfer(to, IERC20(currency).balanceOf(address(this)));
        }
    }

    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        require(msg.sender == address(manager), "manager");
        (uint8 action, PoolKey memory key, bytes memory params, bytes memory hookData) = abi.decode(data, (uint8, PoolKey, bytes, bytes));
        int256 delta;
        if (action == SWAP) {
            delta = manager.swap(key, abi.decode(params, (SwapParams)), hookData);
        } else if (action == MODIFY) {
            (delta,) = manager.modifyLiquidity(key, abi.decode(params, (ModifyLiquidityParams)), hookData);
        } else {
            (uint256 amount0, uint256 amount1) = abi.decode(params, (uint256, uint256));
            delta = manager.donate(key, amount0, amount1, hookData);
        }
        _settle(key.currency0);
        _settle(key.currency1);
        return abi.encode(delta);
    }

    // Settles whatever the manager says this router owes or is owed, including deltas from calls made while the
    // manager was unlocked by something other than this callback (a re-entered swap, say).
    function _settle(address currency) internal {
        int256 amount = int256(uint256(manager.exttload(keccak256(abi.encode(address(this), currency)))));
        if (amount > 0) {
            manager.take(currency, address(this), uint256(amount));
            return;
        }
        if (amount == 0) return;
        uint256 owed = uint256(-amount);
        if (currency == address(0)) {
            manager.settle{value: owed}();
            return;
        }
        manager.sync(currency);
        IERC20(currency).transfer(address(manager), owed);
        manager.settle();
    }
}
