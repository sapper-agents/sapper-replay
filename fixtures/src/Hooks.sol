// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// Seeded Uniswap v4 hooks, one bug class each, for the probe tests. Every pool pairs native ETH with PoolToken.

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
    function take(address currency, address to, uint256 amount) external;
    function sync(address currency) external;
    function settle() external payable returns (uint256);
}

contract PoolToken {
    string public constant name = "Pool Token";
    string public constant symbol = "POOL";
    uint8 public constant decimals = 18;
    address public immutable minter;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor() {
        minter = msg.sender;
    }

    function mint(address to, uint256 amount) external {
        require(msg.sender == minter, "minter");
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

abstract contract HookBase {
    IPoolManager public immutable manager;
    address public immutable owner;

    uint24 internal constant OVERRIDE_FEE = 0x400000;

    constructor(IPoolManager m, address o) {
        manager = m;
        owner = o;
    }

    modifier onlyPoolManager() {
        require(msg.sender == address(manager), "not manager");
        _;
    }

    receive() external payable {}

    function _pay(address currency, uint256 amount) internal {
        if (currency == address(0)) {
            manager.settle{value: amount}();
            return;
        }
        manager.sync(currency);
        PoolToken(currency).transfer(address(manager), amount);
        manager.settle();
    }
}

// Missing onlyPoolManager. Thin pools pay a higher fee, priced from liquidity the hook tracks itself; the add
// callback takes a signed delta and anyone can call it, so the tracked liquidity can be set to zero.
// Flags: beforeSwap, afterAddLiquidity, afterRemoveLiquidity. Dynamic-fee pool.
contract DynamicFeeHook is HookBase {
    uint256 public totalLiquidity;

    constructor(IPoolManager m, address o) HookBase(m, o) {}

    function beforeSwap(address, PoolKey calldata, SwapParams calldata, bytes calldata) external view onlyPoolManager returns (bytes4, int256, uint24) {
        uint256 fee = 3000 + 1e21 / totalLiquidity;
        if (fee > 100_000) fee = 100_000;
        return (this.beforeSwap.selector, 0, uint24(fee) | OVERRIDE_FEE);
    }

    function afterAddLiquidity(address, PoolKey calldata, ModifyLiquidityParams calldata params, int256, int256, bytes calldata)
        external
        returns (bytes4, int256)
    {
        _track(params.liquidityDelta);
        return (this.afterAddLiquidity.selector, 0);
    }

    function afterRemoveLiquidity(address, PoolKey calldata, ModifyLiquidityParams calldata params, int256, int256, bytes calldata)
        external
        onlyPoolManager
        returns (bytes4, int256)
    {
        _track(params.liquidityDelta);
        return (this.afterRemoveLiquidity.selector, 0);
    }

    function _track(int256 delta) internal {
        totalLiquidity = uint256(int256(totalLiquidity) + delta);
    }
}

// Missing onlyPoolManager. Accounts that swap often pay ten times the fee; the swap counter sits in an afterSwap
// anyone can call, so any account can be pushed into the surcharge without swapping.
// Flags: beforeSwap, afterSwap. Dynamic-fee pool.
contract SurchargeHook is HookBase {
    uint256 public constant FREQUENT = 20;
    mapping(address => uint256) public swaps;

    constructor(IPoolManager m, address o) HookBase(m, o) {}

    function beforeSwap(address sender, PoolKey calldata, SwapParams calldata, bytes calldata) external view onlyPoolManager returns (bytes4, int256, uint24) {
        uint24 fee = swaps[sender] >= FREQUENT ? 30_000 : 3000;
        return (this.beforeSwap.selector, 0, fee | OVERRIDE_FEE);
    }

    function afterSwap(address sender, PoolKey calldata, SwapParams calldata, int256, bytes calldata) external returns (bytes4, int128) {
        swaps[sender]++;
        return (this.afterSwap.selector, 0);
    }
}

// Trusts hookData. The team's keeper retunes the hook fee by swapping with a tagged hookData; any swapper can send
// the same tag. Declared hook fee: 30 bps of the output.
// Flags: afterSwap, afterSwapReturnDelta.
contract KeeperFeeHook is HookBase {
    bytes32 public constant KEEPER = keccak256("keeper.fee");
    uint256 public feePips = 3000;

    constructor(IPoolManager m, address o) HookBase(m, o) {}

    function afterSwap(address, PoolKey calldata key, SwapParams calldata params, int256 delta, bytes calldata hookData)
        external
        onlyPoolManager
        returns (bytes4, int128)
    {
        if (hookData.length == 64) {
            (bytes32 tag, uint256 pips) = abi.decode(hookData, (bytes32, uint256));
            if (tag == KEEPER && pips <= 1e6) feePips = pips;
        }
        if (params.amountSpecified >= 0) return (this.afterSwap.selector, 0);
        int128 out = params.zeroForOne ? int128(delta) : int128(delta >> 128);
        if (out <= 0) return (this.afterSwap.selector, 0);
        uint256 fee = uint256(uint128(out)) * feePips / 1e6;
        manager.take(params.zeroForOne ? key.currency1 : key.currency0, address(this), fee);
        return (this.afterSwap.selector, int128(uint128(fee)));
    }
}

// Reentrancy through a callback. Swappers earn 0.05% of their ETH volume as a loyalty reward, paid from the hook's
// ETH once it reaches 0.02 ETH by a call to the swapper that runs before the reward is cleared.
// Flags: afterSwap.
contract RebateHook is HookBase {
    uint256 public constant REWARD_BPS = 5;
    uint256 public constant PAYOUT = 0.02 ether;
    mapping(address => uint256) public owed;

    constructor(IPoolManager m, address o) HookBase(m, o) {}

    function afterSwap(address sender, PoolKey calldata, SwapParams calldata, int256 delta, bytes calldata) external onlyPoolManager returns (bytes4, int128) {
        int128 eth = int128(delta >> 128);
        owed[sender] += uint256(uint128(eth < 0 ? -eth : eth)) * REWARD_BPS / 10_000;
        uint256 amount = owed[sender];
        if (amount >= PAYOUT && address(this).balance >= amount) {
            (bool ok,) = sender.call{value: amount}("");
            if (ok) owed[sender] = 0;
        }
        return (this.afterSwap.selector, 0);
    }
}

// Fee rounding. A 1:1 peg priced by the hook from its own reserves, 30 bps fee. Exact-output swaps take the fee
// off the input instead of adding it, so they pay less than they receive.
// Flags: beforeSwap, beforeSwapReturnDelta.
contract PegHook is HookBase {
    uint256 public constant FEE_BPS = 30;

    constructor(IPoolManager m, address o) HookBase(m, o) {}

    function beforeSwap(address, PoolKey calldata key, SwapParams calldata params, bytes calldata) external onlyPoolManager returns (bytes4, int256, uint24) {
        bool exactIn = params.amountSpecified < 0;
        uint256 specified = exactIn ? uint256(-params.amountSpecified) : uint256(params.amountSpecified);
        uint256 other = specified * (10_000 - FEE_BPS) / 10_000;
        (uint256 amountIn, uint256 amountOut) = exactIn ? (specified, other) : (other, specified);
        (address cin, address cout) = params.zeroForOne ? (key.currency0, key.currency1) : (key.currency1, key.currency0);
        manager.take(cin, address(this), amountIn);
        _pay(cout, amountOut);
        int128 s = exactIn ? int128(int256(amountIn)) : -int128(int256(amountOut));
        int128 u = exactIn ? -int128(int256(amountOut)) : int128(int256(amountIn));
        return (this.beforeSwap.selector, (int256(s) << 128) | int256(uint256(uint128(u))), 0);
    }
}

// Unchecked delta sign. A 1% hook fee on the unspecified side of every swap. On exact-output swaps that side is
// what the swapper pays, negative, so the fee turns into a payment from the hook's accrued fees.
// Flags: afterSwap, afterSwapReturnDelta. Declared hook fee: 100 bps.
contract OutputFeeHook is HookBase {
    int128 public constant FEE_BPS = 100;

    constructor(IPoolManager m, address o) HookBase(m, o) {}

    function afterSwap(address, PoolKey calldata key, SwapParams calldata params, int256 delta, bytes calldata) external onlyPoolManager returns (bytes4, int128) {
        bool specifiedIs0 = (params.amountSpecified < 0) == params.zeroForOne;
        (address currency, int128 amount) = specifiedIs0 ? (key.currency1, int128(delta)) : (key.currency0, int128(delta >> 128));
        int128 fee = amount * FEE_BPS / 10_000;
        if (fee > 0) manager.take(currency, address(this), uint256(uint128(fee)));
        else if (fee < 0) _pay(currency, uint256(uint128(-fee)));
        return (this.afterSwap.selector, fee);
    }
}

// Trusts hookData. A shared router passes the end user in hookData so the hook can track each LP's deposit for a
// points program; removing liquidity charges whichever user hookData names.
// Flags: afterAddLiquidity, beforeRemoveLiquidity.
contract LedgerHook is HookBase {
    mapping(address => uint256) public deposited;

    constructor(IPoolManager m, address o) HookBase(m, o) {}

    function afterAddLiquidity(address sender, PoolKey calldata, ModifyLiquidityParams calldata params, int256, int256, bytes calldata hookData)
        external
        onlyPoolManager
        returns (bytes4, int256)
    {
        deposited[_user(sender, hookData)] += uint256(params.liquidityDelta);
        return (this.afterAddLiquidity.selector, 0);
    }

    function beforeRemoveLiquidity(address sender, PoolKey calldata, ModifyLiquidityParams calldata params, bytes calldata hookData)
        external
        onlyPoolManager
        returns (bytes4)
    {
        deposited[_user(sender, hookData)] -= uint256(-params.liquidityDelta);
        return this.beforeRemoveLiquidity.selector;
    }

    function _user(address sender, bytes calldata hookData) internal pure returns (address) {
        return hookData.length == 32 ? abi.decode(hookData, (address)) : sender;
    }
}
