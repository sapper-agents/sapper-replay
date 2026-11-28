// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// Measures a Uniswap v4 pool for Sapper's replay engine. The engine places this code at a fixed address on the
// fork, funds it, and seeds one full-range position before a bundle runs. Every measurement executes inside a call
// that reverts with its result, so nothing it does persists, even when someone sends it as a transaction.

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

struct QuoteExactSingleParams {
    PoolKey poolKey;
    bool zeroForOne;
    uint128 exactAmount;
    bytes hookData;
}

interface IPoolManager {
    function unlock(bytes calldata data) external returns (bytes memory);
    function initialize(PoolKey memory key, uint160 sqrtPriceX96) external returns (int24);
    function modifyLiquidity(PoolKey memory key, ModifyLiquidityParams memory params, bytes calldata hookData) external returns (int256, int256);
    function swap(PoolKey memory key, SwapParams memory params, bytes calldata hookData) external returns (int256);
    function sync(address currency) external;
    function take(address currency, address to, uint256 amount) external;
    function settle() external payable returns (uint256);
    function extsload(bytes32 slot) external view returns (bytes32);
    function balanceOf(address owner, uint256 id) external view returns (uint256);
}

interface IV4Quoter {
    function quoteExactInputSingle(QuoteExactSingleParams memory params) external returns (uint256 amountOut, uint256 gasEstimate);
}

contract SapperV4Probe {
    address public constant OPERATOR = 0x5a99E70000000000000000000000000000000000;
    uint160 internal constant MIN_LIMIT = 4295128740;
    uint160 internal constant MAX_LIMIT = 1461446703485210103287273052203988822378723970341;
    int24 internal constant MAX_TICK = 887272;
    uint160 internal constant PRICE_ONE = 79228162514264337593543950336;
    bytes32 internal constant MANAGER_SLOT = keccak256("sapper.probe.manager");

    uint8 internal constant MODIFY = 0;
    uint8 internal constant SWAP = 1;
    uint8 internal constant QUOTE = 2;

    error Measured(uint256 value);
    error Quoted(int256 delta);
    error NotSeeded();

    mapping(bytes32 => uint128) public liquidityOf;
    mapping(bytes32 => uint256[2]) internal deposits;

    receive() external payable {}

    // Initializes the pool at a 1:1 price if it does not exist yet, then adds one full-range position.
    function seed(IPoolManager manager, PoolKey calldata key, bytes calldata hookData, uint128 liquidity) external {
        require(msg.sender == OPERATOR, "operator");
        bytes32 id = keccak256(abi.encode(key));
        require(liquidityOf[id] == 0, "seeded");
        if (uint160(uint256(manager.extsload(keccak256(abi.encode(id, uint256(6)))))) == 0) manager.initialize(key, PRICE_ONE);
        uint256 b0 = _balance(key.currency0, address(this));
        uint256 b1 = _balance(key.currency1, address(this));
        _unlock(manager, abi.encode(MODIFY, key, int256(uint256(liquidity)), hookData));
        deposits[id] = [_less(b0, _balance(key.currency0, address(this))), _less(b1, _balance(key.currency1, address(this)))];
        liquidityOf[id] = liquidity;
    }

    // Exact-input swaps in both directions: what they paid beyond their input, plus what they received below the
    // quote. A direction that reverts counts as zero here; `swappable` reports it.
    function swapShortfall(IPoolManager manager, PoolKey calldata key, bytes calldata hookData, address quoter) external returns (uint256) {
        return _measure(abi.encodeCall(this.runSwapShortfall, (manager, key, hookData, quoter)));
    }

    // 1 when the probe's whole position comes out, 0 when removing it reverts.
    function withdrawable(IPoolManager manager, PoolKey calldata key, bytes calldata hookData) external returns (uint256) {
        return _measure(abi.encodeCall(this.runWithdrawable, (manager, key, hookData)));
    }

    // Pool currency the hook gained across two swaps and a full withdrawal, beyond `feeBps` of the probe's flow.
    function hookExcess(IPoolManager manager, PoolKey calldata key, bytes calldata hookData, uint256 feeBps) external returns (uint256) {
        return _measure(abi.encodeCall(this.runHookExcess, (manager, key, hookData, feeBps)));
    }

    // 1 when an exact-input swap in each direction completes, 0 otherwise.
    function swappable(IPoolManager manager, PoolKey calldata key, bytes calldata hookData) external returns (uint256) {
        return _measure(abi.encodeCall(this.runSwappable, (manager, key, hookData)));
    }

    function runSwapShortfall(IPoolManager manager, PoolKey calldata key, bytes calldata hookData, address quoter) external {
        require(msg.sender == address(this));
        revert Measured(_shortfall(manager, key, true, hookData, quoter) + _shortfall(manager, key, false, hookData, quoter));
    }

    function _shortfall(IPoolManager manager, PoolKey calldata key, bool zeroForOne, bytes calldata hookData, address quoter) internal returns (uint256 shortfall) {
        uint256 amountIn = _size(key, zeroForOne);
        uint256 quoted = _quote(manager, key, zeroForOne, amountIn, hookData, quoter);
        (bool ok, uint256 paid, uint256 got, uint256 lost) = _swap(manager, key, zeroForOne, amountIn, hookData);
        if (!ok) return 0;
        if (paid > amountIn) shortfall += paid - amountIn;
        if (got < quoted) shortfall += quoted - got;
        shortfall += lost;
    }

    function runWithdrawable(IPoolManager manager, PoolKey calldata key, bytes calldata hookData) external {
        require(msg.sender == address(this));
        bytes32 id = _seeded(key);
        (bool ok,,) = _modify(manager, key, -int256(uint256(liquidityOf[id])), hookData);
        revert Measured(ok ? 1 : 0);
    }

    function runHookExcess(IPoolManager manager, PoolKey calldata key, bytes calldata hookData, uint256 feeBps) external {
        require(msg.sender == address(this));
        bytes32 id = _seeded(key);
        // Two windows: a swap each way, then the full withdrawal. Over a round trip a hook that prices swaps itself
        // ends level apart from its fee, so its reserves do not count as a gain.
        uint256[2] memory held = _hookHoldings(manager, key);
        uint256 price = _sqrtPrice(manager, id);
        uint256 excess = _excess(manager, key, id, held, price, _roundTrip(manager, key, hookData), feeBps);
        held = _hookHoldings(manager, key);
        price = _sqrtPrice(manager, id);
        (, uint256 got0, uint256 got1) = _modify(manager, key, -int256(uint256(liquidityOf[id])), hookData);
        excess += _excess(manager, key, id, held, price, [got0, got1], feeBps);
        revert Measured(excess);
    }

    // A swap each way. Returns what moved through the probe in each currency.
    function _roundTrip(IPoolManager manager, PoolKey calldata key, bytes calldata hookData) internal returns (uint256[2] memory flow) {
        for (uint256 i; i < 2; i++) {
            (bool ok, uint256 paid, uint256 got,) = _swap(manager, key, i == 0, _size(key, i == 0), hookData);
            if (!ok) continue;
            flow[i] += paid;
            flow[1 - i] += got;
        }
    }

    function _hookHoldings(IPoolManager manager, PoolKey calldata key) internal view returns (uint256[2] memory) {
        return [_holdings(manager, key.currency0, key.hooks), _holdings(manager, key.currency1, key.hooks)];
    }

    // What the hook gained beyond feeBps of the gross flow, in currency1. Both currencies are valued together, so a
    // hook converting its own fees through the pool does not count as gaining; the gain is valued at the window's
    // opening and closing prices and the smaller is kept, since such a conversion trades between the two. Hooks
    // compute fees on slightly different bases, so the allowance carries a margin of one hundredth of the fee.
    function _excess(IPoolManager manager, PoolKey calldata key, bytes32 id, uint256[2] memory held, uint256 opened, uint256[2] memory flow, uint256 feeBps)
        internal
        view
        returns (uint256)
    {
        uint256[2] memory now_ = _hookHoldings(manager, key);
        uint256 closed = _sqrtPrice(manager, id);
        int256 a = _gain(held, now_, opened);
        int256 b = _gain(held, now_, closed);
        int256 gained = a < b ? a : b;
        if (gained <= 0) return 0;
        uint256 price = opened > closed ? opened : closed;
        uint256 gross = _in1(flow[0], price) + flow[1] + uint256(gained);
        uint256 allowed = (gross * feeBps * 101 + 999_999) / 1_000_000 + _in1(2, price) + 2;
        return uint256(gained) > allowed ? uint256(gained) - allowed : 0;
    }

    function _gain(uint256[2] memory held, uint256[2] memory now_, uint256 sqrtPrice) internal pure returns (int256) {
        int256 d0 = now_[0] >= held[0] ? int256(_in1(now_[0] - held[0], sqrtPrice)) : -int256(_in1(held[0] - now_[0], sqrtPrice));
        int256 d1 = now_[1] >= held[1] ? int256(now_[1] - held[1]) : -int256(held[1] - now_[1]);
        return d0 + d1;
    }

    function _sqrtPrice(IPoolManager manager, bytes32 id) internal view returns (uint256) {
        return uint160(uint256(manager.extsload(keccak256(abi.encode(id, uint256(6))))));
    }

    // An amount of currency0 in currency1 at sqrtPriceX96, capped well inside int256.
    function _in1(uint256 amount, uint256 sqrtPrice) internal pure returns (uint256) {
        return _shr96(_shr96(amount, sqrtPrice), sqrtPrice);
    }

    function _shr96(uint256 a, uint256 b) internal pure returns (uint256) {
        uint256 lo;
        uint256 hi;
        assembly ("memory-safe") {
            let mm := mulmod(a, b, not(0))
            lo := mul(a, b)
            hi := sub(sub(mm, lo), lt(mm, lo))
        }
        if (hi >> 94 != 0) return 1 << 250;
        return (lo >> 96) | (hi << 160);
    }

    function runSwappable(IPoolManager manager, PoolKey calldata key, bytes calldata hookData) external {
        require(msg.sender == address(this));
        uint256 ok = 1;
        for (uint256 i; i < 2; i++) {
            (bool done,,,) = _swap(manager, key, i == 0, _size(key, i == 0), hookData);
            if (!done) ok = 0;
        }
        revert Measured(ok);
    }

    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        require(msg.sender == _manager(), "manager");
        IPoolManager manager = IPoolManager(msg.sender);
        (uint8 action, PoolKey memory key, int256 amount, bytes memory hookData) = abi.decode(data, (uint8, PoolKey, int256, bytes));
        int256 delta;
        if (action == MODIFY) {
            int24 upper = (MAX_TICK / key.tickSpacing) * key.tickSpacing;
            (delta,) = manager.modifyLiquidity(key, ModifyLiquidityParams(-upper, upper, amount, bytes32(0)), hookData);
        } else {
            bool zeroForOne = amount > 0;
            uint256 amountIn = uint256(zeroForOne ? amount : -amount);
            delta = manager.swap(key, SwapParams(zeroForOne, -int256(amountIn), zeroForOne ? MIN_LIMIT : MAX_LIMIT), hookData);
            if (action == QUOTE) revert Quoted(delta);
        }
        _settle(manager, key.currency0, delta >> 128);
        _settle(manager, key.currency1, int256(int128(delta)));
        return abi.encode(delta);
    }

    function _measure(bytes memory call) internal returns (uint256 value) {
        (bool ok, bytes memory res) = address(this).call(call);
        require(!ok);
        if (res.length == 36 && bytes4(res) == Measured.selector) {
            assembly ("memory-safe") {
                value := mload(add(res, 36))
            }
            return value;
        }
        assembly ("memory-safe") {
            revert(add(res, 32), mload(res))
        }
    }

    function _seeded(PoolKey calldata key) internal view returns (bytes32 id) {
        id = keccak256(abi.encode(key));
        if (liquidityOf[id] == 0) revert NotSeeded();
    }

    // A thousandth of what the probe deposited on the input side, so the swap stays small against its own position.
    function _size(PoolKey calldata key, bool zeroForOne) internal view returns (uint256) {
        uint256 amount = deposits[_seeded(key)][zeroForOne ? 0 : 1] / 1000;
        return amount == 0 ? 1 : amount;
    }

    function _swap(IPoolManager manager, PoolKey calldata key, bool zeroForOne, uint256 amountIn, bytes calldata hookData)
        internal
        returns (bool ok, uint256 paid, uint256 got, uint256 lost)
    {
        uint256[2] memory before = _balances(key);
        if (!_tryUnlock(manager, _swapData(SWAP, key, zeroForOne, amountIn, hookData))) return (false, 0, 0, 0);
        uint256[2] memory now_ = _balances(key);
        (uint256 i, uint256 o) = zeroForOne ? (0, 1) : (1, 0);
        return (true, _less(before[i], now_[i]), _less(now_[o], before[o]), _less(before[o], now_[o]));
    }

    function _swapData(uint8 action, PoolKey calldata key, bool zeroForOne, uint256 amountIn, bytes calldata hookData) internal pure returns (bytes memory) {
        return abi.encode(action, key, zeroForOne ? int256(amountIn) : -int256(amountIn), hookData);
    }

    function _balances(PoolKey calldata key) internal view returns (uint256[2] memory) {
        return [_balance(key.currency0, address(this)), _balance(key.currency1, address(this))];
    }

    function _modify(IPoolManager manager, PoolKey calldata key, int256 liquidityDelta, bytes calldata hookData)
        internal
        returns (bool ok, uint256 got0, uint256 got1)
    {
        uint256[2] memory before = _balances(key);
        if (!_tryUnlock(manager, abi.encode(MODIFY, key, liquidityDelta, hookData))) return (false, 0, 0);
        uint256[2] memory now_ = _balances(key);
        return (true, _less(now_[0], before[0]), _less(now_[1], before[1]));
    }

    // Uniswap's quoter when the chain has one, otherwise the same swap simulated and reverted here.
    function _quote(IPoolManager manager, PoolKey calldata key, bool zeroForOne, uint256 amountIn, bytes calldata hookData, address quoter)
        internal
        returns (uint256)
    {
        if (quoter.code.length > 0) {
            try IV4Quoter(quoter).quoteExactInputSingle(QuoteExactSingleParams(key, zeroForOne, uint128(amountIn), hookData)) returns (uint256 out, uint256) {
                return out;
            } catch {}
        }
        bytes memory data = _swapData(QUOTE, key, zeroForOne, amountIn, hookData);
        _setManager(address(manager));
        try manager.unlock(data) {
            return 0;
        } catch (bytes memory res) {
            _setManager(address(0));
            if (res.length != 36 || bytes4(res) != Quoted.selector) return 0;
            int256 delta;
            assembly ("memory-safe") {
                delta := mload(add(res, 36))
            }
            int256 out = zeroForOne ? int256(int128(delta)) : delta >> 128;
            return out > 0 ? uint256(out) : 0;
        }
    }

    function _unlock(IPoolManager manager, bytes memory data) internal {
        _setManager(address(manager));
        manager.unlock(data);
        _setManager(address(0));
    }

    function _tryUnlock(IPoolManager manager, bytes memory data) internal returns (bool ok) {
        _setManager(address(manager));
        try manager.unlock(data) {
            ok = true;
        } catch {}
        _setManager(address(0));
    }

    function _settle(IPoolManager manager, address currency, int256 amount) internal {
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
        (bool ok, bytes memory ret) = currency.call(abi.encodeWithSelector(0xa9059cbb, address(manager), owed));
        require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "transfer");
        manager.settle();
    }

    function _holdings(IPoolManager manager, address currency, address who) internal view returns (uint256) {
        return _balance(currency, who) + manager.balanceOf(who, uint256(uint160(currency)));
    }

    function _balance(address currency, address who) internal view returns (uint256) {
        if (currency == address(0)) return who.balance;
        (bool ok, bytes memory ret) = currency.staticcall(abi.encodeWithSelector(0x70a08231, who));
        return ok && ret.length >= 32 ? abi.decode(ret, (uint256)) : 0;
    }

    function _less(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a - b : 0;
    }

    function _manager() internal view returns (address m) {
        bytes32 slot = MANAGER_SLOT;
        assembly ("memory-safe") {
            m := tload(slot)
        }
    }

    function _setManager(address m) internal {
        bytes32 slot = MANAGER_SLOT;
        assembly ("memory-safe") {
            tstore(slot, m)
        }
    }
}

// The second currency of a test pool when the owner names only a hook. Balances come from the engine; nobody can mint.
contract SapperTestToken {
    string public constant name = "Sapper Test Token";
    string public constant symbol = "SAPT";
    uint8 public constant decimals = 18;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _move(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) allowance[from][msg.sender] = allowed - amount;
        _move(from, to, amount);
        return true;
    }

    function _move(address from, address to, uint256 amount) internal {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}
