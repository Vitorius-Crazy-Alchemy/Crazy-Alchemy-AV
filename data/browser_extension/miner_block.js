// Crazy Alchemy MAIN-world Cryptominer Neutralizer
(function() {
    'use strict';
    for (const name of ['CoinHive', 'CryptoLoot', 'JSEcoin', 'CRLT']) {
        try {
            Object.defineProperty(window, name, {
                get() { return undefined; },
                set() {},
                configurable: false
            });
        } catch (e) {}
    }
})();