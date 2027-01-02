// Crazy Alchemy 27 MAIN-world Cryptominer Neutralizer
(function() {
    'use strict';
    for (const name of [
        'CoinHive', 'CryptoLoot', 'JSEcoin', 'CRLT',
        'CoinImp', 'DeepMiner', 'WebMinePool', 'ProjectPoi',
        'CryptoNoter', 'MoneroMiner', 'minero'
    ]) {
        try {
            Object.defineProperty(window, name, {
                get() { return undefined; },
                set() {},
                configurable: false
            });
        } catch (e) {}
    }
})();