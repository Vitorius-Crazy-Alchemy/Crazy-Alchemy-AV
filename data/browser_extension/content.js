// Crazy Alchemy 27 Crazy-Style In-Page AdBlock & Miner Neutralizer
(function() {
    'use strict';

    const COSMETIC_STYLE_ID = 'crazy-alchemy-adblock-styles';
    const AD_SELECTORS = [
        '.ad-container', '.ad-banner', '.advertisement', '.adsbygoogle', 'ins.adsbygoogle',
        '[id*="google_ads"]', '[id*="div-gpt-ad"]', '[class*="google-ad"]',
        '[id*="taboola-"]', '[class*="taboola-"]', '[id*="outbrain_"]', '[class*="outbrain-"]',
        '[class*="sponsored-post"]', '[class*="sponsored-content"]', '[class*="native-ad"]',
        '[class*="mgid-"]', '[id*="mgid-"]', '[class*="revcontent"]', '[id*="zergnet-"]',
        '[class*="adsterra"]', '[data-ad-client]', '[data-adsbygoogle-status]',
        'iframe[src*="doubleclick"]', 'iframe[src*="adroll"]', 'iframe[src*="amazon-adsystem"]',
        'iframe[src*="adsterra"]', 'iframe[src*="exoclick"]', 'iframe[src*="propellerads"]',
        'div[data-ad-unit]', 'div[data-ad-slot]', 'div[class*="ad_wrapper"]',
        'div[class*="ad-slot"]', 'div[id*="ad_banner"]', 'div[id*="adv_box"]',
        'aside[class*="ad-"]'
    ].join(', ');

    const countedEls = typeof WeakSet !== 'undefined' ? new WeakSet() : null;
    let reportedCount = 0;
    let pollTimer = null;
    let scanTimer = null;
    let observer = null;
    let activeHostWhitelisted = false;

    function isHostWhitelisted(whitelist) {
        const host = (window.location && window.location.hostname ? window.location.hostname : '').trim().replace(/\.+$/, '').toLowerCase();
        if (!host || !Array.isArray(whitelist)) return false;
        return whitelist.some((entry) => {
            const w = String(entry || '').trim().replace(/^\*\./, '').replace(/\.+$/, '').toLowerCase();
            return w && (host === w || host.endsWith('.' + w));
        });
    }

    function applyCosmeticBlock() {
        if (document.getElementById(COSMETIC_STYLE_ID)) return;
        const mountTarget = document.head || document.documentElement;
        if (!mountTarget) {
            if (document.readyState === 'loading') {
                document.addEventListener('DOMContentLoaded', applyCosmeticBlock, { once: true });
            }
            return;
        }
        const style = document.createElement('style');
        style.id = COSMETIC_STYLE_ID;
        style.textContent = `
            ${AD_SELECTORS} {
                display: none !important;
                visibility: hidden !important;
                height: 0px !important;
                width: 0px !important;
                max-height: 0px !important;
                pointer-events: none !important;
                opacity: 0 !important;
            }
        `;
        mountTarget.appendChild(style);
    }

    function removeCosmeticBlock() {
        const el = document.getElementById(COSMETIC_STYLE_ID);
        if (el && el.parentNode) el.parentNode.removeChild(el);
        if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
        if (scanTimer) { clearTimeout(scanTimer); scanTimer = null; }
        if (observer) { observer.disconnect(); observer = null; }
    }

    function scanAndCountAds() {
        if (activeHostWhitelisted) return;
        let nodes;
        try {
            nodes = document.querySelectorAll(AD_SELECTORS);
        } catch (e) {
            return;
        }
        let delta = 0;
        if (countedEls) {
            for (const el of nodes) {
                if (!countedEls.has(el)) {
                    countedEls.add(el);
                    delta++;
                }
            }
        } else if (nodes.length > reportedCount) {
            delta = nodes.length - reportedCount;
            reportedCount = nodes.length;
        }
        if (delta > 0 && typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
            chrome.runtime.sendMessage({ type: "ADS_BLOCKED_REPORT", count: delta }, () => {
                if (chrome.runtime.lastError) {}
            });
        }
    }

    function scheduleScan() {
        if (scanTimer) return;
        scanTimer = setTimeout(() => {
            scanTimer = null;
            scanAndCountAds();
        }, 750);
    }

    function startAdObserver() {
        applyCosmeticBlock();
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', scanAndCountAds, { once: true });
        } else {
            scanAndCountAds();
        }
        if (!observer && typeof MutationObserver !== 'undefined') {
            const root = document.documentElement || document;
            try {
                observer = new MutationObserver(scheduleScan);
                observer.observe(root, { childList: true, subtree: true });
            } catch (e) {}
        }
        if (!pollTimer) pollTimer = setInterval(scanAndCountAds, 10000);
    }

    function initWithSettings(s) {
        activeHostWhitelisted = isHostWhitelisted(s && s.whitelist);
        if (activeHostWhitelisted) {
            removeCosmeticBlock();
            return;
        }
        if (!s || s.miner_protection !== false) {
            for (const g of ['CoinHive', 'CryptoLoot', 'CoinImp', 'DeepMiner', 'JSEcoin']) {
                try { if (window[g]) window[g] = undefined; } catch (e) {}
            }
        }
        if (!s || s.adblock_enabled !== false) {
            startAdObserver();
        } else {
            removeCosmeticBlock();
        }
    }

    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.onChanged) {
        chrome.storage.onChanged.addListener((changes, area) => {
            if (area === 'local' && changes.settings && changes.settings.newValue) {
                initWithSettings(changes.settings.newValue);
            }
        });
    }

    if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({ type: "GET_STATUS" }, (resp) => {
            if (chrome.runtime.lastError || !resp || !resp.settings) {
                initWithSettings({ adblock_enabled: true, miner_protection: true, whitelist: [] });
            } else {
                initWithSettings(resp.settings);
            }
        });
    } else {
        initWithSettings({ adblock_enabled: true, miner_protection: true, whitelist: [] });
    }
})();