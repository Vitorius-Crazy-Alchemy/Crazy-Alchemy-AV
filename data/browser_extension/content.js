// Crazy Alchemy Crazy-Style In-Page AdBlock & Miner Neutralizer
(function() {
    'use strict';

    let reportedAds = 0;
    let pollTimer = null;

    function applyCosmeticBlock() {
        if (document.getElementById('crazy-alchemy-adblock-styles')) return;
        const mountTarget = document.head || document.documentElement;
        if (!mountTarget) {
            if (document.readyState === 'loading') {
                document.addEventListener('DOMContentLoaded', applyCosmeticBlock, { once: true });
            }
            return;
        }
        const style = document.createElement('style');
        style.id = 'crazy-alchemy-adblock-styles';
        style.textContent = `
            .ad-container, .ad-banner, .advertisement, .adsbygoogle,
            [id*="google_ads"], [class*="google-ad"], [id*="taboola-"],
            [id*="outbrain_"], [class*="sponsored-post"], [class*="native-ad"],
            iframe[src*="doubleclick"], iframe[src*="adroll"], iframe[src*="amazon-adsystem"],
            div[data-ad-unit], div[data-ad-slot], div[class*="ad_wrapper"],
            div[class*="ad-slot"], div[id*="ad_banner"], div[id*="adv_box"] {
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

    function scanAndCountAds() {
        const adElements = document.querySelectorAll(
            '.adsbygoogle, [id*="google_ads"], iframe[src*="doubleclick"], [class*="sponsored-post"]'
        );
        if (adElements.length > reportedAds) {
            const delta = adElements.length - reportedAds;
            reportedAds = adElements.length;
            chrome.runtime.sendMessage({ type: "ADS_BLOCKED_REPORT", count: delta }, () => {
                if (chrome.runtime.lastError) {}
            });
        }
    }

    function initWithSettings(s) {
        const host = (window.location && window.location.hostname ? window.location.hostname : "").toLowerCase();
        const whitelist = Array.isArray(s.whitelist) ? s.whitelist : [];
        if (whitelist.includes(host)) return;

        if (s.miner_protection !== false) {
            if (window.CoinHive) window.CoinHive = undefined;
            if (window.CryptoLoot) window.CryptoLoot = undefined;
        }

        if (s.adblock_enabled !== false) {
            applyCosmeticBlock();
            if (document.readyState === 'loading') {
                document.addEventListener('DOMContentLoaded', scanAndCountAds);
            } else {
                scanAndCountAds();
            }
            if (!pollTimer) pollTimer = setInterval(scanAndCountAds, 4000);
        }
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