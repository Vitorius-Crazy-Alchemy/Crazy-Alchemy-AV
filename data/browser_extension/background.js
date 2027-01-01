// Crazy Alchemy Web Shield & Crazy AdBlock Service Worker
const COMPANION_URL = "http://127.0.0.1:49211";
const COMPANION_TOKEN = "d3b366e261e8655381c507e57ff9bae8d92b34322173d9529836cf902c5ade0d";
let settings = {
    malware_protection: true,
    adblock_enabled: true,
    miner_protection: true,
    whitelist: []
};
let stats = {
    threats_blocked: 0,
    ads_blocked: 0
};

// Load stats & settings from storage (single hydration promise prevents MV3 SW wake races)
let companionOnline = false;
function syncRulesets() {
    if (typeof chrome !== "undefined" && chrome.declarativeNetRequest && chrome.declarativeNetRequest.updateEnabledRulesets) {
        const enableIds = [];
        const disableIds = [];
        (settings.malware_protection !== false ? enableIds : disableIds).push("malware_rules");
        (settings.miner_protection !== false ? enableIds : disableIds).push("miner_rules");
        (settings.adblock_enabled !== false ? enableIds : disableIds).push("adblock_rules");
        chrome.declarativeNetRequest.updateEnabledRulesets({
            enableRulesetIds: enableIds,
            disableRulesetIds: disableIds
        }).catch(() => {});
    }
}

const storageReady = new Promise((resolve) => {
    chrome.storage.local.get(["settings", "stats"], (res) => {
        if (res && res.settings) Object.assign(settings, res.settings);
        if (res && res.stats) Object.assign(stats, res.stats);
        syncRulesets();
        resolve();
    });
});

function authHeaders(extra = {}) {
    return Object.assign({ "X-CA-Token": COMPANION_TOKEN }, extra);
}

// Periodic heartbeat & config sync with Crazy Alchemy Desktop
async function pingCompanion() {
    await storageReady;
    try {
        const resp = await fetch(`${COMPANION_URL}/api/status`, {
            headers: authHeaders()
        });
        if (resp.ok) {
            let authenticated = true;
            try {
                const statusData = await resp.json();
                authenticated = statusData && statusData.authenticated !== false;
            } catch (e) {}

            if (!authenticated) {
                companionOnline = false;
                chrome.action.setBadgeText({ text: "LOC" });
                chrome.action.setBadgeBackgroundColor({ color: "#e65100" });
                return;
            }
            companionOnline = true;
            chrome.action.setBadgeText({ text: "ON" });
            chrome.action.setBadgeBackgroundColor({ color: "#2e7d32" }); // Green
            try {
                const cfgRes = await fetch(`${COMPANION_URL}/api/config`, { headers: authHeaders() });
                if (cfgRes.ok) {
                    const cfg = await cfgRes.json();
                    let changed = false;
                    if (typeof cfg.browser_protection === "boolean" || typeof cfg.browser_malware_protection === "boolean") {
                        const effectiveMalware = (cfg.browser_protection !== false) && (cfg.browser_malware_protection !== false);
                        if (effectiveMalware !== settings.malware_protection) {
                            settings.malware_protection = effectiveMalware;
                            changed = true;
                        }
                    }
                    if (typeof cfg.adblock_enabled === "boolean" && cfg.adblock_enabled !== settings.adblock_enabled) {
                        settings.adblock_enabled = cfg.adblock_enabled;
                        changed = true;
                    }
                    if (typeof cfg.miner_protection === "boolean" && cfg.miner_protection !== settings.miner_protection) {
                        settings.miner_protection = cfg.miner_protection;
                        changed = true;
                    }
                    if (changed) {
                        chrome.storage.local.set({ settings });
                        syncRulesets();
                    }
                }
            } catch (e) {}
        } else {
            chrome.action.setBadgeText({ text: "LOC" });
            chrome.action.setBadgeBackgroundColor({ color: "#e65100" });
        }
    } catch (e) {
        chrome.action.setBadgeText({ text: "LOC" });
        chrome.action.setBadgeBackgroundColor({ color: "#e65100" }); // Orange (local mode)
    }
}
if (typeof chrome !== "undefined" && chrome.alarms) {
    chrome.alarms.create("ca_heartbeat", { periodInMinutes: 0.5 });
    chrome.alarms.onAlarm.addListener((alarm) => {
        if (alarm.name === "ca_heartbeat") pingCompanion();
    });
} else {
    setInterval(pingCompanion, 15000);
}
pingCompanion();

// Intercept navigations for Malware / Phishing Defense
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
    if (changeInfo.status === "loading" && tab.url && tab.url.startsWith("http")) {
        await storageReady;
        if (!settings.malware_protection) return;

        try {
            const origUrl = tab.url;
            const urlObj = new URL(origUrl);
            const domain = urlObj.hostname.replace(/\.+$/, "").toLowerCase();

            // Check if whitelisted
            if (settings.whitelist.includes(domain)) return;

            // Query Crazy Alchemy local engine
            let blocked = false;
            let reason = "Malicious domain";
            let category = "malware";

            try {
                const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
                const tid = ctrl ? setTimeout(() => ctrl.abort(), 3500) : null;
                const checkRes = await fetch(`${COMPANION_URL}/api/check_url`, {
                    method: "POST",
                    headers: authHeaders({ "Content-Type": "application/json" }),
                    body: JSON.stringify({ url: origUrl, domain: domain }),
                    signal: ctrl ? ctrl.signal : undefined
                });
                if (tid) clearTimeout(tid);
                if (checkRes.ok) {
                    const data = await checkRes.json();
                    if (data.blocked) {
                        blocked = true;
                        reason = data.reason || reason;
                        category = data.category || category;
                    }
                }
            } catch (err) {
                // Standalone local check fallback (exact or subdomain match only)
                const knownBad = [
                    "malware-traffic-analysis.net", "testmalware.com", "evil-payload.ru",
                    "stealer-c2.top", "discord-webhook-stealer.xyz", "phishing-bank-login.xyz",
                    "steamcommuniity.ru", "crypto-drainer.click", "fake-captcha-verify.top",
                    "free-robux-generator.xyz", "crack-keygen-download.top", "infostealer-gate.biz",
                    "lumma-c2-panel.xyz", "redline-stealer.top", "asyncrat-c2.net",
                    "metamask-security-update.xyz", "phantom-wallet-airdrop.top", "paypa1-account-verify.com"
                ];
                if (knownBad.some(b => domain === b || domain.endsWith("." + b))) {
                    blocked = true;
                    category = "malware";
                }
            }

            if (blocked) {
                try {
                    const curTab = await chrome.tabs.get(tabId);
                    if (!curTab || !curTab.url || curTab.url !== origUrl) return;
                } catch (e) {
                    return;
                }
                stats.threats_blocked++;
                chrome.storage.local.set({ stats });

                // Redirect tab to built-in blocked warning page
                const blockedUrl = chrome.runtime.getURL("blocked.html") +
                    `?url=${encodeURIComponent(origUrl)}&reason=${encodeURIComponent(reason)}&category=${encodeURIComponent(category)}`;
                chrome.tabs.update(tabId, { url: blockedUrl });

                // Report threat to desktop companion
                try {
                    fetch(`${COMPANION_URL}/api/report_threat`, {
                        method: "POST",
                        headers: authHeaders({ "Content-Type": "application/json" }),
                        body: JSON.stringify({ url: origUrl, domain, threat_type: category, reason })
                    }).catch(() => {});
                } catch(e) {}
            }
        } catch (e) {}
    }
});

// Listen for messages from content.js and popup.js
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    storageReady.then(async () => {
        if (msg.type === "ADS_BLOCKED_REPORT") {
            const count = Math.max(1, parseInt(msg.count, 10) || 1);
            stats.ads_blocked += count;
            chrome.storage.local.set({ stats });
            try {
                fetch(`${COMPANION_URL}/api/report_ad`, {
                    method: "POST",
                    headers: authHeaders({ "Content-Type": "application/json" }),
                    body: JSON.stringify({ count })
                }).catch(() => {});
            } catch (e) {}
            sendResponse({ success: true, total: stats.ads_blocked });
        } else if (msg.type === "GET_STATUS") {
            sendResponse({ settings, stats, companion_online: companionOnline });
        } else if (msg.type === "UPDATE_SETTINGS") {
            const prevSettings = Object.assign({}, settings);
            const nextPatch = msg.settings || {};
            try {
                const postRes = await fetch(`${COMPANION_URL}/api/config`, {
                    method: "POST",
                    headers: authHeaders({ "Content-Type": "application/json" }),
                    body: JSON.stringify(nextPatch)
                });
                if (postRes.status === 403) {
                    sendResponse({ success: false, error: "Administrator authorization required under Guest Lock", settings: prevSettings });
                    return;
                }
            } catch (e) {
                // Offline local mode allowed only when companion is unreachable
            }
            Object.assign(settings, nextPatch);
            chrome.storage.local.set({ settings });
            syncRulesets();
            sendResponse({ success: true, settings });
        }
    });
    return true;
});