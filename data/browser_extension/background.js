// Crazy Alchemy Web Shield & Crazy AdBlock Service Worker
const COMPANION_URL = "http://127.0.0.1:49211";
const COMPANION_TOKEN = "__COMPANION_TOKEN__";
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

// Load stats & settings from storage
function syncRulesets() {
    if (typeof chrome !== "undefined" && chrome.declarativeNetRequest && chrome.declarativeNetRequest.updateEnabledRulesets) {
        chrome.declarativeNetRequest.updateEnabledRulesets(
            settings.adblock_enabled
                ? { enableRulesetIds: ["adblock_rules"] }
                : { disableRulesetIds: ["adblock_rules"] }
        ).catch(() => {});
    }
}

chrome.storage.local.get(["settings", "stats"], (res) => {
    if (res.settings) Object.assign(settings, res.settings);
    if (res.stats) Object.assign(stats, res.stats);
    syncRulesets();
});

function authHeaders(extra = {}) {
    return Object.assign({ "X-CA-Token": COMPANION_TOKEN }, extra);
}

// Periodic heartbeat & config sync with Crazy Alchemy Desktop
async function pingCompanion() {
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
                chrome.action.setBadgeText({ text: "LOC" });
                chrome.action.setBadgeBackgroundColor({ color: "#e65100" });
                return;
            }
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
        if (!settings.malware_protection) return;

        try {
            const urlObj = new URL(tab.url);
            const domain = urlObj.hostname.toLowerCase();

            // Check if whitelisted
            if (settings.whitelist.includes(domain)) return;

            // Query Crazy Alchemy local engine
            let blocked = false;
            let reason = "Malicious domain";
            let category = "malware";

            try {
                const checkRes = await fetch(`${COMPANION_URL}/api/check_url`, {
                    method: "POST",
                    headers: authHeaders({ "Content-Type": "application/json" }),
                    body: JSON.stringify({ url: tab.url, domain: domain })
                });
                if (checkRes.ok) {
                    const data = await checkRes.json();
                    if (data.blocked) {
                        blocked = true;
                        reason = data.reason || reason;
                        category = data.category || category;
                    }
                }
            } catch (err) {
                // Standalone local check fallback
                const knownBad = ["malware-traffic-analysis.net", "testmalware.com", "crypto-drainer.click", "phishing-bank-login.xyz"];
                if (knownBad.some(b => domain.includes(b))) {
                    blocked = true;
                    category = "malware";
                }
            }

            if (blocked) {
                stats.threats_blocked++;
                chrome.storage.local.set({ stats });

                // Redirect tab to built-in blocked warning page
                const blockedUrl = chrome.runtime.getURL("blocked.html") + 
                    `?url=${encodeURIComponent(tab.url)}&reason=${encodeURIComponent(reason)}&category=${encodeURIComponent(category)}`;
                chrome.tabs.update(tabId, { url: blockedUrl });

                // Report threat to desktop companion
                try {
                    fetch(`${COMPANION_URL}/api/report_threat`, {
                        method: "POST",
                        headers: authHeaders({ "Content-Type": "application/json" }),
                        body: JSON.stringify({ url: tab.url, domain, threat_type: category, reason })
                    }).catch(() => {});
                } catch(e) {}
            }
        } catch (e) {}
    }
});

// Listen for messages from content.js and popup.js
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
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
        sendResponse({ settings, stats });
    } else if (msg.type === "UPDATE_SETTINGS") {
        Object.assign(settings, msg.settings);
        chrome.storage.local.set({ settings });
        syncRulesets();
        fetch(`${COMPANION_URL}/api/config`, {
            method: "POST",
            headers: authHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify(msg.settings || {})
        }).catch(() => {});
        sendResponse({ success: true, settings });
    }
    return true;
});