// Crazy Alchemy 27 Web Shield & Crazy AdBlock Service Worker
const COMPANION_URL = "http://127.0.0.1:49211";
const COMPANION_TOKEN = "";
const STATIC_MALWARE_DOMAINS = ["amadey-panel.top", "appleid-unlock-alert.top", "arkei-stealer.xyz", "asyncrat-c2.net", "aurora-stealer.biz", "binance-claim-airdrop.top", "browser-update-security.xyz", "captcha-check-bot.xyz", "cloudflare-verify-human.top", "cobaltstrike-beacon.online", "coinbase-security-check.xyz", "crack-keygen-download.top", "crypto-drainer.click", "darkgate-loader.xyz", "discord-webhook-stealer.xyz", "docusign-invoice-view.xyz", "evil-payload.ru", "fake-captcha-verify.top", "fake-chrome-update.top", "free-robux-generator.xyz", "infostealer-gate.biz", "ledger-live-verify.xyz", "lumma-c2-panel.xyz", "malware-traffic-analysis.net", "meta-stealer-gate.biz", "metamask-security-update.xyz", "netwire-c2.top", "office365-reauth.xyz", "onedrive-shared-doc.top", "paypa1-account-verify.com", "phantom-wallet-airdrop.top", "phishing-bank-login.xyz", "pikabot-c2.top", "quasar-c2.org", "racoon-stealer.cc", "redline-stealer.top", "remcos-panel.link", "rhadamanthys-c2.top", "stealc-gate.click", "stealer-c2.top", "steamcommuniity.ru", "support-microsoft-fix.xyz", "telegram-web-verify.xyz", "testmalware.com", "trezor-suite-update.top", "vidar-c2-server.top", "warzone-rat.biz", "win-defender-alert.top"];
const COSMETIC_SYNC_INTERVAL_MS = 300000; // 5 min offline IOC cache refresh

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
let desktopStats = {
    threats_blocked: 0,
    ads_blocked: 0,
    abuse_ch_domains: 0,
    correlated_domains_count: 0,
    email_threats_intercepted: 0,
    email_attachments_scanned: 0,
    email_phishing_links_blocked: 0,
    email_shield_active: false
};
let correlatedDomains = [];
let lastRulesSyncTs = 0;
let lastCorrelatedCount = -1;
const recentNavChecks = new Map();

function normalizeHost(host) {
    return String(host || "").trim().replace(/\.+$/, "").toLowerCase();
}

function isWhitelisted(domain) {
    const clean = normalizeHost(domain);
    if (!clean || !Array.isArray(settings.whitelist)) return false;
    return settings.whitelist.some((entry) => {
        const w = normalizeHost(entry).replace(/^\*\./, "");
        return w && (clean === w || clean.endsWith("." + w));
    });
}

function updateBadge() {
    if (!chrome.action || !chrome.action.setBadgeText) return;
    if (settings.malware_protection === false && settings.adblock_enabled === false && settings.miner_protection === false) {
        chrome.action.setBadgeText({ text: "OFF" });
        chrome.action.setBadgeBackgroundColor({ color: "#6e7681" });
    } else if (settings.malware_protection === false) {
        chrome.action.setBadgeText({ text: "PAU" });
        chrome.action.setBadgeBackgroundColor({ color: "#d29922" });
    } else if (companionOnline) {
        chrome.action.setBadgeText({ text: "ON" });
        chrome.action.setBadgeBackgroundColor({ color: "#2e7d32" });
    } else {
        chrome.action.setBadgeText({ text: "LOC" });
        chrome.action.setBadgeBackgroundColor({ color: "#e65100" });
    }
}

// Load stats, settings & cached correlated threat domains from storage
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
    chrome.storage.local.get(["settings", "stats", "desktopStats", "correlatedDomains"], (res) => {
        if (res && res.settings) Object.assign(settings, res.settings);
        if (res && res.stats) Object.assign(stats, res.stats);
        if (res && res.desktopStats) Object.assign(desktopStats, res.desktopStats);
        if (res && Array.isArray(res.correlatedDomains)) correlatedDomains = res.correlatedDomains;
        syncRulesets();
        updateBadge();
        resolve();
    });
});

function authHeaders(extra = {}) {
    return Object.assign({ "X-CA-Token": COMPANION_TOKEN }, extra);
}

async function syncCorrelatedCache(force = false) {
    const now = Date.now();
    if (!force && (now - lastRulesSyncTs) < COSMETIC_SYNC_INTERVAL_MS && lastCorrelatedCount === desktopStats.correlated_domains_count) {
        return;
    }
    try {
        const r = await fetch(`${COMPANION_URL}/api/adblock_rules`, { headers: authHeaders() });
        if (r.ok) {
            const payload = await r.json();
            if (payload && Array.isArray(payload.correlated_domains)) {
                correlatedDomains = payload.correlated_domains.slice(0, 1500).map(normalizeHost).filter(Boolean);
                lastRulesSyncTs = now;
                lastCorrelatedCount = desktopStats.correlated_domains_count;
                chrome.storage.local.set({ correlatedDomains });
            }
        }
    } catch (e) {}
}

// Periodic heartbeat & config sync with Crazy Alchemy Desktop
async function pingCompanion() {
    await storageReady;
    try {
        const resp = await fetch(`${COMPANION_URL}/api/status`, {
            headers: authHeaders()
        });
        if (resp.ok) {
            let statusData = {};
            try {
                statusData = await resp.json();
            } catch (e) {}

            const authenticated = statusData && statusData.authenticated !== false;
            if (!authenticated) {
                companionOnline = false;
                updateBadge();
                return;
            }
            companionOnline = true;
            desktopStats = {
                threats_blocked: Number(statusData.threats_blocked || 0),
                ads_blocked: Number(statusData.ads_blocked || 0),
                abuse_ch_domains: Number(statusData.abuse_ch_domains || 0),
                correlated_domains_count: Number(statusData.correlated_domains_count || 0),
                email_threats_intercepted: Number(statusData.email_threats_intercepted || 0),
                email_attachments_scanned: Number(statusData.email_attachments_scanned || 0),
                email_phishing_links_blocked: Number(statusData.email_phishing_links_blocked || 0),
                email_shield_active: Boolean(statusData.email_shield_active)
            };
            chrome.storage.local.set({ desktopStats });
            updateBadge();
            syncCorrelatedCache(lastCorrelatedCount !== desktopStats.correlated_domains_count);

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
                        updateBadge();
                    }
                }
            } catch (e) {}
        } else {
            companionOnline = false;
            updateBadge();
        }
    } catch (e) {
        companionOnline = false;
        updateBadge();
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

function shouldSkipDuplicateNav(tabId, url) {
    const now = Date.now();
    const key = `${tabId}|${url}`;
    const prev = recentNavChecks.get(key);
    if (prev && (now - prev) < 5000) return true;
    recentNavChecks.set(key, now);
    if (recentNavChecks.size > 256) {
        for (const [k, ts] of recentNavChecks.entries()) {
            if ((now - ts) > 15000) recentNavChecks.delete(k);
        }
    }
    return false;
}

// Intercept navigations (including SPA & redirect URL updates) for Malware / Phishing Defense
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
    const candidateUrl = changeInfo.url || (changeInfo.status === "loading" ? tab.url : "");
    if (!candidateUrl || !candidateUrl.startsWith("http")) return;
    if (shouldSkipDuplicateNav(tabId, candidateUrl)) return;

    await storageReady;
    if (!settings.malware_protection) return;

    try {
        const origUrl = candidateUrl;
        const urlObj = new URL(origUrl);
        const domain = normalizeHost(urlObj.hostname);
        if (!domain) return;

        // Check normalized/subdomain whitelist
        if (isWhitelisted(domain)) return;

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
                if (data && data.blocked && ["malware", "phishing", "cryptominer"].includes(data.category)) {
                    blocked = true;
                    reason = data.reason || reason;
                    category = data.category || category;
                }
            } else {
                throw new Error("companion_http_" + checkRes.status);
            }
        } catch (err) {
            // Standalone local fallback (static threat list + cached EmailShield/app correlated IOCs)
            const hitStatic = STATIC_MALWARE_DOMAINS.some((b) => domain === b || domain.endsWith("." + b));
            const hitCorrelated = correlatedDomains.some((b) => domain === b || domain.endsWith("." + b));
            if (hitStatic || hitCorrelated) {
                blocked = true;
                category = hitCorrelated ? "phishing" : "malware";
                reason = hitCorrelated
                    ? "Cached threat intelligence correlated from Email Shield / Crazy Alchemy Desktop."
                    : "Blocked by local Crazy Alchemy Web Shield threat list.";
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

            const blockedUrl = chrome.runtime.getURL("blocked.html") +
                `?url=${encodeURIComponent(origUrl)}&reason=${encodeURIComponent(reason)}&category=${encodeURIComponent(category)}`;
            chrome.tabs.update(tabId, { url: blockedUrl });

            try {
                fetch(`${COMPANION_URL}/api/report_threat`, {
                    method: "POST",
                    headers: authHeaders({ "Content-Type": "application/json" }),
                    body: JSON.stringify({ url: origUrl, domain, threat_type: category, reason })
                }).catch(() => {});
            } catch (e) {}
        }
    } catch (e) {}
});

// Listen for messages from content.js and popup.js
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || !msg.type) return false;
    storageReady.then(async () => {
        if (msg.type === "ADS_BLOCKED_REPORT") {
            const count = Math.max(1, Math.min(1000, parseInt(msg.count, 10) || 1));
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
            sendResponse({
                settings,
                stats,
                desktop_stats: desktopStats,
                companion_online: companionOnline,
                correlated_count: Math.max(correlatedDomains.length, desktopStats.correlated_domains_count || 0)
            });
        } else if (msg.type === "UPDATE_SETTINGS") {
            const prevSettings = Object.assign({}, settings);
            const nextPatch = msg.settings || {};
            try {
                const postRes = await fetch(`${COMPANION_URL}/api/config`, {
                    method: "POST",
                    headers: authHeaders({ "Content-Type": "application/json" }),
                    body: JSON.stringify(nextPatch)
                });
                if (!postRes.ok) {
                    const errMsg = postRes.status === 403
                        ? "Administrator authorization required under Guest Lock"
                        : `Companion rejected update (HTTP ${postRes.status})`;
                    sendResponse({ success: false, error: errMsg, settings: prevSettings });
                    return;
                }
            } catch (e) {
                // Offline local mode allowed only when companion is unreachable
            }
            Object.assign(settings, nextPatch);
            if (Array.isArray(nextPatch.whitelist)) {
                settings.whitelist = nextPatch.whitelist.map(normalizeHost).filter(Boolean);
            }
            chrome.storage.local.set({ settings });
            syncRulesets();
            updateBadge();
            sendResponse({ success: true, settings });
        }
    });
    return true;
});