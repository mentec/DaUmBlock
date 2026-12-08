#pragma once

#include <Arduino.h>
#include <LittleFS.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <algorithm>
#include <esp_task_wdt.h>
#include "config.h"
#include "stats.h"

// ============================================================================
// MicroShield 64-bit FNV-1a + SplitMix64 Bloom Filter + 64-Bucket LittleFS Store
// ============================================================================
#define BLOOM_BYTES            16384U                  // 16 KB (reused as sync buffer -> huge TLS heap headroom!)
#define BLOOM_BITS             (BLOOM_BYTES * 8U)      // 131,072 bits
#define HASH_BUCKETS           32U                     // Top 5 bits of 64-bit hash (2x fewer flash files!)
#define BUCKET_BUF_HASHES      64U                     // 32 * 64 * 8B = 16,384B exact fit (512B per flush!)
#define MAX_HASHES_PER_BUCKET  3000U                   // 32 * 3,000 = 96,000 unique domains (768 KB -> always fits incremental merge!)
#define MIN_FREE_FLASH_BYTES   (160U * 1024U)          // Reserve 160 KB free on LittleFS

#define MAX_RAM_NATIVE_HASHES  112
#define MAX_RAM_CAT_HASHES     200
#define MAX_RAM_APP_HASHES     280
#define MAX_RAM_BEDTIME_HASHES 128

struct SyncProgress {
  volatile bool running;
  volatile bool done;
  volatile bool hadError;
  volatile bool flashLimitReached;
  volatile uint8_t phase;          // 0=idle, 1=downloading, 2=compacting, 3=bloom, 4=done
  volatile uint8_t currentListIdx;
  volatile uint8_t totalEnabledLists;
  volatile uint32_t linesParsed;
  volatile uint32_t hashesCollected;
  volatile uint32_t uniqueHashes;
  volatile uint8_t compactBucket;
  char currentListName[48];
  char message[120];
};

// ============================================================================
// 1. NATIVE TRACKERS (OS-Level Telemetry — Instant Core + Full HaGeZi GitHub)
// ============================================================================
static const char *const NT_XIAOMI[] = {
  "tracking.miui.com", "tracking.intl.miui.com", "data.mistat.xiaomi.com",
  "data.mistat.intl.xiaomi.com", "sdkconfig.ad.xiaomi.com", "sdkconfig.ad.intl.xiaomi.com",
  "api.ad.xiaomi.com", "ad.xiaomi.com", "log.ad.xiaomi.com", "sa.api.intl.miui.com", nullptr
};
static const char *const NT_SAMSUNG[] = {
  "samsungads.com", "smetrics.samsung.com", "nmetrics.samsung.com",
  "samsungcloudsolution.com", "samsungcloudsolution.net", "analytics-api.samsunghealthcn.com",
  "gpm.samsungqbe.com", "log-ingestion.samsungacr.com", "acr0.samsungcloudsolution.com", nullptr
};
static const char *const NT_APPLE[] = {
  "metrics.icloud.com", "metrics.apple.com", "xp.apple.com", "iadsdk.apple.com",
  "advertising.apple.com", "api-adservices.apple.com", "ca.iadsdk.apple.com",
  "securemetrics.apple.com", "supportmetrics.apple.com", nullptr
};
static const char *const NT_WINDOWS[] = {
  "telemetry.microsoft.com", "vortex.data.microsoft.com", "settings-win.data.microsoft.com",
  "watson.telemetry.microsoft.com", "oca.telemetry.microsoft.com", "sqm.telemetry.microsoft.com",
  "telecommand.telemetry.microsoft.com", "diagnostics.support.microsoft.com",
  "events.data.microsoft.com", "self.events.data.microsoft.com", nullptr
};
static const char *const NT_SMARTTV[] = {
  "ad.lgappstv.com", "lgad.cjpowercast.com", "ibs.lgappstv.com", "rdx2.lgtvsdp.com",
  "smartclip.net", "smartclip.com", "ads.aimitv.com", "scribe.logs.roku.com",
  "cooper.logs.roku.com", "austin.logs.roku.com", "samsungads.com", nullptr
};
static const char *const NT_GOOGLE_ANDROID[] = {
  "app-measurement.com", "firebaselogging-pa.googleapis.com", "firebaselogging.googleapis.com",
  "adservice.google.com", "pagead2.googlesyndication.com", "googleads.g.doubleclick.net",
  "crashlyticsreports-pa.googleapis.com", "metrics.gstatic.com", nullptr
};
static const char *const NT_HUAWEI_OPPO[] = {
  "metrics.data.hicloud.com", "logservice.hicloud.com", "grs.hicloud.com",
  "adx.ads.oppomobile.com", "ck.ads.oppomobile.com", "data.ads.oppomobile.com",
  "stsdk.vivo.com.cn", "adlog.vivo.com.cn", nullptr
};

static const char *const *const NATIVE_TRACKER_CORES[MAX_NATIVE_TRACKERS] = {
  NT_XIAOMI, NT_SAMSUNG, NT_APPLE, NT_WINDOWS, NT_SMARTTV, NT_GOOGLE_ANDROID, NT_HUAWEI_OPPO
};

static const char *const NATIVE_TRACKER_URLS[MAX_NATIVE_TRACKERS] = {
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.xiaomi-onlydomains.txt",
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.samsung-onlydomains.txt",
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.apple-onlydomains.txt",
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.winoffice-onlydomains.txt",
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.lgwebos-onlydomains.txt",
  nullptr,
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.huawei-onlydomains.txt"
};

static const char *const NATIVE_TRACKER_NAMES[MAX_NATIVE_TRACKERS] = {
  "HaGeZi Nativo: Xiaomi", "HaGeZi Nativo: Samsung", "HaGeZi Nativo: Apple",
  "HaGeZi Nativo: Windows/Office", "HaGeZi Nativo: Smart TV (LG)",
  "Telemetria Android", "HaGeZi Nativo: Huawei"
};

// ============================================================================
// 2. CONTENT CATEGORIES (Pornografia, Jogos de Azar, Namoro, Redes Sociais)
// ============================================================================
static const char *const CAT_PORN[] = {
  "pornhub.com", "phncdn.com", "xvideos.com", "xvideos-cdn.com", "xnxx.com", "xnxx-cdn.com",
  "xhamster.com", "xhcdn.com", "redtube.com", "youporn.com", "tube8.com", "spankbang.com",
  "onlyfans.com", "chaturbate.com", "stripchat.com", "livejasmin.com", "bongacams.com",
  "cam4.com", "eporner.com", "brazzers.com", "bangbros.com", "rule34.xxx", "nhentai.net",
  "fatalmodel.com", "photoacompanhantes.com", "skokka.com", "gpguia.net", "privacy.com.br",
  "xv-videos1.com", "txxx.com", "beeg.com", "tnaflix.com", "sex.com", "xv.com", nullptr
};
static const char *const CAT_GAMBLING[] = {
  "bet365.com", "bet365.bet.br", "betano.com", "betano.bet.br", "blaze.com", "blaze.bet.br",
  "sportingbet.com", "sportingbet.bet.br", "pixbet.com", "pixbet.bet.br", "1xbet.com",
  "stake.com", "estrelabet.com", "estrelabet.bet.br", "superbet.com", "superbet.bet.br",
  "betfair.com", "betnacional.com", "betnacional.bet.br", "kto.com", "kto.bet.br",
  "novibet.com", "novibet.bet.br", "parimatch.com", "betway.com", "pokerstars.com",
  "888casino.com", "bodog.com", "vaidebet.com", "esportesdasorte.com", "cassinopix.com",
  "bwin.com", "jonbet.com", "brabet.com", "f12.bet", "bet7k.com", nullptr
};
static const char *const CAT_DATING[] = {
  "tinder.com", "gotinder.com", "tindersparks.com", "bumble.com", "badoo.com", "badoocdn.com",
  "hinge.co", "grindr.com", "grindr.mobi", "okcupid.com", "happn.com", "happn.fr",
  "parperfeito.com.br", "match.com", "pof.com", "meetic.com", "lovoo.com",
  "innercircle.co", "ashleymadison.com", "eharmony.com", "zoosk.com", "boo.world",
  "jaumo.com", "skout.com", "tagged.com", "scruff.com", "hornet.com", nullptr
};
static const char *const CAT_SOCIAL[] = {
  "facebook.com", "fbcdn.net", "fb.com", "instagram.com", "cdninstagram.com",
  "tiktok.com", "tiktokcdn.com", "tiktokv.com", "tiktokv.us", "twitter.com", "x.com",
  "twimg.com", "snapchat.com", "reddit.com", "pinterest.com", "threads.net", "kwai.com", nullptr
};

static const char *const *const CATEGORY_CORES[MAX_CATEGORIES] = {
  CAT_PORN, CAT_GAMBLING, CAT_DATING, CAT_SOCIAL
};

static const char *const CATEGORY_URLS[MAX_CATEGORIES] = {
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling.mini-onlydomains.txt",
  "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Dating",
  nullptr
};

static const char *const CATEGORY_NAMES[MAX_CATEGORIES] = {
  "Categoria: Pornografia (HaGeZi NSFW)",
  "Categoria: Jogos de Azar (HaGeZi)",
  "Categoria: Namoro (Dating)",
  "Categoria: Redes Sociais"
};

// ============================================================================
// 3. SITES, APPS & GAMES (20 Instant 1-Click Blocks)
// ============================================================================
static const char *const APP_TIKTOK[]    = { "tiktok.com", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokv.com", "tiktokv.us", "musical.ly", "byteoversea.com", "ibytedtos.com", "ibyteimg.com", "ttwstatic.com", nullptr };
static const char *const APP_FACEBOOK[]  = { "facebook.com", "fbcdn.net", "fb.com", "fb.me", "fbsbx.com", "messenger.com", "facebook.net", "m.me", nullptr };
static const char *const APP_INSTAGRAM[] = { "instagram.com", "cdninstagram.com", "ig.me", "instagr.am", nullptr };
static const char *const APP_TWITTER[]   = { "twitter.com", "x.com", "twimg.com", "t.co", "twttr.com", nullptr };
static const char *const APP_YOUTUBE[]   = { "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com", "youtubei.googleapis.com", "yt3.ggpht.com", nullptr };
static const char *const APP_WHATSAPP[]  = { "whatsapp.com", "whatsapp.net", "wa.me", nullptr };
static const char *const APP_DISCORD[]   = { "discord.com", "discordapp.com", "discordapp.net", "discord.gg", "discord.media", "discord.co", nullptr };
static const char *const APP_TWITCH[]    = { "twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "ext-twitch.tv", nullptr };
static const char *const APP_NETFLIX[]   = { "netflix.com", "nflxvideo.net", "nflximg.net", "nflximg.com", "nflxext.com", "nflxso.net", nullptr };
static const char *const APP_REDDIT[]    = { "reddit.com", "redd.it", "redditmedia.com", "redditstatic.com", "redditinc.com", nullptr };
static const char *const APP_SNAPCHAT[]  = { "snapchat.com", "sc-cdn.net", "snap-dev.net", "snapkit.co", "snap.com", nullptr };
static const char *const APP_TELEGRAM[]  = { "telegram.org", "t.me", "telegram.me", "tdesktop.com", "telesco.pe", nullptr };
static const char *const APP_ROBLOX[]    = { "roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com", "rbxtrk.com", nullptr };
static const char *const APP_FORTNITE[]  = { "epicgames.com", "fortnite.com", "unrealengine.com", "ol.epicgames.com", "epicgames.dev", nullptr };
static const char *const APP_MINECRAFT[] = { "minecraft.net", "mojang.com", "minecraftservices.com", "minecraft-services.net", nullptr };
static const char *const APP_FREEFIRE[]  = { "garena.com", "garenanow.com", "ff.garena.com", "dl.garena.com", "freefiremobile.com", "garena.sg", nullptr };
static const char *const APP_LOL[]       = { "leagueoflegends.com", "riotgames.com", "riotcdn.net", "pvp.net", "rgpub.io", nullptr };
static const char *const APP_STEAM[]     = { "steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "steamserver.net", "steam-chat.com", nullptr };
static const char *const APP_PSN[]       = { "playstation.com", "playstation.net", "sonyentertainmentnetwork.com", nullptr };
static const char *const APP_XBOX[]      = { "xboxlive.com", "xbox.com", "xboxab.com", "xboxservices.com", nullptr };

static const char *const *const APP_GAME_CORES[MAX_APPS_GAMES] = {
  APP_TIKTOK, APP_FACEBOOK, APP_INSTAGRAM, APP_TWITTER, APP_YOUTUBE,
  APP_WHATSAPP, APP_DISCORD, APP_TWITCH, APP_NETFLIX, APP_REDDIT,
  APP_SNAPCHAT, APP_TELEGRAM, APP_ROBLOX, APP_FORTNITE, APP_MINECRAFT,
  APP_FREEFIRE, APP_LOL, APP_STEAM, APP_PSN, APP_XBOX
};

// Bedtime entertainment indices (TikTok, FB, IG, YouTube, Discord, Twitch, Netflix, Games)
static const uint8_t BEDTIME_APP_INDICES[] = { 0, 1, 2, 4, 6, 7, 8, 12, 13, 14, 15, 16, 17, 18, 19 };

// ============================================================================
// Hash Functions
// ============================================================================
inline uint64_t fnv1a64(const char *str) {
  uint64_t h = 14695981039346656037ULL;
  while (*str) {
    h ^= (uint8_t)(*str++);
    h *= 1099511628211ULL;
  }
  return h;
}

inline uint64_t splitmix64(uint64_t x) {
  x += 0x9E3779B97F4A7C15ULL;
  x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
  x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
  return x ^ (x >> 31);
}

typedef void (*SyncLifecycleHook)(bool starting);
typedef bool (*SyncIsTlsFreeHook)();

// ============================================================================
// HashEngine Class
// ============================================================================
class HashEngine {
public:
  alignas(8) uint8_t sharedBuf[BLOOM_BYTES];
  uint32_t bucketOffset[HASH_BUCKETS + 1];
  uint32_t totalHashes = 0;
  uint32_t estRawBytes = 0;
  uint32_t flushCount = 0;
  bool hashStoreReady = false;
  volatile bool resyncRequested = false;
  volatile bool resyncFullRebuild = false;
  volatile bool syncFullRebuild = true;
  uint16_t syncedNativeMask = 0;
  uint16_t syncedCategoriesMask = 0;

  uint64_t allowHashes[MAX_CUSTOM_DOMAINS];
  uint16_t allowCount = 0;
  uint64_t denyHashes[MAX_CUSTOM_DOMAINS];
  uint16_t denyCount = 0;

  uint64_t nativeHashes[MAX_RAM_NATIVE_HASHES];
  uint16_t nativeHashCount = 0;
  uint64_t categoryHashes[MAX_RAM_CAT_HASHES];
  uint16_t categoryHashCount = 0;
  uint64_t appHashes[MAX_RAM_APP_HASHES];
  uint16_t appHashCount = 0;
  uint64_t bedtimeHashes[MAX_RAM_BEDTIME_HASHES];
  uint16_t bedtimeHashCount = 0;

  File blockFile;
  SyncProgress sync;
  TaskHandle_t syncTaskHandle = nullptr;
  SyncLifecycleHook lifecycleHook = nullptr;
  SyncIsTlsFreeHook isTlsFreeHook = nullptr;

  void begin(SyncLifecycleHook hook = nullptr, SyncIsTlsFreeHook tlsFreeHook = nullptr) {
    lifecycleHook = hook;
    isTlsFreeHook = tlsFreeHook;
    memset(sharedBuf, 0, sizeof(sharedBuf));
    memset(bucketOffset, 0, sizeof(bucketOffset));
    memset(&sync, 0, sizeof(sync));
    safeStrCopy(sync.message, "Pronto", sizeof(sync.message));

    // Recover an interrupted two-file commit before removing staging files.
    recoverHashStoreCommit();
    cleanupTempBuckets();

    reloadCustomRules();
    rebuildBuiltinHashes();
    buildBedtimeHashes();
    if (loadHashStoreFromFlash() && totalHashes > 0) {
      syncedNativeMask = gConfig.nativeTrackersMask;
      syncedCategoriesMask = gConfig.categoriesMask;
    }
  }

  inline void bloomAdd(uint64_t h) {
    uint64_t m1 = splitmix64(h);
    uint64_t m2 = splitmix64(m1);
    uint32_t b1 = (uint32_t)(h & (BLOOM_BITS - 1));
    uint32_t b2 = (uint32_t)(m1 & (BLOOM_BITS - 1));
    uint32_t b3 = (uint32_t)(m2 & (BLOOM_BITS - 1));
    sharedBuf[b1 >> 3] |= (uint8_t)(1U << (b1 & 7));
    sharedBuf[b2 >> 3] |= (uint8_t)(1U << (b2 & 7));
    sharedBuf[b3 >> 3] |= (uint8_t)(1U << (b3 & 7));
  }

  inline bool bloomMightContain(uint64_t h) const {
    uint64_t m1 = splitmix64(h);
    uint64_t m2 = splitmix64(m1);
    uint32_t b1 = (uint32_t)(h & (BLOOM_BITS - 1));
    if (!(sharedBuf[b1 >> 3] & (1U << (b1 & 7)))) return false;
    uint32_t b2 = (uint32_t)(m1 & (BLOOM_BITS - 1));
    if (!(sharedBuf[b2 >> 3] & (1U << (b2 & 7)))) return false;
    uint32_t b3 = (uint32_t)(m2 & (BLOOM_BITS - 1));
    return (sharedBuf[b3 >> 3] & (1U << (b3 & 7))) != 0;
  }

  void buildBedtimeHashes() {
    bedtimeHashCount = 0;
    for (size_t k = 0; k < sizeof(BEDTIME_APP_INDICES); k++) {
      const char *const *list = APP_GAME_CORES[BEDTIME_APP_INDICES[k]];
      for (int i = 0; list[i] != nullptr && bedtimeHashCount < MAX_RAM_BEDTIME_HASHES; i++) {
        bedtimeHashes[bedtimeHashCount++] = fnv1a64(list[i]);
      }
    }
  }

  bool isBedtimeNow() const {
    if (!gConfig.bedtimeEnabled) return false;
    time_t now = time(nullptr);
    if (now < 1700000000) return false; // Needs NTP time
    now += (time_t)gConfig.tzOffsetHours * 3600;
    uint8_t hour = (uint8_t)((now % 86400) / 3600);
    uint8_t s = gConfig.bedtimeStartHour;
    uint8_t e = gConfig.bedtimeEndHour;
    if (s == e) return false;
    if (s < e) return (hour >= s && hour < e);
    return (hour >= s || hour < e); // Overnight window (e.g., 22 -> 07)
  }

  void rebuildBuiltinHashes() {
    nativeHashCount = 0;
    for (int s = 0; s < MAX_NATIVE_TRACKERS; s++) {
      if (gConfig.nativeTrackersMask & (1U << s)) {
        const char *const *list = NATIVE_TRACKER_CORES[s];
        for (int i = 0; list[i] != nullptr && nativeHashCount < MAX_RAM_NATIVE_HASHES; i++) {
          nativeHashes[nativeHashCount++] = fnv1a64(list[i]);
        }
      }
    }

    categoryHashCount = 0;
    for (int c = 0; c < MAX_CATEGORIES; c++) {
      if (gConfig.categoriesMask & (1U << c)) {
        const char *const *list = CATEGORY_CORES[c];
        for (int i = 0; list[i] != nullptr && categoryHashCount < MAX_RAM_CAT_HASHES; i++) {
          categoryHashes[categoryHashCount++] = fnv1a64(list[i]);
        }
      }
    }

    appHashCount = 0;
    for (int a = 0; a < MAX_APPS_GAMES; a++) {
      if (gConfig.blockedAppsMask & (1UL << a)) {
        const char *const *list = APP_GAME_CORES[a];
        for (int i = 0; list[i] != nullptr && appHashCount < MAX_RAM_APP_HASHES; i++) {
          appHashes[appHashCount++] = fnv1a64(list[i]);
        }
      }
    }
  }

  void reloadCustomRules() {
    allowCount = loadDomainFileHashes("/allow.txt", allowHashes, MAX_CUSTOM_DOMAINS);
    denyCount  = loadDomainFileHashes("/deny.txt", denyHashes, MAX_CUSTOM_DOMAINS);
  }

  bool addCustomDomain(bool isAllow, const char *rawDomain) {
    char norm[128];
    if (!normalizeDomain(rawDomain, norm, sizeof(norm))) return false;
    const char *path = isAllow ? "/allow.txt" : "/deny.txt";
    uint64_t targetH = fnv1a64(norm);

    uint64_t *arr = isAllow ? allowHashes : denyHashes;
    uint16_t cnt = isAllow ? allowCount : denyCount;
    for (uint16_t i = 0; i < cnt; i++) {
      if (arr[i] == targetH) return true;
    }
    if (cnt >= MAX_CUSTOM_DOMAINS) return false;

    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    File f = LittleFS.open(path, "a");
    if (f) { f.println(norm); f.close(); }
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    reloadCustomRules();
    return true;
  }

  bool removeCustomDomain(bool isAllow, const char *rawDomain) {
    char norm[128];
    if (!normalizeDomain(rawDomain, norm, sizeof(norm))) return false;
    const char *path = isAllow ? "/allow.txt" : "/deny.txt";
    const char *tmp  = isAllow ? "/allow.tmp" : "/deny.tmp";

    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    if (!LittleFS.exists(path)) {
      if (gFsMutex) xSemaphoreGive(gFsMutex);
      return false;
    }
    File in = LittleFS.open(path, "r");
    File out = LittleFS.open(tmp, "w");
    if (in && out) {
      while (in.available()) {
        String line = in.readStringUntil('\n');
        line.trim();
        if (line.length() > 0 && !line.equalsIgnoreCase(norm)) out.println(line);
      }
    }
    if (in) in.close();
    if (out) out.close();
    LittleFS.remove(path);
    LittleFS.rename(tmp, path);
    if (gFsMutex) xSemaphoreGive(gFsMutex);

    reloadCustomRules();
    return true;
  }

  String readCustomDomainListJson(bool isAllow) {
    const char *path = isAllow ? "/allow.txt" : "/deny.txt";
    String out = "[";
    bool first = true;
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    if (LittleFS.exists(path)) {
      File f = LittleFS.open(path, "r");
      if (f) {
        while (f.available()) {
          String line = f.readStringUntil('\n');
          line.trim();
          if (line.length() > 2) {
            if (!first) out += ",";
            out += "\""; appendJsonEscaped(out, line.c_str()); out += "\"";
            first = false;
          }
        }
        f.close();
      }
    }
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    out += "]";
    return out;
  }

  uint8_t checkDomain(const char *domain) {
    if (allowCount > 0 && matchSuffixInArray(domain, allowHashes, allowCount)) return QS_WHITELISTED;
    if (denyCount > 0 && matchSuffixInArray(domain, denyHashes, denyCount)) return QS_BLOCKED_CUSTOM;
    if (categoryHashCount > 0 && matchSuffixInArray(domain, categoryHashes, categoryHashCount)) return QS_BLOCKED_CATEGORY;
    if (appHashCount > 0 && matchSuffixInArray(domain, appHashes, appHashCount)) return QS_BLOCKED_APP;
    if (isBedtimeNow() && bedtimeHashCount > 0 && matchSuffixInArray(domain, bedtimeHashes, bedtimeHashCount)) return QS_BLOCKED_BEDTIME;
    if (nativeHashCount > 0 && matchSuffixInArray(domain, nativeHashes, nativeHashCount)) return QS_BLOCKED_NATIVE;

    if (!hashStoreReady || sync.running || totalHashes == 0) return QS_ALLOWED;

    const char *p = domain;
    while (p && *p) {
      const char *dot = strchr(p, '.');
      if (!dot) break;
      uint64_t h = fnv1a64(p);
      if (bloomMightContain(h)) {
        if (binarySearchFlash(h)) return QS_BLOCKED_LIST;
      }
      p = dot + 1;
    }
    return QS_ALLOWED;
  }

  bool loadHashStoreFromFlash() {
    hashStoreReady = false;
    totalHashes = 0;
    estRawBytes = 0;
    memset(bucketOffset, 0, sizeof(bucketOffset));
    memset(sharedBuf, 0, sizeof(sharedBuf));

    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    if (blockFile) blockFile.close();

    if (!LittleFS.exists("/blocklist.idx") || !LittleFS.exists("/blocklist.bin")) {
      if (gFsMutex) xSemaphoreGive(gFsMutex);
      return false;
    }

    File idx = LittleFS.open("/blocklist.idx", "r");
    if (!idx) {
      if (gFsMutex) xSemaphoreGive(gFsMutex);
      return false;
    }
    uint32_t magic = 0;
    idx.read((uint8_t *)&magic, 4);
    idx.read((uint8_t *)&totalHashes, 4);
    idx.read((uint8_t *)&estRawBytes, 4);
    size_t rd = idx.read((uint8_t *)bucketOffset, sizeof(bucketOffset));
    idx.close();

    if (magic != 0x48415348 || rd != sizeof(bucketOffset)) {
      totalHashes = 0;
      if (gFsMutex) xSemaphoreGive(gFsMutex);
      return false;
    }

    blockFile = LittleFS.open("/blocklist.bin", "r");
    if (!blockFile || blockFile.size() != (size_t)totalHashes * 8U) {
      if (blockFile) blockFile.close();
      totalHashes = 0;
      if (gFsMutex) xSemaphoreGive(gFsMutex);
      return false;
    }

    uint64_t chunk[64];
    blockFile.seek(0);
    while (blockFile.available()) {
      size_t bytes = blockFile.read((uint8_t *)chunk, sizeof(chunk));
      size_t count = bytes / 8U;
      for (size_t i = 0; i < count; i++) bloomAdd(chunk[i]);
      vTaskDelay(1);
    }

    hashStoreReady = true;
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    return true;
  }

  bool startSyncAsync(bool fullRebuild = true) {
    if (sync.running) return false;
    if (WiFi.status() != WL_CONNECTED) {
      safeStrCopy(sync.message, "Sem conexao Wi-Fi para baixar listas", sizeof(sync.message));
      sync.hadError = true;
      return false;
    }

    syncFullRebuild = fullRebuild || (totalHashes == 0);
    sync.running = true;
    sync.done = false;
    sync.hadError = false;
    sync.flashLimitReached = false;
    sync.phase = 1;
    sync.currentListIdx = 0;
    sync.linesParsed = 0;
    sync.hashesCollected = 0;
    sync.uniqueHashes = 0;
    sync.compactBucket = 0;
    safeStrCopy(sync.currentListName, "Iniciando...", sizeof(sync.currentListName));
    safeStrCopy(sync.message, "Atualizando listas em segundo plano...", sizeof(sync.message));

    BaseType_t ok = xTaskCreate(syncTaskTrampoline, "HashSyncTask", 12288, this, 1, &syncTaskHandle);
    if (ok != pdPASS) {
      sync.running = false;
      sync.hadError = true;
      safeStrCopy(sync.message, "Falha ao criar tarefa de sincronizacao", sizeof(sync.message));
      return false;
    }
    return true;
  }

  bool requestBackgroundSync(bool fullRebuild = false) {
    if (sync.running) {
      resyncRequested = true;
      if (fullRebuild) resyncFullRebuild = true;
      return true;
    }
    resyncRequested = false;
    bool doFull = fullRebuild || resyncFullRebuild;
    resyncFullRebuild = false;
    return startSyncAsync(doFull);
  }

private:
  bool binarySearchFlash(uint64_t target) {
    uint32_t b = (uint32_t)(target >> 59);
    uint32_t lo = bucketOffset[b];
    uint32_t hi = bucketOffset[b + 1];
    if (lo >= hi) return false;

    if (gFsMutex) {
      if (xSemaphoreTake(gFsMutex, pdMS_TO_TICKS(20)) != pdTRUE) return false;
    }
    if (!blockFile) {
      if (gFsMutex) xSemaphoreGive(gFsMutex);
      return false;
    }

    while (hi - lo > 32) {
      uint32_t mid = lo + ((hi - lo) >> 1);
      uint64_t val = 0;
      blockFile.seek((size_t)mid * 8U);
      if (blockFile.read((uint8_t *)&val, 8) != 8) {
        if (gFsMutex) xSemaphoreGive(gFsMutex);
        return false;
      }
      if (val == target) {
        if (gFsMutex) xSemaphoreGive(gFsMutex);
        return true;
      } else if (val < target) lo = mid + 1;
      else hi = mid;
    }

    uint32_t count = hi - lo;
    uint64_t slice[32];
    blockFile.seek((size_t)lo * 8U);
    size_t rd = blockFile.read((uint8_t *)slice, count * 8U);
    if (gFsMutex) xSemaphoreGive(gFsMutex);

    uint32_t actual = rd / 8U;
    uint32_t l = 0, r = actual;
    while (l < r) {
      uint32_t m = l + ((r - l) >> 1);
      if (slice[m] == target) return true;
      if (slice[m] < target) l = m + 1;
      else r = m;
    }
    return false;
  }

  bool matchSuffixInArray(const char *domain, const uint64_t *arr, uint16_t count) const {
    const char *p = domain;
    while (p && *p) {
      const char *dot = strchr(p, '.');
      if (!dot) break;
      uint64_t h = fnv1a64(p);
      for (uint16_t i = 0; i < count; i++) {
        if (arr[i] == h) return true;
      }
      p = dot + 1;
    }
    return false;
  }

  uint16_t loadDomainFileHashes(const char *path, uint64_t *dest, uint16_t maxCount) {
    uint16_t cnt = 0;
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    if (LittleFS.exists(path)) {
      File f = LittleFS.open(path, "r");
      if (f) {
        while (f.available() && cnt < maxCount) {
          String line = f.readStringUntil('\n');
          char norm[128];
          if (normalizeDomain(line.c_str(), norm, sizeof(norm))) {
            dest[cnt++] = fnv1a64(norm);
          }
        }
        f.close();
      }
    }
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    return cnt;
  }

  static bool extractDomainFromLine(const char *line, char *out, size_t outSize) {
    while (*line == ' ' || *line == '\t') line++;
    if (*line == '\0' || *line == '#' || *line == '!' || *line == '[' || *line == '@') return false;
    if (line[0] == '|' && line[1] == '|') {
      line += 2;
      for (const char *q = line; *q && *q != '^' && *q != '$' && *q != '\r' && *q != '\n'; q++) {
        if (*q == '/' || *q == '*' || *q == '?') return false;
      }
      return normalizeDomain(line, out, outSize);
    }
    if (strncmp(line, "0.0.0.0", 7) == 0 && (line[7] == ' ' || line[7] == '\t')) return normalizeDomain(line + 8, out, outSize);
    if (strncmp(line, "127.0.0.1", 9) == 0 && (line[9] == ' ' || line[9] == '\t')) return normalizeDomain(line + 10, out, outSize);
    if (strncmp(line, "::", 2) == 0 && (line[2] == ' ' || line[2] == '\t' || line[2] == '1')) {
      while (*line && *line != ' ' && *line != '\t') line++;
      return normalizeDomain(line, out, outSize);
    }
    return normalizeDomain(line, out, outSize);
  }

  static void syncTaskTrampoline(void *param) {
    HashEngine *self = (HashEngine *)param;
    self->runSyncPipeline();
    self->syncTaskHandle = nullptr;
    vTaskDelete(nullptr);
  }

  void bucketPath(uint8_t b, char *out, size_t sz) {
    snprintf(out, sz, "/_b%02u.tmp", (unsigned)b);
  }

  void recoverHashStoreCommit() {
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    bool haveBackup = LittleFS.exists("/blocklist.bin.bak") || LittleFS.exists("/blocklist.idx.bak");
    if (haveBackup) {
      bool activePairValid = false;
      File bin = LittleFS.open("/blocklist.bin", "r");
      File idx = LittleFS.open("/blocklist.idx", "r");
      if (bin && idx && idx.size() == 12U + sizeof(uint32_t) * (HASH_BUCKETS + 1U)) {
        uint32_t magic = 0, count = 0, raw = 0, offsets[HASH_BUCKETS + 1];
        activePairValid = idx.read((uint8_t *)&magic, 4) == 4 &&
                          idx.read((uint8_t *)&count, 4) == 4 &&
                          idx.read((uint8_t *)&raw, 4) == 4 &&
                          idx.read((uint8_t *)offsets, sizeof(offsets)) == sizeof(offsets) &&
                          magic == 0x48415348 && bin.size() == (size_t)count * 8U;
      }
      if (bin) bin.close();
      if (idx) idx.close();
      if (!activePairValid) {
        LittleFS.remove("/blocklist.bin");
        LittleFS.remove("/blocklist.idx");
        if (LittleFS.exists("/blocklist.bin.bak")) LittleFS.rename("/blocklist.bin.bak", "/blocklist.bin");
        if (LittleFS.exists("/blocklist.idx.bak")) LittleFS.rename("/blocklist.idx.bak", "/blocklist.idx");
      } else {
        LittleFS.remove("/blocklist.bin.bak");
        LittleFS.remove("/blocklist.idx.bak");
      }
    }
    LittleFS.remove("/blocklist.new");
    LittleFS.remove("/blocklist.idx.new");
    if (gFsMutex) xSemaphoreGive(gFsMutex);
  }

  void cleanupTempBuckets() {
    char p[20];
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    for (uint8_t b = 0; b < 64; b++) {
      bucketPath(b, p, sizeof(p));
      if (LittleFS.exists(p)) LittleFS.remove(p);
    }
    if (LittleFS.exists("/blocklist.new")) LittleFS.remove("/blocklist.new");
    if (gFsMutex) xSemaphoreGive(gFsMutex);
  }

  bool hasEnoughFlashForMore() {
    size_t total = LittleFS.totalBytes();
    size_t used  = LittleFS.usedBytes();
    if (total <= used) return false;
    return (total - used) > MIN_FREE_FLASH_BYTES;
  }

  void flushBucketBuffer(uint8_t b, uint64_t *bucketsBase, uint16_t *counts) {
    uint16_t cnt = counts[b];
    if (cnt == 0) return;
    if (sync.flashLimitReached || sync.hadError) return;

    char p[20];
    bucketPath(b, p, sizeof(p));
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    if ((flushCount++ & 15U) == 0 && !hasEnoughFlashForMore()) {
      sync.flashLimitReached = true;
      if (gFsMutex) xSemaphoreGive(gFsMutex);
      vTaskDelay(1);
      return;
    }
    File f = LittleFS.open(p, "a");
    size_t expected = (size_t)cnt * 8U;
    size_t wrote = f ? f.write((const uint8_t *)(bucketsBase + ((size_t)b * BUCKET_BUF_HASHES)), expected) : 0;
    if (f) {
      f.flush();
      f.close();
    }
    if (wrote != expected) sync.hadError = true;
    else counts[b] = 0;
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    vTaskDelay(1);
  }

  void runSyncPipeline() {
    flushCount = 0;
    bool incremental = !syncFullRebuild && (totalHashes > 0);
    uint32_t oldOffsets[HASH_BUCKETS + 1];
    memcpy(oldOffsets, bucketOffset, sizeof(oldOffsets));
    uint32_t oldEstRaw = estRawBytes;

    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    bool hasOldBin = LittleFS.exists("/blocklist.bin") && LittleFS.exists("/blocklist.idx");
    size_t oldBinSize = 0;
    if (hasOldBin) {
      File tmpOld = LittleFS.open("/blocklist.bin", "r");
      if (tmpOld) { oldBinSize = tmpOld.size(); tmpOld.close(); }
    }
    size_t freeBefore = LittleFS.totalBytes() - LittleFS.usedBytes();
    if (!hasOldBin || freeBefore < oldBinSize + (180U * 1024U)) {
      incremental = false;
    }
    if (gFsMutex) xSemaphoreGive(gFsMutex);

    Serial.printf("[SYNC] Pipeline start (%s) | heap=%lu | stackHWM=%u\n",
                  incremental ? "incremental" : "full",
                  (unsigned long)ESP.getFreeHeap(), (unsigned)uxTaskGetStackHighWaterMark(NULL));

    uint8_t enabledTotal = 0;
    for (uint8_t i = 0; i < gConfig.listCount; i++) {
      if (!gConfig.lists[i].enabled || gConfig.lists[i].url[0] == '\0') continue;
      if (incremental && gConfig.lists[i].lastUpdated > 0 && gConfig.lists[i].domainCount > 0) continue;
      enabledTotal++;
    }
    for (int s = 0; s < MAX_NATIVE_TRACKERS; s++) {
      if (!(gConfig.nativeTrackersMask & (1U << s)) || NATIVE_TRACKER_URLS[s] == nullptr) continue;
      if (incremental && (syncedNativeMask & (1U << s))) continue;
      enabledTotal++;
    }
    for (int c = 0; c < MAX_CATEGORIES; c++) {
      if (!(gConfig.categoriesMask & (1U << c)) || CATEGORY_URLS[c] == nullptr) continue;
      if (incremental && (syncedCategoriesMask & (1U << c))) continue;
      enabledTotal++;
    }
    sync.totalEnabledLists = enabledTotal;

    if (incremental && enabledTotal == 0) {
      Serial.println("[SYNC] Todas as listas ativas ja estao atualizadas em hash (nada a baixar).");
      sync.phase = 4;
      sync.done = true;
      sync.running = false;
      return;
    }

    // 1. Pause DoH and WAIT until DoH TLS socket is 100% freed (~45KB heap reclaimed!)
    if (lifecycleHook) lifecycleHook(true);
    uint32_t waitStart = millis();
    while (isTlsFreeHook && !isTlsFreeHook() && (millis() - waitStart) < 7000UL) {
      vTaskDelay(pdMS_TO_TICKS(50));
    }
    vTaskDelay(pdMS_TO_TICKS(100));

    // Close handle temporarily
    hashStoreReady = false;
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    if (blockFile) blockFile.close();
    // Never delete the active store to make room: a failed rebuild must leave
    // the last known-good database available. If there is not enough space,
    // the staged build will fail and the active files remain untouched.
    if (gFsMutex) xSemaphoreGive(gFsMutex);

    cleanupTempBuckets();

    uint64_t *bucketsBase = (uint64_t *)sharedBuf;
    uint16_t bucketCounts[HASH_BUCKETS];
    memset(bucketCounts, 0, sizeof(bucketCounts));

    uint32_t rawBytesEstimate = 0;
    uint8_t enabledDone = 0;
    sync.phase = 1;

    // 1A. User Blocklists (in incremental mode, skip already-synced lists!)
    for (uint8_t i = 0; i < gConfig.listCount; i++) {
      if (!gConfig.lists[i].enabled || gConfig.lists[i].url[0] == '\0') {
        gConfig.lists[i].domainCount = 0;
        gListLastStatus[i] = 0;
        continue;
      }
      if (incremental && gConfig.lists[i].lastUpdated > 0 && gConfig.lists[i].domainCount > 0) {
        continue;
      }
      if (sync.flashLimitReached) break;
      enabledDone++;
      sync.currentListIdx = enabledDone;
      safeStrCopy(sync.currentListName, gConfig.lists[i].name, sizeof(sync.currentListName));
      snprintf(sync.message, sizeof(sync.message), "Baixando (%u/%u): %s",
               (unsigned)enabledDone, (unsigned)enabledTotal, gConfig.lists[i].name);

      int16_t httpCode = 0;
      uint32_t listDomains = streamDownloadAndHash(gConfig.lists[i].url, bucketsBase, bucketCounts, rawBytesEstimate, httpCode);
      gListLastStatus[i] = httpCode;
      if (httpCode == HTTP_CODE_OK && listDomains > 0) {
        gConfig.lists[i].domainCount = listDomains;
        time_t now = time(nullptr);
        gConfig.lists[i].lastUpdated = (now > 1700000000) ? (uint32_t)now : (millis() / 1000UL);
      }
      vTaskDelay(pdMS_TO_TICKS(50));
    }

    // 1B. Native OS Trackers (HaGeZi GitHub)
    for (int s = 0; s < MAX_NATIVE_TRACKERS; s++) {
      if (!(gConfig.nativeTrackersMask & (1U << s)) || NATIVE_TRACKER_URLS[s] == nullptr) continue;
      if (incremental && (syncedNativeMask & (1U << s))) continue;
      if (sync.flashLimitReached) break;
      enabledDone++;
      sync.currentListIdx = enabledDone;
      safeStrCopy(sync.currentListName, NATIVE_TRACKER_NAMES[s], sizeof(sync.currentListName));
      snprintf(sync.message, sizeof(sync.message), "Baixando (%u/%u): %s",
               (unsigned)enabledDone, (unsigned)enabledTotal, NATIVE_TRACKER_NAMES[s]);
      int16_t hc = 0;
      streamDownloadAndHash(NATIVE_TRACKER_URLS[s], bucketsBase, bucketCounts, rawBytesEstimate, hc);
      vTaskDelay(pdMS_TO_TICKS(40));
    }

    // 1C. Content Categories (HaGeZi NSFW, Gambling, Dating)
    for (int c = 0; c < MAX_CATEGORIES; c++) {
      if (!(gConfig.categoriesMask & (1U << c)) || CATEGORY_URLS[c] == nullptr) continue;
      if (incremental && (syncedCategoriesMask & (1U << c))) continue;
      if (sync.flashLimitReached) break;
      enabledDone++;
      sync.currentListIdx = enabledDone;
      safeStrCopy(sync.currentListName, CATEGORY_NAMES[c], sizeof(sync.currentListName));
      snprintf(sync.message, sizeof(sync.message), "Baixando (%u/%u): %s",
               (unsigned)enabledDone, (unsigned)enabledTotal, CATEGORY_NAMES[c]);
      int16_t hc = 0;
      streamDownloadAndHash(CATEGORY_URLS[c], bucketsBase, bucketCounts, rawBytesEstimate, hc);
      vTaskDelay(pdMS_TO_TICKS(40));
    }

    // Any failed source invalidates this staged generation. Do not publish a
    // partial database: preserve the currently active blocklist instead.
    if (sync.hadError || (sync.hashesCollected == 0 && enabledTotal > 0)) {
      cleanupTempBuckets();
      loadHashStoreFromFlash();
      sync.phase = 4;
      sync.hadError = true;
      safeStrCopy(sync.message, "Sincronizacao incompleta. Base anterior preservada.", sizeof(sync.message));
      sync.done = true;
      sync.running = false;
      if (lifecycleHook) lifecycleHook(false);
      return;
    }

    for (uint8_t b = 0; b < HASH_BUCKETS; b++) {
      flushBucketBuffer(b, bucketsBase, bucketCounts);
    }
    if (sync.flashLimitReached || sync.hadError) {
      cleanupTempBuckets();
      loadHashStoreFromFlash();
      sync.hadError = true;
      sync.done = true;
      sync.running = false;
      safeStrCopy(sync.message, "Limite de Flash ou erro de escrita. Base anterior preservada.", sizeof(sync.message));
      if (lifecycleHook) lifecycleHook(false);
      return;
    }

    // PHASE 2: Sort & Deduplicate (merging with existing /blocklist.bin in incremental mode!)
    sync.phase = 2;
    safeStrCopy(sync.message, "Ordenando e removendo duplicatas em hash...", sizeof(sync.message));
    Serial.printf("[SYNC] Fase 2 (%s): ordenando buckets | heap=%lu | stackHWM=%u\n",
                  incremental ? "merge" : "full",
                  (unsigned long)ESP.getFreeHeap(), (unsigned)uxTaskGetStackHighWaterMark(NULL));

    uint32_t newOffsets[HASH_BUCKETS + 1];
    memset(newOffsets, 0, sizeof(newOffsets));
    uint32_t totalUnique = 0;

    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    File oldBin;
    if (incremental) oldBin = LittleFS.open("/blocklist.bin", "r");
    File outBin = LittleFS.open("/blocklist.new", "w");
    if (gFsMutex) xSemaphoreGive(gFsMutex);

    if (!outBin) {
      if (oldBin) oldBin.close();
      cleanupTempBuckets();
      loadHashStoreFromFlash();
      sync.hadError = true;
      safeStrCopy(sync.message, "Erro de escrita na Flash (LittleFS)", sizeof(sync.message));
      sync.running = false;
      sync.done = true;
      if (lifecycleHook) lifecycleHook(false);
      return;
    }

    size_t sortCap = MAX_HASHES_PER_BUCKET;
    uint64_t *heapSortBuf = (uint64_t *)malloc(sortCap * 8U);
    uint64_t *sortBuf = heapSortBuf ? heapSortBuf : (uint64_t *)sharedBuf;
    if (!heapSortBuf) sortCap = BLOOM_BYTES / 8U;
    char p[20];

    for (uint8_t b = 0; b < HASH_BUCKETS; b++) {
      sync.compactBucket = b + 1;
      newOffsets[b] = totalUnique;
      bucketPath(b, p, sizeof(p));

      size_t count = 0;
      if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
      if (incremental && oldBin) {
        uint32_t lo = oldOffsets[b];
        uint32_t hi = oldOffsets[b + 1];
        if (hi > lo) {
          size_t existingCnt = hi - lo;
          if (existingCnt > sortCap) {
            sync.hadError = true;
          } else {
            oldBin.seek((size_t)lo * 8U);
            size_t rd = oldBin.read((uint8_t *)sortBuf, existingCnt * 8U);
            count = rd / 8U;
            if (count != existingCnt) sync.hadError = true;
          }
        }
      }
      if (LittleFS.exists(p)) {
        File bf = LittleFS.open(p, "r");
        if (bf) {
          size_t bytes = bf.size();
          size_t capacity = (sortCap - count) * 8U;
          // Refuse an oversized bucket instead of silently truncating hashes.
          if ((bytes % 8U) != 0 || bytes > capacity) {
            sync.hadError = true;
          } else {
            size_t rd = bf.read((uint8_t *)(sortBuf + count), bytes);
            if (rd != bytes) sync.hadError = true;
            count += rd / 8U;
          }
        }
        if (bf) bf.close();
        LittleFS.remove(p);
      }
      if (gFsMutex) xSemaphoreGive(gFsMutex);

      if (sync.hadError) break;
      if (count > 0) {
        std::sort(sortBuf, sortBuf + count);
        uint64_t *endPtr = std::unique(sortBuf, sortBuf + count);
        size_t uniq = (size_t)(endPtr - sortBuf);

        if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
        outBin.write((const uint8_t *)sortBuf, uniq * 8U);
        if (gFsMutex) xSemaphoreGive(gFsMutex);

        totalUnique += (uint32_t)uniq;
        sync.uniqueHashes = totalUnique;
      }
      vTaskDelay(pdMS_TO_TICKS(2));
    }
    if (heapSortBuf) free(heapSortBuf);
    newOffsets[HASH_BUCKETS] = totalUnique;

    uint32_t finalEstRaw = rawBytesEstimate + (incremental ? oldEstRaw : 0);
    if (sync.hadError || !outBin) {
      if (oldBin) oldBin.close();
      if (outBin) outBin.close();
      cleanupTempBuckets();
      if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
      if (LittleFS.exists("/blocklist.new")) LittleFS.remove("/blocklist.new");
      if (gFsMutex) xSemaphoreGive(gFsMutex);
      loadHashStoreFromFlash();
      sync.hadError = true;
      sync.done = true;
      sync.running = false;
      safeStrCopy(sync.message, "Erro ao compactar. Base anterior preservada.", sizeof(sync.message));
      if (lifecycleHook) lifecycleHook(false);
      return;
    }

    // Write and validate the new index before touching the active generation.
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    if (oldBin) oldBin.close();
    outBin.flush();
    outBin.close();
    File idxTmp = LittleFS.open("/blocklist.idx.new", "w");
    bool idxOk = false;
    if (idxTmp) {
      uint32_t magic = 0x48415348;
      size_t expected = 12U + sizeof(newOffsets);
      size_t wrote = idxTmp.write((const uint8_t *)&magic, 4);
      wrote += idxTmp.write((const uint8_t *)&totalUnique, 4);
      wrote += idxTmp.write((const uint8_t *)&finalEstRaw, 4);
      wrote += idxTmp.write((const uint8_t *)newOffsets, sizeof(newOffsets));
      idxTmp.flush();
      idxTmp.close();
      File check = LittleFS.open("/blocklist.idx.new", "r");
      idxOk = (wrote == expected && check && check.size() == expected);
      if (check) check.close();
    }
    bool binOk = LittleFS.exists("/blocklist.new") &&
                 LittleFS.open("/blocklist.new", "r").size() == (size_t)totalUnique * 8U;
    bool movedOldBin = false, movedOldIdx = false, movedNewBin = false, movedNewIdx = false;
    if (idxOk && binOk) {
      LittleFS.remove("/blocklist.bin.bak");
      LittleFS.remove("/blocklist.idx.bak");
      if (LittleFS.exists("/blocklist.bin")) movedOldBin = LittleFS.rename("/blocklist.bin", "/blocklist.bin.bak");
      if (LittleFS.exists("/blocklist.idx")) movedOldIdx = LittleFS.rename("/blocklist.idx", "/blocklist.idx.bak");
      movedNewBin = LittleFS.rename("/blocklist.new", "/blocklist.bin");
      if (movedNewBin) movedNewIdx = LittleFS.rename("/blocklist.idx.new", "/blocklist.idx");
    }
    bool committed = idxOk && binOk && movedNewBin && movedNewIdx;
    if (!committed) {
      if (movedNewBin) LittleFS.remove("/blocklist.bin");
      if (movedNewIdx) LittleFS.remove("/blocklist.idx");
      if (movedOldBin) LittleFS.rename("/blocklist.bin.bak", "/blocklist.bin");
      if (movedOldIdx) LittleFS.rename("/blocklist.idx.bak", "/blocklist.idx");
      LittleFS.remove("/blocklist.new");
      LittleFS.remove("/blocklist.idx.new");
    } else {
      LittleFS.remove("/blocklist.bin.bak");
      LittleFS.remove("/blocklist.idx.bak");
    }
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    if (!committed) {
      loadHashStoreFromFlash();
      sync.hadError = true;
      sync.done = true;
      sync.running = false;
      safeStrCopy(sync.message, "Falha ao publicar nova base. Base anterior restaurada.", sizeof(sync.message));
      if (lifecycleHook) lifecycleHook(false);
      return;
    }

    syncedNativeMask = gConfig.nativeTrackersMask;
    syncedCategoriesMask = gConfig.categoriesMask;

    // PHASE 3: Rebuild 32 KB Bloom Filter
    sync.phase = 3;
    safeStrCopy(sync.message, "Construindo filtro Bloom na RAM...", sizeof(sync.message));
    loadHashStoreFromFlash();

    time_t now = time(nullptr);
    gConfig.lastSyncEpoch = (now > 1700000000) ? (uint32_t)now : (millis() / 1000UL);
    saveConfig();

    sync.phase = 4;
    if (sync.flashLimitReached) {
      snprintf(sync.message, sizeof(sync.message),
               "Concluido (%lu hashes unicos - limite de Flash atingido)", (unsigned long)totalHashes);
    } else {
      snprintf(sync.message, sizeof(sync.message),
               "Concluido! %lu dominios convertidos em hash 64-bit", (unsigned long)totalHashes);
    }
    sync.done = true;
    sync.running = false;
    Serial.printf("[SYNC] Concluido: %lu hashes unicos | heap=%lu | stackHWM=%u\n",
                  (unsigned long)totalHashes, (unsigned long)ESP.getFreeHeap(),
                  (unsigned)uxTaskGetStackHighWaterMark(NULL));

    if (lifecycleHook) lifecycleHook(false);
  }

  void processParsedLine(char *lineBuf, size_t &linePos, char *norm,
                         uint64_t *bucketsBase, uint16_t *bucketCounts,
                         uint32_t &listDomains, uint32_t &rawBytesEstimate) {
    if (linePos == 0) return;
    lineBuf[linePos] = '\0';
    linePos = 0;
    sync.linesParsed++;
    if ((sync.linesParsed % 5000UL) == 0) {
      Serial.printf("[SYNC] %s: %lu linhas, %lu hashes | heap=%lu | stackHWM=%u\n",
                    sync.currentListName, (unsigned long)sync.linesParsed, (unsigned long)sync.hashesCollected,
                    (unsigned long)ESP.getFreeHeap(), (unsigned)uxTaskGetStackHighWaterMark(NULL));
    }
    if (extractDomainFromLine(lineBuf, norm, 128)) {
      uint64_t h = fnv1a64(norm);
      uint8_t b = (uint8_t)(h >> 59);
      uint16_t pos = bucketCounts[b];
      bucketsBase[(size_t)b * BUCKET_BUF_HASHES + pos] = h;
      bucketCounts[b] = pos + 1;
      if (bucketCounts[b] >= BUCKET_BUF_HASHES) {
        flushBucketBuffer(b, bucketsBase, bucketCounts);
      }
      listDomains++;
      sync.hashesCollected++;
      rawBytesEstimate += strlen(norm) + 1;
    }
  }

  uint32_t streamDownloadAndHash(const char *url, uint64_t *bucketsBase,
                                 uint16_t *bucketCounts, uint32_t &rawBytesEstimate,
                                 int16_t &httpCodeOut) {
    uint32_t listDomains = 0;
    httpCodeOut = 0;
    bool isHttps = (strncmp(url, "https://", 8) == 0);
    WiFiClientSecure *secClient = isHttps ? new WiFiClientSecure() : nullptr;
    WiFiClient *plainClient = isHttps ? nullptr : new WiFiClient();
    if ((isHttps && !secClient) || (!isHttps && !plainClient)) {
      delete secClient;
      delete plainClient;
      sync.hadError = true;
      httpCodeOut = -100;
      return 0;
    }

    {
      HTTPClient http;
      http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
      http.setTimeout(15000);
      http.setReuse(false);
      http.setUserAgent("DaUmBlock-HashEngine/3.2");

      bool began = false;
      if (isHttps) {
        secClient->setInsecure();
        secClient->setTimeout(15);
        began = http.begin(*secClient, url);
      } else {
        began = http.begin(*plainClient, url);
      }

      if (!began) {
        sync.hadError = true;
        httpCodeOut = -101;
      } else {
        http.addHeader("Accept-Encoding", "identity");

        int code = http.GET();
        httpCodeOut = (int16_t)code;
        Serial.printf("[SYNC] GET %s -> HTTP %d (len=%d, heap=%lu)\n",
                      url, code, http.getSize(), (unsigned long)ESP.getFreeHeap());

        if (code != HTTP_CODE_OK) {
          sync.hadError = true;
          snprintf(sync.message, sizeof(sync.message), "Erro HTTP %d ao baixar %s", code, sync.currentListName);
        } else {
          WiFiClient *stream = http.getStreamPtr();
          int remaining = http.getSize();

          char lineBuf[200];
          size_t linePos = 0;
          char norm[128];
          uint8_t netBuf[256];
          uint32_t lastDataMs = millis();

          while ((http.connected() || stream->available() > 0) && (remaining > 0 || remaining == -1)) {
            if (sync.flashLimitReached) break;
            int avail = stream->available();
            if (avail > 0) {
              lastDataMs = millis();
              int toRead = avail;
              if (toRead > (int)sizeof(netBuf)) toRead = sizeof(netBuf);
              if (remaining > 0 && toRead > remaining) toRead = remaining;

              int n = stream->readBytes(netBuf, toRead);
              if (n <= 0) continue;
              if (remaining > 0) remaining -= n;

              for (int idx = 0; idx < n; idx++) {
                char c = (char)netBuf[idx];
                if (c == '\n' || c == '\r') {
                  processParsedLine(lineBuf, linePos, norm, bucketsBase, bucketCounts, listDomains, rawBytesEstimate);
                } else if (linePos < sizeof(lineBuf) - 1) {
                  lineBuf[linePos++] = c;
                }
              }
              vTaskDelay(1);
            } else {
              // Trigger WiFiClientSecure to decrypt next TLS record if ready
              int b = stream->read();
              if (b >= 0) {
                lastDataMs = millis();
                if (remaining > 0) remaining--;
                char c = (char)b;
                if (c == '\n' || c == '\r') {
                  processParsedLine(lineBuf, linePos, norm, bucketsBase, bucketCounts, listDomains, rawBytesEstimate);
                } else if (linePos < sizeof(lineBuf) - 1) {
                  lineBuf[linePos++] = c;
                }
              } else {
                if (!http.connected()) break;
                if (millis() - lastDataMs > 15000UL) break;
                vTaskDelay(pdMS_TO_TICKS(10));
              }
            }
          }

          if (linePos > 0 && !sync.flashLimitReached) {
            processParsedLine(lineBuf, linePos, norm, bucketsBase, bucketCounts, listDomains, rawBytesEstimate);
          }
        }
        http.end();
      }
    } // ~HTTPClient() safely runs BEFORE secClient/plainClient are deleted!

    delete secClient;
    delete plainClient;
    Serial.printf("[SYNC] Lista '%s': %lu dominios extraidos | heap=%lu | stackHWM=%u\n",
                  sync.currentListName, (unsigned long)listDomains,
                  (unsigned long)ESP.getFreeHeap(), (unsigned)uxTaskGetStackHighWaterMark(NULL));
    return listDomains;
  }
};

extern HashEngine gHashEngine;
