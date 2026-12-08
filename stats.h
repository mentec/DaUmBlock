#pragma once

#include <Arduino.h>
#include <LittleFS.h>
#include <IPAddress.h>
#include <time.h>
#include "config.h"

#define QUERY_LOG_SIZE     60
#define BLOCKED_LOG_SIZE   80
#define TOP_TABLE_SIZE     20
#define TOP_REPORT_COUNT   10
#define MAX_HISTORY_DAYS   90
#define MAX_KNOWN_CLIENTS  28

enum QueryStatus : uint8_t {
  QS_ALLOWED          = 0,
  QS_BLOCKED_LIST     = 1,
  QS_BLOCKED_CUSTOM   = 2,
  QS_BLOCKED_APP      = 3,
  QS_WHITELISTED      = 4,
  QS_CACHED           = 5,
  QS_BLOCKED_NATIVE   = 6,
  QS_BLOCKED_CATEGORY = 7,
  QS_SAFE_REDIRECT    = 8, // YouTube Restricted Mode / SafeSearch Forced
  QS_BLOCKED_BEDTIME  = 9  // Bedtime / Study Schedule Block
};

inline bool isBlockedStatus(uint8_t s) {
  return (s == QS_BLOCKED_LIST || s == QS_BLOCKED_CUSTOM ||
          s == QS_BLOCKED_APP || s == QS_BLOCKED_NATIVE ||
          s == QS_BLOCKED_CATEGORY || s == QS_BLOCKED_BEDTIME);
}

struct QueryLogEntry {
  char domain[52];
  uint32_t clientIp;
  uint32_t timestamp;
  uint16_t qtype;
  uint16_t latencyMs;
  uint8_t status;
  bool valid;
};

struct TopDomainEntry {
  char domain[48];
  uint32_t count;
};

struct TopClientEntry {
  uint32_t ip;
  uint32_t count;
  uint32_t blocked;
};

struct DailyStatEntry {
  int32_t dayIndex; // epoch/86400
  uint32_t allowed;
  uint32_t blocked;
};

struct KnownClient {
  uint32_t ip;
  char name[32];
  uint8_t icon;       // 0=Generic, 1=Phone, 2=PC, 3=SmartTV, 4=Console, 5=Tablet
  bool customName;
  bool probeAttempted;
  uint32_t lastSeen;
};

struct PersistentStats {
  uint32_t magic;
  uint32_t totalQueries;
  uint32_t blockedQueries;
  uint32_t cachedQueries;
  uint32_t whitelistedQueries;
  uint64_t totalLatencyMs;
  uint32_t hourlyAllowed[24];
  uint32_t hourlyBlocked[24];
  int32_t  lastHourIndex;
  DailyStatEntry dailyHistory[MAX_HISTORY_DAYS];
};

class StatsEngine {
public:
  PersistentStats data;
  QueryLogEntry logRing[QUERY_LOG_SIZE];
  uint16_t logHead = 0;

  // Dedicated ring buffer exclusively for blocked domains!
  QueryLogEntry blockedRing[BLOCKED_LOG_SIZE];
  uint16_t blockedHead = 0;

  TopDomainEntry topQueried[TOP_TABLE_SIZE];
  TopDomainEntry topBlocked[TOP_TABLE_SIZE];
  TopClientEntry topClients[TOP_TABLE_SIZE];

  KnownClient knownClients[MAX_KNOWN_CLIENTS];

  bool dirty = false;
  uint32_t lastSaveMs = 0;

  void begin() {
    memset(&data, 0, sizeof(data));
    data.magic = 0x57A75002;
    data.lastHourIndex = -1;
    memset(logRing, 0, sizeof(logRing));
    memset(blockedRing, 0, sizeof(blockedRing));
    memset(topQueried, 0, sizeof(topQueried));
    memset(topBlocked, 0, sizeof(topBlocked));
    memset(topClients, 0, sizeof(topClients));
    memset(knownClients, 0, sizeof(knownClients));
    loadFromFlash();
    loadClientNames();
    applyRetentionPruning();
    lastSaveMs = millis();
  }

  uint32_t getCurrentTimestamp() {
    time_t now = time(nullptr);
    if (now > 1700000000) return (uint32_t)now;
    return millis() / 1000UL;
  }

  int32_t getCurrentHourBucket() {
    time_t now = time(nullptr);
    if (now > 1700000000) {
      now += (time_t)gConfig.tzOffsetHours * 3600;
      return (int32_t)(now / 3600);
    }
    return (int32_t)(millis() / 3600000UL);
  }

  int32_t getCurrentDayBucket() {
    time_t now = time(nullptr);
    if (now > 1700000000) {
      now += (time_t)gConfig.tzOffsetHours * 3600;
      return (int32_t)(now / 86400);
    }
    return (int32_t)(millis() / 86400000UL);
  }

  void rotateHourlyIfNeeded() {
    int32_t curHour = getCurrentHourBucket();
    if (data.lastHourIndex < 0) {
      data.lastHourIndex = curHour;
      return;
    }
    if (curHour > data.lastHourIndex) {
      int32_t diff = curHour - data.lastHourIndex;
      if (diff >= 24) {
        memset(data.hourlyAllowed, 0, sizeof(data.hourlyAllowed));
        memset(data.hourlyBlocked, 0, sizeof(data.hourlyBlocked));
      } else {
        for (int32_t i = 0; i < 24 - diff; i++) {
          data.hourlyAllowed[i] = data.hourlyAllowed[i + diff];
          data.hourlyBlocked[i] = data.hourlyBlocked[i + diff];
        }
        for (int32_t i = 24 - diff; i < 24; i++) {
          data.hourlyAllowed[i] = 0;
          data.hourlyBlocked[i] = 0;
        }
      }
      data.lastHourIndex = curHour;
      applyRetentionPruning();
      dirty = true;
    }
  }

  void applyRetentionPruning() {
    uint16_t keepDays = gConfig.retentionDays;
    if (keepDays < 1) keepDays = 1;
    if (keepDays > MAX_HISTORY_DAYS) keepDays = MAX_HISTORY_DAYS;

    int32_t curDay = getCurrentDayBucket();
    int32_t minDay = curDay - (int32_t)keepDays + 1;

    for (int i = 0; i < MAX_HISTORY_DAYS; i++) {
      if (data.dailyHistory[i].dayIndex > 0 && data.dailyHistory[i].dayIndex < minDay) {
        data.dailyHistory[i].dayIndex = 0;
        data.dailyHistory[i].allowed = 0;
        data.dailyHistory[i].blocked = 0;
        dirty = true;
      }
    }

    // Prune query log & blocked log entries older than retention when NTP is synced
    time_t now = time(nullptr);
    if (now > 1700000000) {
      uint32_t cutoff = (uint32_t)now - ((uint32_t)keepDays * 86400UL);
      for (int i = 0; i < QUERY_LOG_SIZE; i++) {
        if (logRing[i].valid && logRing[i].timestamp > 1700000000 && logRing[i].timestamp < cutoff) {
          logRing[i].valid = false;
        }
      }
      for (int i = 0; i < BLOCKED_LOG_SIZE; i++) {
        if (blockedRing[i].valid && blockedRing[i].timestamp > 1700000000 && blockedRing[i].timestamp < cutoff) {
          blockedRing[i].valid = false;
        }
      }
    }
  }

  void recordDailyStat(bool isBlocked) {
    int32_t curDay = getCurrentDayBucket();
    int emptyIdx = -1;
    int oldestIdx = 0;
    int32_t oldestDay = INT32_MAX;

    for (int i = 0; i < MAX_HISTORY_DAYS; i++) {
      if (data.dailyHistory[i].dayIndex == curDay) {
        if (isBlocked) data.dailyHistory[i].blocked++;
        else data.dailyHistory[i].allowed++;
        return;
      }
      if (data.dailyHistory[i].dayIndex == 0 && emptyIdx < 0) {
        emptyIdx = i;
      }
      if (data.dailyHistory[i].dayIndex > 0 && data.dailyHistory[i].dayIndex < oldestDay) {
        oldestDay = data.dailyHistory[i].dayIndex;
        oldestIdx = i;
      }
    }

    int target = (emptyIdx >= 0) ? emptyIdx : oldestIdx;
    data.dailyHistory[target].dayIndex = curDay;
    data.dailyHistory[target].allowed = isBlocked ? 0 : 1;
    data.dailyHistory[target].blocked = isBlocked ? 1 : 0;
  }

  void recordQuery(const char *domain, uint32_t clientIp, uint16_t qtype, uint8_t status, uint16_t latencyMs) {
    rotateHourlyIfNeeded();
    touchKnownClient(clientIp);

    data.totalQueries++;
    data.totalLatencyMs += latencyMs;

    bool isBlocked = isBlockedStatus(status);
    recordDailyStat(isBlocked);

    uint32_t ts = getCurrentTimestamp();

    if (isBlocked) {
      data.blockedQueries++;
      data.hourlyBlocked[23]++;
      incrementTopDomain(topBlocked, domain);

      // Push into dedicated blocked log ring!
      QueryLogEntry &b = blockedRing[blockedHead];
      safeStrCopy(b.domain, domain, sizeof(b.domain));
      b.clientIp = clientIp;
      b.timestamp = ts;
      b.qtype = qtype;
      b.latencyMs = latencyMs;
      b.status = status;
      b.valid = true;
      blockedHead = (blockedHead + 1) % BLOCKED_LOG_SIZE;
    } else {
      data.hourlyAllowed[23]++;
      if (status == QS_CACHED) data.cachedQueries++;
      if (status == QS_WHITELISTED) data.whitelistedQueries++;
    }

    incrementTopDomain(topQueried, domain);
    incrementTopClient(clientIp, isBlocked);

    // Push into general query log ring
    QueryLogEntry &e = logRing[logHead];
    safeStrCopy(e.domain, domain, sizeof(e.domain));
    e.clientIp = clientIp;
    e.timestamp = ts;
    e.qtype = qtype;
    e.latencyMs = latencyMs;
    e.status = status;
    e.valid = true;
    logHead = (logHead + 1) % QUERY_LOG_SIZE;

    dirty = true;
  }

  // --------------------------------------------------------------------------
  // Client / Device Name Management (Auto-discovered + User Custom Names)
  // --------------------------------------------------------------------------
  int findOrCreateClient(uint32_t ip) {
    if (ip == 0) return -1;
    int emptyIdx = -1;
    int oldestIdx = 0;
    uint32_t oldestSeen = UINT32_MAX;

    for (int i = 0; i < MAX_KNOWN_CLIENTS; i++) {
      if (knownClients[i].ip == ip) return i;
      if (knownClients[i].ip == 0 && emptyIdx < 0) emptyIdx = i;
      if (!knownClients[i].customName && knownClients[i].lastSeen < oldestSeen) {
        oldestSeen = knownClients[i].lastSeen;
        oldestIdx = i;
      }
    }
    int idx = (emptyIdx >= 0) ? emptyIdx : oldestIdx;
    knownClients[idx].ip = ip;
    knownClients[idx].name[0] = '\0';
    knownClients[idx].icon = 0;
    knownClients[idx].customName = false;
    knownClients[idx].probeAttempted = false;
    knownClients[idx].lastSeen = getCurrentTimestamp();
    return idx;
  }

  void touchKnownClient(uint32_t ip) {
    int idx = findOrCreateClient(ip);
    if (idx >= 0) knownClients[idx].lastSeen = getCurrentTimestamp();
  }

  // Called by NetBIOS/PTR auto-discovery (never overrides user custom name!)
  void setDiscoveredClientName(uint32_t ip, const char *discoveredName) {
    if (!discoveredName || discoveredName[0] == '\0') return;
    int idx = findOrCreateClient(ip);
    if (idx < 0) return;
    if (knownClients[idx].customName) return; // Respect user's manual rename

    // Clean up trailing .local / .lan / spaces
    char clean[32];
    safeStrCopy(clean, discoveredName, sizeof(clean));
    size_t len = strlen(clean);
    while (len > 0 && (clean[len - 1] == ' ' || clean[len - 1] == '.')) clean[--len] = '\0';
    char *dotLocal = strstr(clean, ".local");
    if (dotLocal) *dotLocal = '\0';
    char *dotLan = strstr(clean, ".lan");
    if (dotLan) *dotLan = '\0';
    char *dotHome = strstr(clean, ".home");
    if (dotHome) *dotHome = '\0';
    if (clean[0] == '\0') return;

    if (strcmp(knownClients[idx].name, clean) != 0) {
      safeStrCopy(knownClients[idx].name, clean, sizeof(knownClients[idx].name));
      saveClientNames();
    }
  }

  void setCustomClientName(uint32_t ip, const char *customName, uint8_t icon = 255) {
    int idx = findOrCreateClient(ip);
    if (idx < 0) return;
    safeStrCopy(knownClients[idx].name, customName, sizeof(knownClients[idx].name));
    knownClients[idx].customName = (customName && customName[0] != '\0');
    if (icon <= 5) knownClients[idx].icon = icon;
    knownClients[idx].probeAttempted = true;
    saveClientNames();
  }

  uint8_t getClientIcon(uint32_t ip) const {
    for (int i = 0; i < MAX_KNOWN_CLIENTS; i++) {
      if (knownClients[i].ip == ip) return knownClients[i].icon;
    }
    return 0;
  }

  const char *getClientName(uint32_t ip) const {
    for (int i = 0; i < MAX_KNOWN_CLIENTS; i++) {
      if (knownClients[i].ip == ip && knownClients[i].name[0] != '\0') {
        return knownClients[i].name;
      }
    }
    return "";
  }

  // Pick next unnamed client IP that hasn't been probed yet for NetBIOS/PTR discovery
  uint32_t popNextClientToProbe() {
    for (int i = 0; i < MAX_KNOWN_CLIENTS; i++) {
      if (knownClients[i].ip != 0 && !knownClients[i].probeAttempted && knownClients[i].name[0] == '\0') {
        knownClients[i].probeAttempted = true;
        return knownClients[i].ip;
      }
    }
    return 0;
  }

  void saveClientNames() {
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    File f = LittleFS.open("/clients.tmp", "w");
    if (f) {
      for (int i = 0; i < MAX_KNOWN_CLIENTS; i++) {
        if (knownClients[i].ip != 0 && (knownClients[i].name[0] != '\0' || knownClients[i].icon > 0)) {
          IPAddress ip(knownClients[i].ip);
          f.printf("%s|%d|%u|%s\n", ip.toString().c_str(), knownClients[i].customName ? 1 : 0,
                   (unsigned)knownClients[i].icon, knownClients[i].name);
        }
      }
      f.close();
      LittleFS.remove("/clients.txt");
      LittleFS.rename("/clients.tmp", "/clients.txt");
    }
    if (gFsMutex) xSemaphoreGive(gFsMutex);
  }

  void loadClientNames() {
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    if (LittleFS.exists("/clients.txt")) {
      File f = LittleFS.open("/clients.txt", "r");
      if (f) {
        int slot = 0;
        while (f.available() && slot < MAX_KNOWN_CLIENTS) {
          String line = f.readStringUntil('\n');
          line.trim();
          int p1 = line.indexOf('|');
          int p2 = line.indexOf('|', p1 + 1);
          int p3 = (p2 > 0) ? line.indexOf('|', p2 + 1) : -1;
          if (p1 > 0 && p2 > p1) {
            IPAddress ip;
            if (ip.fromString(line.substring(0, p1))) {
              knownClients[slot].ip = (uint32_t)ip;
              knownClients[slot].customName = (line.substring(p1 + 1, p2) == "1");
              if (p3 > p2) {
                knownClients[slot].icon = (uint8_t)line.substring(p2 + 1, p3).toInt();
                safeStrCopy(knownClients[slot].name, line.substring(p3 + 1).c_str(), sizeof(knownClients[slot].name));
              } else {
                knownClients[slot].icon = 0;
                safeStrCopy(knownClients[slot].name, line.substring(p2 + 1).c_str(), sizeof(knownClients[slot].name));
              }
              knownClients[slot].probeAttempted = knownClients[slot].customName;
              slot++;
            }
          }
        }
        f.close();
      }
    }
    if (gFsMutex) xSemaphoreGive(gFsMutex);
  }

  void periodicSave() {
    if (dirty && (millis() - lastSaveMs >= 1800000UL)) {
      saveToFlash();
    }
  }

  bool saveToFlash() {
    bool ok = false;
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    File f = LittleFS.open("/stats.tmp", "w");
    if (f) {
      size_t expected = sizeof(data);
      size_t wrote = f.write((const uint8_t *)&data, expected);
      f.flush();
      f.close();

      File verify = LittleFS.open("/stats.tmp", "r");
      bool valid = verify && verify.size() == expected;
      if (verify) {
        PersistentStats check;
        valid = valid && verify.read((uint8_t *)&check, sizeof(check)) == sizeof(check)
                && check.magic == 0x57A75002;
        verify.close();
      }

      if (wrote == expected && valid) {
        LittleFS.remove("/stats.bak");
        bool movedOld = false;
        if (LittleFS.exists("/stats.bin")) movedOld = LittleFS.rename("/stats.bin", "/stats.bak");
        bool movedNew = LittleFS.rename("/stats.tmp", "/stats.bin");
        if (movedNew) {
          LittleFS.remove("/stats.bak");
          ok = true;
        } else if (movedOld) {
          LittleFS.rename("/stats.bak", "/stats.bin");
        }
      }
    }
    if (!ok) LittleFS.remove("/stats.tmp");
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    if (ok) {
      dirty = false;
      lastSaveMs = millis();
    }
    return ok;
  }

  void loadFromFlash() {
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    if (LittleFS.exists("/stats.bin")) {
      File f = LittleFS.open("/stats.bin", "r");
      if (f) {
        PersistentStats tmp;
        if (f.read((uint8_t *)&tmp, sizeof(tmp)) == sizeof(tmp) && tmp.magic == 0x57A75002) {
          data = tmp;
        }
        f.close();
      }
    }
    if (gFsMutex) xSemaphoreGive(gFsMutex);
  }

  void resetAll() {
    memset(&data, 0, sizeof(data));
    data.magic = 0x57A75002;
    data.lastHourIndex = getCurrentHourBucket();
    memset(logRing, 0, sizeof(logRing));
    memset(blockedRing, 0, sizeof(blockedRing));
    memset(topQueried, 0, sizeof(topQueried));
    memset(topBlocked, 0, sizeof(topBlocked));
    memset(topClients, 0, sizeof(topClients));
    logHead = 0;
    blockedHead = 0;
    saveToFlash();
  }

  float getAvgLatencyMs() const {
    if (data.totalQueries == 0) return 0.0f;
    return (float)data.totalLatencyMs / (float)data.totalQueries;
  }

  float getBlockedPercent() const {
    if (data.totalQueries == 0) return 0.0f;
    return (100.0f * (float)data.blockedQueries) / (float)data.totalQueries;
  }

  float getCacheHitPercent() const {
    uint32_t allowed = data.totalQueries - data.blockedQueries;
    if (allowed == 0) return 0.0f;
    return (100.0f * (float)data.cachedQueries) / (float)allowed;
  }

private:
  void incrementTopDomain(TopDomainEntry *table, const char *domain) {
    int emptyIdx = -1;
    int minIdx = 0;
    uint32_t minCount = UINT32_MAX;

    for (int i = 0; i < TOP_TABLE_SIZE; i++) {
      if (table[i].count == 0) {
        if (emptyIdx < 0) emptyIdx = i;
      } else {
        if (strncmp(table[i].domain, domain, sizeof(table[i].domain) - 1) == 0) {
          table[i].count++;
          return;
        }
        if (table[i].count < minCount) {
          minCount = table[i].count;
          minIdx = i;
        }
      }
    }
    int target = (emptyIdx >= 0) ? emptyIdx : minIdx;
    safeStrCopy(table[target].domain, domain, sizeof(table[target].domain));
    table[target].count = (emptyIdx >= 0) ? 1 : (minCount + 1);
  }

  void incrementTopClient(uint32_t ip, bool isBlocked) {
    int emptyIdx = -1;
    int minIdx = 0;
    uint32_t minCount = UINT32_MAX;

    for (int i = 0; i < TOP_TABLE_SIZE; i++) {
      if (topClients[i].count == 0) {
        if (emptyIdx < 0) emptyIdx = i;
      } else {
        if (topClients[i].ip == ip) {
          topClients[i].count++;
          if (isBlocked) topClients[i].blocked++;
          return;
        }
        if (topClients[i].count < minCount) {
          minCount = topClients[i].count;
          minIdx = i;
        }
      }
    }
    int target = (emptyIdx >= 0) ? emptyIdx : minIdx;
    topClients[target].ip = ip;
    topClients[target].count = (emptyIdx >= 0) ? 1 : (minCount + 1);
    topClients[target].blocked = isBlocked ? 1 : 0;
  }
};

extern StatsEngine gStats;
