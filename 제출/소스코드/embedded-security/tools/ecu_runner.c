/* ecu_runner.c - 공통 벡터 대조용 실행기. 표준 입력의 명령 한 줄마다 결과를 표준 출력에 한 줄(또는 여러 줄) 낸다.
 * 같은 명령 줄을 Python 기준 구현(verification/ref_runner.py)도 해석하고, 두 출력이 글자 단위로 같아야 한다.
 * 명령은 verification/README 와 ref_runner.py 의 머리말에 정리돼 있다. 여기에는 판단 로직이 없고 호출 · 서식만 있다. */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ecu_safety.h"
#include "frame_validator.h"
#include "sensor_guard.h"

#define LINE_MAX_LEN 1024

static ecu_safety_t safety;
static int safety_ready = 0;
static fv_receiver_t rx;
static fv_sender_t tx;
static uint8_t rx_key[128], tx_key[128];
static int rx_ready = 0, tx_ready = 0;
static sg_t guard;
static sg_config_t gcfg;
static int guard_ready = 0;

static void report_cb(void *ctx, const char *kind, const char *detail) { (void)ctx; printf("EV %s %s\n", kind, detail); }
static void sg_cb(void *ctx, const char *type, const char *detail) { (void)ctx; printf("EV %s %s\n", type, detail); }

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* "-" 는 빈 바이트열. 반환 = 바이트 수, 오류면 -1 */
static long unhex(const char *s, uint8_t *out, size_t cap) {
    size_t n = 0;
    if (strcmp(s, "-") == 0) return 0;
    while (s[0] && s[1]) {
        int a = hexval(s[0]), b = hexval(s[1]);
        if (a < 0 || b < 0 || n >= cap) return -1;
        out[n++] = (uint8_t)(a * 16 + b);
        s += 2;
    }
    return s[0] ? -1 : (long)n;
}

static void print_hex(const uint8_t *p, size_t n) {
    size_t i;
    if (n == 0) { printf("-"); return; }
    for (i = 0; i < n; i++) printf("%02x", p[i]);
}

static int opt_num(const char *s, double *v) {          /* "-" = 없음(None) */
    if (strcmp(s, "-") == 0) return 0;
    *v = strtod(s, NULL);
    return 1;
}

static void cmd_safety(char **t, int n) {
    if (n >= 2 && strcmp(t[1], "new") == 0) { ecu_safety_init(&safety, NULL, report_cb, NULL); safety_ready = 1; return; }
    if (!safety_ready) { printf("ERR not-ready\n"); return; }
    if (n >= 4 && strcmp(t[1], "set") == 0) {
        double v = strtod(t[3], NULL);
        if (!strcmp(t[2], "level_hh_m")) safety.lim.level_hh_m = v;
        else if (!strcmp(t[2], "pressure_max_bar")) safety.lim.pressure_max_bar = v;
        else if (!strcmp(t[2], "current_max_a")) safety.lim.current_max_a = v;
        else if (!strcmp(t[2], "level_rate_max_m_s")) safety.lim.level_rate_max_m_s = v;
        else if (!strcmp(t[2], "level_rate_window_ms")) safety.lim.level_rate_window_ms = (int64_t)v;
        else if (!strcmp(t[2], "stale_ms")) safety.lim.stale_ms = (int64_t)v;
        else if (!strcmp(t[2], "watchdog_ms")) safety.lim.watchdog_ms = (int64_t)v;
        else printf("ERR field\n");
    } else if (n >= 6 && strcmp(t[1], "feed") == 0) {
        double l = 0, p = 0, a = 0;
        int hl = opt_num(t[3], &l), hp = opt_num(t[4], &p), ha = opt_num(t[5], &a);
        ecu_safety_feed(&safety, atoll(t[2]), hl, l, hp, p, ha, a);
    } else if (n >= 3 && strcmp(t[1], "cmd") == 0) {
        ecu_safety_command_ok(&safety, atoll(t[2]));
    } else if (strcmp(t[1], "estop") == 0) {
        ecu_safety_estop(&safety);
    } else if (strcmp(t[1], "release") == 0) {
        ecu_safety_release_estop(&safety);
    } else if (strcmp(t[1], "reset") == 0) {
        printf("RESET %d\n", ecu_safety_reset(&safety));
    } else if (n >= 3 && strcmp(t[1], "eval") == 0) {
        ecu_verdict_t v;
        char buf[160];
        ecu_safety_evaluate(&safety, atoll(t[2]), &v);
        ecu_reasons_to_string(v.reasons, buf, sizeof buf);
        printf("EVAL pump=%d valve=%d reasons=%s\n", v.pump_allowed, v.valve_allowed, buf);
    } else if (strcmp(t[1], "trips") == 0) {
        printf("TRIPS %u\n", (unsigned)safety.trips);
    } else {
        printf("ERR cmd\n");
    }
}

static void cmd_frame(char **t, int n) {
    uint8_t buf[256], out[256];
    long len;
    size_t outlen = 0;
    int rc;
    if (n >= 3 && strcmp(t[1], "rx") == 0) {
        long k = unhex(t[2], rx_key, sizeof rx_key);
        if (k < 0) { printf("ERR hex\n"); return; }
        fv_receiver_init(&rx, rx_key, (size_t)k);
        rx_ready = 1;
    } else if (n >= 3 && strcmp(t[1], "tx") == 0) {
        long k = unhex(t[2], tx_key, sizeof tx_key);
        if (k < 0) { printf("ERR hex\n"); return; }
        fv_sender_init(&tx, tx_key, (size_t)k);
        tx_ready = 1;
    } else if (n >= 5 && strcmp(t[1], "sign") == 0) {
        unsigned long id = strtoul(t[2], NULL, 10);
        len = unhex(t[3], buf, sizeof buf);
        if (len < 0 || !rx_ready) { printf("ERR hex\n"); return; }
        rc = fv_sign(rx.key, rx.key_len, (uint16_t)(id > 0xFFFFu ? 0xFFFFu : id), buf, (size_t)len, (uint32_t)strtoul(t[4], NULL, 10), out, sizeof out, &outlen);
        if (rc != ECU_OK) printf("ERR %d\n", rc); else { printf("SIGN "); print_hex(out, outlen); printf("\n"); }
    } else if (n >= 4 && strcmp(t[1], "txsign") == 0) {
        unsigned long id = strtoul(t[2], NULL, 10);
        len = unhex(t[3], buf, sizeof buf);
        if (len < 0 || !tx_ready) { printf("ERR hex\n"); return; }
        rc = fv_sender_sign(&tx, (uint16_t)(id > 0xFFFFu ? 0xFFFFu : id), buf, (size_t)len, out, sizeof out, &outlen);
        if (rc != ECU_OK) printf("ERR %d\n", rc); else { printf("TXSIGN "); print_hex(out, outlen); printf("\n"); }
    } else if (n >= 4 && strcmp(t[1], "txset") == 0) {
        unsigned long id = strtoul(t[2], NULL, 10);
        if (id < FV_ID_COUNT && tx_ready) tx.ctr[id] = (uint16_t)(strtoul(t[3], NULL, 10) & 0xFFFFu);
    } else if (n >= 4 && strcmp(t[1], "macok") == 0) {
        unsigned long id = strtoul(t[2], NULL, 10);
        len = unhex(t[3], buf, sizeof buf);
        if (len < 0 || !rx_ready) { printf("ERR hex\n"); return; }
        printf("MACOK %d\n", fv_mac_ok(rx.key, rx.key_len, (uint16_t)(id > 0xFFFFu ? 0xFFFFu : id), buf, (size_t)len));
    } else if (n >= 4 && strcmp(t[1], "verify") == 0) {
        unsigned long id = strtoul(t[2], NULL, 10);
        const uint8_t *pl = NULL;
        size_t pn = 0;
        len = unhex(t[3], buf, sizeof buf);
        if (len < 0 || !rx_ready) { printf("ERR hex\n"); return; }
        rc = fv_verify(&rx, (uint16_t)(id > 0xFFFFu ? 0xFFFFu : id), buf, (size_t)len, &pl, &pn);
        if (rc == FV_OK) { printf("VERIFY ok payload="); print_hex(pl, pn); printf("\n"); }
        else if (rc == FV_MAC) printf("VERIFY mac\n");
        else if (rc == FV_REPLAY) printf("VERIFY replay\n");
        else if (rc == FV_UNSYNCED) printf("VERIFY unsynced\n");
        else if (rc == FV_RESYNC) printf("VERIFY resync\n");
        else printf("VERIFY err %d\n", rc);
    } else if (n >= 4 && strcmp(t[1], "rxsync") == 0) {
        long nn = strtol(t[3], NULL, 10);
        if (!rx_ready || nn < 1 || nn > 255 || fv_receiver_set_sync(&rx, atoi(t[2]), (unsigned)nn) != ECU_OK) printf("ERR -1\n");
    } else if (n >= 3 && strcmp(t[1], "challenge") == 0) {
        len = unhex(t[2], buf, sizeof buf);
        if (len < 0 || !rx_ready) { printf("ERR hex\n"); return; }
        rc = fv_receiver_challenge(&rx, buf, (size_t)len);
        if (rc != ECU_OK) printf("ERR %d\n", rc);
    } else if (n >= 4 && strcmp(t[1], "syncresp") == 0) {
        unsigned long id = strtoul(t[2], NULL, 10);
        len = unhex(t[3], buf, sizeof buf);
        if (len < 0 || !tx_ready) { printf("ERR hex\n"); return; }
        if (id >= FV_ID_COUNT) { printf("ERR %d\n", ECU_ERR_BAD_ID); return; }
        rc = fv_sender_sync_response(&tx, (uint16_t)id, buf, (size_t)len, out, sizeof out, &outlen);
        if (rc != ECU_OK) printf("ERR %d\n", rc); else { printf("SYNCRESP "); print_hex(out, outlen); printf("\n"); }
    } else if (n >= 4 && strcmp(t[1], "sync") == 0) {
        unsigned long id = strtoul(t[2], NULL, 10);
        len = unhex(t[3], buf, sizeof buf);
        if (len < 0 || !rx_ready) { printf("ERR hex\n"); return; }
        rc = fv_receiver_sync(&rx, (uint16_t)(id > 0xFFFFu ? 0xFFFFu : id), buf, (size_t)len);
        if (rc == FV_OK) printf("SYNC ok\n");
        else if (rc == FV_MAC) printf("SYNC mac\n");
        else if (rc == FV_NO_CHALLENGE) printf("SYNC nochallenge\n");
        else if (rc == FV_ALREADY_SYNCED) printf("SYNC synced\n");
        else printf("SYNC err %d\n", rc);
    } else {
        printf("ERR cmd\n");
    }
}

static void gset(const char *name, const char *val) {
    double v = strtod(val, NULL);
    if (!strcmp(name, "tank_cm")) gcfg.tank_cm = (int)v;
    else if (!strcmp(name, "level_high")) gcfg.level_high = (int)v;
    else if (!strcmp(name, "level_low")) gcfg.level_low = (int)v;
    else if (!strcmp(name, "level_hh")) gcfg.level_hh = (int)v;
    else if (!strcmp(name, "jump_cm_per_s")) gcfg.jump_cm_per_s = (int)v;
    else if (!strcmp(name, "jump_window_ms")) gcfg.jump_window_ms = (int64_t)v;
    else if (!strcmp(name, "jump_rate_window_ms")) gcfg.jump_rate_window_ms = (int64_t)v;
    else if (!strcmp(name, "jump_latch_cm")) gcfg.jump_latch_cm = (int)v;
    else if (!strcmp(name, "sensor_latch")) gcfg.sensor_latch = (int)v;
    else if (!strcmp(name, "level_freeze_ms")) gcfg.level_freeze_ms = (int64_t)v;
    else if (!strcmp(name, "motor_min_c")) gcfg.motor_min_c = v;
    else if (!strcmp(name, "motor_max_c")) gcfg.motor_max_c = v;
    else if (!strcmp(name, "motor_drop_c")) gcfg.motor_drop_c = v;
    else if (!strcmp(name, "motor_hot_c")) gcfg.motor_hot_c = v;
    else if (!strcmp(name, "motor_reset_c")) gcfg.motor_reset_c = v;
    else if (!strcmp(name, "level_median_n")) gcfg.level_median_n = (int)v;
    else printf("ERR field\n");
}

static void cmd_guard(char **t, int n) {
    if (n >= 2 && strcmp(t[1], "new") == 0) { sg_config_default(&gcfg); guard_ready = 0; return; }
    if (n >= 4 && strcmp(t[1], "set") == 0) { gset(t[2], t[3]); return; }
    if (n >= 2 && strcmp(t[1], "init") == 0) {
        int rc = sg_init(&guard, &gcfg, sg_cb, NULL);
        guard_ready = rc == ECU_OK;
        printf("INIT %s\n", rc == ECU_OK ? "ok" : "err");
        return;
    }
    if (!guard_ready) { printf("ERR not-ready\n"); return; }
    if (n >= 5 && strcmp(t[1], "step") == 0) {
        sg_step(&guard, atoll(t[2]), strtod(t[3], NULL), strtod(t[4], NULL));
        printf("STEP lvl=%d valve=%d pump_on=%d interlock=%d suspect=%s pump=%d valve_cmd=%d\n", guard.level_now, guard.valve_open, guard.pump_on,
               guard.interlock, sg_suspect_name(guard.suspect), guard.pump_cmd, guard.valve_cmd);
    } else if (strcmp(t[1], "ack") == 0) {
        sg_operator_ack(&guard);
        printf("ACK\n");
    } else {
        printf("ERR cmd\n");
    }
}

int main(void) {
    char line[LINE_MAX_LEN];
    while (fgets(line, sizeof line, stdin)) {
        char *tok[16];
        int n = 0;
        char *p = strtok(line, " \t\r\n");
        while (p && n < 16) { tok[n++] = p; p = strtok(NULL, " \t\r\n"); }
        if (n == 0 || tok[0][0] == '#') continue;
        if (strcmp(tok[0], "S") == 0) cmd_safety(tok, n);
        else if (strcmp(tok[0], "F") == 0) cmd_frame(tok, n);
        else if (strcmp(tok[0], "G") == 0) cmd_guard(tok, n);
        else printf("ERR cmd\n");
        fflush(stdout);
    }
    return 0;
}
