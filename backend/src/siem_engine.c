#include "siem_engine.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

void jbuf_init(JsonBuf *jb, size_t initial_cap) {
    jb->cap = initial_cap > 256 ? initial_cap : 4096;
    jb->data = (char *)malloc(jb->cap);
    jb->len = 0;
    if (jb->data) jb->data[0] = '\0';
}

void jbuf_free(JsonBuf *jb) {
    free(jb->data);
    jb->data = NULL;
    jb->len = 0;
    jb->cap = 0;
}

void jbuf_appendf(JsonBuf *jb, const char *fmt, ...) {
    if (!jb || !jb->data) return;
    va_list args;
    va_start(args, fmt);
    va_list args_copy;
    va_copy(args_copy, args);
    int needed = vsnprintf(jb->data + jb->len, jb->cap - jb->len, fmt, args);
    va_end(args);

    if (needed < 0) {
        va_end(args_copy);
        return;
    }
    if (jb->len + (size_t)needed + 1 > jb->cap) {
        size_t new_cap = jb->cap * 2;
        while (new_cap < jb->len + (size_t)needed + 1) {
            new_cap *= 2;
        }
        char *grown = (char *)realloc(jb->data, new_cap);
        if (!grown) {
            va_end(args_copy);
            return;
        }
        jb->data = grown;
        jb->cap = new_cap;
        vsnprintf(jb->data + jb->len, jb->cap - jb->len, fmt, args_copy);
    }
    va_end(args_copy);
    jb->len += (size_t)needed;
}

static uint32_t rng_next(SiemEngine *eng) {
    uint32_t x = eng->rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    eng->rng_state = x;
    return x;
}

/* The session table owns stable slots. Release stamps before clearing it. */
typedef struct FailureStamp {
    uint64_t ms;
    IPSession *session;
    struct FailureStamp *next;
} FailureStamp;

static void remove_oldest_failure(SiemEngine *eng) {
    FailureStamp *stamp = eng->first_failure;
    stamp->session->recent_failures--;
    eng->first_failure = stamp->next;
    if (!eng->first_failure) eng->last_failure = NULL;
    free(stamp);
}

static void clear_failures(SiemEngine *eng) {
    while (eng->first_failure) remove_oldest_failure(eng);
    dq_clear(&eng->fail_deque);
}

/* Count events in (now - 12s, now]. After any count falls, discard
   stale maxima and rebuild the decreasing deque from current counts. */
static void update_failures(SiemEngine *eng, uint64_t now, IPSession *failed) {
    bool expired = false;
    while (eng->first_failure && now >= eng->first_failure->ms &&
           now - eng->first_failure->ms >= eng->fail_deque.window_ms) {
        remove_oldest_failure(eng);
        expired = true;
    }
    if (expired) {
        dq_clear(&eng->fail_deque);
        for (size_t i = 0; i < eng->ip_table.capacity; ++i) {
            HashSlot *slot = &eng->ip_table.slots[i];
            if (slot->state == SLOT_OCCUPIED && slot->data.recent_failures)
                dq_push(&eng->fail_deque, now, (int)slot->data.recent_failures);
        }
    }
    if (!failed) return;
    FailureStamp *stamp = malloc(sizeof(*stamp));
    if (!stamp) return;
    *stamp = (FailureStamp){now, failed, NULL};
    if (eng->last_failure) eng->last_failure->next = stamp;
    else eng->first_failure = stamp;
    eng->last_failure = stamp;
    failed->recent_failures++;
    dq_push(&eng->fail_deque, now, (int)failed->recent_failures);
}

static void ingest_event_locked(SiemEngine *eng, const char *src_ip, const char *dst_host,
                                const char *username, const char *endpoint, const char *payload,
                                const char *action, int base_severity, int base_risk,
                                bool is_lateral) {
    double t_pipe0 = chronos_now_us();
    uint64_t now_ms = chronos_epoch_ms();
    uint64_t now_sec = now_ms / 1000ULL;

    CLLNode *sensor = cll_next_sensor(&eng->sensors);

    /* 1. Trie signature detection across endpoint, username, payload */
    char sig_hit[64] = {0};
    int sig_risk = 0;
    bool hit = false;
    if (trie_scan(&eng->sig_trie, endpoint, sig_hit, sizeof(sig_hit), &sig_risk)) {
        hit = true;
    } else if (trie_scan(&eng->sig_trie, payload, sig_hit, sizeof(sig_hit), &sig_risk)) {
        hit = true;
    } else if (strcmp(action, "AUTH_FAIL") == 0 &&
               trie_scan(&eng->sig_trie, username, sig_hit, sizeof(sig_hit), &sig_risk)) {
        hit = true;
    }

    /* 2. Double Hash Table lookup/insert + Per-IP Doubly Linked List history */
    bool created = false;
    IPSession *sess = ht_upsert(&eng->ip_table, src_ip, &created);
    int total_risk = base_risk + (hit ? sig_risk / 2 : 0);
    bool is_fail = (strcmp(action, "AUTH_FAIL") == 0);
    bool is_anomaly = (base_severity >= SEV_HIGH) || hit || is_lateral;

    if (sess) {
        if (created) {
            sess->first_seen_ms = now_ms;
        }
        sess->total_events++;
        sess->last_seen_ms = now_ms;
        if (is_fail) sess->failed_logins++;
        else if (strcmp(action, "AUTH_OK") == 0) sess->success_logins++;
        if (hit) sess->sig_hits++;

        int delta = total_risk;
        if (is_fail && sess->failed_logins >= 4) {
            delta += 14;
            is_anomaly = true;
        }
        if (strcmp(action, "AUTH_OK") == 0 && !hit) {
            sess->risk_score = sess->risk_score > 3 ? sess->risk_score - 3 : 2;
        } else {
            sess->risk_score += delta;
            if (sess->risk_score > 100) sess->risk_score = 100;
        }
        if (sess->risk_score >= 65) {
            is_anomaly = true;
        }
        sess->is_blocked = rb_contains(&eng->block_tree, src_ip);
        chronos_strlcpy(sess->last_endpoint, endpoint, sizeof(sess->last_endpoint));
        chronos_strlcpy(sess->last_username, username, sizeof(sess->last_username));
        chronos_strlcpy(sess->last_dst, dst_host, sizeof(sess->last_dst));

        dll_append(&sess->history, now_ms, action, endpoint,
                   is_anomaly ? SEV_CRITICAL : base_severity, delta);
        eng->last_dll_us = sess->history.last_op_us;
    }

    int effective_risk = sess ? sess->risk_score : total_risk;
    int effective_sev = base_severity;
    if (effective_risk >= 80) effective_sev = SEV_CRITICAL;
    else if (effective_risk >= 55 || hit) effective_sev = SEV_HIGH;

    /* 3. Monotonic Deque: track fail velocity */
    update_failures(eng, now_ms, is_fail ? sess : NULL);

    /* 4. Circular Queue (Ring Buffer) */
    LogEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.id = ++eng->next_event_id;
    ev.timestamp_ms = now_ms;
    chronos_strlcpy(ev.src_ip, src_ip, sizeof(ev.src_ip));
    chronos_strlcpy(ev.dst_host, dst_host, sizeof(ev.dst_host));
    chronos_strlcpy(ev.username, username, sizeof(ev.username));
    chronos_strlcpy(ev.endpoint, endpoint, sizeof(ev.endpoint));
    chronos_strlcpy(ev.payload, payload, sizeof(ev.payload));
    chronos_strlcpy(ev.action, action, sizeof(ev.action));
    chronos_strlcpy(ev.sensor, sensor ? sensor->sensor_name : "EDGE-GW-01", sizeof(ev.sensor));
    chronos_strlcpy(ev.signature_hit, sig_hit, sizeof(ev.signature_hit));
    ev.severity = effective_sev;
    ev.risk_delta = total_risk;
    ev.is_anomaly = is_anomaly;
    ring_push(&eng->ring_buffer, &ev);

    /* 5. Segment Tree 60s rolling timeline */
    segtree_record(&eng->seg_tree, now_sec, is_anomaly, effective_risk);

    /* 6. Binary Max-Heap Top-K Threat Actors */
    if (sess) {
        HeapEntry he;
        memset(&he, 0, sizeof(he));
        chronos_strlcpy(he.ip, sess->ip, sizeof(he.ip));
        he.slot_id = sess->slot_id;
        he.risk_score = sess->risk_score;
        he.failed_logins = sess->failed_logins;
        he.sig_hits = sess->sig_hits;
        he.last_seen_ms = sess->last_seen_ms;
        he.is_blocked = sess->is_blocked;
        heap_upsert(&eng->top_k_heap, &he);
    }

    /* 7. Directed Adjacency-List Attack Graph + Tarjan SCC */
    VertexType src_vt = is_lateral ? VTYPE_BOT_NODE : VTYPE_ATTACKER;
    VertexType dst_vt = (strncmp(dst_host, "194.", 4) == 0) ? VTYPE_BOT_NODE : VTYPE_HOST;
    graph_add_edge(&eng->attack_graph, src_ip, src_vt, effective_risk,
                   dst_host, dst_vt, is_lateral ? 85 : 20, action, is_lateral);
    graph_run_tarjan_scc(&eng->attack_graph);
    graph_bfs_reachable(&eng->attack_graph, src_ip, NULL, 0);
    graph_dfs_depth(&eng->attack_graph, src_ip);

    /* 8. Skip List high-severity forensic alert index */
    if (effective_sev >= SEV_HIGH) {
        SecurityAlert al;
        memset(&al, 0, sizeof(al));
        al.alert_id = ++eng->next_alert_id;
        al.timestamp_ms = now_ms;
        chronos_strlcpy(al.src_ip, src_ip, sizeof(al.src_ip));
        chronos_strlcpy(al.dst_host, dst_host, sizeof(al.dst_host));
        chronos_strlcpy(al.rule_name,
                        is_lateral ? "BOTNET_LATERAL_CYCLE" :
                        (hit ? "TRIE_SIGNATURE_MATCH" : "BRUTE_FORCE_VELOCITY"),
                        sizeof(al.rule_name));
        al.severity = effective_sev;
        al.risk_score = effective_risk;
        snprintf(al.summary, sizeof(al.summary), "%s -> %s (%s%s%s)",
                 src_ip, dst_host, action, hit ? ":" : "", hit ? sig_hit : "");
        skiplist_insert(&eng->alert_skiplist, &al);
    }

    /* 9. Auto-quarantine extreme risk actors in Red-Black Tree + Undo stack */
    if (sess && sess->risk_score >= 90 && !sess->is_blocked) {
        char reason[64];
        snprintf(reason, sizeof(reason), "Auto-quarantine (%s)", hit ? sig_hit : action);
        if (rb_insert(&eng->block_tree, src_ip, reason, sess->risk_score, now_ms)) {
            sess->is_blocked = true;
            action_stack_push(&eng->undo_stack, ACT_BLOCK, src_ip, reason, sess->risk_score, now_ms);
            action_stack_clear(&eng->redo_stack);
            /* Reflect block status in Max-Heap */
            HeapEntry he;
            memset(&he, 0, sizeof(he));
            chronos_strlcpy(he.ip, sess->ip, sizeof(he.ip));
            he.slot_id = sess->slot_id;
            he.risk_score = sess->risk_score;
            he.failed_logins = sess->failed_logins;
            he.sig_hits = sess->sig_hits;
            he.last_seen_ms = sess->last_seen_ms;
            he.is_blocked = true;
            heap_upsert(&eng->top_k_heap, &he);
        }
    }

    eng->total_events++;
    if (is_anomaly) eng->total_anomalies++;
    eng->last_pipeline_us = chronos_now_us() - t_pipe0;
}

static void seed_initial_state(SiemEngine *eng) {
    /* Seed clean baseline traffic + 2 quarantined historical IPs so RB-Tree is populated immediately */
    rb_insert(&eng->block_tree, "91.240.118.172", "Historical SSH scanner", 88, chronos_epoch_ms() - 45000);
    rb_insert(&eng->block_tree, "103.145.254.9", "Known Tor exit brute-forcer", 84, chronos_epoch_ms() - 30000);
    rb_insert(&eng->block_tree, "45.95.147.226", "Automated /.env harvester", 81, chronos_epoch_ms() - 15000);

    ingest_event_locked(eng, "10.24.8.14", "API-GATEWAY", "svc_deploy", "/api/v1/health", "GET 200", "AUTH_OK", SEV_INFO, 2, false);
    ingest_event_locked(eng, "10.24.12.77", "K8S-CTRL", "ci_runner", "/api/v1/metrics", "GET 200", "AUTH_OK", SEV_INFO, 3, false);
    ingest_event_locked(eng, "172.16.4.21", "AUTH-PAM", "alice.vance", "/oauth/token", "JWT_ISSUE", "AUTH_OK", SEV_INFO, 2, false);
    ingest_event_locked(eng, "203.0.113.44", "WAF-EDGE", "guest", "/wp-login.php", "POST /wp-login.php", "AUTH_FAIL", SEV_WARN, 16, false);
    ingest_event_locked(eng, "185.220.101.4", "SSH-BASTION", "root", "/ssh/auth", "SSH_KEY_MISS", "AUTH_FAIL", SEV_HIGH, 24, false);
    ingest_event_locked(eng, "198.51.100.19", "API-GATEWAY", "analyst", "/api/v1/users", "GET 200", "AUTH_OK", SEV_INFO, 2, false);
}

bool siem_init(SiemEngine *eng) {
    if (!eng) return false;
    memset(eng, 0, sizeof(*eng));
    chronos_mutex_init(&eng->lock);
    eng->rng_state = 0x51E4CAFEU;
    eng->start_epoch_ms = chronos_epoch_ms();
    chronos_strlcpy(eng->active_mode, "normal", sizeof(eng->active_mode));

    if (!ring_init(&eng->ring_buffer, 128)) return false;
    if (!dq_init(&eng->fail_deque, 128, 12000)) return false;
    cll_init(&eng->sensors);
    cll_add_sensor(&eng->sensors, "EDGE-GW-01", "ZURICH");
    cll_add_sensor(&eng->sensors, "AUTH-PAM-02", "GENEVA");
    cll_add_sensor(&eng->sensors, "WAF-CORE-03", "FRANKFURT");
    cll_add_sensor(&eng->sensors, "K8S-INGRESS-04", "LONDON");
    cll_add_sensor(&eng->sensors, "BASTION-EU-05", "SINGAPORE");

    action_stack_init(&eng->undo_stack);
    action_stack_init(&eng->redo_stack);
    if (!ht_init(&eng->ip_table, 131)) return false;
    if (!trie_init(&eng->sig_trie)) return false;
    trie_seed_defaults(&eng->sig_trie);
    if (!heap_init(&eng->top_k_heap, eng->ip_table.capacity)) return false;
    if (!rb_init(&eng->block_tree)) return false;
    segtree_init(&eng->seg_tree, chronos_epoch_ms() / 1000ULL);
    if (!skiplist_init(&eng->alert_skiplist, 256)) return false;
    graph_init(&eng->attack_graph);

    seed_initial_state(eng);
    return true;
}

void siem_destroy(SiemEngine *eng) {
    if (!eng) return;
    chronos_mutex_lock(&eng->lock);
    ring_free(&eng->ring_buffer);
    clear_failures(eng);
    dq_free(&eng->fail_deque);
    cll_free(&eng->sensors);
    action_stack_free(&eng->undo_stack);
    action_stack_free(&eng->redo_stack);
    ht_free(&eng->ip_table);
    trie_free(&eng->sig_trie);
    heap_free(&eng->top_k_heap);
    rb_free(&eng->block_tree);
    skiplist_free(&eng->alert_skiplist);
    graph_free(&eng->attack_graph);
    chronos_mutex_unlock(&eng->lock);
    chronos_mutex_destroy(&eng->lock);
}

void siem_tick_baseline(SiemEngine *eng) {
    static const char *clean_ips[] = {
        "10.24.8.14", "10.24.12.77", "172.16.4.21", "198.51.100.19", "10.24.99.5"
    };
    static const char *clean_hosts[] = {
        "API-GATEWAY", "K8S-CTRL", "AUTH-PAM", "DB-REPLICA"
    };
    static const char *clean_users[] = {
        "alice.vance", "svc_deploy", "ci_runner", "m.laurent", "telemetry"
    };
    static const char *clean_endpoints[] = {
        "/api/v1/health", "/api/v1/orders", "/oauth/token", "/api/v1/metrics", "/static/manifest.json"
    };

    chronos_mutex_lock(&eng->lock);
    uint32_t r = rng_next(eng);
    if ((r % 10U) < 8U) {
        ingest_event_locked(eng,
                            clean_ips[r % 5U],
                            clean_hosts[(r >> 3) % 4U],
                            clean_users[(r >> 6) % 5U],
                            clean_endpoints[(r >> 9) % 5U],
                            "TLS1.3 OK",
                            "AUTH_OK",
                            SEV_INFO, 2, false);
    } else {
        /* Occasional stray internet scanner probe */
        static const char *probe_ips[] = {"203.0.113.44", "192.0.2.88", "185.220.101.4"};
        static const char *probe_eps[] = {"/wp-admin", "/.env", "/ssh/auth"};
        ingest_event_locked(eng,
                            probe_ips[r % 3U],
                            "WAF-EDGE",
                            "admin",
                            probe_eps[(r >> 4) % 3U],
                            "PROBE_401",
                            "AUTH_FAIL",
                            SEV_WARN, 12, false);
    }
    chronos_mutex_unlock(&eng->lock);
}

void siem_simulate(SiemEngine *eng, const char *mode, JsonBuf *resp_out) {
    if (!eng) return;
    const char *m = (mode && mode[0]) ? mode : "ssh_bruteforce";
    int injected = 0;

    chronos_mutex_lock(&eng->lock);
    chronos_strlcpy(eng->active_mode, m, sizeof(eng->active_mode));

    if (strcmp(m, "reset") == 0 || strcmp(m, "normal") == 0) {
        if (strcmp(m, "reset") == 0) {
            ring_clear(&eng->ring_buffer);
            clear_failures(eng);
            eng->next_event_id = eng->next_alert_id = 0;
            eng->start_epoch_ms = chronos_epoch_ms();
            eng->rng_state = 0x51E4CAFEU;
            eng->sig_trie.total_hits = 0;
            eng->sig_trie.last_hit[0] = 0;
            eng->sig_trie.last_op_us = 0;
            eng->sensors.cursor = eng->sensors.head;
            CLLNode *sensor = eng->sensors.head;
            for (size_t i = 0; i < eng->sensors.count; ++i) {
                sensor->events_ingested = 0;
                sensor = sensor->next;
            }
            action_stack_clear(&eng->undo_stack);
            action_stack_clear(&eng->redo_stack);
            ht_clear(&eng->ip_table);
            heap_clear(&eng->top_k_heap);
            rb_clear(&eng->block_tree);
            segtree_init(&eng->seg_tree, chronos_epoch_ms() / 1000ULL);
            skiplist_clear(&eng->alert_skiplist);
            eng->alert_skiplist.rng_state = 0xC0FFEE42U;
            graph_clear(&eng->attack_graph);
            eng->total_events = 0;
            eng->total_anomalies = 0;
            seed_initial_state(eng);
            injected = 6;
            chronos_strlcpy(eng->active_mode, "normal", sizeof(eng->active_mode));
        } else {
            for (int i = 0; i < 6; i++) {
                ingest_event_locked(eng, "10.24.8.14", "API-GATEWAY", "alice.vance",
                                    "/api/v1/health", "TLS1.3 OK", "AUTH_OK", SEV_INFO, 2, false);
                injected++;
            }
        }
    } else if (strcmp(m, "ssh_bruteforce") == 0) {
        static const char *ssh_ips[] = {"185.220.101.4", "45.155.205.91", "185.220.101.4", "89.248.165.72"};
        static const char *ssh_users[] = {"root", "admin", "oracle", "postgres", "ubnt", "root"};
        for (int i = 0; i < 16; i++) {
            ingest_event_locked(eng,
                                ssh_ips[i % 4],
                                (i % 3 == 0) ? "AUTH-PAM" : "SSH-BASTION",
                                ssh_users[i % 6],
                                "/ssh/pam/password",
                                "pam_unix: auth failure",
                                "AUTH_FAIL",
                                SEV_HIGH, 18, false);
            injected++;
        }
    } else if (strcmp(m, "credential_stuffing") == 0) {
        static const char *cs_ips[] = {"193.142.146.35", "91.132.147.82", "178.128.23.19", "193.142.146.35"};
        static const char *cs_eps[] = {"/wp-login.php", "/api/v1/login", "/.env", "/phpmyadmin", "/xmlrpc.php"};
        static const char *cs_payloads[] = {"' OR 1=1", "password_spray", "UNION SELECT", "token_replay", "../../etc/passwd"};
        for (int i = 0; i < 18; i++) {
            ingest_event_locked(eng,
                                cs_ips[i % 4],
                                (i % 2 == 0) ? "WAF-EDGE" : "API-GATEWAY",
                                (i % 2 == 0) ? "admin" : "finance_ops",
                                cs_eps[i % 5],
                                cs_payloads[i % 5],
                                (i % 3 == 0) ? "SQLI_PROBE" : "AUTH_FAIL",
                                SEV_HIGH, 16, false);
            injected++;
        }
    } else if (strcmp(m, "botnet_ring") == 0) {
        /* Creates directed cycles in the Attack Graph so Tarjan's SCC detects botnet rings */
        ingest_event_locked(eng, "194.26.135.10", "194.26.135.22", "root", "/c2/beacon", "C2_SYNC", "BOT_BEACON", SEV_CRITICAL, 35, true);
        ingest_event_locked(eng, "194.26.135.22", "194.26.135.37", "svc_mesh", "/c2/relay", "LATERAL_SSH", "LATERAL_MOVE", SEV_CRITICAL, 35, true);
        ingest_event_locked(eng, "194.26.135.37", "194.26.135.10", "root", "/c2/heartbeat", "RING_ACK", "BOT_BEACON", SEV_CRITICAL, 30, true);
        ingest_event_locked(eng, "194.26.135.22", "API-GATEWAY", "admin", "/actuator/env", "${jndi:ldap://c2}", "SQLI_PROBE", SEV_CRITICAL, 32, false);
        ingest_event_locked(eng, "194.26.135.37", "DB-PRIMARY", "postgres", "/pg/query", "UNION SELECT", "LATERAL_MOVE", SEV_CRITICAL, 30, true);
        ingest_event_locked(eng, "DB-PRIMARY", "194.26.135.10", "postgres", "/exfil/dump", "EXFIL_STREAM", "BOT_BEACON", SEV_CRITICAL, 25, true);
        injected = 6;
    } else if (strcmp(m, "burst") == 0) {
        static const char *b_ips[] = {"45.155.205.91", "185.220.101.4", "194.26.135.10", "193.142.146.35", "89.248.165.72"};
        static const char *b_eps[] = {"/wp-admin", "/.git/config", "/etc/passwd", "/cgi-bin/luci", "/ssh/auth"};
        static const char *b_pay[] = {"${jndi:ldap://x}", "' OR 1=1", "/bin/sh -c id", "../../etc/shadow", "SSH_BRUTE"};
        for (int i = 0; i < 28; i++) {
            ingest_event_locked(eng,
                                b_ips[i % 5],
                                (i % 2 == 0) ? "SSH-BASTION" : "WAF-EDGE",
                                (i % 3 == 0) ? "root" : "admin",
                                b_eps[i % 5],
                                b_pay[i % 5],
                                (i % 2 == 0) ? "AUTH_FAIL" : "SQLI_PROBE",
                                SEV_CRITICAL, 20, (i % 7 == 0));
            injected++;
        }
    }

    if (resp_out) {
        jbuf_appendf(resp_out,
                     "{\"ok\":true,\"mode\":\"%s\",\"injected\":%d,\"total_events\":%llu,\"pipeline_us\":%.2f}",
                     eng->active_mode, injected,
                     (unsigned long long)eng->total_events, eng->last_pipeline_us);
    }
    chronos_mutex_unlock(&eng->lock);
}

void siem_query_range(SiemEngine *eng, int start_sec, int end_sec, JsonBuf *resp_out) {
    if (!eng || !resp_out) return;
    chronos_mutex_lock(&eng->lock);
    segtree_advance_to(&eng->seg_tree, chronos_epoch_ms() / 1000ULL);
    SegQueryResult qr = segtree_query(&eng->seg_tree, start_sec, end_sec);
    jbuf_appendf(resp_out,
                 "{\"ok\":true,\"start\":%d,\"end\":%d,\"total_events\":%d,"
                 "\"anomaly_events\":%d,\"max_risk\":%d,\"avg_risk\":%.2f,"
                 "\"nodes_visited\":%d,\"latency_us\":%.2f}",
                 qr.start_sec, qr.end_sec, qr.total_events, qr.anomaly_events,
                 qr.max_risk, qr.avg_risk, qr.nodes_visited, qr.latency_us);
    chronos_mutex_unlock(&eng->lock);
}

void siem_eval_rule(SiemEngine *eng, const char *expr, JsonBuf *resp_out) {
    if (!eng || !resp_out) return;
    CompiledExpr ce;
    if (!expr_compile(expr, &ce)) {
        char err_esc[256];
        chronos_json_escape(ce.error, err_esc, sizeof(err_esc));
        jbuf_appendf(resp_out, "{\"ok\":false,\"error\":\"%s\"}", err_esc);
        return;
    }

    chronos_mutex_lock(&eng->lock);
    double t_eval0 = chronos_now_us();

    char postfix_esc[512], preorder_esc[512], inorder_esc[512];
    chronos_json_escape(ce.postfix, postfix_esc, sizeof(postfix_esc));
    chronos_json_escape(ce.preorder, preorder_esc, sizeof(preorder_esc));
    chronos_json_escape(ce.inorder, inorder_esc, sizeof(inorder_esc));

    jbuf_appendf(resp_out,
                 "{\"ok\":true,\"postfix\":\"%s\",\"preorder\":\"%s\",\"inorder\":\"%s\","
                 "\"tree_nodes\":%d,\"compile_us\":%.2f,\"matches\":[",
                 postfix_esc, preorder_esc, inorder_esc, ce.node_count, ce.compile_us);

    int match_count = 0;
    for (size_t i = 0; i < eng->ip_table.capacity; i++) {
        if (eng->ip_table.slots[i].state == SLOT_OCCUPIED) {
            const IPSession *s = &eng->ip_table.slots[i].data;
            ExprEvalContext ctx;
            ctx.fails = (int)s->failed_logins;
            ctx.risk = s->risk_score;
            ctx.hits = (int)s->sig_hits;
            ctx.total = (int)s->total_events;
            ctx.blocked = s->is_blocked ? 1 : 0;

            if (expr_eval_tree(ce.root, &ctx)) {
                if (match_count > 0) jbuf_appendf(resp_out, ",");
                jbuf_appendf(resp_out,
                             "{\"ip\":\"%s\",\"fails\":%llu,\"risk\":%d,\"hits\":%llu,\"total\":%llu,\"blocked\":%s}",
                             s->ip, (unsigned long long)s->failed_logins, s->risk_score,
                             (unsigned long long)s->sig_hits, (unsigned long long)s->total_events,
                             s->is_blocked ? "true" : "false");
                match_count++;
            }
        }
    }
    double eval_us = chronos_now_us() - t_eval0;
    jbuf_appendf(resp_out, "],\"match_count\":%d,\"eval_us\":%.2f}", match_count, eval_us);

    chronos_mutex_unlock(&eng->lock);
    expr_free(&ce);
}

static void sync_ip_block_state_locked(SiemEngine *eng, const char *ip, bool blocked) {
    IPSession *s = ht_find(&eng->ip_table, ip);
    if (s) {
        s->is_blocked = blocked;
        HeapEntry he;
        memset(&he, 0, sizeof(he));
        chronos_strlcpy(he.ip, s->ip, sizeof(he.ip));
        he.slot_id = s->slot_id;
        he.risk_score = s->risk_score;
        he.failed_logins = s->failed_logins;
        he.sig_hits = s->sig_hits;
        he.last_seen_ms = s->last_seen_ms;
        he.is_blocked = blocked;
        heap_upsert(&eng->top_k_heap, &he);
    }
}

void siem_block_ip(SiemEngine *eng, const char *ip, const char *reason, JsonBuf *resp_out) {
    if (!eng || !ip || ip[0] == '\0') {
        if (resp_out) jbuf_appendf(resp_out, "{\"ok\":false,\"error\":\"Missing IP\"}");
        return;
    }
    chronos_mutex_lock(&eng->lock);
    IPSession *s = ht_find(&eng->ip_table, ip);
    int risk = s ? s->risk_score : 75;
    uint64_t ts = chronos_epoch_ms();
    const char *rsn = (reason && reason[0]) ? reason : "Analyst manual quarantine";

    bool inserted = rb_insert(&eng->block_tree, ip, rsn, risk, ts);
    if (inserted) {
        action_stack_push(&eng->undo_stack, ACT_BLOCK, ip, rsn, risk, ts);
        action_stack_clear(&eng->redo_stack);
        sync_ip_block_state_locked(eng, ip, true);
    }
    if (resp_out) {
        jbuf_appendf(resp_out,
                     "{\"ok\":true,\"inserted\":%s,\"ip\":\"%s\",\"rb_nodes\":%zu,\"rotations\":%llu}",
                     inserted ? "true" : "false", ip,
                     eng->block_tree.node_count, (unsigned long long)eng->block_tree.rotations);
    }
    chronos_mutex_unlock(&eng->lock);
}

void siem_unblock_ip(SiemEngine *eng, const char *ip, JsonBuf *resp_out) {
    if (!eng || !ip || ip[0] == '\0') {
        if (resp_out) jbuf_appendf(resp_out, "{\"ok\":false,\"error\":\"Missing IP\"}");
        return;
    }
    chronos_mutex_lock(&eng->lock);
    bool removed = rb_delete(&eng->block_tree, ip);
    if (removed) {
        action_stack_push(&eng->undo_stack, ACT_UNBLOCK, ip, "Analyst unblock", 50, chronos_epoch_ms());
        action_stack_clear(&eng->redo_stack);
        sync_ip_block_state_locked(eng, ip, false);
    }
    if (resp_out) {
        jbuf_appendf(resp_out,
                     "{\"ok\":true,\"removed\":%s,\"ip\":\"%s\",\"rb_nodes\":%zu,\"rotations\":%llu}",
                     removed ? "true" : "false", ip,
                     eng->block_tree.node_count, (unsigned long long)eng->block_tree.rotations);
    }
    chronos_mutex_unlock(&eng->lock);
}

void siem_undo(SiemEngine *eng, JsonBuf *resp_out) {
    if (!eng) return;
    chronos_mutex_lock(&eng->lock);
    ActionNode act;
    if (!action_stack_pop(&eng->undo_stack, &act)) {
        if (resp_out) jbuf_appendf(resp_out, "{\"ok\":false,\"error\":\"Undo stack empty\"}");
        chronos_mutex_unlock(&eng->lock);
        return;
    }

    if (act.kind == ACT_BLOCK) {
        rb_delete(&eng->block_tree, act.ip);
        sync_ip_block_state_locked(eng, act.ip, false);
    } else {
        rb_insert(&eng->block_tree, act.ip, act.reason, act.risk_score, chronos_epoch_ms());
        sync_ip_block_state_locked(eng, act.ip, true);
    }
    action_stack_push(&eng->redo_stack, act.kind, act.ip, act.reason, act.risk_score, act.timestamp_ms);

    if (resp_out) {
        jbuf_appendf(resp_out,
                     "{\"ok\":true,\"undone\":\"%s\",\"ip\":\"%s\",\"undo_depth\":%zu,\"redo_depth\":%zu}",
                     act.kind == ACT_BLOCK ? "UNBLOCK" : "BLOCK",
                     act.ip, eng->undo_stack.count, eng->redo_stack.count);
    }
    chronos_mutex_unlock(&eng->lock);
}

void siem_redo(SiemEngine *eng, JsonBuf *resp_out) {
    if (!eng) return;
    chronos_mutex_lock(&eng->lock);
    ActionNode act;
    if (!action_stack_pop(&eng->redo_stack, &act)) {
        if (resp_out) jbuf_appendf(resp_out, "{\"ok\":false,\"error\":\"Redo stack empty\"}");
        chronos_mutex_unlock(&eng->lock);
        return;
    }

    if (act.kind == ACT_BLOCK) {
        rb_insert(&eng->block_tree, act.ip, act.reason, act.risk_score, chronos_epoch_ms());
        sync_ip_block_state_locked(eng, act.ip, true);
    } else {
        rb_delete(&eng->block_tree, act.ip);
        sync_ip_block_state_locked(eng, act.ip, false);
    }
    action_stack_push(&eng->undo_stack, act.kind, act.ip, act.reason, act.risk_score, act.timestamp_ms);

    if (resp_out) {
        jbuf_appendf(resp_out,
                     "{\"ok\":true,\"redone\":\"%s\",\"ip\":\"%s\",\"undo_depth\":%zu,\"redo_depth\":%zu}",
                     act.kind == ACT_BLOCK ? "BLOCK" : "UNBLOCK",
                     act.ip, eng->undo_stack.count, eng->redo_stack.count);
    }
    chronos_mutex_unlock(&eng->lock);
}

void siem_state_json(SiemEngine *eng, JsonBuf *out) {
    if (!eng || !out) return;
    chronos_mutex_lock(&eng->lock);

    uint64_t now_ms = chronos_epoch_ms();
    segtree_advance_to(&eng->seg_tree, now_ms / 1000ULL);
    update_failures(eng, now_ms, NULL);

    size_t rb_reds = 0, rb_blacks = 0;
    int rb_bh = 0, rb_h = 0;
    rb_stats(&eng->block_tree, &rb_reds, &rb_blacks, &rb_bh, &rb_h);

    SegQueryResult seg_full = segtree_query(&eng->seg_tree, 0, SEGTREE_WINDOW - 1);
    double uptime_s = (double)(now_ms - eng->start_epoch_ms) / 1000.0;
    if (uptime_s < 1.0) uptime_s = 1.0;

    jbuf_appendf(out,
                 "{\"status\":\"CONNECTED\",\"timestamp_ms\":%llu,\"active_mode\":\"%s\","
                 "\"kpis\":{\"total_events\":%llu,\"total_anomalies\":%d,\"anomalies_since_reset\":%llu,"
                 "\"events_per_sec\":%.2f,\"blocked_ips\":%zu,"
                 "\"max_fail_velocity\":%d,\"pipeline_us\":%.2f,\"active_ips\":%zu},",
                 (unsigned long long)now_ms, eng->active_mode,
                 (unsigned long long)eng->total_events,
                 seg_full.anomaly_events, (unsigned long long)eng->total_anomalies,
                 (double)seg_full.total_events / 60.0,
                 eng->block_tree.node_count,
                 dq_max(&eng->fail_deque),
                 eng->last_pipeline_us,
                 eng->ip_table.count);

    /* 1. Ring Buffer recent logs */
    LogEvent logs[40];
    size_t log_n = ring_get_recent(&eng->ring_buffer, logs, 40);
    jbuf_appendf(out, "\"logs\":[");
    for (size_t i = 0; i < log_n; i++) {
        char ep_esc[128], pay_esc[128], sig_esc[128];
        chronos_json_escape(logs[i].endpoint, ep_esc, sizeof(ep_esc));
        chronos_json_escape(logs[i].payload, pay_esc, sizeof(pay_esc));
        chronos_json_escape(logs[i].signature_hit, sig_esc, sizeof(sig_esc));
        if (i > 0) jbuf_appendf(out, ",");
        jbuf_appendf(out,
                     "{\"id\":%llu,\"ts\":%llu,\"src_ip\":\"%s\",\"dst_host\":\"%s\","
                     "\"username\":\"%s\",\"endpoint\":\"%s\",\"payload\":\"%s\","
                     "\"action\":\"%s\",\"sensor\":\"%s\",\"signature\":\"%s\","
                     "\"severity\":%d,\"risk_delta\":%d,\"anomaly\":%s}",
                     (unsigned long long)logs[i].id,
                     (unsigned long long)logs[i].timestamp_ms,
                     logs[i].src_ip, logs[i].dst_host, logs[i].username,
                     ep_esc, pay_esc, logs[i].action, logs[i].sensor,
                     sig_esc, logs[i].severity, logs[i].risk_delta,
                     logs[i].is_anomaly ? "true" : "false");
    }
    jbuf_appendf(out, "],");

    /* 2. Top-K Max-Heap Attackers */
    HeapEntry top_k[10];
    size_t top_n = heap_top_k(&eng->top_k_heap, top_k, 10);
    jbuf_appendf(out, "\"top_attackers\":[");
    for (size_t i = 0; i < top_n; i++) {
        if (i > 0) jbuf_appendf(out, ",");
        jbuf_appendf(out,
                     "{\"ip\":\"%s\",\"risk_score\":%d,\"failed_logins\":%llu,"
                     "\"sig_hits\":%llu,\"blocked\":%s}",
                     top_k[i].ip, top_k[i].risk_score,
                     (unsigned long long)top_k[i].failed_logins,
                     (unsigned long long)top_k[i].sig_hits,
                     top_k[i].is_blocked ? "true" : "false");
    }
    jbuf_appendf(out, "],");

    /* 3. Red-Black Tree Quarantined IPs */
    RBFlatNode rb_nodes[64];
    size_t rb_n = rb_inorder_export(&eng->block_tree, rb_nodes, 64);
    jbuf_appendf(out, "\"quarantine\":[");
    for (size_t i = 0; i < rb_n; i++) {
        char rsn_esc[128];
        chronos_json_escape(rb_nodes[i].reason, rsn_esc, sizeof(rsn_esc));
        if (i > 0) jbuf_appendf(out, ",");
        jbuf_appendf(out,
                     "{\"ip\":\"%s\",\"reason\":\"%s\",\"risk_score\":%d,"
                     "\"blocked_at_ms\":%llu,\"color\":\"%s\",\"depth\":%d}",
                     rb_nodes[i].ip, rsn_esc, rb_nodes[i].risk_score,
                     (unsigned long long)rb_nodes[i].blocked_at_ms,
                     rb_nodes[i].is_red ? "RED" : "BLACK", rb_nodes[i].depth);
    }
    jbuf_appendf(out, "],");

    /* 4. Segment Tree 60s buckets */
    jbuf_appendf(out, "\"segtree_buckets\":[");
    for (int i = 0; i < SEGTREE_WINDOW; i++) {
        if (i > 0) jbuf_appendf(out, ",");
        jbuf_appendf(out, "{\"sec\":%d,\"total\":%d,\"anomalies\":%d,\"max_risk\":%d}",
                     i, segtree_bucket(&eng->seg_tree, i)->total_events,
                     segtree_bucket(&eng->seg_tree, i)->anomaly_events,
                     segtree_bucket(&eng->seg_tree, i)->max_risk);
    }
    jbuf_appendf(out, "],");

    /* 5. Skip List High-Severity Alerts */
    SecurityAlert alerts[24];
    size_t al_n = skiplist_get_latest(&eng->alert_skiplist, alerts, 24);
    jbuf_appendf(out, "\"alerts\":[");
    for (size_t i = 0; i < al_n; i++) {
        char sum_esc[192];
        chronos_json_escape(alerts[i].summary, sum_esc, sizeof(sum_esc));
        if (i > 0) jbuf_appendf(out, ",");
        jbuf_appendf(out,
                     "{\"id\":%llu,\"ts\":%llu,\"src_ip\":\"%s\",\"dst_host\":\"%s\","
                     "\"rule\":\"%s\",\"severity\":%d,\"risk_score\":%d,\"summary\":\"%s\"}",
                     (unsigned long long)alerts[i].alert_id,
                     (unsigned long long)alerts[i].timestamp_ms,
                     alerts[i].src_ip, alerts[i].dst_host, alerts[i].rule_name,
                     alerts[i].severity, alerts[i].risk_score, sum_esc);
    }
    jbuf_appendf(out, "],");

    /* 6. Attack Graph Nodes & Edges + Tarjan SCC clusters */
    jbuf_appendf(out, "\"graph\":{\"nodes\":[");
    for (int i = 0; i < eng->attack_graph.vertex_count; i++) {
        const GraphVertex *v = &eng->attack_graph.vertices[i];
        if (i > 0) jbuf_appendf(out, ",");
        jbuf_appendf(out,
                     "{\"id\":\"%s\",\"type\":\"%s\",\"risk\":%d,\"scc_id\":%d,\"in_cycle\":%s}",
                     v->name,
                     v->type == VTYPE_HOST ? "HOST" : (v->type == VTYPE_BOT_NODE ? "BOT_NODE" : "ATTACKER"),
                     v->risk_score, v->scc_id, v->in_cycle ? "true" : "false");
    }
    jbuf_appendf(out, "],\"edges\":[");
    bool first_e = true;
    for (int i = 0; i < eng->attack_graph.vertex_count; i++) {
        const GraphVertex *v = &eng->attack_graph.vertices[i];
        for (const EdgeNode *e = v->head; e != NULL; e = e->next) {
            if (!first_e) jbuf_appendf(out, ",");
            first_e = false;
            jbuf_appendf(out,
                         "{\"source\":\"%s\",\"target\":\"%s\",\"weight\":%d,\"label\":\"%s\",\"lateral\":%s}",
                         v->name, eng->attack_graph.vertices[e->target].name,
                         e->weight, e->label, e->is_lateral ? "true" : "false");
        }
    }
    jbuf_appendf(out, "]},");

    /* 7. Circular Linked List Sensor Ring */
    jbuf_appendf(out, "\"sensors\":[");
    if (eng->sensors.head) {
        const CLLNode *cur = eng->sensors.head;
        for (size_t i = 0; i < eng->sensors.count; i++) {
            if (i > 0) jbuf_appendf(out, ",");
            jbuf_appendf(out, "{\"name\":\"%s\",\"region\":\"%s\",\"events\":%llu,\"active\":%s}",
                         cur->sensor_name, cur->region,
                         (unsigned long long)cur->events_ingested,
                         (cur == eng->sensors.cursor) ? "true" : "false");
            cur = cur->next;
        }
    }
    jbuf_appendf(out, "],");

    /* 8. DSA X-Ray Telemetry for all 10 C data structures */
    char trie_hit_esc[128];
    chronos_json_escape(eng->sig_trie.last_hit, trie_hit_esc, sizeof(trie_hit_esc));
    jbuf_appendf(out,
                 "\"dsa_xray\":{"
                 "\"ring_buffer\":{\"count\":%zu,\"capacity\":%zu,\"total_enqueued\":%llu,\"overwrites\":%llu,\"last_op_us\":%.2f,\"deque_size\":%zu,\"deque_max\":%d},"
                 "\"linked_lists\":{\"dll_total_nodes\":%zu,\"cll_sensors\":%zu,\"dll_last_us\":%.2f,\"cll_last_us\":%.2f},"
                 "\"stack_expr\":{\"undo_depth\":%zu,\"redo_depth\":%zu,\"last_op_us\":%.2f},"
                 "\"hash_table\":{\"count\":%zu,\"capacity\":%zu,\"collisions\":%llu,\"lookups\":%llu,\"load_factor\":%.4f,\"last_op_us\":%.2f},"
                 "\"trie\":{\"nodes\":%zu,\"patterns\":%zu,\"hits\":%llu,\"last_hit\":\"%s\",\"last_op_us\":%.2f},"
                 "\"max_heap\":{\"size\":%zu,\"capacity\":%zu,\"ops\":%llu,\"last_op_us\":%.2f},"
                 "\"rbtree\":{\"nodes\":%zu,\"red\":%zu,\"black\":%zu,\"black_height\":%d,\"height\":%d,\"rotations\":%llu,\"last_op_us\":%.2f},"
                 "\"segtree\":{\"window\":%d,\"queries\":%llu,\"last_op_us\":%.2f},"
                 "\"skiplist\":{\"nodes\":%zu,\"levels\":%d,\"max_levels\":%d,\"comparisons\":%llu,\"last_op_us\":%.2f},"
                 "\"graph\":{\"vertices\":%d,\"edges\":%d,\"scc_count\":%d,\"botnet_rings\":%d,\"bfs_reachable\":%d,\"dfs_depth\":%d,\"last_op_us\":%.2f}"
                 "}}",
                 eng->ring_buffer.count, eng->ring_buffer.capacity,
                 (unsigned long long)eng->ring_buffer.total_enqueued,
                 (unsigned long long)eng->ring_buffer.overwrites,
                 eng->ring_buffer.last_op_us,
                 eng->fail_deque.count, dq_max(&eng->fail_deque),
                 ht_total_history_nodes(&eng->ip_table), eng->sensors.count,
                 eng->last_dll_us, eng->sensors.last_op_us,
                 eng->undo_stack.count, eng->redo_stack.count, eng->undo_stack.last_op_us,
                 eng->ip_table.count, eng->ip_table.capacity,
                 (unsigned long long)eng->ip_table.collisions,
                 (unsigned long long)eng->ip_table.total_lookups,
                 ht_load_factor(&eng->ip_table), eng->ip_table.last_op_us,
                 eng->sig_trie.node_count, eng->sig_trie.pattern_count,
                 (unsigned long long)eng->sig_trie.total_hits,
                 trie_hit_esc, eng->sig_trie.last_op_us,
                 eng->top_k_heap.size, eng->top_k_heap.capacity,
                 (unsigned long long)eng->top_k_heap.heap_ops, eng->top_k_heap.last_op_us,
                 eng->block_tree.node_count, rb_reds, rb_blacks, rb_bh, rb_h,
                 (unsigned long long)eng->block_tree.rotations, eng->block_tree.last_op_us,
                 SEGTREE_WINDOW, (unsigned long long)eng->seg_tree.total_queries, eng->seg_tree.last_op_us,
                 eng->alert_skiplist.node_count, eng->alert_skiplist.current_level, SKIPLIST_MAX_LEVEL,
                 (unsigned long long)eng->alert_skiplist.comparisons, eng->alert_skiplist.last_op_us,
                 eng->attack_graph.vertex_count, eng->attack_graph.edge_count,
                 eng->attack_graph.scc_count, eng->attack_graph.cyclic_scc_count,
                 eng->attack_graph.bfs_reachable_last, eng->attack_graph.dfs_depth_last,
                 eng->attack_graph.last_op_us);

    chronos_mutex_unlock(&eng->lock);
}
