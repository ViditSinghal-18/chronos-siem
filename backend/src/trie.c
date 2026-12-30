#include "trie.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

static TrieNode *trie_new_node(SignatureTrie *t) {
    TrieNode *n = (TrieNode *)calloc(1, sizeof(TrieNode));
    if (n && t) {
        t->node_count++;
    }
    return n;
}

static void trie_free_node(TrieNode *n) {
    if (!n) return;
    for (int i = 0; i < TRIE_ALPHA; i++) {
        if (n->children[i]) {
            trie_free_node(n->children[i]);
        }
    }
    free(n);
}

bool trie_init(SignatureTrie *t) {
    if (!t) return false;
    t->node_count = 0;
    t->pattern_count = 0;
    t->total_hits = 0;
    t->last_hit[0] = '\0';
    t->last_op_us = 0.0;
    t->root = trie_new_node(t);
    return t->root != NULL;
}

void trie_free(SignatureTrie *t) {
    if (!t) return;
    trie_free_node(t->root);
    t->root = NULL;
    t->node_count = 0;
    t->pattern_count = 0;
}

static int char_idx(char c) {
    unsigned char uc = (unsigned char)tolower((unsigned char)c);
    if (uc < 32 || uc >= 127) return -1;
    return (int)(uc - 32);
}

bool trie_insert(SignatureTrie *t, const char *pattern, const char *category, int risk_weight) {
    if (!t || !t->root || !pattern || pattern[0] == '\0') return false;
    double t0 = chronos_now_us();

    TrieNode *cur = t->root;
    for (size_t i = 0; pattern[i] != '\0'; i++) {
        int idx = char_idx(pattern[i]);
        if (idx < 0) continue;
        if (!cur->children[idx]) {
            cur->children[idx] = trie_new_node(t);
            if (!cur->children[idx]) return false;
        }
        cur = cur->children[idx];
    }

    if (!cur->is_terminal) {
        cur->is_terminal = true;
        t->pattern_count++;
    }
    cur->risk_weight = risk_weight;
    chronos_strlcpy(cur->category, category ? category : "SIG", sizeof(cur->category));
    chronos_strlcpy(cur->pattern, pattern, sizeof(cur->pattern));

    t->last_op_us = chronos_now_us() - t0;
    return true;
}

bool trie_scan(SignatureTrie *t, const char *text, char *matched_out, size_t matched_sz, int *risk_out) {
    if (!t || !t->root || !text || text[0] == '\0') return false;
    double t0 = chronos_now_us();

    bool found = false;
    int best_risk = 0;
    char best_pat[64] = {0};

    for (size_t start = 0; text[start] != '\0'; start++) {
        TrieNode *cur = t->root;
        for (size_t j = start; text[j] != '\0'; j++) {
            int idx = char_idx(text[j]);
            if (idx < 0 || !cur->children[idx]) break;
            cur = cur->children[idx];
            if (cur->is_terminal && cur->risk_weight >= best_risk) {
                found = true;
                best_risk = cur->risk_weight;
                chronos_strlcpy(best_pat, cur->pattern, sizeof(best_pat));
            }
        }
    }

    if (found) {
        t->total_hits++;
        chronos_strlcpy(t->last_hit, best_pat, sizeof(t->last_hit));
        if (matched_out && matched_sz > 0) {
            chronos_strlcpy(matched_out, best_pat, matched_sz);
        }
        if (risk_out) *risk_out = best_risk;
    }

    t->last_op_us = chronos_now_us() - t0;
    return found;
}

void trie_seed_defaults(SignatureTrie *t) {
    if (!t) return;
    /* Malicious URL endpoints */
    trie_insert(t, "/wp-admin", "URL_PROBE", 28);
    trie_insert(t, "/wp-login.php", "URL_PROBE", 30);
    trie_insert(t, "/phpmyadmin", "URL_PROBE", 32);
    trie_insert(t, "/.env", "SECRET_SCAN", 40);
    trie_insert(t, "/.git/config", "SECRET_SCAN", 38);
    trie_insert(t, "/cgi-bin/", "EXPLOIT_SCAN", 35);
    trie_insert(t, "/xmlrpc.php", "BRUTE_AMP", 26);
    trie_insert(t, "/actuator/env", "SECRET_SCAN", 36);
    trie_insert(t, "/etc/passwd", "LFI_PROBE", 45);

    /* High-risk SSH/Auth usernames */
    trie_insert(t, "root", "PRIV_USER", 24);
    trie_insert(t, "admin", "PRIV_USER", 20);
    trie_insert(t, "oracle", "SVC_USER", 22);
    trie_insert(t, "postgres", "SVC_USER", 22);
    trie_insert(t, "ubnt", "IOT_BOT", 28);
    trie_insert(t, "support", "IOT_BOT", 22);

    /* Attack payload prefixes */
    trie_insert(t, "' OR 1=1", "SQLI", 48);
    trie_insert(t, "UNION SELECT", "SQLI", 50);
    trie_insert(t, "../../", "PATH_TRAV", 42);
    trie_insert(t, "${jndi:", "JNDI_RCE", 55);
    trie_insert(t, "<script>", "XSS", 35);
    trie_insert(t, "/bin/sh", "CMD_INJ", 50);
    trie_insert(t, "cmd.exe", "CMD_INJ", 48);
}
