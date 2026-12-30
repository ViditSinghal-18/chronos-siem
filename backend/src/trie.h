#ifndef CHRONOS_TRIE_H
#define CHRONOS_TRIE_H

#include "common.h"

#define TRIE_ALPHA 96 /* Printable ASCII 32..127 */

/* Unit V: Trie indexing malicious URLs, SSH usernames, and attack payload prefixes */
typedef struct TrieNode {
    struct TrieNode *children[TRIE_ALPHA];
    bool is_terminal;
    int risk_weight;
    char category[24];
    char pattern[64];
} TrieNode;

typedef struct {
    TrieNode *root;
    size_t node_count;
    size_t pattern_count;
    uint64_t total_hits;
    char last_hit[64];
    double last_op_us;
} SignatureTrie;

bool trie_init(SignatureTrie *t);
void trie_free(SignatureTrie *t);
void trie_seed_defaults(SignatureTrie *t);
bool trie_insert(SignatureTrie *t, const char *pattern, const char *category, int risk_weight);
/* Checks if text contains or starts with any indexed malicious pattern in O(len(text)) */
bool trie_scan(SignatureTrie *t, const char *text, char *matched_out, size_t matched_sz, int *risk_out);

#endif /* CHRONOS_TRIE_H */
