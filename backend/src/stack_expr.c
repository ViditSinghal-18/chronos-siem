#include "stack_expr.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>

void action_stack_init(ActionStack *s) {
    if (!s) return;
    s->top = NULL;
    s->count = 0;
    s->last_op_us = 0.0;
}

void action_stack_free(ActionStack *s) {
    action_stack_clear(s);
}

void action_stack_clear(ActionStack *s) {
    if (!s) return;
    ActionNode *cur = s->top;
    while (cur) {
        ActionNode *next = cur->next;
        free(cur);
        cur = next;
    }
    s->top = NULL;
    s->count = 0;
}

bool action_stack_push(ActionStack *s, ActionKind kind, const char *ip, const char *reason, int risk_score, uint64_t ts) {
    if (!s || !ip) return false;
    double t0 = chronos_now_us();
    ActionNode *node = (ActionNode *)calloc(1, sizeof(ActionNode));
    if (!node) return false;
    node->kind = kind;
    chronos_strlcpy(node->ip, ip, sizeof(node->ip));
    chronos_strlcpy(node->reason, reason ? reason : "Manual action", sizeof(node->reason));
    node->risk_score = risk_score;
    node->timestamp_ms = ts;
    node->next = s->top;
    s->top = node;
    s->count++;
    s->last_op_us = chronos_now_us() - t0;
    return true;
}

bool action_stack_pop(ActionStack *s, ActionNode *out) {
    if (!s || !s->top) return false;
    double t0 = chronos_now_us();
    ActionNode *node = s->top;
    if (out) {
        *out = *node;
        out->next = NULL;
    }
    s->top = node->next;
    free(node);
    s->count--;
    s->last_op_us = chronos_now_us() - t0;
    return true;
}

/* ---- Infix-to-Postfix & Expression Tree ---- */

typedef struct {
    ExprTokType type;
    char text[32];
    int num_val;
    CmpOp cmp_op;
} Token;

static int tok_precedence(ExprTokType t) {
    switch (t) {
        case TOK_OR:  return 1;
        case TOK_AND: return 2;
        case TOK_CMP: return 3;
        default:      return 0;
    }
}

static bool tokenize_expr(const char *s, Token *tokens, int max_tokens, int *out_count, char *err, size_t err_sz) {
    int n = 0;
    size_t i = 0;
    size_t len = strlen(s);

    while (i < len) {
        char c = s[i];
        if (isspace((unsigned char)c)) {
            i++;
            continue;
        }
        if (n >= max_tokens) {
            chronos_strlcpy(err, "Expression exceeds max token limit", err_sz);
            return false;
        }
        if (c == '(') {
            tokens[n].type = TOK_LPAREN;
            chronos_strlcpy(tokens[n].text, "(", 32);
            n++; i++;
        } else if (c == ')') {
            tokens[n].type = TOK_RPAREN;
            chronos_strlcpy(tokens[n].text, ")", 32);
            n++; i++;
        } else if (c == '&') {
            tokens[n].type = TOK_AND;
            chronos_strlcpy(tokens[n].text, "&", 32);
            n++;
            i += (i + 1 < len && s[i + 1] == '&') ? 2 : 1;
        } else if (c == '|') {
            tokens[n].type = TOK_OR;
            chronos_strlcpy(tokens[n].text, "|", 32);
            n++;
            i += (i + 1 < len && s[i + 1] == '|') ? 2 : 1;
        } else if (c == '>' || c == '<' || c == '=' || c == '!') {
            tokens[n].type = TOK_CMP;
            if (i + 1 < len && s[i + 1] == '=') {
                if (c == '>') { tokens[n].cmp_op = CMP_GE; chronos_strlcpy(tokens[n].text, ">=", 32); }
                else if (c == '<') { tokens[n].cmp_op = CMP_LE; chronos_strlcpy(tokens[n].text, "<=", 32); }
                else if (c == '=') { tokens[n].cmp_op = CMP_EQ; chronos_strlcpy(tokens[n].text, "==", 32); }
                else { tokens[n].cmp_op = CMP_NE; chronos_strlcpy(tokens[n].text, "!=", 32); }
                i += 2;
            } else {
                if (c == '>') { tokens[n].cmp_op = CMP_GT; chronos_strlcpy(tokens[n].text, ">", 32); }
                else if (c == '<') { tokens[n].cmp_op = CMP_LT; chronos_strlcpy(tokens[n].text, "<", 32); }
                else if (c == '=') { tokens[n].cmp_op = CMP_EQ; chronos_strlcpy(tokens[n].text, "==", 32); }
                else {
                    chronos_strlcpy(err, "Unexpected '!' operator (use !=)", err_sz);
                    return false;
                }
                i += 1;
            }
            n++;
        } else if (isdigit((unsigned char)c)) {
            int val = 0;
            size_t start = i;
            while (i < len && isdigit((unsigned char)s[i])) {
                val = val * 10 + (s[i] - '0');
                i++;
            }
            tokens[n].type = TOK_NUM;
            tokens[n].num_val = val;
            size_t tlen = i - start;
            if (tlen >= 31) tlen = 31;
            memcpy(tokens[n].text, s + start, tlen);
            tokens[n].text[tlen] = '\0';
            n++;
        } else if (isalpha((unsigned char)c) || c == '_') {
            size_t start = i;
            while (i < len && (isalnum((unsigned char)s[i]) || s[i] == '_')) {
                i++;
            }
            size_t tlen = i - start;
            char word[32];
            if (tlen >= sizeof(word)) tlen = sizeof(word) - 1;
            for (size_t k = 0; k < tlen; k++) {
                word[k] = (char)tolower((unsigned char)s[start + k]);
            }
            word[tlen] = '\0';

            if (strcmp(word, "and") == 0) {
                tokens[n].type = TOK_AND;
                chronos_strlcpy(tokens[n].text, "&", 32);
            } else if (strcmp(word, "or") == 0) {
                tokens[n].type = TOK_OR;
                chronos_strlcpy(tokens[n].text, "|", 32);
            } else {
                tokens[n].type = TOK_VAR;
                chronos_strlcpy(tokens[n].text, word, 32);
            }
            n++;
        } else {
            snprintf(err, err_sz, "Invalid character '%c' in rule expression", c);
            return false;
        }
    }

    if (n == 0) {
        chronos_strlcpy(err, "Empty expression", err_sz);
        return false;
    }
    *out_count = n;
    return true;
}

static void free_expr_node(ExprNode *node) {
    if (!node) return;
    free_expr_node(node->left);
    free_expr_node(node->right);
    free(node);
}

static int count_expr_nodes(const ExprNode *node) {
    if (!node) return 0;
    return 1 + count_expr_nodes(node->left) + count_expr_nodes(node->right);
}

static void append_str(char *buf, size_t buf_sz, const char *piece) {
    size_t cur = strlen(buf);
    if (cur > 0 && cur + 1 < buf_sz) {
        buf[cur++] = ' ';
        buf[cur] = '\0';
    }
    if (cur < buf_sz) {
        chronos_strlcpy(buf + cur, piece, buf_sz - cur);
    }
}

static void build_preorder(const ExprNode *node, char *buf, size_t sz) {
    if (!node) return;
    append_str(buf, sz, node->text);
    build_preorder(node->left, buf, sz);
    build_preorder(node->right, buf, sz);
}

static void build_inorder(const ExprNode *node, char *buf, size_t sz) {
    if (!node) return;
    bool paren = (node->type == TOK_AND || node->type == TOK_OR);
    if (paren) append_str(buf, sz, "(");
    build_inorder(node->left, buf, sz);
    append_str(buf, sz, node->text);
    build_inorder(node->right, buf, sz);
    if (paren) append_str(buf, sz, ")");
}

bool expr_compile(const char *infix, CompiledExpr *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!infix) {
        chronos_strlcpy(out->error, "Null expression", sizeof(out->error));
        return false;
    }

    double t0 = chronos_now_us();

    Token tokens[128];
    int tok_count = 0;
    if (!tokenize_expr(infix, tokens, 128, &tok_count, out->error, sizeof(out->error))) {
        return false;
    }

    /* Shunting-yard Infix -> Postfix using operator stack */
    Token op_stack[128];
    int op_top = -1;
    Token postfix[128];
    int post_count = 0;

    for (int i = 0; i < tok_count; i++) {
        Token t = tokens[i];
        if (t.type == TOK_VAR || t.type == TOK_NUM) {
            postfix[post_count++] = t;
        } else if (t.type == TOK_LPAREN) {
            op_stack[++op_top] = t;
        } else if (t.type == TOK_RPAREN) {
            bool found_lparen = false;
            while (op_top >= 0) {
                if (op_stack[op_top].type == TOK_LPAREN) {
                    op_top--;
                    found_lparen = true;
                    break;
                }
                postfix[post_count++] = op_stack[op_top--];
            }
            if (!found_lparen) {
                chronos_strlcpy(out->error, "Mismatched parentheses ')'", sizeof(out->error));
                return false;
            }
        } else {
            while (op_top >= 0 && op_stack[op_top].type != TOK_LPAREN &&
                   tok_precedence(op_stack[op_top].type) >= tok_precedence(t.type)) {
                postfix[post_count++] = op_stack[op_top--];
            }
            op_stack[++op_top] = t;
        }
    }

    while (op_top >= 0) {
        if (op_stack[op_top].type == TOK_LPAREN) {
            chronos_strlcpy(out->error, "Mismatched parentheses '('", sizeof(out->error));
            return false;
        }
        postfix[post_count++] = op_stack[op_top--];
    }

    for (int i = 0; i < post_count; i++) {
        append_str(out->postfix, sizeof(out->postfix), postfix[i].text);
    }

    /* Build Expression Tree from Postfix using node stack */
    ExprNode *node_stack[128];
    int ntop = -1;

    for (int i = 0; i < post_count; i++) {
        Token t = postfix[i];
        ExprNode *node = (ExprNode *)calloc(1, sizeof(ExprNode));
        if (!node) {
            while (ntop >= 0) free_expr_node(node_stack[ntop--]);
            chronos_strlcpy(out->error, "Out of memory", sizeof(out->error));
            return false;
        }
        node->type = t.type;
        chronos_strlcpy(node->text, t.text, sizeof(node->text));
        node->num_val = t.num_val;
        node->cmp_op = t.cmp_op;

        if (t.type == TOK_VAR || t.type == TOK_NUM) {
            node_stack[++ntop] = node;
        } else {
            if (ntop < 1) {
                free_expr_node(node);
                while (ntop >= 0) free_expr_node(node_stack[ntop--]);
                chronos_strlcpy(out->error, "Malformed binary expression", sizeof(out->error));
                return false;
            }
            node->right = node_stack[ntop--];
            node->left = node_stack[ntop--];
            node_stack[++ntop] = node;
        }
    }

    if (ntop != 0) {
        while (ntop >= 0) free_expr_node(node_stack[ntop--]);
        chronos_strlcpy(out->error, "Incomplete expression (missing operator)", sizeof(out->error));
        return false;
    }

    out->root = node_stack[0];
    out->valid = true;
    out->node_count = count_expr_nodes(out->root);
    build_preorder(out->root, out->preorder, sizeof(out->preorder));
    build_inorder(out->root, out->inorder, sizeof(out->inorder));
    out->compile_us = chronos_now_us() - t0;
    return true;
}

void expr_free(CompiledExpr *ce) {
    if (!ce) return;
    free_expr_node(ce->root);
    ce->root = NULL;
    ce->valid = false;
}

int expr_eval_value(const ExprNode *node, const ExprEvalContext *ctx) {
    if (!node || !ctx) return 0;
    switch (node->type) {
        case TOK_NUM:
            return node->num_val;
        case TOK_VAR:
            if (strcmp(node->text, "fails") == 0) return ctx->fails;
            if (strcmp(node->text, "risk") == 0) return ctx->risk;
            if (strcmp(node->text, "hits") == 0) return ctx->hits;
            if (strcmp(node->text, "total") == 0) return ctx->total;
            if (strcmp(node->text, "blocked") == 0) return ctx->blocked;
            return 0;
        case TOK_CMP: {
            int l = expr_eval_value(node->left, ctx);
            int r = expr_eval_value(node->right, ctx);
            switch (node->cmp_op) {
                case CMP_GT: return l > r ? 1 : 0;
                case CMP_GE: return l >= r ? 1 : 0;
                case CMP_LT: return l < r ? 1 : 0;
                case CMP_LE: return l <= r ? 1 : 0;
                case CMP_EQ: return l == r ? 1 : 0;
                case CMP_NE: return l != r ? 1 : 0;
            }
            return 0;
        }
        case TOK_AND:
            return (expr_eval_value(node->left, ctx) != 0 &&
                    expr_eval_value(node->right, ctx) != 0) ? 1 : 0;
        case TOK_OR:
            return (expr_eval_value(node->left, ctx) != 0 ||
                    expr_eval_value(node->right, ctx) != 0) ? 1 : 0;
        default:
            return 0;
    }
}

bool expr_eval_tree(const ExprNode *node, const ExprEvalContext *ctx) {
    return expr_eval_value(node, ctx) != 0;
}
