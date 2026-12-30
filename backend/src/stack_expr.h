#ifndef CHRONOS_STACK_EXPR_H
#define CHRONOS_STACK_EXPR_H

#include "common.h"

/* Unit II: Linked-list Stack for Analyst Undo/Redo IP-ban actions */
typedef enum {
    ACT_BLOCK = 1,
    ACT_UNBLOCK = 2
} ActionKind;

typedef struct ActionNode {
    ActionKind kind;
    char ip[32];
    char reason[64];
    int risk_score;
    uint64_t timestamp_ms;
    struct ActionNode *next;
} ActionNode;

typedef struct {
    ActionNode *top;
    size_t count;
    double last_op_us;
} ActionStack;

void action_stack_init(ActionStack *s);
void action_stack_free(ActionStack *s);
void action_stack_clear(ActionStack *s);
bool action_stack_push(ActionStack *s, ActionKind kind, const char *ip, const char *reason, int risk_score, uint64_t ts);
bool action_stack_pop(ActionStack *s, ActionNode *out);

/* Unit II & IV: Infix-to-Postfix Converter & Expression Tree Evaluator */
typedef enum {
    TOK_VAR,
    TOK_NUM,
    TOK_CMP,     /* >, >=, <, <=, ==, != */
    TOK_AND,     /* & or && */
    TOK_OR,      /* | or || */
    TOK_LPAREN,
    TOK_RPAREN
} ExprTokType;

typedef enum {
    CMP_GT,
    CMP_GE,
    CMP_LT,
    CMP_LE,
    CMP_EQ,
    CMP_NE
} CmpOp;

typedef struct ExprNode {
    ExprTokType type;
    char text[32];
    int num_val;
    CmpOp cmp_op;
    struct ExprNode *left;
    struct ExprNode *right;
} ExprNode;

typedef struct {
    int fails;
    int risk;
    int hits;
    int total;
    int blocked;
} ExprEvalContext;

typedef struct {
    bool valid;
    char error[128];
    char postfix[256];
    char preorder[256];
    char inorder[256];
    int node_count;
    double compile_us;
    double eval_us;
    ExprNode *root;
} CompiledExpr;

bool expr_compile(const char *infix, CompiledExpr *out);
void expr_free(CompiledExpr *ce);
bool expr_eval_tree(const ExprNode *node, const ExprEvalContext *ctx);
int expr_eval_value(const ExprNode *node, const ExprEvalContext *ctx);

#endif /* CHRONOS_STACK_EXPR_H */
