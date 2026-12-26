#include "shapes.h"

struct opaque {
    node *head;
    const_holder *held;
    function_type *callback;
    signal_like *signals;
};

int count_nodes(struct opaque *opaque) {
    int count = 0;
    for (node *cursor = opaque->head; cursor; cursor = cursor->next) {
        count++;
    }
    return count + opaque->held->counter;
}

int undeclared_in_library(const struct node *node) { return node->flags; }
