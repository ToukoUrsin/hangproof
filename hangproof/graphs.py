"""Two graph searches the pump search needs, on any graph given as a function.

Both are iterative (a recursive search would overflow Python's stack on a
long pattern) and spend from the analysis budget as they go.
"""
from __future__ import annotations

from collections import deque

from .budget import Budget


def shortest_path(source, goal, neighbours, limit: int,
                  budget: Budget) -> tuple[int, ...] | None:
    """Breadth-first search for the shortest word leading from source to goal,
    as one character set per step; neighbours(state) yields (character set,
    next state). None when goal is not found within limit states."""
    parents = {source: None}
    queue = deque([source])
    while queue:
        budget.check()
        state = queue.popleft()
        if state == goal:
            letters = []
            while parents[state] is not None:
                state, mask = parents[state]
                letters.append(mask)
            return tuple(reversed(letters))
        for mask, nxt in neighbours(state):
            if nxt not in parents:
                if len(parents) >= limit:
                    return None
                parents[nxt] = (state, mask)
                queue.append(nxt)
    return None


def components(nodes, successors, budget: Budget) -> list[list]:
    """Strongly connected components (iterative Tarjan, so deep automata cannot
    overflow the stack), sinks first."""
    index, low, on_stack, stack, found = {}, {}, set(), [], []

    def visit(node):
        following = list(successors(node))
        budget.spend(1 + len(following))
        return iter(following)

    for root in nodes:
        if root in index:
            continue
        index[root] = low[root] = len(index)
        stack.append(root)
        on_stack.add(root)
        work = [(root, visit(root))]
        while work:
            node, pending = work[-1]
            for nxt in pending:
                if nxt not in index:
                    index[nxt] = low[nxt] = len(index)
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, visit(nxt)))
                    break
                if nxt in on_stack:
                    low[node] = min(low[node], index[nxt])
            else:
                work.pop()
                if work:
                    parent = work[-1][0]
                    low[parent] = min(low[parent], low[node])
                if low[node] == index[node]:
                    component = []
                    while True:
                        member = stack.pop()
                        on_stack.discard(member)
                        component.append(member)
                        if member == node:
                            break
                    found.append(component)
    return found
