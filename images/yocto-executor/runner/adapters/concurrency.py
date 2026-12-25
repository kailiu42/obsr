# SPDX-License-Identifier: GPL-2.0-only
"""Retain resource provenance when the BitBake parser expands an assignment."""

from bb.parse.ast import DataNode


CONCURRENCY = {"BB_NUMBER_THREADS", "PARALLEL_MAKE"}
CANDIDATES = "__obsr_immediate_inputs"
_COMPOUND = ("append", "prepend", "postdot", "predot")
_EVALUATE = DataNode.eval


class _ResourceValue(str):
    """Keep provenance on the stored value, not on overwritten assignments."""

    def __new__(cls, value, resources):
        result = super().__new__(cls, value)
        result.resources = resources
        return result

    def __getnewargs__(self):
        return str(self), self.resources

    def __add__(self, other):
        return _ResourceValue(super().__add__(other), self.resources | _resources(other))

    def __radd__(self, other):
        return _ResourceValue(other + str(self), _resources(other) | self.resources)


def _resources(value):
    return value.resources if isinstance(value, _ResourceValue) else frozenset()


def _capture_expansion(data, expand, text, name):
    """Observe the actual reads, including indirect reads and inline Python."""
    reads = set()
    get_var_flag, expand_with_refs = data.getVarFlag, data.expandWithRefs

    def get(var, flag, expand=True, noweakdefault=False, parsing=False, retparser=False):
        result = get_var_flag(var, flag, expand, noweakdefault, parsing, retparser)
        value = result[0] if retparser else result
        if flag == "_content" and var in CONCURRENCY and value:
            reads.add(var)
        reads.update(_resources(value))
        return result

    def with_refs(value, var):
        # Expansion may turn a tagged string back into an ordinary string.
        reads.update(_resources(value))
        return expand_with_refs(value, var)

    data.getVarFlag, data.expandWithRefs = get, with_refs
    try:
        value = expand(text, name)
    finally:
        del data.getVarFlag, data.expandWithRefs
    return _ResourceValue(value, frozenset(reads)) if reads else value


def _keep_compound_input(node, data, key, flag):
    resources = _resources(node.getFunc(key, data))
    if not resources:
        return _EVALUATE(node, data)
    # The upstream parser formats +=, =+, .= and =. into plain strings.
    # Keep the old value's provenance when those operations retain its text.
    setter = "setVarFlag" if flag else "setVar"
    assign = getattr(data, setter)

    def tagged(var, *args, **kwargs):
        if flag and args[0] != flag:  # An export flag is set separately.
            return assign(var, *args, **kwargs)
        value = _ResourceValue(args[-1], resources)
        return assign(var, *args[:-1], value, **kwargs)

    setattr(data, setter, tagged)
    try:
        return _EVALUATE(node, data)
    finally:
        delattr(data, setter)


def _tracked(node, data):
    fields = node.groupd
    key, flag = fields["var"], fields.get("flag")
    if fields.get("colon") is not None and "${" in fields["value"]:
        # Both pinned parsers expand := using a temporary DataSmart copy.
        create_copy = data.createCopy

        def copy_for_assignment():
            temporary = create_copy()
            expand = temporary.expand

            def immediate(text, name=None):
                del temporary.expand
                value = _capture_expansion(temporary, expand, text, name)
                if _resources(value):
                    candidates = data.getVar(CANDIDATES, False) or frozenset()
                    if (key, flag) not in candidates:
                        data.setVar(CANDIDATES, candidates | {(key, flag)})
                return value

            temporary.expand = immediate
            return temporary

        data.createCopy = copy_for_assignment
        try:
            return _EVALUATE(node, data)
        finally:
            del data.createCopy
    if (any(fields.get(op) is not None for op in _COMPOUND)
            and (key, flag) in (data.getVar(CANDIDATES, False) or ())):
        return _keep_compound_input(node, data, key, flag)
    return _EVALUATE(node, data)


def install_immediate_tracking():
    DataNode.eval = _tracked


def signed_immediate_inputs(data, values):
    """Resolve the surviving assignments against BitBake's basehash inputs."""
    result = {}
    for key, flag in data.getVar(CANDIDATES, False) or ():
        key = data.expand(key)
        if flag:
            names = (f"{key}[{flag}]",)
            if flag == "vardepvalue":
                names += (key,)
        else:
            base = key.split(":", 1)[0]
            names = (key, base) if base != key else (key,)
        for name in names:
            if name not in values or name in result:
                continue
            if name.endswith("]"):
                var, varflag = name[:-1].rsplit("[", 1)
                value = data.getVarFlag(var, varflag, False)
            else:
                value = data.getVarFlag(name, "vardepvalue", False)
                if value is None:
                    value = data.getVar(name, False)
            if resources := _resources(value):
                result[name] = resources
    return result
