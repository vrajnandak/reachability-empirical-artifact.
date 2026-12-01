"""Tree-sitter Python parser.

Tier 2 additions:
  - FunctionDef.decorators        : list of decorator expression strings
  - CallSite.kwargs_present       : list of kwarg names at the call site
  - ParsedModule.class_attr_assigns: self.X = <expr> from __init__ bodies
  - ParsedModule.getattr_aliases  : local_name = getattr(<module>, "<const>")

These richer fields drive class-aware resolution, dynamic-dispatch handling,
and argument-aware sink matching downstream.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from tree_sitter_languages import get_parser


@dataclass
class ImportRecord:
    module: str
    alias: str | None
    names: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class FunctionDef:
    qualname: str
    name: str
    start: int
    end: int
    decorators: list[str] = field(default_factory=list)
    parameters: list[str] = field(default_factory=list)


@dataclass
class CallSite:
    caller_qualname: str
    callee_expr: str
    line: int
    kwargs_present: list[str] = field(default_factory=list)
    positional_args: list[str] = field(default_factory=list)
    keyword_args: dict[str, str] = field(default_factory=dict)


@dataclass
class FunctionReturn:
    """A return expression associated with its containing function."""
    scope_qualname: str
    rhs_expr: str


@dataclass
class ClassAttrAssign:
    """A `self.X = <expr>` statement inside a class's __init__.

    `class_qualname` is the dotted class path (module.ClassName).
    `rhs_expr` is the textual right-hand-side, resolved later by call_graph.
    """
    class_qualname: str
    attr: str
    rhs_expr: str


@dataclass
class GetattrAlias:
    """A `local = getattr(<module_or_name>, "<const>")` assignment.

    Tier 2 only handles string-literal attribute names.
    """
    scope_qualname: str
    local_name: str
    base: str
    attr: str


@dataclass
class LocalVarAssign:
    """A function-scope assignment of the form `name = <Callable>(...)`.

    Used to resolve later `name.method(...)` calls back to `<Callable>.method`.
    Only single-Name callable RHS is tracked (no nested attribute access).
    Example: `t = Template(x)` records ("module.fn", "t", "Template").
    """
    scope_qualname: str
    local_name: str
    callee_name: str


@dataclass
class CallableAlias:
    scope_qualname: str
    local_name: str
    rhs_expr: str
    bound_kwargs: list[str] = field(default_factory=list)


@dataclass
class ParsedModule:
    path: Path
    module: str
    imports: list[ImportRecord] = field(default_factory=list)
    functions: list[FunctionDef] = field(default_factory=list)
    calls: list[CallSite] = field(default_factory=list)
    function_returns: list[FunctionReturn] = field(default_factory=list)
    class_attr_assigns: list[ClassAttrAssign] = field(default_factory=list)
    getattr_aliases: list[GetattrAlias] = field(default_factory=list)
    local_var_assigns: list[LocalVarAssign] = field(default_factory=list)
    callable_aliases: list[CallableAlias] = field(default_factory=list)


_parser = get_parser("python")


def _text(node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _module_name_for(path: Path, root: Path) -> str:
    rel = path.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else path.stem


def parse_file(path: Path, root: Path) -> ParsedModule:
    src = path.read_bytes()
    tree = _parser.parse(src)
    module = _module_name_for(path, root)
    pm = ParsedModule(path=path, module=module)
    _walk(tree.root_node, src, pm, enclosing=f"{module}.<module>", class_stack=[])
    return pm


def _decorators_of(node, src: bytes) -> list[str]:
    out: list[str] = []
    parent = node.parent
    if parent is None or parent.type != "decorated_definition":
        return out
    for child in parent.children:
        if child.type == "decorator":
            expr_node = None
            for c in child.children:
                if c.type not in ("@",):
                    expr_node = c
            if expr_node is not None:
                # Strip a trailing call: `@app.route("/x")` -> `app.route`
                txt = _text(expr_node, src)
                if "(" in txt:
                    txt = txt.split("(", 1)[0]
                out.append(txt.strip())
    return out


def _parameters_of(function_node, src: bytes) -> list[str]:
    """Extract simple formal parameter names from a function definition."""
    params = function_node.child_by_field_name("parameters")
    if params is None:
        return []

    names = []
    for child in params.children:
        if child.type == "identifier":
            name_node = child
        elif child.type in (
            "typed_parameter", "default_parameter",
            "typed_default_parameter", "list_splat_pattern",
            "dictionary_splat_pattern",
        ):
            name_node = next(
                (part for part in child.children if part.type == "identifier"),
                None,
            )
        else:
            name_node = None

        if name_node is not None:
            name = _text(name_node, src)
            if name and name not in names:
                names.append(name)
    return names


def _positional_args_of_call(call_node, src: bytes) -> list[str]:
    """Capture positional argument expressions at a call site."""
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return []
    return [
        _text(arg, src)
        for arg in args_node.children
        if arg.type not in (
            "(", ")", ",", "keyword_argument", "comment",
        )
    ]


def _keyword_args_of_call(call_node, src: bytes) -> dict[str, str]:
    """Return simple keyword argument expressions by keyword name."""
    result: dict[str, str] = {}
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return result
    for arg in args_node.children:
        if arg.type != "keyword_argument":
            continue
        name_node = arg.child_by_field_name("name")
        value_node = arg.child_by_field_name("value")
        if name_node is not None and value_node is not None:
            result[_text(name_node, src)] = _text(value_node, src)
    return result


def _kwargs_of_call(call_node, src: bytes) -> list[str]:
    out: list[str] = []
    arg_node = call_node.child_by_field_name("arguments")
    if arg_node is None:
        return out
    for arg in arg_node.children:
        if arg.type == "keyword_argument":
            name_node = arg.child_by_field_name("name")
            if name_node is not None:
                out.append(_text(name_node, src))
    return out


def _maybe_record_self_assign(node, src: bytes, pm: ParsedModule, enclosing: str, class_stack: list[str]):
    """If `node` is `self.X = <expr>` inside __init__ of a class, record it."""
    if not class_stack:
        return
    # We are inside a function. `enclosing` is module.Class[...].fn — match the fn name.
    if not enclosing.endswith(".__init__"):
        return
    if node.type != "assignment":
        return
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is None or right is None:
        return
    if left.type != "attribute":
        return
    obj = left.child_by_field_name("object")
    attr = left.child_by_field_name("attribute")
    if obj is None or attr is None or _text(obj, src) != "self":
        return
    class_qual = ".".join([pm.module] + class_stack)
    pm.class_attr_assigns.append(
        ClassAttrAssign(class_qualname=class_qual, attr=_text(attr, src), rhs_expr=_text(right, src))
    )


def _maybe_record_local_var_assign(node, src: bytes, pm: ParsedModule, enclosing: str):
    """If `node` is `<name> = <Identifier>(...)`, record the var→class binding.

    Only single-Name callables are tracked. `t = mod.Class()` (attribute-access
    RHS) is intentionally skipped — supporting it requires another resolution
    step and is not what the failing test needs.
    """
    if node.type != "assignment":
        return
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is None or right is None or left.type != "identifier" or right.type != "call":
        return
    func = right.child_by_field_name("function")
    if func is None or func.type != "identifier":
        return
    pm.local_var_assigns.append(
        LocalVarAssign(
            scope_qualname=enclosing,
            local_name=_text(left, src),
            callee_name=_text(func, src),
        )
    )


def _maybe_record_callable_alias(node, src: bytes, pm: ParsedModule, enclosing: str):
    if node.type != "assignment":
        return

    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")

    if left is None or right is None or left.type != "identifier":
        return

    local_name = _text(left, src)

    # Direct callable alias:
    # request_get = requests.get
    if right.type in ("identifier", "attribute"):
        pm.callable_aliases.append(
            CallableAlias(
                scope_qualname=enclosing,
                local_name=local_name,
                rhs_expr=_text(right, src),
            )
        )
        return

    # functools.partial creates a callable alias and may bind sink kwargs.
    if right.type == "call":
        func_node = right.child_by_field_name("function")
        func_text = _text(func_node, src) if func_node is not None else ""
        if func_text in ("partial", "functools.partial"):
            args_node = right.child_by_field_name("arguments")
            if args_node is not None:
                positional = [
                    child for child in args_node.children
                    if child.type not in (
                        "(", ")", ",", "keyword_argument", "comment"
                    )
                ]
                if positional:
                    bound_kwargs = []
                    for arg in args_node.children:
                        if arg.type == "keyword_argument":
                            name_node = arg.child_by_field_name("name")
                            if name_node is not None:
                                bound_kwargs.append(_text(name_node, src))
                    pm.callable_aliases.append(
                        CallableAlias(
                            scope_qualname=enclosing,
                            local_name=local_name,
                            rhs_expr=_text(positional[0], src),
                            bound_kwargs=bound_kwargs,
                        )
                    )
                    return

    # Recognize functools.partial via direct import or module alias.
    if right.type == "call":
        func_node = right.child_by_field_name("function")
        func_text = _text(func_node, src) if func_node is not None else ""
        is_functools_partial = func_text in ("partial", "functools.partial")

        for imp in pm.imports:
            if imp.module != "functools":
                continue
            if imp.names:
                if any(
                    original == "partial" and local_name_for_import == func_text
                    for original, local_name_for_import in imp.names
                ):
                    is_functools_partial = True
            else:
                local_root = imp.alias or imp.module
                if func_text == f"{local_root}.partial":
                    is_functools_partial = True

        if is_functools_partial:
            args_node = right.child_by_field_name("arguments")
            if args_node is not None:
                positional = [
                    child for child in args_node.children
                    if child.type not in (
                        "(", ")", ",", "keyword_argument", "comment"
                    )
                ]
                if positional:
                    bound_kwargs = []
                    for arg in args_node.children:
                        if arg.type == "keyword_argument":
                            name_node = arg.child_by_field_name("name")
                            if name_node is not None:
                                bound_kwargs.append(_text(name_node, src))
                    pm.callable_aliases.append(
                        CallableAlias(
                            scope_qualname=enclosing,
                            local_name=local_name,
                            rhs_expr=_text(positional[0], src),
                            bound_kwargs=bound_kwargs,
                        )
                    )
                    return

    # Alias through a constant dictionary lookup:
    # request_get = handlers["get"]
    if right.type == "subscript":
        value = right.child_by_field_name("value")
        subscript = right.child_by_field_name("subscript")

        if (
            value is not None
            and subscript is not None
            and value.type == "identifier"
            and subscript.type == "string"
        ):
            pm.callable_aliases.append(
                CallableAlias(
                    scope_qualname=enclosing,
                    local_name=local_name,
                    rhs_expr=_text(right, src),
                )
            )
            return

    # Constant-key dictionary dispatch:
    # handlers = {"get": requests.get}
    if right.type != "dictionary":
        return

    for item in right.children:
        if item.type != "pair":
            continue

        key = item.child_by_field_name("key")
        value = item.child_by_field_name("value")

        if key is None or value is None:
            continue
        if key.type != "string":
            continue
        if value.type not in ("identifier", "attribute"):
            continue

        key_txt = _text(key, src).strip(chr(39) + chr(34))
        alias_expr = local_name + '["' + key_txt + '"]'

        pm.callable_aliases.append(
            CallableAlias(
                scope_qualname=enclosing,
                local_name=alias_expr,
                rhs_expr=_text(value, src),
            )
        )


def _maybe_record_getattr_alias(node, src: bytes, pm: ParsedModule, enclosing: str):
    """If `node` is `local = getattr(<X>, "<const>")`, record the alias."""
    if node.type != "assignment":
        return
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is None or right is None or left.type != "identifier" or right.type != "call":
        return
    func = right.child_by_field_name("function")
    if func is None or _text(func, src) != "getattr":
        return
    args = right.child_by_field_name("arguments")
    if args is None:
        return
    positional = [c for c in args.children if c.type not in ("(", ")", ",")]
    if len(positional) < 2:
        return
    base_txt = _text(positional[0], src)
    attr_node = positional[1]
    if attr_node.type != "string":
        return
    attr_txt = _text(attr_node, src).strip("'\"")
    pm.getattr_aliases.append(
        GetattrAlias(
            scope_qualname=enclosing,
            local_name=_text(left, src),
            base=base_txt,
            attr=attr_txt,
        )
    )


def _walk(node, src: bytes, pm: ParsedModule, enclosing: str, class_stack: list[str]):
    t = node.type
    if t == "import_statement":
        for child in node.children:
            if child.type == "dotted_name":
                pm.imports.append(ImportRecord(module=_text(child, src), alias=_text(child, src)))
            elif child.type == "aliased_import":
                name_node = child.child_by_field_name("name")
                alias_node = child.child_by_field_name("alias")
                pm.imports.append(ImportRecord(module=_text(name_node, src), alias=_text(alias_node, src)))
        return

    if t == "import_from_statement":
        module_node = node.child_by_field_name("module_name")
        module = _text(module_node, src) if module_node else ""
        names: list[tuple[str, str]] = []
        for child in node.children:
            if child.type == "dotted_name" and child is not module_node:
                n = _text(child, src)
                names.append((n, n))
            elif child.type == "aliased_import":
                orig = _text(child.child_by_field_name("name"), src)
                alias = _text(child.child_by_field_name("alias"), src)
                names.append((orig, alias))
        pm.imports.append(ImportRecord(module=module, alias=None, names=names))
        return

    if t == "class_definition":
        name = _text(node.child_by_field_name("name"), src)
        class_stack = class_stack + [name]
        body = node.child_by_field_name("body")
        if body:
            for c in body.children:
                _walk(c, src, pm, enclosing, class_stack)
        return

    if t in ("function_definition", "async_function_definition"):
        name = _text(node.child_by_field_name("name"), src)
        qual_parts = [pm.module] + class_stack + [name]
        qualname = ".".join(qual_parts)
        pm.functions.append(
            FunctionDef(
                qualname=qualname,
                name=name,
                start=node.start_point[0] + 1,
                end=node.end_point[0] + 1,
                decorators=_decorators_of(node, src),
                parameters=_parameters_of(node, src),
            )
        )
        body = node.child_by_field_name("body")
        if body:
            for c in body.children:
                _walk(c, src, pm, enclosing=qualname, class_stack=class_stack)
        return

    if t == "return_statement":
        expr_node = next(
            (child for child in node.children
             if child.type not in ("return", "comment")),
            None,
        )
        if expr_node is not None:
            pm.function_returns.append(
                FunctionReturn(
                    scope_qualname=enclosing,
                    rhs_expr=_text(expr_node, src),
                )
            )

    if t == "assignment":
        _maybe_record_self_assign(node, src, pm, enclosing, class_stack)
        _maybe_record_getattr_alias(node, src, pm, enclosing)
        _maybe_record_local_var_assign(node, src, pm, enclosing)
        _maybe_record_callable_alias(node, src, pm, enclosing)
        # fall through to allow recursion into the RHS

    if t == "call":
        func_node = node.child_by_field_name("function")
        if func_node is not None:
            pm.calls.append(
                CallSite(
                    caller_qualname=enclosing,
                    callee_expr=_text(func_node, src),
                    line=node.start_point[0] + 1,
                    kwargs_present=_kwargs_of_call(node, src),
                    positional_args=_positional_args_of_call(node, src),
                    keyword_args=_keyword_args_of_call(node, src),
                )
            )

    for c in node.children:
        _walk(c, src, pm, enclosing, class_stack)


def discover_python_files(root: Path) -> Iterable[Path]:
    for p in root.rglob("*.py"):
        sp = str(p)
        if any(seg in sp for seg in ("/.venv/", "/venv/", "/site-packages/", "/.git/", "/build/", "/dist/")):
            continue
        yield p


def parse_repo(root: Path) -> list[ParsedModule]:
    return [parse_file(p, root) for p in discover_python_files(root)]
