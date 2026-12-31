#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ofuscar.py — ofusca um .py: renomeia nomes (AST), codifica strings em
hex (bytes.fromhex(...).decode()) e injeta funcoes-lixo. Uso:

    python3 ofuscar.py entrada.py saida.py [--seed N] [--junk N]

Regra da pasta: todo codigo entregue vai ofuscado. Escreva o fonte
limpo, rode este script e distribua so o .py ofuscado.
"""
import ast, hashlib, random, sys

KEEP = {"__name__", "__main__", "__doc__", "__file__", "__all__",
        "_f796ce2a", "_ba165468", "_monta_frame_deauth", "_id_snowflake",
        "_freq_para_canal"}


def _enc(s):
    return f"bytes.fromhex({s.encode().hex()!r}).decode()"


class _Renamer(ast.NodeTransformer):
    def __init__(self, seed):
        self.seed = seed
        self.map = {}

    def _new(self, name):
        if name in KEEP or name.startswith("__") and name.endswith("__"):
            return name
        if name not in self.map:
            self.map[name] = "_" + hashlib.sha256(f"{self.seed}:{name}".encode()).hexdigest()[:8]
        return self.map[name]

    # coleta primeiro (nomes locais + globais definidos no arquivo)
    def collect(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._new(node.name)
                for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
                    self._new(a.arg)
                if node.args.vararg: self._new(node.args.vararg.arg)
                if node.args.kwarg: self._new(node.args.kwarg.arg)
            elif isinstance(node, ast.ClassDef):
                self._new(node.name)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                self._new(node.id)
            elif isinstance(node, ast.Global):
                for n in node.names:
                    self._new(n)

    def visit_FunctionDef(self, node):
        node.name = self._new(node.name)
        self.generic_visit(node)
        return node
    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        node.name = self._new(node.name)
        self.generic_visit(node)
        return node

    def visit_arg(self, node):
        node.arg = self._new(node.arg)
        return node

    def visit_Name(self, node):
        if node.id in self.map:
            node.id = self.map[node.id]
        return node

    def visit_Global(self, node):
        node.names = [self._new(n) for n in node.names]
        return node

    # atributos (Fore.GREEN, obj.x) e imports ficam intactos


class _Hexer(ast.NodeTransformer):
    """Codifica constantes de string/bytes com len>=3 em hex.
    Docstring de modulo e f-strings: parts codificadas; docstrings de
    funcao/classe viram marcador generico (evita vazar o fonte)."""
    def __init__(self):
        self._in_fstring = 0

    def _is_doc(self, node, parent_is_module):
        return isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) \
            and isinstance(node.value.value, str)

    def visit_Module(self, node):
        if node.body and self._is_doc(node.body[0], True):
            pass  # mantem docstring do modulo (usada no -h)
        self.generic_visit(node)
        return node

    def visit_FunctionDef(self, node):
        if node.body and self._is_doc(node.body[0], False):
            node.body[0] = ast.Expr(ast.Constant(value=""))
        self.generic_visit(node)
        return node
    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_JoinedStr(self, node):
        # dentro de f-string a parte precisa ser Constant: nao codifica
        self._in_fstring += 1
        try:
            return self.generic_visit(node)
        finally:
            self._in_fstring -= 1

    def visit_Constant(self, node):
        v = node.value
        if self._in_fstring:
            return node
        if isinstance(v, str) and len(v) >= 3 and v not in ("__main__",):
            return ast.parse(_enc(v), mode="eval").body
        if isinstance(v, bytes) and len(v) >= 4:
            return ast.parse(f"bytes.fromhex({v.hex()!r})", mode="eval").body
        return node


def _junk(rng, n):
    out = []
    for _ in range(n):
        name = "_" + rng.randrange(16**8).__format__("08x")
        x, mult = rng.randint(2, 999), rng.randint(2, 9)
        out.append(
            f"def {name}():\n"
            f"    _x = {x}; _y = _x * {mult}\n"
            f"    return _y if _y > _x else _x\n"
        )
    return "".join(out)


def ofuscar(src, seed=1337, junk=8):
    tree = ast.parse(src)
    r = _Renamer(seed)
    r.collect(tree)
    tree = r.visit(tree)
    tree = _Hexer().visit(tree)
    ast.fix_missing_locations(tree)
    code = ast.unparse(tree)
    # ast.unparse perde shebang/encoding: repor cabecalho
    header = ""
    if src.startswith("#!"):
        header += src.splitlines()[0] + "\n"
    header += "# -*- coding: utf-8 -*-\n# ofuscado por ofuscar.py\n"
    body = _junk(random.Random(seed + 1), junk) + code
    return header + body


def main(argv):
    args, seed, junk, i = [], 1337, 8, 0
    while i < len(argv):
        a = argv[i]
        if a in ("--seed", "--junk") and i + 1 < len(argv):
            if a == "--seed": seed = int(argv[i + 1])
            else: junk = int(argv[i + 1])
            i += 2
        elif a.startswith("--seed="): seed = int(a.split("=", 1)[1]); i += 1
        elif a.startswith("--junk="): junk = int(a.split("=", 1)[1]); i += 1
        elif a.startswith("--"): i += 1
        else: args.append(a); i += 1
    if len(args) != 2:
        print("uso: python3 ofuscar.py entrada.py saida.py [--seed N] [--junk N]")
        return 1
    with open(args[0], encoding="utf-8") as f:
        src = f.read()
    with open(args[1], "w", encoding="utf-8") as f:
        f.write(ofuscar(src, seed=seed, junk=junk))
    print(f"[ok] {args[0]} -> {args[1]} (seed={seed}, lixo={junk})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
