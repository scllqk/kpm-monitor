"""Host-side typed decoding from scllqk/Mystic-Kernel-BTF detached BTF artifact.

Uses the artifact's bpftool-generated `vmlinux.h` for authoritative struct field
offsets (CO-RE equivalent on the host) and raw `kebab-419-detached.btf` for
enum constants. Pure Python stdlib, zero device-side changes.

Consistency gate: `uname -r` must match `kernelrelease.txt` (BTF is 1:1 bound to
the running kernel build).
"""
import os
import re
import struct

BTF_MAGIC = 0xEB9F

# Base C scalar sizes on arm64 LP64
BASE_SIZES = {
    "char": 1, "signed char": 1, "unsigned char": 1, "__u8": 1, "__s8": 1,
    "u8": 1, "s8": 1, "_Bool": 1, "bool": 1,
    "short": 2, "short int": 2, "unsigned short": 2, "unsigned short int": 2,
    "__u16": 2, "__s16": 2, "u16": 2, "s16": 2, "__be16": 2, "__le16": 2,
    "int": 4, "unsigned": 4, "unsigned int": 4, "__u32": 4, "__s32": 4,
    "u32": 4, "s32": 4, "__be32": 4, "__le32": 4, "sa_family_t": 2,
    "__kernel_sa_family_t": 2,
    "long": 8, "long int": 8, "unsigned long": 8, "unsigned long int": 8,
    "long long": 8, "long long int": 8, "unsigned long long": 8,
    "unsigned long long int": 8, "__u64": 8, "__s64": 8, "u64": 8, "s64": 8,
    "__be64": 8, "__le64": 8, "size_t": 8, "ssize_t": 8, "loff_t": 8,
    "void *": 8, "void *__restrict": 8,
}


class BTF:
    def __init__(self, path, uname=None):
        """path may be a detached-btf-419 dir, a .btf file, or a vmlinux.h file."""
        self.path = path
        self.btf_path = None
        self.h_path = None
        self.release_path = None
        if os.path.isdir(path):
            for root, _dirs, files in os.walk(path):
                for fn in files:
                    full = os.path.join(root, fn)
                    if fn.endswith(".btf") and not self.btf_path:
                        self.btf_path = full
                    elif fn == "vmlinux.h" and not self.h_path:
                        self.h_path = full
                    elif fn == "kernelrelease.txt" and not self.release_path:
                        self.release_path = full
        elif path.endswith(".h"):
            self.h_path = path
            sibling = os.path.join(os.path.dirname(path), "kernelrelease.txt")
            if os.path.isfile(sibling):
                self.release_path = sibling
        else:
            self.btf_path = path
            sibling = os.path.join(os.path.dirname(path), "vmlinux.h")
            if os.path.isfile(sibling):
                self.h_path = sibling
            rel = os.path.join(os.path.dirname(path), "kernelrelease.txt")
            if os.path.isfile(rel):
                self.release_path = rel
        self._enum_consts = {}
        self.typedefs = {}
        self.structs = {}
        self.unions = {}
        if self.btf_path:
            self._parse_btf_enums(self.btf_path)
        if self.h_path:
            self._parse_vmlinux_h(self.h_path)
        if uname and self.release_path:
            ok, rel = check_kernelrelease(self.release_path, uname)
            if not ok:
                raise ValueError(f"BTF kernelrelease mismatch: {rel!r} != {uname!r}")

    # ---- raw BTF enum constants only (4.19 BTF_KIND_ENUM = 6, 8-byte entries) ----
    def _parse_btf_enums(self, path):
        with open(path, "rb") as f:
            buf = f.read()
        if len(buf) < 24:
            return
        magic, ver, _flags, hdr_len, type_off, type_len, str_off, str_len = (
            struct.unpack_from("<HBBIIIII", buf, 0))
        if magic != BTF_MAGIC or ver != 1:
            return
        base = hdr_len
        strings = buf[base + str_off:base + str_off + str_len]
        tbuf = buf[base + type_off:base + type_off + type_len]
        pos = 0
        while pos + 12 <= len(tbuf):
            name_off, info, size_or_type = struct.unpack_from("<III", tbuf, pos)
            pos += 12
            kind = (info >> 24) & 0x0F
            vlen = info & 0xFFFF
            if kind == 6:                       # BTF_KIND_ENUM
                for _ in range(vlen):
                    if pos + 8 > len(tbuf):
                        break
                    eoff, eval_ = struct.unpack_from("<Ii", tbuf, pos)
                    pos += 8
                    ename = self._cstr(strings, eoff)
                    if ename and ename not in self._enum_consts:
                        self._enum_consts[ename] = eval_
            elif kind == 1:                     # INT + 4B btf_int
                pos += 4
            elif kind == 3:                     # ARRAY + 12B btf_array
                pos += 12
            elif kind in (4, 5):                # STRUCT / UNION
                pos += 12 * vlen
            elif kind == 13:                    # FUNC_PROTO
                pos += 8 * vlen
            elif kind == 14:                    # VAR
                pos += 4
            elif kind == 15:                    # DATASEC
                pos += 12 * vlen

    @staticmethod
    def _cstr(buf, off):
        if off >= len(buf):
            return ""
        end = buf.find(b"\0", off)
        return buf[off:end if end >= 0 else len(buf)].decode("utf-8", errors="replace")

    # ---- vmlinux.h struct offsets ----
    @staticmethod
    def _split_members(body):
        members = []
        for line in body.splitlines():
            line = line.split("/*")[0].strip()
            if not line or line.startswith("#") or ";" not in line:
                continue
            fp = re.search(r"\(\s*\*\s*(\w+)\s*\)\s*\(", line)
            if fp:
                members.append((fp.group(1), "void *"))   # function pointer = 8B
                continue
            if "(" in line:
                continue
            decl = line.rstrip(";").strip()
            decl = re.sub(r"\s*:\s*\d+\s*$", "", decl).strip()
            parts = decl.split()
            if len(parts) < 2:
                continue
            fname = parts[-1].lstrip("*")
            ctype = " ".join(parts[:-1]).strip()
            members.append((fname, ctype))
        return members

    def _parse_vmlinux_h(self, path):
        with open(path, "r", errors="replace") as f:
            text = f.read()
        # typedefs (single-line simple forms)
        for m in re.finditer(r"^\s*typedef\s+([^;{}]+?)\s+(\w+)\s*;", text, re.M):
            ctype, alias = m.group(1).strip(), m.group(2)
            self.typedefs[alias] = ctype
        # balanced-brace scanner: handles nested anonymous struct/union bodies
        blocks = []
        for m in re.finditer(r"\b(struct|union)\s+(\w+)\s*\{", text):
            depth, i = 1, m.end()
            while i < len(text) and depth:
                if text[i] == "{":
                    depth += 1
                elif text[i] == "}":
                    depth -= 1
                i += 1
            if depth == 0:
                blocks.append((m.group(1), m.group(2), text[m.end():i - 1]))
        anon_seq = [0]

        def expand_anon(body):
            def repl(m):
                k, inner, tail = m.group(1), m.group(2), m.group(3)
                anon_seq[0] += 1
                anon = f"__anon_{anon_seq[0]}"
                (self.structs if k == "struct" else self.unions)[anon] = self._split_members(inner)
                am = re.match(r"^(\w+)\s*(\[\s*\d+\s*\])?", tail.strip())
                return f"{k} {anon} {am.group(1) if am else '__pad_' + anon}{am.group(2) if am and am.group(2) else ''};"
            return re.sub(r"\b(struct|union)\s*\{([^{}]*)\}\s*([^;]*);", repl, body, flags=re.S)

        for kind, name, body in blocks:
            (self.structs if kind == "struct" else self.unions)[name] = (
                self._split_members(expand_anon(body)))

    def _member_size(self, fname, ctype, depth=0):
        """Field declared as `type name[3][4];` -> sizeof(type) * 3 * 4."""
        arr = re.search(r"((?:\[\s*\d+\s*\])+)$", fname or "")
        mult = 1
        if arr:
            for d in re.findall(r"\[\s*(\d+)\s*\]", arr.group(1)):
                mult *= int(d)
        return self._sizeof(ctype, depth + 1) * mult

    def _sizeof(self, ctype, depth=0):
        if depth > 8:
            return 0
        ctype = ctype.strip()
        if ctype in BASE_SIZES:
            return BASE_SIZES[ctype]
        if ctype in self.typedefs:
            return self._sizeof(self.typedefs[ctype], depth + 1)
        arr = re.match(r"^(.+?)\s*\[\s*(\d+)\s*\]$", ctype)
        if arr:
            return self._sizeof(arr.group(1), depth + 1) * int(arr.group(2))
        if ctype.endswith("*"):
            return 8
        sm = re.match(r"^(?:const\s+)?(?:volatile\s+)?(struct|union)\s+(\w+)$", ctype)
        if sm:
            members = (self.structs if sm.group(1) == "struct" else self.unions).get(sm.group(2), [])
            sizes = [self._member_size(n, t, depth + 1) for n, t in members]
            if not sizes:
                return 0
            return max(sizes) if sm.group(1) == "union" else sum(sizes)
        # atomic_t / refcount_t / etc. -> 4
        if ctype in ("atomic_t", "atomic_long_t", "refcount_t", "kref"):
            return 4
        return 0

    def struct_members(self, name):
        """Return [(member_name, byte_offset, ctype, size_bytes, bitfield)]."""
        members = self.structs.get(name) or self.unions.get(name)
        if not members:
            return []
        out = []
        off = 0
        for fname, ctype in members:
            sz = self._member_size(fname, ctype)
            if name in self.unions:
                off = 0
            out.append((fname, off, ctype, sz, False))
            off += sz
        return out

    def decode_struct(self, name, data, max_fields=32):
        out = {}
        for mname, off, ctype, sz, bitfield in self.struct_members(name)[:max_fields]:
            if bitfield or sz <= 0 or sz > 8 or off + sz > len(data):
                continue
            fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}.get(sz)
            if fmt:
                out[mname] = struct.unpack_from(fmt, data, off)[0]
        return out

    def enum_const(self, name, default=None):
        return self._enum_consts.get(name, default)

    def enum_name(self, value, prefix=None):
        for k, v in self._enum_consts.items():
            if v == value and (prefix is None or k.startswith(prefix)):
                return k
        return None


def check_kernelrelease(btf_or_text, uname):
    """BTF 与内核 1:1 绑定门禁：uname -r 必须等于 kernelrelease（忽略末尾 '+'）。"""
    if isinstance(btf_or_text, str) and "\n" in btf_or_text:
        text = btf_or_text
    elif isinstance(btf_or_text, bytes):
        text = btf_or_text.decode(errors="replace")
    else:
        with open(btf_or_text, "r", errors="replace") as f:
            text = f.read()
    rel = text.strip().splitlines()[0].strip() if text.strip() else ""
    return rel.rstrip("+") == uname.strip().rstrip("+"), rel
