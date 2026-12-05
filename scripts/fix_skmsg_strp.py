#!/usr/bin/env python3
"""Forward-declare sk_psock_from_strp() in net/core/skmsg.c.

This tree defines the static helper at line ~812 but uses it at line ~791,
which breaks as soon as CONFIG_BPF_STREAM_PARSER=y (implicit declaration
becomes a hard error with -Werror).

Usage: python3 fix_skmsg_strp.py <kernel>/net/core/skmsg.c
"""
import sys

ANCHOR = "#if IS_ENABLED(CONFIG_BPF_STREAM_PARSER)"
DECL = "static struct sk_psock *sk_psock_from_strp(struct strparser *strp);"


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: fix_skmsg_strp.py <kernel>/net/core/skmsg.c")
    path = sys.argv[1]
    with open(path, "r") as f:
        c = f.read()

    if DECL in c:
        print("[=] forward declaration already present in " + path)
        return
    if ANCHOR not in c:
        print("[=] BPF_STREAM_PARSER block not found in " + path + " (skipping)")
        return

    c = c.replace(ANCHOR, ANCHOR + "\n" + DECL, 1)
    with open(path, "w") as f:
        f.write(c)
    print("[+] forward declaration added to " + path)


if __name__ == "__main__":
    main()
