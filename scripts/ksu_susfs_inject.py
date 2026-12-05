#!/usr/bin/env python3
"""Inject SUSFS v1.5.5 hooks into a KernelSU-Next (legacy) kernel/ tree.

Ported from mubashardev/android_kernel_xiaomi_earth_lineageos build.sh
plus its patch_supercalls.py refinement.

Usage: python3 ksu_susfs_inject.py <KernelSU-Next>/kernel
"""
import os
import re
import sys


def read(p):
    with open(p, "r") as f:
        return f.read()


def write(p, s):
    with open(p, "w") as f:
        f.write(s)


def locate(base, *cands):
    for c in cands:
        p = os.path.join(base, c)
        if os.path.isfile(p):
            return p
    sys.exit("[!] not found: " + " / ".join(cands))


MAGIC_BLOCK = """
#ifdef CONFIG_KSU_SUSFS
    if (magic2 == SUSFS_MAGIC && current_uid().val == 0) {
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
        if (cmd == CMD_SUSFS_ADD_SUS_PATH) {
            susfs_add_sus_path((void __user *)*arg);
            return 0;
        }
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
        if (cmd == CMD_SUSFS_ADD_SUS_MOUNT) {
            susfs_add_sus_mount((void __user *)*arg);
            return 0;
        }
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
        if (cmd == CMD_SUSFS_ADD_SUS_KSTAT) {
            susfs_add_sus_kstat((void __user *)*arg);
            return 0;
        }
        if (cmd == CMD_SUSFS_UPDATE_SUS_KSTAT) {
            susfs_update_sus_kstat((void __user *)*arg);
            return 0;
        }
        if (cmd == CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY) {
            susfs_add_sus_kstat((void __user *)*arg);
            return 0;
        }
#endif
#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT
        if (cmd == CMD_SUSFS_ADD_TRY_UMOUNT) {
            susfs_add_try_umount((void __user *)*arg);
            return 0;
        }
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
        if (cmd == CMD_SUSFS_SET_UNAME) {
            susfs_set_uname((void __user *)*arg);
            return 0;
        }
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
        if (cmd == CMD_SUSFS_ENABLE_LOG) {
            susfs_set_log(1);
            return 0;
        }
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
        if (cmd == CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG) {
            susfs_set_cmdline_or_bootconfig((void __user *)*arg);
            return 0;
        }
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
        if (cmd == CMD_SUSFS_ADD_OPEN_REDIRECT) {
            susfs_add_open_redirect((void __user *)*arg);
            return 0;
        }
#endif
        return 0;
    }
#endif // #ifdef CONFIG_KSU_SUSFS
"""

SELINUX_BLOCK = """
#ifdef CONFIG_KSU_SUSFS
#ifndef KERNEL_SU_CONTEXT
#define KERNEL_SU_CONTEXT "u:r:ksu:s0"
#endif
#define KERNEL_INIT_DOMAIN "u:r:init:s0"
#define KERNEL_ZYGOTE_DOMAIN "u:r:zygote:s0"
#define KERNEL_PRIV_APP_DOMAIN "u:r:priv_app:s0:c512,c768"

u32 susfs_ksu_sid __read_mostly = 0;
u32 susfs_init_sid __read_mostly = 0;
u32 susfs_zygote_sid __read_mostly = 0;
u32 susfs_priv_app_sid __read_mostly = 0;

static inline void susfs_set_sid(const char *secctx_name, u32 *out_sid)
{
    int err;
    if (!secctx_name || !out_sid) return;
    err = security_secctx_to_secid(secctx_name, strlen(secctx_name), out_sid);
    if (err) return;
}

bool susfs_is_current_zygote_domain(void) {
    return unlikely(current_sid() == susfs_zygote_sid);
}

bool susfs_is_current_ksu_domain(void) {
    return unlikely(current_sid() == susfs_ksu_sid);
}

bool susfs_is_current_init_domain(void) {
    return unlikely(current_sid() == susfs_init_sid);
}

void susfs_set_batch_sid(void)
{
    susfs_set_sid(KERNEL_ZYGOTE_DOMAIN, &susfs_zygote_sid);
    susfs_set_sid(KERNEL_SU_CONTEXT, &susfs_ksu_sid);
    susfs_set_sid(KERNEL_INIT_DOMAIN, &susfs_init_sid);
    susfs_set_sid(KERNEL_PRIV_APP_DOMAIN, &susfs_priv_app_sid);
}
#endif // CONFIG_KSU_SUSFS
"""

UMOUNT_BLOCK = """
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
void ksu_try_umount(const char *mnt, bool check_mnt, int flags, uid_t uid) {
    try_umount(mnt, flags);
}
#endif
"""


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: ksu_susfs_inject.py <KernelSU-Next>/kernel")
    base = sys.argv[1]

    # ---- 1. hook/setuid_hook.c ----------------------------------------
    p = locate(base, "hook/setuid_hook.c", "setuid_hook.c")
    c = read(p)
    if "#include <linux/susfs.h>" not in c:
        c = c.replace(
            '#include "feature/kernel_umount.h"',
            '#include "feature/kernel_umount.h"\n#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs.h>\n#endif',
            1)
    if "susfs_try_umount(new_uid);" not in c:
        c = c.replace(
            "ksu_handle_umount(old_uid, new_uid);",
            "#ifdef CONFIG_KSU_SUSFS\n    susfs_try_umount(new_uid);\n#endif\n"
            "    ksu_handle_umount(old_uid, new_uid);",
            1)
    write(p, c)
    print("[*] patched " + p)

    # ---- 2. supercall/supercall.c -------------------------------------
    p = locate(base, "supercall/supercall.c", "supercalls.c")
    c = read(p)
    if "SUSFS_MAGIC" not in c:
        if '#include "uapi/supercall.h"' in c:
            anchor = '#include "uapi/supercall.h"'
        elif '#include "ksu.h"' in c:
            anchor = '#include "ksu.h"'
        else:
            sys.exit("[!] no include anchor in " + p)
        c = c.replace(
            anchor,
            anchor + '\n#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs.h>\n#endif\n'
                     '#ifndef SUSFS_MAGIC\n#define SUSFS_MAGIC 0x53555346\n#endif',
            1)
        pat = re.compile(r"([ \t]*)if \(magic2 == CHANGE_MANAGER_UID\) \{")
        if not pat.search(c):
            sys.exit("[!] CHANGE_MANAGER_UID anchor not found in " + p)
        c = pat.sub(lambda m: MAGIC_BLOCK + "\n" + m.group(1) + "if (magic2 == CHANGE_MANAGER_UID) {",
                    c, count=1)
        write(p, c)
        print("[*] patched " + p)
    else:
        print("[=] already patched " + p)

    # ---- 3. selinux/selinux.c -----------------------------------------
    p = locate(base, "selinux/selinux.c")
    c = read(p)
    if "susfs_is_current_ksu_domain" not in c:
        write(p, c.rstrip("\n") + "\n" + SELINUX_BLOCK)
        print("[*] patched " + p)

    # ---- 4. core/init.c ------------------------------------------------
    p = locate(base, "core/init.c", "init.c")
    c = read(p)
    if "susfs_set_batch_sid" not in c:
        decl = ("#include <linux/susfs.h>\n"
                "#ifdef CONFIG_KSU_SUSFS\n"
                "void susfs_set_batch_sid(void);\n"
                "#endif\n")
        c = decl + c
        hook = ("#ifdef CONFIG_KSU_SUSFS\n    susfs_init();\n    susfs_set_batch_sid();\n#endif")
        pat = re.compile(r"((?:int|void)\s+__init\s+kernelsu_init\s*\(\s*void\s*\)\s*\{)")
        if not pat.search(c):
            pat = re.compile(r"(ksu_core_init\s*\([^)]*\)\s*\{)")
        if not pat.search(c):
            print("[!] kernelsu_init anchor not found in " + p + " (skipping)")
        else:
            c = pat.sub(lambda m: m.group(1) + "\n" + hook, c, count=1)
            write(p, c)
            print("[*] patched " + p)

    # ---- 5. feature/kernel_umount.c -----------------------------------
    p = locate(base, "feature/kernel_umount.c", "kernel_umount.c")
    c = read(p)
    if "ksu_try_umount" not in c:
        write(p, c.rstrip("\n") + "\n" + UMOUNT_BLOCK)
        print("[*] patched " + p)

    print("[+] SUSFS injection complete")


if __name__ == "__main__":
    main()
